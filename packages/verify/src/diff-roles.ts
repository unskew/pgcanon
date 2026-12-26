/**
 * Core invariant: when nobody names the roles, a catalog diff compares every role that
 * matters to the database on either side, whatever it is called. `readDatabaseRoles` reads
 * one side inside the caller's catalog session; `rolesToCompare` is pure.
 */

import type { PgConnection } from "@pgcanon/core";
import type { PgServerCapabilities } from "@pgcanon/core/internal";
import { MANAGED_INFRA_ROLES } from "./audit-rules.js";
import { readRoleMemberships } from "./catalog-introspect-raw.js";
import { userSchemaPredicate } from "./catalog-queries-objects.js";
import { parsePgBool, qualifiedName } from "./catalog-types.js";
import { rolesReachableFrom, usableMemberships } from "./role-reach.js";

export interface DatabaseRoles {
  /** Every role on the server. */
  readonly existing: ReadonlySet<string>;
  readonly superusers: ReadonlySet<string>;
  /** Roles granted something, in the schemas that are compared, by its owner. */
  readonly grantees: ReadonlySet<string>;
  /** Roles that own something in the schemas that are compared. */
  readonly owners: ReadonlySet<string>;
  /** Roles that can act as a grantee or an owner, and what those roles can act as. */
  readonly connected: ReadonlySet<string>;
}

export interface RolesToCompare {
  readonly tracked: readonly string[];
  /** The tracked roles that use the database rather than own it. */
  readonly runtime: readonly string[];
  /** Grantees that exist on one server only, so there is nothing to compare them with. */
  readonly onlyLive: readonly string[];
  readonly onlyReference: readonly string[];
}

/** PostgreSQL's own roles and the hosting provider's, which differ from server to server. */
function isServerRole(name: string): boolean {
  return name.startsWith("pg_") || MANAGED_INFRA_ROLES.has(name);
}

const notFromExtension = (catalog: string, alias: string): string =>
  `NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_depend d
      WHERE d.classid = 'pg_catalog.${catalog}'::regclass AND d.objid = ${alias}.oid AND d.deptype = 'e'
   )`;

const OWNED_OBJECTS_SQL = `
  SELECT n.nspname AS schema, NULL::name AS rel, n.nspowner AS owner, n.nspacl AS acl
    FROM pg_catalog.pg_namespace n
  UNION ALL
  SELECT n.nspname, c.relname, c.relowner, c.relacl
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND ${notFromExtension("pg_class", "c")}
  UNION ALL
  SELECT n.nspname, c.relname, c.relowner, a.attacl
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
   WHERE a.attacl IS NOT NULL AND NOT a.attisdropped AND ${notFromExtension("pg_class", "c")}
  UNION ALL
  SELECT n.nspname, NULL, p.proowner, p.proacl
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
   WHERE ${notFromExtension("pg_proc", "p")}
  UNION ALL
  SELECT n.nspname, NULL, t.typowner, t.typacl
    FROM pg_catalog.pg_type t
    JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
   WHERE t.typacl IS NOT NULL AND ${notFromExtension("pg_type", "t")}`;

/**
 * Reads which roles matter to the connected database, leaving out what the diff ignores.
 * `caps` must have been read on this same session connection.
 */
export async function readDatabaseRoles(
  conn: PgConnection,
  caps: PgServerCapabilities,
  ignoreSchemas: ReadonlySet<string>,
  ignoreTables: ReadonlySet<string>,
): Promise<DatabaseRoles> {
  const roles = await conn.query<{
    readonly rolname: string;
    readonly rolsuper: string;
    readonly rolcreaterole: string;
  }>(
    `SELECT r.rolname, r.rolsuper::text AS rolsuper, r.rolcreaterole::text AS rolcreaterole
       FROM pg_catalog.pg_roles r`,
  );
  const superusers = new Set(
    roles.rows.filter((r) => parsePgBool(r.rolsuper)).map((r) => r.rolname),
  );
  const administrators = new Set([
    ...superusers,
    ...roles.rows.filter((r) => parsePgBool(r.rolcreaterole)).map((r) => r.rolname),
  ]);

  const uses = await conn.query<{
    readonly schema: string;
    readonly rel: string | null;
    readonly role: string;
    readonly owns: string;
  }>(
    `SELECT DISTINCT o.schema, o.rel, r.rolname AS role, (u.role_oid = o.owner)::text AS owns
       FROM (${OWNED_OBJECTS_SQL}) o
       JOIN pg_catalog.pg_namespace n ON n.nspname = o.schema
      CROSS JOIN LATERAL (
              SELECT o.owner AS role_oid
              UNION
              SELECT a.grantee
                FROM pg_catalog.aclexplode(
                  CASE WHEN pg_catalog.array_ndims(o.acl) = 1 THEN o.acl ELSE NULL::aclitem[] END
                ) a
            ) u
       JOIN pg_catalog.pg_roles r ON r.oid = u.role_oid
      WHERE ${userSchemaPredicate("n")}`,
  );
  const grantees = new Set<string>();
  const owners = new Set<string>();
  for (const { schema, rel, role, owns } of uses.rows) {
    if (ignoreSchemas.has(schema)) continue;
    if (rel !== null && ignoreTables.has(qualifiedName(schema, rel))) continue;
    (parsePgBool(owns) ? owners : grantees).add(role);
  }

  const memberships = usableMemberships(await readRoleMemberships(conn, caps), administrators);
  const asMembers = memberships.map((m) => ({ ...m, member: m.granted, granted: m.member }));
  const direct = [...grantees, ...owners].filter((name) => !isServerRole(name));
  const members = [...rolesReachableFrom(direct, asMembers)].filter(
    (name) => !isServerRole(name) && !superusers.has(name),
  );
  return {
    existing: new Set(roles.rows.map((r) => r.rolname)),
    superusers,
    grantees,
    owners,
    connected: rolesReachableFrom([...direct, ...members], memberships),
  };
}

/**
 * Chooses the roles to compare from what each side reports. A grant on either side is enough;
 * an owner counts when it owns something on both, because owner drift already reports the rest.
 * A role is only comparable where both servers have it, and a superuser on both holds every
 * privilege on both. `allowedMembers` are the host administrators the caller vouched for.
 */
export function rolesToCompare(
  live: DatabaseRoles,
  reference: DatabaseRoles,
  allowedMembers: ReadonlySet<string>,
): RolesToCompare {
  const grantees = new Set(
    [...live.grantees, ...reference.grantees].filter((name) => !isServerRole(name)),
  );
  const owners = new Set([...live.owners].filter((name) => reference.owners.has(name)));
  const ownsOnOneSide = (name: string): boolean =>
    live.owners.has(name) !== reference.owners.has(name);
  const connected = [...live.connected, ...reference.connected].filter(
    (name) => !allowedMembers.has(name) && !ownsOnOneSide(name),
  );
  const tracked = [...new Set([...grantees, ...owners, ...connected])]
    .filter(
      (name) =>
        !isServerRole(name) &&
        live.existing.has(name) &&
        reference.existing.has(name) &&
        !(live.superusers.has(name) && reference.superusers.has(name)),
    )
    .sort();
  return {
    tracked,
    runtime: tracked.filter((name) => !owners.has(name)),
    onlyLive: [...grantees].filter((name) => !reference.existing.has(name)).sort(),
    onlyReference: [...grantees].filter((name) => !live.existing.has(name)).sort(),
  };
}
