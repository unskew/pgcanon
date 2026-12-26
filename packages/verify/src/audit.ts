/**
 * Core invariant: Single-URL read-only PostgreSQL security and integrity audit
 * (`auditLiveDatabase`). Runs inside one `REPEATABLE READ READ ONLY` catalog
 * session (always rolled back), auto-discovers non-system cluster roles and
 * exposed runtime/PostgREST roles when not explicitly supplied, and delegates
 * all rule evaluation to pure `auditCatalogSnapshot`.
 */

import { PgCanonInvariantError, type PgConnection, type PgDriver } from "@pgcanon/core";
import { type PgServerCapabilities, readPgCapabilities } from "@pgcanon/core/internal";
import { parseAcceptances } from "./audit-accept.js";
import {
  type AuditCatalogOptions,
  type AuditReport,
  auditAsRoles,
  MANAGED_INFRA_ROLES,
  SUPABASE_API_ROLES,
} from "./audit-rules.js";
import {
  readRoleMemberships,
  runIntrospectionOnConn,
  withCatalogSession,
} from "./catalog-introspect-raw.js";
import { userSchemaPredicate } from "./catalog-queries-objects.js";
import { parsePgBool } from "./catalog-types.js";
import { expandRuntimeRoles, rolesReachableFrom, usableMemberships } from "./role-reach.js";

export interface AuditLiveDatabaseOptions extends AuditCatalogOptions {
  /**
   * Roles to read, with every role they can act as and the owners of what is audited
   * (default: all but PostgreSQL's own `pg_*`).
   */
  readonly trackedRoles?: readonly string[] | undefined;
  /** Permit running inside an already-open non-REPEATABLE-READ caller transaction. */
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
}

/** Decides which roles the audit reads and which of them it judges as the application's. */
async function discoverRoles(
  conn: PgConnection,
  caps: PgServerCapabilities,
  options: AuditLiveDatabaseOptions | undefined,
): Promise<{
  readonly tracked: readonly string[];
  /** The application's roles, and those roles with every role whose privileges they can use. */
  readonly starts: readonly string[];
  readonly runtime: readonly string[];
}> {
  const res = await conn.query<{
    readonly rolname: string;
    readonly rolcanlogin: string;
    readonly rolsuper: string;
    readonly rolcreaterole: string;
  }>(
    `SELECT r.rolname,
            r.rolcanlogin::text AS rolcanlogin,
            r.rolsuper::text AS rolsuper,
            r.rolcreaterole::text AS rolcreaterole
       FROM pg_catalog.pg_roles r
      ORDER BY r.rolname`,
  );
  const roles = new Map(res.rows.map((r) => [r.rolname, r]));
  const missing = [...(options?.trackedRoles ?? []), ...(options?.runtimeRoles ?? [])].filter(
    (name) => !roles.has(name),
  );
  if (missing.length > 0) {
    throw new PgCanonInvariantError(
      "PGCANON_AUDIT_UNKNOWN_ROLE",
      `Role(s) ${[...new Set(missing)].map((r) => JSON.stringify(r)).join(", ")} do not exist on this server; an audit of a role that is not there would pass`,
    );
  }

  const chosen = options?.trackedRoles ?? [...roles.keys()].filter((r) => !r.startsWith("pg_"));
  const starts =
    options?.runtimeRoles ??
    chosen.filter((name) => {
      const role = roles.get(name);
      if (SUPABASE_API_ROLES.has(name)) return true;
      return (
        parsePgBool(role?.rolcanlogin ?? "f") &&
        !parsePgBool(role?.rolsuper ?? "f") &&
        !MANAGED_INFRA_ROLES.has(name)
      );
    });
  const administrators = new Set(
    res.rows
      .filter((r) => parsePgBool(r.rolsuper) || parsePgBool(r.rolcreaterole))
      .map((r) => r.rolname),
  );
  const memberships = usableMemberships(await readRoleMemberships(conn, caps), administrators);
  const runtime = expandRuntimeRoles(starts, memberships, administrators);
  // What a role can act as decides whether it can bypass RLS, and who owns a view or table
  // decides whether RLS applies to it, so those roles are read too.
  const owners = await conn.query<{ readonly rolname: string }>(
    `SELECT DISTINCT r.rolname
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
      WHERE ${userSchemaPredicate("n")}
        AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`,
  );
  const read = [...chosen, ...runtime, ...owners.rows.map((r) => r.rolname)];
  return { tracked: [...rolesReachableFrom(read, memberships)], starts, runtime };
}

/**
 * Introspects a live PostgreSQL 15+ database in a single `REPEATABLE READ READ ONLY`
 * transaction (always rolled back) and applies the rules of `auditCatalogSnapshot`.
 */
export async function auditLiveDatabase(
  clientOrPool: PgDriver | PgConnection,
  options?: AuditLiveDatabaseOptions,
): Promise<AuditReport> {
  // A mistake in the list is reported before the database is read.
  parseAcceptances(options?.accept ?? []);
  return withCatalogSession(
    clientOrPool,
    async (conn) => {
      // Capabilities belong to this session's connection: read once, used by both steps.
      const caps = await readPgCapabilities(conn);
      const { tracked, starts, runtime } = await discoverRoles(conn, caps, options);
      const snapshot = await runIntrospectionOnConn(conn, tracked, runtime, caps);
      return auditAsRoles(snapshot, starts, options);
    },
    options?.allowNonRepeatableSnapshot === true ? { allowNonRepeatableSnapshot: true } : undefined,
  );
}
