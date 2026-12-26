/**
 * Core invariant: Graph-free PostgreSQL catalog introspector running
 * strictly under `SET LOCAL search_path = pg_catalog` across every non-system
 * schema, combining structural schema objects with roles, memberships, functions
 * (incl. `prosrc`), `pg_default_acl`, `pg_parameter_acl`, and schema/table/column
 * privilege matrices. Every session is transaction-scoped and always rolled
 * back; a leased connection that errors mid-introspection is destroyed, never
 * returned poisoned to the pool.
 */

import {
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type RoleName,
} from "@pgcanon/core";
import {
  DEFAULT_RUNTIME_ROLES,
  DEFAULT_TRACKED_ROLES,
  type PgServerCapabilities,
  readPgCapabilities,
  safeReleaseConnection,
} from "@pgcanon/core/internal";
import {
  emptyRoleMap,
  granteesOf,
  introspectSchemaObjects,
  objectExplicitAclExpr,
  parseGrants,
  userSchemaPredicate,
} from "./catalog-queries-objects.js";
import {
  type CatalogRoleMembershipInfo,
  type CatalogSnapshot,
  type ColumnPrivilegeSets,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  type TablePrivilegeFlags,
} from "./catalog-types.js";

export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogDatabaseTempPrivs,
  CatalogDefaultAclInfo,
  CatalogEnumInfo,
  CatalogFunctionInfo,
  CatalogIndexInfo,
  CatalogMatviewInfo,
  CatalogPartitionInfo,
  CatalogPolicyInfo,
  CatalogPrivilegeMatrix,
  CatalogRoleInfo,
  CatalogRoleMembershipInfo,
  CatalogRuleInfo,
  CatalogSchemaInfo,
  CatalogSnapshot,
  CatalogTableInfo,
  CatalogTriggerInfo,
  CatalogViewInfo,
} from "./catalog-types.js";

export interface IntrospectCatalogRawOptions {
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  /**
   * Explicit opt-in permitting catalog introspection on an already-open caller
   * `PgConnection` transaction whose isolation level is weaker than
   * `REPEATABLE READ` (default `false`: fails closed so multi-query catalog
   * reads never observe torn concurrent DDL).
   */
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
}

export interface WithCatalogSessionOptions {
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
  /** Default: `"repeatableRead"`. Kernel Graph verification uses `"readCommitted"`. */
  readonly isolationLevel?: "repeatableRead" | "readCommitted" | undefined;
  /** Default: `false` (`READ ONLY`). Kernel scratch deparse uses `true`. */
  readonly readWrite?: boolean | undefined;
}

export const FALLBACK_TRACKED_ROLES: readonly RoleName[] = DEFAULT_TRACKED_ROLES;

export const FALLBACK_RUNTIME_ROLES: readonly RoleName[] = DEFAULT_RUNTIME_ROLES;

function isPgDriver(clientOrPool: PgDriver | PgConnection): clientOrPool is PgDriver {
  return "connect" in clientOrPool && typeof clientOrPool.connect === "function";
}

function sqlState(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { readonly code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function parseRoleSettings(raw: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  for (const entry of parsePgTextArray(raw)) {
    const idx = entry.indexOf("=");
    if (idx > 0) {
      out[entry.slice(0, idx)] = entry.slice(idx + 1);
    }
  }
  return out;
}

/** Verifies a `PgDriver` or `PgConnection` targets a supported PostgreSQL major and returns its `server_version_num`. */
export async function assertSupportedPgServer(
  clientOrPool: PgDriver | PgConnection,
): Promise<number> {
  return withCatalogSession(
    clientOrPool,
    async (conn) => (await readPgCapabilities(conn)).versionNum,
    {
      allowNonRepeatableSnapshot: true,
    },
  );
}

/** Every membership in the cluster, or those that lead to or from the `about` roles. */
export async function readRoleMemberships(
  conn: PgConnection,
  caps: PgServerCapabilities,
  about?: readonly string[],
): Promise<readonly CatalogRoleMembershipInfo[]> {
  // Before PG 16 a membership has no INHERIT / SET options of its own: inheritance follows the
  // member's `rolinherit`, every member may `SET ROLE`, and `REVOKE` ignores the grantor.
  const perGrant = caps.membershipGrantOptions;
  const inheritOption = perGrant ? "am.inherit_option" : "m.rolinherit";
  const setOption = perGrant ? "am.set_option" : "true";
  const grantors = perGrant
    ? `COALESCE(
              pg_catalog.array_agg(DISTINCT g.rolname) FILTER (
                WHERE am.inherit_option OR am.set_option OR NOT (m.rolcreaterole OR m.rolsuper)
              ),
              pg_catalog.array_agg(DISTINCT g.rolname)
            )::text`
    : "NULL";
  const passedOn = perGrant
    ? `EXISTS (
              SELECT 1 FROM pg_catalog.pg_auth_members d
               WHERE d.roleid = am.roleid AND d.grantor = am.member
            )`
    : "false";
  const res = await conn.query<{
    readonly member: string;
    readonly granted: string;
    readonly admin_option: string;
    readonly inherit_option: string;
    readonly set_option: string;
    readonly grantors: string | null;
    readonly passed_on: string;
  }>(
    `SELECT m.rolname AS member,
            r.rolname AS granted,
            pg_catalog.bool_or(am.admin_option)::text AS admin_option,
            pg_catalog.bool_or(${inheritOption})::text AS inherit_option,
            pg_catalog.bool_or(${setOption})::text AS set_option,
            ${grantors} AS grantors,
            pg_catalog.bool_or(${passedOn})::text AS passed_on
       FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles m ON m.oid = am.member
       JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
       LEFT JOIN pg_catalog.pg_roles g ON g.oid = am.grantor
      WHERE $1::text[] IS NULL
         OR m.rolname = ANY($1::text[])
         OR r.rolname = ANY($1::text[])
         OR EXISTS (
           SELECT 1
             FROM pg_catalog.pg_roles t
            WHERE t.rolname = ANY($1::text[])
              AND pg_catalog.pg_has_role(r.oid, t.oid, 'MEMBER')
         )
      GROUP BY m.rolname, r.rolname
      ORDER BY m.rolname, r.rolname`,
    [about ?? null],
  );
  return res.rows.map((m) => ({
    member: m.member,
    granted: m.granted,
    adminOption: parsePgBool(m.admin_option),
    inheritOption: parsePgBool(m.inherit_option),
    setOption: parsePgBool(m.set_option),
    ...(m.grantors !== null ? { grantors: parsePgTextArray(m.grantors) } : {}),
    passedOn: parsePgBool(m.passed_on),
  }));
}

/** One `pg_roles` row with its role-wide and per-database settings, as introspection reads it. */
export interface RawCatalogRoleRow {
  readonly rolname: string;
  readonly rolcanlogin: string;
  readonly rolbypassrls: string;
  readonly rolsuper: string;
  readonly rolcreaterole: string;
  readonly rolcreatedb: string;
  readonly rolreplication: string;
  readonly role_settings: string | null;
  readonly db_settings: string | null;
}

/**
 * Role and database facts read once inside one catalog session, valid only on that session's
 * connection and snapshot: never cache them across leases.
 */
export interface CatalogSessionRoleFacts {
  /** The role names introspection was asked for, and the runtime roles among them. */
  readonly requestedTracked: readonly string[];
  readonly requestedRuntime: readonly string[];
  /** Rows of the requested roles that exist, ordered by name. */
  readonly roles: readonly RawCatalogRoleRow[];
  readonly currentDatabase: string | undefined;
  readonly blockSize: string | undefined;
  /** `ALTER DATABASE ... SET` settings of the current database (`setrole = 0`). */
  readonly databaseSettings: string | null;
  readonly publicTemp: boolean;
  /** Existing requested runtime roles holding `TEMP` on the current database. */
  readonly tempRoles: ReadonlySet<string>;
}

/** Reads the requested roles' flags and settings, then database settings and `TEMP` grants. */
async function readSessionRoleFacts(
  conn: PgConnection,
  tracked: readonly string[],
  runtime: readonly string[],
): Promise<CatalogSessionRoleFacts> {
  const rolesRes = await conn.query<RawCatalogRoleRow>(
    `SELECT r.rolname,
            r.rolcanlogin::text AS rolcanlogin,
            r.rolbypassrls::text AS rolbypassrls,
            r.rolsuper::text AS rolsuper,
            r.rolcreaterole::text AS rolcreaterole,
            r.rolcreatedb::text AS rolcreatedb,
            r.rolreplication::text AS rolreplication,
            s0.setconfig::text AS role_settings,
            s1.setconfig::text AS db_settings
       FROM pg_catalog.pg_roles r
       LEFT JOIN pg_catalog.pg_db_role_setting s0
         ON s0.setrole = r.oid AND s0.setdatabase = 0
       LEFT JOIN pg_catalog.pg_db_role_setting s1
         ON s1.setrole = r.oid
        AND s1.setdatabase = (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database())
      WHERE r.rolname = ANY($1::text[])
      ORDER BY r.rolname`,
    [tracked],
  );
  const existingTracked = new Set(rolesRes.rows.map((r) => r.rolname));
  const existingRuntime = runtime.filter((r) => existingTracked.has(r));
  const dbRes = await conn.query<{
    readonly current_db: string;
    readonly block_size: string;
    readonly db_settings: string | null;
    readonly public_temp: string;
    readonly temp_roles: string | null;
  }>(
    `SELECT pg_catalog.current_database() AS current_db,
            pg_catalog.current_setting('block_size') AS block_size,
            (
              SELECT s.setconfig::text
                FROM pg_catalog.pg_db_role_setting s
               WHERE s.setrole = 0
                 AND s.setdatabase = (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database())
            ) AS db_settings,
            pg_catalog.has_database_privilege('public', pg_catalog.current_database(), 'TEMP')::text AS public_temp,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_database_privilege(rr, pg_catalog.current_database(), 'TEMP')
            ) AS temp_roles`,
    [existingRuntime],
  );
  const db = dbRes.rows[0];
  return {
    requestedTracked: tracked,
    requestedRuntime: runtime,
    roles: rolesRes.rows,
    currentDatabase: db?.current_db,
    blockSize: db?.block_size,
    databaseSettings: db?.db_settings ?? null,
    publicTemp: parsePgBool(db?.public_temp ?? "f"),
    tempRoles: new Set(parsePgTextArray(db?.temp_roles ?? null)),
  };
}

/** A catalog snapshot together with the session facts it was read from. */
export interface IntrospectionWithFacts {
  readonly snapshot: CatalogSnapshot;
  readonly facts: CatalogSessionRoleFacts;
}

/**
 * Reads a full catalog snapshot on an open catalog session connection. Pass `caps` already read
 * on this same connection to skip re-reading them.
 */
export async function runIntrospectionOnConn(
  conn: PgConnection,
  tracked: readonly string[],
  runtime: readonly string[],
  caps?: PgServerCapabilities,
): Promise<CatalogSnapshot> {
  return (await introspectWithFactsOnConn(conn, tracked, runtime, caps)).snapshot;
}

export async function introspectWithFactsOnConn(
  conn: PgConnection,
  tracked: readonly string[],
  runtime: readonly string[],
  knownCaps?: PgServerCapabilities,
): Promise<IntrospectionWithFacts> {
  const caps = knownCaps ?? (await readPgCapabilities(conn));
  const userNs = userSchemaPredicate("n");

  // 1. Roles (role-wide settings overridden by per-database settings), flags, database
  //    settings, TEMP grants & memberships
  const facts = await readSessionRoleFacts(conn, tracked, runtime);
  const existingTracked = facts.roles.map((r) => r.rolname);
  const existingRuntime = runtime.filter((r) => existingTracked.includes(r));
  const existingRuntimeSet = new Set(existingRuntime);

  const objects = await introspectSchemaObjects(conn, existingRuntime, existingTracked, caps);

  const databaseSettings = parseRoleSettings(facts.databaseSettings);
  const currentDatabase = facts.currentDatabase;
  const parsedBlockSize = Number.parseInt(facts.blockSize ?? "", 10);
  const blockSize =
    Number.isInteger(parsedBlockSize) && parsedBlockSize >= 1024 ? parsedBlockSize : undefined;
  const tempByRole = emptyRoleMap<boolean>();
  for (const role of existingRuntime) {
    tempByRole[role] = facts.tempRoles.has(role);
  }
  const databaseTempPrivs = {
    publicHasTemp: facts.publicTemp,
    byRole: tempByRole,
  };

  const trackedMemberships = await readRoleMemberships(conn, caps, existingTracked);
  const runtimeMemberships = trackedMemberships.filter((m) => existingRuntimeSet.has(m.member));

  // 2. Functions in every non-system schema (excluding extension members)
  const functionsRes = await conn.query<{
    readonly nspname: string;
    readonly proname: string;
    readonly identity_args: string;
    readonly procedure_args: string | null;
    readonly owner: string;
    readonly prosecdef: string;
    readonly prokind: string;
    readonly proleakproof: string;
    readonly lanname: string;
    readonly prosrc: string | null;
    readonly probin: string | null;
    readonly provolatile: string;
    readonly proparallel: string;
    readonly proisstrict: string;
    readonly return_type: string | null;
    readonly definition: string | null;
    readonly proconfig: string | null;
    readonly pub_exec: string;
    readonly exec_roles: string | null;
    readonly execute_acl: string | null;
  }>(
    `SELECT n.nspname,
            p.proname,
            pg_catalog.oidvectortypes(p.proargtypes) AS identity_args,
            CASE WHEN p.prokind = 'p'
              THEN pg_catalog.pg_get_function_identity_arguments(p.oid)
            END AS procedure_args,
            r.rolname AS owner,
            p.prosecdef::text AS prosecdef,
            p.prokind::text AS prokind,
            p.proleakproof::text AS proleakproof,
            l.lanname,
            p.prosrc,
            p.probin,
            p.provolatile::text AS provolatile,
            p.proparallel::text AS proparallel,
            p.proisstrict::text AS proisstrict,
            CASE
              WHEN p.prokind IN ('f', 'w') THEN pg_catalog.pg_get_function_result(p.oid)
              ELSE ''
            END AS return_type,
            pg_catalog.pg_get_functiondef(p.oid) AS definition,
            p.proconfig::text AS proconfig,
            pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')::text AS pub_exec,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_function_privilege(rr, p.oid, 'EXECUTE')
            ) AS exec_roles,
            ${objectExplicitAclExpr("p.proacl", "f", "p.proowner")} AS execute_acl
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
       JOIN pg_catalog.pg_language l ON l.oid = p.prolang
      WHERE ${userNs}
        AND p.prokind IN ('f', 'p', 'w')
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_proc'::regclass
             AND d.objid = p.oid
             AND d.deptype = 'e'
        )
      ORDER BY n.nspname, p.proname, identity_args`,
    [existingTracked],
  );

  // 3. pg_default_acl (global AND schema-scoped, via aclexplode) & pg_parameter_acl
  const defaultAclRes = await conn.query<{
    readonly rolname: string;
    readonly schema_name: string | null;
    readonly objtype: string;
    readonly acl: string | null;
    readonly grants_public_exec: string;
  }>(
    `SELECT r.rolname,
            n.nspname AS schema_name,
            d.defaclobjtype::text AS objtype,
            d.defaclacl::text AS acl,
            EXISTS (
              SELECT 1
                FROM pg_catalog.aclexplode(
                  CASE WHEN pg_catalog.array_ndims(d.defaclacl) = 1 THEN d.defaclacl ELSE NULL::aclitem[] END
                ) a
               WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'
            )::text AS grants_public_exec
       FROM pg_catalog.pg_default_acl d
       JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
       LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
      ORDER BY r.rolname, n.nspname NULLS FIRST, d.defaclobjtype`,
  );

  const paramAclRes = await conn.query<{
    readonly parname: string;
    readonly acl: string | null;
  }>(
    `SELECT p.parname,
            p.paracl::text AS acl
       FROM pg_catalog.pg_parameter_acl p
      ORDER BY p.parname`,
  );

  // 4. Schema CREATE for tracked roles across every non-system schema
  const schemaPrivRes = await conn.query<{
    readonly role_name: string;
    readonly schema_name: string;
    readonly has_create: string;
  }>(
    `SELECT rr AS role_name,
            n.nspname AS schema_name,
            pg_catalog.has_schema_privilege(rr, n.oid, 'CREATE')::text AS has_create
       FROM pg_catalog.pg_namespace n
       CROSS JOIN unnest($1::text[]) AS rr
      WHERE ${userNs}`,
    [existingTracked],
  );

  const schemaCreate = emptyRoleMap<Record<string, boolean>>();
  for (const row of schemaPrivRes.rows) {
    let bySchema = schemaCreate[row.role_name];
    if (bySchema === undefined) {
      bySchema = {};
      schemaCreate[row.role_name] = bySchema;
    }
    bySchema[row.schema_name] = parsePgBool(row.has_create);
  }

  // 5. Table / any-column / per-column privileges for every tracked role (owners included; callers skip owners).
  //    One lateral pass over each relation's live columns per role computes all four column
  //    lists; an aggregate over no matching rows yields NULL (0-column relations included).
  const tablePrivRes = await conn.query<{
    readonly nspname: string;
    readonly tablename: string;
    readonly role_name: string;
    readonly can_select: string;
    readonly can_insert: string;
    readonly can_update: string;
    readonly can_delete: string;
    readonly can_truncate: string;
    readonly can_references: string;
    readonly can_trigger: string;
    readonly can_maintain: string;
    readonly any_col_select: string;
    readonly any_col_insert: string;
    readonly any_col_update: string;
    readonly any_col_references: string;
    readonly sel_cols: string | null;
    readonly ins_cols: string | null;
    readonly upd_cols: string | null;
    readonly ref_cols: string | null;
  }>(
    `SELECT n.nspname,
            c.relname AS tablename,
            rr AS role_name,
            pg_catalog.has_table_privilege(rr, c.oid, 'SELECT')::text AS can_select,
            pg_catalog.has_table_privilege(rr, c.oid, 'INSERT')::text AS can_insert,
            pg_catalog.has_table_privilege(rr, c.oid, 'UPDATE')::text AS can_update,
            pg_catalog.has_table_privilege(rr, c.oid, 'DELETE')::text AS can_delete,
            pg_catalog.has_table_privilege(rr, c.oid, 'TRUNCATE')::text AS can_truncate,
            pg_catalog.has_table_privilege(rr, c.oid, 'REFERENCES')::text AS can_references,
            pg_catalog.has_table_privilege(rr, c.oid, 'TRIGGER')::text AS can_trigger,
            ${caps.maintainPrivilege ? "pg_catalog.has_table_privilege(rr, c.oid, 'MAINTAIN')::text" : "'false'"} AS can_maintain,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'SELECT')::text AS any_col_select,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'INSERT')::text AS any_col_insert,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'UPDATE')::text AS any_col_update,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'REFERENCES')::text AS any_col_references,
            cp.sel_cols,
            cp.ins_cols,
            cp.upd_cols,
            cp.ref_cols
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       CROSS JOIN unnest($1::text[]) AS rr
       LEFT JOIN LATERAL (
         SELECT pg_catalog.array_agg(a.attname ORDER BY a.attnum)
                  FILTER (WHERE pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'SELECT'))::text AS sel_cols,
                pg_catalog.array_agg(a.attname ORDER BY a.attnum)
                  FILTER (WHERE pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'INSERT'))::text AS ins_cols,
                pg_catalog.array_agg(a.attname ORDER BY a.attnum)
                  FILTER (WHERE pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'UPDATE'))::text AS upd_cols,
                pg_catalog.array_agg(a.attname ORDER BY a.attnum)
                  FILTER (WHERE pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'REFERENCES'))::text AS ref_cols
           FROM pg_catalog.pg_attribute a
          WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
       ) cp ON true
      WHERE ${userNs}
        AND (c.relkind IN ('r', 'p', 'v', 'm') OR (c.relkind = 'f' AND NOT c.relispartition))
        AND c.relpersistence <> 't'`,
    [existingTracked],
  );

  const tablePrivs: Record<string, Record<string, TablePrivilegeFlags>> = {};
  const anyColumnPrivs: Record<string, Record<string, TablePrivilegeFlags>> = {};
  const columnPrivs: Record<string, Record<string, ColumnPrivilegeSets>> = {};
  for (const row of tablePrivRes.rows) {
    const key = qualifiedName(row.nspname, row.tablename);
    const tMap = tablePrivs[key] ?? emptyRoleMap();
    tablePrivs[key] = tMap;
    tMap[row.role_name] = {
      SELECT: parsePgBool(row.can_select),
      INSERT: parsePgBool(row.can_insert),
      UPDATE: parsePgBool(row.can_update),
      DELETE: parsePgBool(row.can_delete),
      TRUNCATE: parsePgBool(row.can_truncate),
      REFERENCES: parsePgBool(row.can_references),
      TRIGGER: parsePgBool(row.can_trigger),
      MAINTAIN: parsePgBool(row.can_maintain),
    };
    const aMap = anyColumnPrivs[key] ?? emptyRoleMap();
    anyColumnPrivs[key] = aMap;
    aMap[row.role_name] = {
      SELECT: parsePgBool(row.any_col_select),
      INSERT: parsePgBool(row.any_col_insert),
      UPDATE: parsePgBool(row.any_col_update),
      REFERENCES: parsePgBool(row.any_col_references),
    };
    const cMap = columnPrivs[key] ?? emptyRoleMap();
    columnPrivs[key] = cMap;
    cMap[row.role_name] = {
      SELECT: parsePgTextArray(row.sel_cols),
      INSERT: parsePgTextArray(row.ins_cols),
      UPDATE: parsePgTextArray(row.upd_cols),
      REFERENCES: parsePgTextArray(row.ref_cols),
    };
  }

  // Views and materialized views: who can read / write them, from the privilege matrix above
  // (any table or column SELECT; any table INSERT/UPDATE/DELETE or column INSERT/UPDATE).
  const holdsAny = (
    flags: TablePrivilegeFlags | undefined,
    privileges: readonly string[],
  ): boolean => privileges.some((p) => flags?.[p] === true);
  const relationAccess = (
    schema: string,
    name: string,
    write: boolean,
  ): Readonly<Record<string, boolean>> => {
    const key = qualifiedName(schema, name);
    const out = emptyRoleMap<boolean>();
    for (const role of existingRuntime) {
      const table = tablePrivs[key]?.[role];
      const anyColumn = anyColumnPrivs[key]?.[role];
      out[role] = write
        ? holdsAny(table, ["INSERT", "UPDATE", "DELETE"]) ||
          holdsAny(anyColumn, ["INSERT", "UPDATE"])
        : holdsAny(table, ["SELECT"]) || holdsAny(anyColumn, ["SELECT"]);
    }
    return out;
  };

  const snapshot: CatalogSnapshot = {
    serverVersionNum: caps.versionNum,
    ...(currentDatabase !== undefined ? { currentDatabase } : {}),
    ...(blockSize !== undefined ? { blockSize } : {}),
    ...objects,
    views: objects.views.map((v) => ({
      ...v,
      selectByRole: relationAccess(v.schema, v.name, false),
      writeByRole: relationAccess(v.schema, v.name, true),
    })),
    matviews: objects.matviews.map((m) => ({
      ...m,
      selectByRole: relationAccess(m.schema, m.name, false),
    })),
    runtimeRoles: existingRuntime,
    roles: facts.roles.map((r) => {
      const globalSettings = parseRoleSettings(r.role_settings);
      const roleDbSettings = parseRoleSettings(r.db_settings);
      return {
        name: r.rolname,
        login: parsePgBool(r.rolcanlogin),
        bypassRls: parsePgBool(r.rolbypassrls),
        superuser: parsePgBool(r.rolsuper),
        createRole: parsePgBool(r.rolcreaterole),
        createDb: parsePgBool(r.rolcreatedb),
        replication: parsePgBool(r.rolreplication),
        settings: { ...globalSettings, ...roleDbSettings },
        globalSettings,
        databaseSettings: roleDbSettings,
      };
    }),
    runtimeMemberships,
    trackedMemberships,
    databaseSettings,
    databaseTempPrivs,
    functions: functionsRes.rows.map((f) => {
      const execRoles = new Set(parsePgTextArray(f.exec_roles));
      const executeByRole = emptyRoleMap<boolean>();
      const explicitAcl = parseGrants(f.execute_acl);
      const executeGrants = explicitAcl.filter((g) => g.grantee !== f.owner);
      for (const role of existingTracked) executeByRole[role] = execRoles.has(role);
      return {
        schema: f.nspname,
        name: f.proname,
        identityArgs: f.identity_args,
        ...(f.procedure_args !== null ? { procedureArgs: f.procedure_args } : {}),
        owner: f.owner,
        securityDefiner: parsePgBool(f.prosecdef),
        kind: f.prokind === "p" ? "p" : f.prokind === "w" ? "w" : "f",
        leakproof: parsePgBool(f.proleakproof),
        language: f.lanname,
        source: f.prosrc ?? "",
        probin: f.probin,
        volatility: f.provolatile,
        parallel: f.proparallel,
        strict: parsePgBool(f.proisstrict),
        returnType: f.return_type ?? "",
        definition: f.definition,
        proconfig: parsePgTextArray(f.proconfig),
        publicExecute: parsePgBool(f.pub_exec),
        executeByRole,
        nonOwnerExecuteGrantees: granteesOf(executeGrants),
        executeGrants,
        explicitAcl,
      };
    }),
    defaultAcls: defaultAclRes.rows.map((d) => ({
      role: d.rolname,
      schema: d.schema_name,
      objType: d.objtype,
      acl: d.acl ?? "",
      grantsPublicExecute: parsePgBool(d.grants_public_exec),
    })),
    parameterAcls: paramAclRes.rows.map((p) => ({
      name: p.parname,
      acl: p.acl ?? "",
    })),
    privileges: {
      schemaCreate,
      tablePrivs,
      columnPrivs,
      anyColumnPrivs,
    },
  };
  return { snapshot, facts };
}

// ---------------------------------------------------------------------------
// Transaction-scoped catalog sessions (always rolled back; never leak a poisoned lease)
// ---------------------------------------------------------------------------
const SESSION_SAVEPOINT = "pgcanon_catalog_session";

/**
 * Transaction-local GUC pinning executed at the start of every catalog session
 * so `pg_get_expr`, `pg_get_viewdef`, `pg_get_constraintdef`, and
 * `format_type` produce identical canonical deparsed SQL regardless of the
 * caller's or server's session `TimeZone`, `DateStyle`, `IntervalStyle`,
 * `bytea_output`, `extra_float_digits`, `quote_all_identifiers`,
 * `standard_conforming_strings`, or `search_path`.
 */
const CATALOG_SESSION_PIN_SQL =
  "SELECT pg_catalog.set_config('search_path', 'pg_catalog', true), " +
  "pg_catalog.set_config('TimeZone', 'UTC', true), " +
  "pg_catalog.set_config('DateStyle', 'ISO, YMD', true), " +
  "pg_catalog.set_config('IntervalStyle', 'iso_8601', true), " +
  "pg_catalog.set_config('bytea_output', 'hex', true), " +
  "pg_catalog.set_config('extra_float_digits', '1', true), " +
  "pg_catalog.set_config('quote_all_identifiers', 'off', true), " +
  "pg_catalog.set_config('standard_conforming_strings', 'on', true)";

export async function withCatalogSession<T>(
  clientOrPool: PgDriver | PgConnection,
  fn: (conn: PgConnection) => Promise<T>,
  options?: WithCatalogSessionOptions,
): Promise<T> {
  const isReadCommitted = options?.isolationLevel === "readCommitted";
  // REPEATABLE READ READ ONLY gives every catalog query a single coherent committed snapshot.
  const begin = isReadCommitted
    ? `BEGIN ISOLATION LEVEL READ COMMITTED${options?.readWrite === true ? "" : " READ ONLY"}`
    : "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
  if (isPgDriver(clientOrPool)) {
    const conn: PgLeasedConnection = await clientOrPool.connect();
    let destroy = true;
    try {
      await conn.query(begin);
      await conn.query(CATALOG_SESSION_PIN_SQL);
      const result = await fn(conn);
      await conn.query("ROLLBACK");
      destroy = false;
      return result;
    } catch (err) {
      await conn.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      safeReleaseConnection(conn, destroy);
    }
  }

  const conn = clientOrPool;
  let ownTransaction = false;
  try {
    await conn.query(`SAVEPOINT ${SESSION_SAVEPOINT}`);
  } catch (err) {
    if (sqlState(err) !== "25P01") throw err;
    await conn.query(begin);
    ownTransaction = true;
  }
  let result: T;
  try {
    if (!ownTransaction && !isReadCommitted && options?.allowNonRepeatableSnapshot !== true) {
      const isoRes = await conn.query<{ readonly transaction_isolation: string }>(
        "SELECT pg_catalog.current_setting('transaction_isolation') AS transaction_isolation",
      );
      const iso = (isoRes.rows[0]?.transaction_isolation ?? "").toLowerCase();
      if (iso !== "repeatable read" && iso !== "serializable") {
        throw new PgCanonInvariantError(
          "PGCANON_INCOHERENT_SNAPSHOT_ISOLATION",
          `Cannot guarantee a coherent multi-query catalog snapshot inside an active "${iso || "unknown"}" transaction`,
          {
            remediation:
              "Start the caller transaction with BEGIN ISOLATION LEVEL REPEATABLE READ, pass a PgDriver instead of an active PgConnection, or opt in explicitly with allowNonRepeatableSnapshot: true.",
          },
        );
      }
    }
    await conn.query(CATALOG_SESSION_PIN_SQL);
    result = await fn(conn);
  } catch (err) {
    if (ownTransaction) {
      await conn.query("ROLLBACK").catch(() => {});
    } else {
      await conn.query(`ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}`).catch(() => {});
      await conn.query(`RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`).catch(() => {});
    }
    throw err;
  }
  if (ownTransaction) {
    await conn.query("ROLLBACK");
  } else {
    await conn.query(`ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}`);
    await conn.query(`RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`);
  }
  return result;
}

/**
 * Reads a full catalog snapshot under `SET LOCAL search_path = pg_catalog`
 * without requiring a TypeScript `Graph` object. Defaults to the standard kernel
 * tracked/runtime role sets when omitted.
 */
export async function introspectCatalogRaw(
  clientOrPool: PgDriver | PgConnection,
  options?: IntrospectCatalogRawOptions,
): Promise<CatalogSnapshot> {
  const runtime =
    options?.runtimeRoles !== undefined ? [...options.runtimeRoles] : FALLBACK_RUNTIME_ROLES;
  const tracked = [...new Set([...(options?.trackedRoles ?? FALLBACK_TRACKED_ROLES), ...runtime])];
  return withCatalogSession(
    clientOrPool,
    (conn) => runIntrospectionOnConn(conn, tracked, runtime),
    options?.allowNonRepeatableSnapshot === true ? { allowNonRepeatableSnapshot: true } : undefined,
  );
}
