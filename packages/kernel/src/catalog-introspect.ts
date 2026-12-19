/**
 * Core invariant: Introspects a live PostgreSQL 18+ database strictly under
 * `SET LOCAL search_path = pg_catalog`, combining structural schema objects
 * with roles, memberships, `app.*` functions, `pg_default_acl`,
 * `pg_parameter_acl`, and schema/table/column privilege matrices.
 */

import { introspectSchemaObjects } from "./catalog-queries-objects.js";
import { type CatalogSnapshot, parsePgBool, parsePgTextArray } from "./catalog-types.js";
import type { PgConnection, PgDriver, PgLeasedConnection } from "./driver.js";
import type { Graph, RoleName } from "./types/graph-types.js";

export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogFunctionInfo,
  CatalogIndexInfo,
  CatalogMatviewInfo,
  CatalogPartitionInfo,
  CatalogPolicyInfo,
  CatalogPrivilegeMatrix,
  CatalogRoleInfo,
  CatalogSnapshot,
  CatalogTableInfo,
  CatalogTriggerInfo,
  CatalogViewInfo,
} from "./catalog-types.js";

function isPgDriver(clientOrPool: PgDriver | PgConnection): clientOrPool is PgDriver {
  return "connect" in clientOrPool && typeof clientOrPool.connect === "function";
}

function parseRoleSettings(raw: string | null): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const entry of parsePgTextArray(raw)) {
    const idx = entry.indexOf("=");
    if (idx > 0) {
      out[entry.slice(0, idx)] = entry.slice(idx + 1);
    }
  }
  return out;
}

async function runIntrospectionOnConn(conn: PgConnection, graph: Graph): Promise<CatalogSnapshot> {
  const objects = await introspectSchemaObjects(conn);
  const trackedRoles: readonly RoleName[] =
    graph.spec.roles.length > 0
      ? graph.spec.roles.map((r) => r.name)
      : [
          "migrator",
          "app_web",
          "app_worker",
          "invariant_owner",
          "audit_writer",
          "retention_owner",
          "purge_owner",
          "search_owner",
        ];

  // 1. Roles, settings & runtime memberships
  const rolesRes = await conn.query<{
    readonly rolname: string;
    readonly rolcanlogin: string;
    readonly rolbypassrls: string;
    readonly rolsuper: string;
    readonly setconfig: string | null;
  }>(
    `SELECT r.rolname,
            r.rolcanlogin::text AS rolcanlogin,
            r.rolbypassrls::text AS rolbypassrls,
            r.rolsuper::text AS rolsuper,
            s.setconfig::text AS setconfig
       FROM pg_catalog.pg_roles r
       LEFT JOIN pg_catalog.pg_db_role_setting s
         ON s.setrole = r.oid AND s.setdatabase = 0
      WHERE r.rolname = ANY($1::text[])
      ORDER BY r.rolname`,
    [trackedRoles],
  );

  const membershipsRes = await conn.query<{ readonly member: string; readonly granted: string }>(
    `SELECT m.rolname AS member, r.rolname AS granted
       FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles m ON m.oid = am.member
       JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
      WHERE m.rolname IN ('app_web', 'app_worker')`,
  );

  // 2. Functions in `app` schema (canonical type-only signatures via oidvectortypes)
  const functionsRes = await conn.query<{
    readonly proname: string;
    readonly identity_args: string;
    readonly owner: string;
    readonly prosecdef: string;
    readonly proconfig: string | null;
    readonly pub_exec: string;
    readonly web_exec: string;
    readonly worker_exec: string;
  }>(
    `SELECT p.proname,
            pg_catalog.oidvectortypes(p.proargtypes) AS identity_args,
            r.rolname AS owner,
            p.prosecdef::text AS prosecdef,
            p.proconfig::text AS proconfig,
            pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')::text AS pub_exec,
            pg_catalog.has_function_privilege('app_web', p.oid, 'EXECUTE')::text AS web_exec,
            pg_catalog.has_function_privilege('app_worker', p.oid, 'EXECUTE')::text AS worker_exec
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
      WHERE n.nspname = 'app'
      ORDER BY p.proname, identity_args`,
  );

  // 3. pg_default_acl (via aclexplode) & pg_parameter_acl
  const defaultAclRes = await conn.query<{
    readonly rolname: string;
    readonly objtype: string;
    readonly acl: string | null;
    readonly grants_public_exec: string;
  }>(
    `SELECT r.rolname,
            d.defaclobjtype::text AS objtype,
            d.defaclacl::text AS acl,
            EXISTS (
              SELECT 1
                FROM pg_catalog.aclexplode(COALESCE(d.defaclacl, ARRAY[]::aclitem[])) a
               WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'
            )::text AS grants_public_exec
       FROM pg_catalog.pg_default_acl d
       JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
      WHERE d.defaclnamespace = 0`,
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

  // 4. Schema, table & column privileges for runtime roles
  const schemaPrivRes = await conn.query<{
    readonly role_name: string;
    readonly schema_name: string;
    readonly has_create: string;
  }>(
    `SELECT r AS role_name,
            s AS schema_name,
            pg_catalog.has_schema_privilege(r, s, 'CREATE')::text AS has_create
       FROM unnest(ARRAY['app_web', 'app_worker']::text[]) AS r
       CROSS JOIN unnest(ARRAY['public', 'app']::text[]) AS s`,
  );

  const schemaCreate: Record<string, Record<string, boolean>> = {};
  for (const row of schemaPrivRes.rows) {
    let bySchema = schemaCreate[row.role_name];
    if (bySchema === undefined) {
      bySchema = {};
      schemaCreate[row.role_name] = bySchema;
    }
    bySchema[row.schema_name] = parsePgBool(row.has_create);
  }

  const tableNames = objects.tables.map((t) => t.name);
  const tablePrivRes = await conn.query<{
    readonly tablename: string;
    readonly role_name: string;
    readonly can_select: string;
    readonly can_insert: string;
    readonly can_update: string;
    readonly can_delete: string;
    readonly can_truncate: string;
    readonly any_col_select: string;
    readonly any_col_insert: string;
    readonly any_col_update: string;
  }>(
    `SELECT c.relname AS tablename,
            r AS role_name,
            pg_catalog.has_table_privilege(r, c.oid, 'SELECT')::text AS can_select,
            pg_catalog.has_table_privilege(r, c.oid, 'INSERT')::text AS can_insert,
            pg_catalog.has_table_privilege(r, c.oid, 'UPDATE')::text AS can_update,
            pg_catalog.has_table_privilege(r, c.oid, 'DELETE')::text AS can_delete,
            pg_catalog.has_table_privilege(r, c.oid, 'TRUNCATE')::text AS can_truncate,
            pg_catalog.has_any_column_privilege(r, c.oid, 'SELECT')::text AS any_col_select,
            pg_catalog.has_any_column_privilege(r, c.oid, 'INSERT')::text AS any_col_insert,
            pg_catalog.has_any_column_privilege(r, c.oid, 'UPDATE')::text AS any_col_update
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       CROSS JOIN unnest(ARRAY['app_web', 'app_worker']::text[]) AS r
      WHERE n.nspname = 'public'
        AND c.relname = ANY($1::text[])`,
    [tableNames],
  );

  const tablePrivs: Record<string, Record<string, Record<string, boolean>>> = {};
  const anyColumnPrivs: Record<string, Record<string, Record<string, boolean>>> = {};
  for (const row of tablePrivRes.rows) {
    let tMap = tablePrivs[row.tablename];
    if (tMap === undefined) {
      tMap = {};
      tablePrivs[row.tablename] = tMap;
    }
    tMap[row.role_name] = {
      SELECT: parsePgBool(row.can_select),
      INSERT: parsePgBool(row.can_insert),
      UPDATE: parsePgBool(row.can_update),
      DELETE: parsePgBool(row.can_delete),
      TRUNCATE: parsePgBool(row.can_truncate),
    };
    let cMap = anyColumnPrivs[row.tablename];
    if (cMap === undefined) {
      cMap = {};
      anyColumnPrivs[row.tablename] = cMap;
    }
    cMap[row.role_name] = {
      SELECT: parsePgBool(row.any_col_select),
      INSERT: parsePgBool(row.any_col_insert),
      UPDATE: parsePgBool(row.any_col_update),
    };
  }

  const colUpdateRes = await conn.query<{
    readonly tablename: string;
    readonly role_name: string;
    readonly attname: string;
  }>(
    `SELECT c.relname AS tablename,
            r AS role_name,
            a.attname
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
       CROSS JOIN unnest(ARRAY['app_web', 'app_worker']::text[]) AS r
      WHERE n.nspname = 'public'
        AND c.relname = ANY($1::text[])
        AND a.attnum > 0
        AND NOT a.attisdropped
        AND pg_catalog.has_column_privilege(r, c.oid, a.attnum, 'UPDATE')`,
    [tableNames],
  );

  const columnUpdatePrivs: Record<string, Record<string, string[]>> = {};
  for (const row of colUpdateRes.rows) {
    let tMap = columnUpdatePrivs[row.tablename];
    if (tMap === undefined) {
      tMap = {};
      columnUpdatePrivs[row.tablename] = tMap;
    }
    let cols = tMap[row.role_name];
    if (cols === undefined) {
      cols = [];
      tMap[row.role_name] = cols;
    }
    cols.push(row.attname);
  }

  return {
    ...objects,
    roles: rolesRes.rows.map((r) => ({
      name: r.rolname,
      login: parsePgBool(r.rolcanlogin),
      bypassRls: parsePgBool(r.rolbypassrls),
      superuser: parsePgBool(r.rolsuper),
      settings: parseRoleSettings(r.setconfig),
    })),
    runtimeMemberships: membershipsRes.rows,
    functions: functionsRes.rows.map((f) => ({
      schema: "app",
      name: f.proname,
      identityArgs: f.identity_args,
      owner: f.owner,
      securityDefiner: parsePgBool(f.prosecdef),
      proconfig: parsePgTextArray(f.proconfig),
      publicExecute: parsePgBool(f.pub_exec),
      executeByRole: {
        app_web: parsePgBool(f.web_exec),
        app_worker: parsePgBool(f.worker_exec),
      },
    })),
    defaultAcls: defaultAclRes.rows.map((d) => ({
      role: d.rolname,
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
      columnUpdatePrivs,
      anyColumnPrivs,
    },
  };
}

/**
 * Reads a full PG 18 catalog snapshot under `SET LOCAL search_path = pg_catalog`.
 * Works on both a `PgDriver` pool (opens a `READ ONLY` tx) and an existing
 * `PgConnection` (preserves caller's rolled-back transaction).
 */
export async function introspectCatalog(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
): Promise<CatalogSnapshot> {
  if (isPgDriver(clientOrPool)) {
    const conn: PgLeasedConnection = await clientOrPool.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await conn.query("SET LOCAL search_path = pg_catalog");
      const snap = await runIntrospectionOnConn(conn, graph);
      await conn.query("ROLLBACK");
      return snap;
    } finally {
      conn.release();
    }
  }

  const prevRes = await clientOrPool.query<{ readonly sp: string }>(
    "SELECT pg_catalog.current_setting('search_path') AS sp",
  );
  const prevSearchPath = prevRes.rows[0]?.sp ?? '"$user", public';
  await clientOrPool.query("SET LOCAL search_path = pg_catalog");
  try {
    return await runIntrospectionOnConn(clientOrPool, graph);
  } finally {
    await clientOrPool
      .query("SELECT pg_catalog.set_config('search_path', $1::text, true)", [prevSearchPath])
      .catch(() => {});
  }
}
