/**
 * Core invariant: Introspects a live PostgreSQL 18+ database strictly under
 * `SET LOCAL search_path = pg_catalog` across every non-system schema, combining
 * structural schema objects with roles, memberships, functions (incl. `prosrc`),
 * `pg_default_acl`, `pg_parameter_acl`, and schema/table/column privilege matrices
 * for every graph-declared role. Every session is transaction-scoped and always
 * rolled back; a leased connection that errors mid-introspection is destroyed,
 * never returned poisoned to the pool.
 *
 * `deparseDeclaredDefinitions` independently derives PostgreSQL's own deparsed
 * form of every declared policy (and declared CHECK expression) by replaying the
 * `Graph` strings onto rolled-back scratch copies of each table (in `pg_temp`
 * when `TEMP` is granted, otherwise in another schema the caller may `CREATE` in),
 * so `verifySchema` never trusts a self-snapshot of the database under test.
 */

import { introspectSchemaObjects, userSchemaPredicate } from "./catalog-queries-objects.js";
import {
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  type ColumnPrivilegeSets,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
  type TablePrivilegeFlags,
} from "./catalog-types.js";
import type { PgConnection, PgDriver, PgLeasedConnection } from "./driver.js";
import type { AnyTableDef, Graph, PolicyDef, RoleName } from "./types/graph-types.js";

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

const FALLBACK_TRACKED_ROLES: readonly RoleName[] = [
  "migrator",
  "app_web",
  "app_worker",
  "invariant_owner",
  "audit_writer",
  "retention_owner",
  "purge_owner",
  "search_owner",
];
const FALLBACK_RUNTIME_ROLES: readonly RoleName[] = ["app_web", "app_worker"];

/** Graph-declared roles tracked by introspection, and the runtime (LOGIN + NOBYPASSRLS) subset. */
export function graphRoleSets(graph: Graph): {
  readonly tracked: readonly string[];
  readonly runtime: readonly string[];
} {
  if (graph.spec.roles.length === 0) {
    return { tracked: FALLBACK_TRACKED_ROLES, runtime: FALLBACK_RUNTIME_ROLES };
  }
  return {
    tracked: graph.spec.roles.map((r) => r.name),
    runtime: graph.spec.roles.filter((r) => r.login && !r.bypassRls).map((r) => r.name),
  };
}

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

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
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

async function runIntrospectionOnConn(conn: PgConnection, graph: Graph): Promise<CatalogSnapshot> {
  const { tracked, runtime } = graphRoleSets(graph);
  const userNs = userSchemaPredicate("n");

  // 1. Roles (role-wide settings overridden by per-database settings), flags & memberships
  const rolesRes = await conn.query<{
    readonly rolname: string;
    readonly rolcanlogin: string;
    readonly rolbypassrls: string;
    readonly rolsuper: string;
    readonly rolcreaterole: string;
    readonly rolcreatedb: string;
    readonly rolreplication: string;
    readonly role_settings: string | null;
    readonly db_settings: string | null;
  }>(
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
  const existingTracked = rolesRes.rows.map((r) => r.rolname);
  const existingRuntime = runtime.filter((r) => existingTracked.includes(r));

  const objects = await introspectSchemaObjects(conn, existingRuntime);

  const membershipsRes = await conn.query<{ readonly member: string; readonly granted: string }>(
    `SELECT m.rolname AS member, r.rolname AS granted
       FROM pg_catalog.pg_auth_members am
       JOIN pg_catalog.pg_roles m ON m.oid = am.member
       JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
      WHERE m.rolname = ANY($1::text[])
      ORDER BY m.rolname, r.rolname`,
    [existingRuntime],
  );

  // 2. Functions in every non-system schema (excluding extension members)
  const functionsRes = await conn.query<{
    readonly nspname: string;
    readonly proname: string;
    readonly identity_args: string;
    readonly owner: string;
    readonly prosecdef: string;
    readonly lanname: string;
    readonly prosrc: string | null;
    readonly proconfig: string | null;
    readonly pub_exec: string;
    readonly exec_roles: string | null;
  }>(
    `SELECT n.nspname,
            p.proname,
            pg_catalog.oidvectortypes(p.proargtypes) AS identity_args,
            r.rolname AS owner,
            p.prosecdef::text AS prosecdef,
            l.lanname,
            p.prosrc,
            p.proconfig::text AS proconfig,
            pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')::text AS pub_exec,
            (
              SELECT pg_catalog.array_agg(rr ORDER BY rr)::text
                FROM unnest($1::text[]) AS rr
               WHERE pg_catalog.has_function_privilege(rr, p.oid, 'EXECUTE')
            ) AS exec_roles
       FROM pg_catalog.pg_proc p
       JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
       JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
       JOIN pg_catalog.pg_language l ON l.oid = p.prolang
      WHERE ${userNs}
        AND p.prokind IN ('f', 'p')
        AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
           WHERE d.classid = 'pg_catalog.pg_proc'::regclass
             AND d.objid = p.oid
             AND d.deptype = 'e'
        )
      ORDER BY n.nspname, p.proname, identity_args`,
    [existingTracked],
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

  // 4. Schema CREATE for runtime roles across every non-system schema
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
    [existingRuntime],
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

  // 5. Table / any-column / per-column privileges for every tracked role (owners included; callers skip owners)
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
    readonly any_col_select: string;
    readonly any_col_insert: string;
    readonly any_col_update: string;
    readonly sel_cols: string | null;
    readonly ins_cols: string | null;
    readonly upd_cols: string | null;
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
            pg_catalog.has_any_column_privilege(rr, c.oid, 'SELECT')::text AS any_col_select,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'INSERT')::text AS any_col_insert,
            pg_catalog.has_any_column_privilege(rr, c.oid, 'UPDATE')::text AS any_col_update,
            (SELECT pg_catalog.array_agg(a.attname ORDER BY a.attnum)::text
               FROM pg_catalog.pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'SELECT')) AS sel_cols,
            (SELECT pg_catalog.array_agg(a.attname ORDER BY a.attnum)::text
               FROM pg_catalog.pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'INSERT')) AS ins_cols,
            (SELECT pg_catalog.array_agg(a.attname ORDER BY a.attnum)::text
               FROM pg_catalog.pg_attribute a
              WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                AND pg_catalog.has_column_privilege(rr, c.oid, a.attnum, 'UPDATE')) AS upd_cols
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
       CROSS JOIN unnest($1::text[]) AS rr
      WHERE ${userNs}
        AND c.relkind IN ('r', 'p')
        AND c.relpersistence <> 't'
        AND NOT c.relispartition`,
    [existingTracked],
  );

  const tablePrivs: Record<string, Record<string, TablePrivilegeFlags>> = {};
  const anyColumnPrivs: Record<string, Record<string, TablePrivilegeFlags>> = {};
  const columnPrivs: Record<string, Record<string, ColumnPrivilegeSets>> = {};
  for (const row of tablePrivRes.rows) {
    const key = qualifiedName(row.nspname, row.tablename);
    const tMap = tablePrivs[key] ?? {};
    tablePrivs[key] = tMap;
    tMap[row.role_name] = {
      SELECT: parsePgBool(row.can_select),
      INSERT: parsePgBool(row.can_insert),
      UPDATE: parsePgBool(row.can_update),
      DELETE: parsePgBool(row.can_delete),
      TRUNCATE: parsePgBool(row.can_truncate),
      REFERENCES: parsePgBool(row.can_references),
      TRIGGER: parsePgBool(row.can_trigger),
    };
    const aMap = anyColumnPrivs[key] ?? {};
    anyColumnPrivs[key] = aMap;
    aMap[row.role_name] = {
      SELECT: parsePgBool(row.any_col_select),
      INSERT: parsePgBool(row.any_col_insert),
      UPDATE: parsePgBool(row.any_col_update),
    };
    const cMap = columnPrivs[key] ?? {};
    columnPrivs[key] = cMap;
    cMap[row.role_name] = {
      SELECT: parsePgTextArray(row.sel_cols),
      INSERT: parsePgTextArray(row.ins_cols),
      UPDATE: parsePgTextArray(row.upd_cols),
    };
  }

  return {
    ...objects,
    runtimeRoles: existingRuntime,
    roles: rolesRes.rows.map((r) => ({
      name: r.rolname,
      login: parsePgBool(r.rolcanlogin),
      bypassRls: parsePgBool(r.rolbypassrls),
      superuser: parsePgBool(r.rolsuper),
      createRole: parsePgBool(r.rolcreaterole),
      createDb: parsePgBool(r.rolcreatedb),
      replication: parsePgBool(r.rolreplication),
      settings: { ...parseRoleSettings(r.role_settings), ...parseRoleSettings(r.db_settings) },
    })),
    runtimeMemberships: membershipsRes.rows,
    functions: functionsRes.rows.map((f) => {
      const execRoles = new Set(parsePgTextArray(f.exec_roles));
      const executeByRole: Record<string, boolean> = {};
      for (const role of existingTracked) executeByRole[role] = execRoles.has(role);
      return {
        schema: f.nspname,
        name: f.proname,
        identityArgs: f.identity_args,
        owner: f.owner,
        securityDefiner: parsePgBool(f.prosecdef),
        language: f.lanname,
        source: f.prosrc ?? "",
        proconfig: parsePgTextArray(f.proconfig),
        publicExecute: parsePgBool(f.pub_exec),
        executeByRole,
      };
    }),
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
      columnPrivs,
      anyColumnPrivs,
    },
  };
}

// ---------------------------------------------------------------------------
// Transaction-scoped catalog sessions (always rolled back; never leak a poisoned lease)
// ---------------------------------------------------------------------------
const SESSION_SAVEPOINT = "pgcanon_catalog_session";

/**
 * Runs `fn` inside a rolled-back catalog session with `search_path = pg_catalog`.
 * - `PgDriver`: leases a connection, `BEGIN` (READ ONLY unless `readWrite`), always
 *   `ROLLBACK`, and destroys the lease on any error.
 * - `PgConnection` inside a caller transaction: isolates under a SAVEPOINT that is
 *   rolled back (restoring the caller's `search_path` and discarding scratch objects).
 * - `PgConnection` outside a transaction: opens and rolls back its own transaction.
 */
async function withCatalogSession<T>(
  clientOrPool: PgDriver | PgConnection,
  readWrite: boolean,
  fn: (conn: PgConnection) => Promise<T>,
): Promise<T> {
  const begin = `BEGIN ISOLATION LEVEL READ COMMITTED${readWrite ? "" : " READ ONLY"}`;
  if (isPgDriver(clientOrPool)) {
    const conn: PgLeasedConnection = await clientOrPool.connect();
    let destroy = true;
    try {
      await conn.query(begin);
      await conn.query("SET LOCAL search_path = pg_catalog");
      const result = await fn(conn);
      await conn.query("ROLLBACK");
      destroy = false;
      return result;
    } catch (err) {
      await conn.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      conn.release(destroy);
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
    await conn.query("SET LOCAL search_path = pg_catalog");
    result = await fn(conn);
  } catch (err) {
    if (ownTransaction) {
      await conn.query("ROLLBACK").catch(() => {});
    } else {
      await conn
        .query(`ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}; RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`)
        .catch(() => {});
    }
    throw err;
  }
  if (ownTransaction) {
    await conn.query("ROLLBACK");
  } else {
    await conn.query(
      `ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}; RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`,
    );
  }
  return result;
}

// ---------------------------------------------------------------------------
// Independent PG-deparsed reference for declared policies & CHECK expressions
// ---------------------------------------------------------------------------
export interface DeparsedCheckInfo {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  readonly definition: string;
}

export interface DeparsedDeclaredDefinitions {
  /** Declared policies rendered by PostgreSQL's own deparser (`pg_get_expr`). */
  readonly policies: readonly CatalogPolicyInfo[];
  /** Declared CHECK expressions rendered by `pg_get_constraintdef`. */
  readonly checks: readonly DeparsedCheckInfo[];
  /** Per-object replay failures (declared expression rejected by PostgreSQL). */
  readonly failures: readonly { readonly object: string; readonly message: string }[];
  /** Non-null when no scratch location / replay could run at all (fail closed). */
  readonly unavailable: string | null;
}

const SCRATCH_SAVEPOINT = "pgcanon_scratch";
const SCRATCH_ITEM_SAVEPOINT = "pgcanon_scratch_item";

function formatScratchPolicy(policy: PolicyDef, target: string): string {
  const roles = policy.roles
    .map((r) => (r.toLowerCase() === "public" ? "PUBLIC" : quoteIdent(r)))
    .join(", ");
  let sql = `CREATE POLICY ${quoteIdent(policy.name)} ON ${target} AS ${
    policy.permissive ? "PERMISSIVE" : "RESTRICTIVE"
  } FOR ${policy.command} TO ${roles}`;
  if (policy.using !== undefined) sql += ` USING (${policy.using})`;
  if (policy.withCheck !== undefined) sql += ` WITH CHECK (${policy.withCheck})`;
  return sql;
}

function stripScratchQualifiers(expr: string | null): string | null {
  return expr === null ? null : expr.replaceAll(/\bpg_temp_\d+\./g, "");
}

interface ScratchPlan {
  readonly tbl: AnyTableDef;
  readonly scratchSchema: string;
  readonly createTable: string;
  readonly items: readonly { readonly object: string; readonly sql: string }[];
}

async function readScratchDefinitions(
  conn: PgConnection,
  plan: ScratchPlan,
  graph: Graph,
): Promise<{ policies: CatalogPolicyInfo[]; checks: DeparsedCheckInfo[] }> {
  const target = `${quoteIdent(plan.scratchSchema)}.${quoteIdent(plan.tbl.name)}`;
  const polRes = await conn.query<{
    readonly polname: string;
    readonly polpermissive: string;
    readonly polcmd: string;
    readonly qual: string | null;
    readonly with_check: string | null;
  }>(
    `SELECT p.polname,
            p.polpermissive::text AS polpermissive,
            p.polcmd::text AS polcmd,
            pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS qual,
            pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
       FROM pg_catalog.pg_policy p
      WHERE p.polrelid = pg_catalog.to_regclass($1::text)
      ORDER BY p.polname`,
    [target],
  );
  const conRes = await conn.query<{ readonly conname: string; readonly condef: string }>(
    `SELECT con.conname, pg_catalog.pg_get_constraintdef(con.oid) AS condef
       FROM pg_catalog.pg_constraint con
      WHERE con.conrelid = pg_catalog.to_regclass($1::text)
        AND con.contype = 'c'
      ORDER BY con.conname`,
    [target],
  );
  const declared = new Map(
    graph.spec.policies.filter((p) => p.table === plan.tbl.name).map((p) => [p.name, p]),
  );
  return {
    policies: polRes.rows.map((p) => ({
      schema: plan.tbl.schema,
      table: plan.tbl.name,
      name: p.polname,
      permissive: parsePgBool(p.polpermissive),
      command: mapPgPolicyCmd(p.polcmd),
      roles: [...(declared.get(p.polname)?.roles ?? [])].sort(),
      qual: stripScratchQualifiers(p.qual),
      withCheck: stripScratchQualifiers(p.with_check),
    })),
    checks: conRes.rows.map((c) => ({
      schema: plan.tbl.schema,
      table: plan.tbl.name,
      name: c.conname,
      definition: c.condef,
    })),
  };
}

async function replayScratchPlan(
  conn: PgConnection,
  plan: ScratchPlan,
  graph: Graph,
  createSearchPath: string,
  failures: { object: string; message: string }[],
): Promise<{ policies: CatalogPolicyInfo[]; checks: DeparsedCheckInfo[] }> {
  const setCreatePath = `SET LOCAL search_path = ${createSearchPath}`;
  const setReadPath = "SET LOCAL search_path = pg_catalog";

  // Fast path: one simple-protocol batch per table.
  await conn.query(`SAVEPOINT ${SCRATCH_SAVEPOINT}`);
  try {
    await conn.query(
      [setCreatePath, plan.createTable, ...plan.items.map((i) => i.sql), setReadPath].join(";\n"),
    );
    const out = await readScratchDefinitions(conn, plan, graph);
    await conn.query(
      `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
    );
    return out;
  } catch {
    await conn.query(`ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}`);
  }

  // Slow path: isolate each declared object to pinpoint the rejected expression(s).
  try {
    await conn.query(`${setCreatePath};\n${plan.createTable}`);
  } catch (err) {
    await conn.query(
      `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
    );
    for (const item of plan.items) {
      failures.push({
        object: item.object,
        message: `scratch copy of ${plan.tbl.schema}.${plan.tbl.name} could not be created: ${errorMessage(err)}`,
      });
    }
    return { policies: [], checks: [] };
  }
  for (const item of plan.items) {
    await conn.query(`SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`);
    try {
      await conn.query(item.sql);
      await conn.query(`RELEASE SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`);
    } catch (err) {
      await conn.query(
        `ROLLBACK TO SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_ITEM_SAVEPOINT}`,
      );
      failures.push({ object: item.object, message: errorMessage(err) });
    }
  }
  await conn.query(setReadPath);
  const out = await readScratchDefinitions(conn, plan, graph);
  await conn.query(
    `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}`,
  );
  return out;
}

async function deparseOnConn(
  conn: PgConnection,
  graph: Graph,
  snapshot: CatalogSnapshot,
): Promise<DeparsedDeclaredDefinitions> {
  const liveTables = new Set(snapshot.tables.map((t) => qualifiedName(t.schema, t.name)));
  const colsByTable = new Map<string, string[]>();
  for (const c of snapshot.columns) {
    const key = qualifiedName(c.schema, c.table);
    const list = colsByTable.get(key) ?? [];
    list.push(`${quoteIdent(c.name)} ${c.pgType}`);
    colsByTable.set(key, list);
  }

  const targets = Object.values(graph.tables).filter((tbl) => {
    if (!liveTables.has(qualifiedName(tbl.schema, tbl.name))) return false;
    return (
      graph.spec.policies.some((p) => p.table === tbl.name) ||
      tbl.checks.some((c) => c.expression !== undefined)
    );
  });
  if (targets.length === 0) {
    return { policies: [], checks: [], failures: [], unavailable: null };
  }

  // Scratch-location capability probe (pg_temp preferred; else a CREATE-able schema).
  const capRes = await conn.query<{
    readonly can_temp: string;
    readonly create_schemas: string | null;
  }>(
    `SELECT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'TEMP')::text AS can_temp,
            (SELECT pg_catalog.array_agg(n.nspname ORDER BY n.nspname)::text
               FROM pg_catalog.pg_namespace n
              WHERE ${userSchemaPredicate("n")}
                AND pg_catalog.has_schema_privilege(n.oid, 'CREATE')) AS create_schemas`,
  );
  const cap = capRes.rows[0];
  const canTemp = cap !== undefined && parsePgBool(cap.can_temp);
  const createSchemas = parsePgTextArray(cap?.create_schemas ?? null);
  const tableSchemas = [...new Set(Object.values(graph.tables).map((t) => t.schema))];

  const takenRes = await conn.query<{ readonly nspname: string; readonly relname: string }>(
    `SELECT CASE WHEN c.relnamespace = pg_catalog.pg_my_temp_schema() THEN 'pg_temp' ELSE n.nspname END AS nspname,
            c.relname
       FROM pg_catalog.pg_class c
       JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relname = ANY($1::text[])`,
    [targets.map((t) => t.name)],
  );
  const taken = new Set(takenRes.rows.map((r) => qualifiedName(r.nspname, r.relname)));

  const pickScratchSchema = (tbl: AnyTableDef): string | undefined => {
    if (canTemp && !taken.has(qualifiedName("pg_temp", tbl.name))) return "pg_temp";
    const ownIdx = tableSchemas.indexOf(tbl.schema);
    return createSchemas.find((s) => {
      if (s === tbl.schema || taken.has(qualifiedName(s, tbl.name))) return false;
      const idx = tableSchemas.indexOf(s);
      // Never shadow: the scratch schema must not precede the table's schema in the replay search_path.
      return idx === -1 || idx > ownIdx;
    });
  };

  const createSearchPath = [...tableSchemas.map(quoteIdent), "pg_temp"].join(", ");
  const policies: CatalogPolicyInfo[] = [];
  const checks: DeparsedCheckInfo[] = [];
  const failures: { object: string; message: string }[] = [];

  for (const tbl of targets) {
    const scratchSchema = pickScratchSchema(tbl);
    if (scratchSchema === undefined) {
      return {
        policies: [],
        checks: [],
        failures: [],
        unavailable: `no scratch location for ${tbl.schema}.${tbl.name}: current_user lacks TEMP on the database and CREATE on any non-shadowing schema`,
      };
    }
    const target = `${quoteIdent(scratchSchema)}.${quoteIdent(tbl.name)}`;
    const cols = colsByTable.get(qualifiedName(tbl.schema, tbl.name)) ?? [];
    const items = [
      ...graph.spec.policies
        .filter((p) => p.table === tbl.name)
        .map((p) => ({
          object: `policy:${tbl.name}.${p.name}`,
          sql: formatScratchPolicy(p, target),
        })),
      ...tbl.checks.flatMap((c) =>
        c.expression === undefined
          ? []
          : [
              {
                object: `constraint:${tbl.name}.${c.name}`,
                sql: `ALTER TABLE ${target} ADD CONSTRAINT ${quoteIdent(c.name)} CHECK (${c.expression})`,
              },
            ],
      ),
    ];
    const out = await replayScratchPlan(
      conn,
      {
        tbl,
        scratchSchema,
        createTable: `CREATE TABLE ${target} (${cols.join(", ")})`,
        items,
      },
      graph,
      createSearchPath,
      failures,
    );
    policies.push(...out.policies);
    checks.push(...out.checks);
  }
  return { policies, checks, failures, unavailable: null };
}

/**
 * Reads a full PG 18 catalog snapshot under `SET LOCAL search_path = pg_catalog`.
 * Works on both a `PgDriver` pool (opens a rolled-back `READ ONLY` tx and destroys
 * the lease on error) and an existing `PgConnection` (isolated under a rolled-back
 * SAVEPOINT inside the caller's transaction, or its own rolled-back transaction).
 */
export async function introspectCatalog(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
): Promise<CatalogSnapshot> {
  return withCatalogSession(clientOrPool, false, (conn) => runIntrospectionOnConn(conn, graph));
}

/**
 * Introspects the catalog AND derives PostgreSQL-deparsed reference definitions for
 * every declared policy / CHECK expression in the same rolled-back session.
 * Replay failures never throw: they surface via `failures` / `unavailable` so the
 * verifier can fail closed with diagnostics.
 */
export async function introspectCatalogWithDeparse(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
): Promise<{ readonly snapshot: CatalogSnapshot; readonly deparsed: DeparsedDeclaredDefinitions }> {
  return withCatalogSession(clientOrPool, true, async (conn) => {
    const snapshot = await runIntrospectionOnConn(conn, graph);
    await conn.query(`SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`);
    try {
      const deparsed = await deparseOnConn(conn, graph, snapshot);
      await conn.query(
        `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}_outer; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`,
      );
      return { snapshot, deparsed };
    } catch (err) {
      await conn.query(
        `ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}_outer; RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`,
      );
      return {
        snapshot,
        deparsed: {
          policies: [],
          checks: [],
          failures: [],
          unavailable: `scratch replay failed: ${errorMessage(err)}`,
        },
      };
    }
  });
}
