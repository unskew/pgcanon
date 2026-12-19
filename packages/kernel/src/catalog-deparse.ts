/**
 * Core invariant: Independent PostgreSQL-deparsed reference builder for declared
 * `Graph` policies and `CHECK` constraints. Replays Graph expression strings onto
 * rolled-back scratch tables (preferring `pg_temp`, else a non-shadowing schema
 * where the caller holds `CREATE`) and reads PostgreSQL's own `pg_get_expr` /
 * `pg_get_constraintdef` output so `verifySchema` never trusts a self-snapshot.
 */

import { userSchemaPredicate } from "./catalog-queries-objects.js";
import {
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";
import type { PgConnection } from "./driver.js";
import type { AnyTableDef, Graph, PolicyDef } from "./types/graph-types.js";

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

export const SCRATCH_SAVEPOINT = "pgcanon_scratch";
const SCRATCH_ITEM_SAVEPOINT = "pgcanon_scratch_item";

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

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

export async function deparseOnConn(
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
