/**
 * Core invariant: Consumes `Graph` `counterOnAnchor.recomputeSql` invariants to
 * verify live PostgreSQL 18+ counter columns for drift and optionally reconcile
 * drifted anchors transactionally. Never imports `pg`; accepts any `PgDriver`
 * or `PgConnection`.
 */

import type { PgConnection, PgDriver, PgLeasedConnection } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";
import { quoteIdent } from "@pgcanon/verify/internal";
import { validateGraph } from "./graph.js";
import type { AnyTableDef, CounterAnchorInvariant, Graph } from "./types/graph-types.js";

export interface CounterDriftRow {
  readonly primaryKey: Readonly<Record<string, string>>;
  readonly actual: string | null;
  readonly expected: string | null;
}

export interface CounterInvariantCheckReport {
  readonly name: string;
  readonly anchorTable: string;
  readonly counterColumn: string;
  readonly drifted: readonly CounterDriftRow[];
  readonly ok: boolean;
}

export interface VerifyCountersReport {
  readonly ok: boolean;
  readonly totalDrifted: number;
  readonly invariants: readonly CounterInvariantCheckReport[];
}

export interface CounterInvariantReconcileReport extends CounterInvariantCheckReport {
  readonly updatedCount: number;
}

export interface ReconcileCountersReport {
  readonly ok: boolean;
  readonly applied: boolean;
  readonly totalDrifted: number;
  readonly totalUpdated: number;
  readonly invariants: readonly CounterInvariantReconcileReport[];
}

export interface VerifyCountersOptions {
  /** Optional subset of `counterOnAnchor` invariant names to inspect. */
  readonly invariants?: readonly string[];
}

export interface ReconcileCountersOptions extends VerifyCountersOptions {
  /** When true, updates drifted counter rows transactionally; otherwise dry-run. */
  readonly apply?: boolean;
}

const SESSION_SAVEPOINT = "pgcanon_reconcile_counters";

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

function assertValidRecomputeSql(inv: CounterAnchorInvariant): string {
  const trimmed = inv.recomputeSql.trim().replace(/;+\s*$/, "");
  if (trimmed.length === 0 || !/^select\b/i.test(trimmed)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECOMPUTE_SQL",
      `Counter invariant "${inv.name}" recomputeSql must be a non-empty SELECT query`,
    );
  }
  if (trimmed.includes(";")) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECOMPUTE_SQL",
      `Counter invariant "${inv.name}" recomputeSql must be a single SELECT statement`,
    );
  }
  return trimmed;
}

function resolveAnchor(
  graph: Graph,
  inv: CounterAnchorInvariant,
): { readonly table: AnyTableDef; readonly recomputeSql: string } {
  const table = graph.tables[inv.anchorTable];
  if (table === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_GRAPH_COUNTER_ANCHOR",
      `Counter invariant "${inv.name}" references unknown anchor table "${inv.anchorTable}"`,
    );
  }
  if (!(inv.counterColumn in table.columns)) {
    throw new PgCanonInvariantError(
      "PGCANON_GRAPH_COUNTER_COLUMN",
      `Counter invariant "${inv.name}" references unknown column "${inv.anchorTable}.${inv.counterColumn}"`,
    );
  }
  return { table, recomputeSql: assertValidRecomputeSql(inv) };
}

function selectCounterInvariants(
  graph: Graph,
  filter?: readonly string[],
): readonly CounterAnchorInvariant[] {
  const all = graph.spec.invariants.filter(
    (inv): inv is CounterAnchorInvariant => inv.kind === "counterOnAnchor",
  );
  if (filter === undefined) return all;
  const want = new Set(filter);
  const selected = all.filter((inv) => want.has(inv.name));
  for (const name of want) {
    if (!selected.some((inv) => inv.name === name)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COUNTER_INVARIANT",
        `Unknown counterOnAnchor invariant "${name}"`,
      );
    }
  }
  return selected;
}

async function withCounterSession<T>(
  clientOrPool: PgDriver | PgConnection,
  write: boolean,
  fn: (conn: PgConnection) => Promise<T>,
): Promise<T> {
  const begin = `BEGIN ISOLATION LEVEL READ COMMITTED${write ? "" : " READ ONLY"}`;
  if (isPgDriver(clientOrPool)) {
    const conn: PgLeasedConnection = await clientOrPool.connect();
    let destroy = true;
    try {
      await conn.query(begin);
      const result = await fn(conn);
      await conn.query(write ? "COMMIT" : "ROLLBACK");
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
  try {
    const result = await fn(conn);
    if (ownTransaction) {
      await conn.query(write ? "COMMIT" : "ROLLBACK");
    } else {
      await conn.query(`RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`);
    }
    return result;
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
}

function buildDriftQuery(
  table: AnyTableDef,
  inv: CounterAnchorInvariant,
  recomputeSql: string,
): string {
  const tableRef = `${quoteIdent(table.schema)}.${quoteIdent(table.name)}`;
  const tblIdent = quoteIdent(table.name);
  const counterIdent = quoteIdent(inv.counterColumn);
  const pkJsonArgs = table.primaryKey
    .map((c) => `'${c.replaceAll("'", "''")}', ${tblIdent}.${quoteIdent(c)}::text`)
    .join(", ");
  const orderCols = table.primaryKey.map((c) => `${tblIdent}.${quoteIdent(c)}`).join(", ");
  return [
    `SELECT /* pgcanon:op=verify_counter:${inv.name} */`,
    `       pg_catalog.json_build_object(${pkJsonArgs})::text AS pk_json,`,
    `       ${tblIdent}.${counterIdent}::text AS actual,`,
    "       _pgc.expected::text AS expected",
    `  FROM ${tableRef}`,
    ` CROSS JOIN LATERAL (${recomputeSql}) AS _pgc(expected)`,
    ` WHERE ${tblIdent}.${counterIdent} IS DISTINCT FROM _pgc.expected`,
    ` ORDER BY ${orderCols}`,
  ].join("\n");
}

function buildReconcileUpdateSql(
  table: AnyTableDef,
  inv: CounterAnchorInvariant,
  recomputeSql: string,
): string {
  const tableRef = `${quoteIdent(table.schema)}.${quoteIdent(table.name)}`;
  const tblIdent = quoteIdent(table.name);
  const counterIdent = quoteIdent(inv.counterColumn);
  const pkSelect = table.primaryKey
    .map((c, idx) => `${tblIdent}.${quoteIdent(c)} AS ${quoteIdent(`__pgc_pk_${idx}`)}`)
    .join(", ");
  const joinPreds = table.primaryKey
    .map((c, idx) => `${tblIdent}.${quoteIdent(c)} = _pgc_src.${quoteIdent(`__pgc_pk_${idx}`)}`)
    .join(" AND ");
  return [
    "WITH _pgc_src AS (",
    `  SELECT ${pkSelect}, _pgc.expected`,
    `    FROM ${tableRef}`,
    `   CROSS JOIN LATERAL (${recomputeSql}) AS _pgc(expected)`,
    `   WHERE ${tblIdent}.${counterIdent} IS DISTINCT FROM _pgc.expected`,
    ")",
    `UPDATE /* pgcanon:op=reconcile_counter:${inv.name} */ ${tableRef}`,
    `   SET ${counterIdent} = _pgc_src.expected`,
    "  FROM _pgc_src",
    ` WHERE ${joinPreds}`,
  ].join("\n");
}

async function inspectInvariant(
  conn: PgConnection,
  graph: Graph,
  inv: CounterAnchorInvariant,
): Promise<{
  readonly table: AnyTableDef;
  readonly recomputeSql: string;
  readonly report: CounterInvariantCheckReport;
}> {
  const { table, recomputeSql } = resolveAnchor(graph, inv);
  const res = await conn.query<{
    readonly pk_json: string;
    readonly actual: string | null;
    readonly expected: string | null;
  }>(buildDriftQuery(table, inv, recomputeSql));
  const drifted: CounterDriftRow[] = res.rows.map((r) => ({
    primaryKey: JSON.parse(r.pk_json) as Record<string, string>,
    actual: r.actual,
    expected: r.expected,
  }));
  return {
    table,
    recomputeSql,
    report: {
      name: inv.name,
      anchorTable: inv.anchorTable,
      counterColumn: inv.counterColumn,
      drifted,
      ok: drifted.length === 0,
    },
  };
}

/**
 * Checks every declared `counterOnAnchor` invariant (or the specified subset)
 * against PostgreSQL using each invariant's `recomputeSql` inside a read-only
 * transaction and returns exact drifted anchor rows.
 */
export async function verifyCounters(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
  options?: VerifyCountersOptions,
): Promise<VerifyCountersReport> {
  validateGraph(graph);
  const targets = selectCounterInvariants(graph, options?.invariants);
  return withCounterSession(clientOrPool, false, async (conn) => {
    const invariants: CounterInvariantCheckReport[] = [];
    for (const inv of targets) {
      invariants.push((await inspectInvariant(conn, graph, inv)).report);
    }
    const totalDrifted = invariants.reduce((sum, i) => sum + i.drifted.length, 0);
    return { ok: totalDrifted === 0, totalDrifted, invariants };
  });
}

/**
 * Detects `counterOnAnchor` drift via `recomputeSql` and, when `{ apply: true }`,
 * updates every drifted anchor row transactionally inside one transaction.
 * Defaults to a dry-run (`apply: false`).
 */
export async function reconcileCounters(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
  options?: ReconcileCountersOptions,
): Promise<ReconcileCountersReport> {
  validateGraph(graph);
  const targets = selectCounterInvariants(graph, options?.invariants);
  const apply = options?.apply === true;
  return withCounterSession(clientOrPool, apply, async (conn) => {
    const invariants: CounterInvariantReconcileReport[] = [];
    for (const inv of targets) {
      const { table, recomputeSql, report } = await inspectInvariant(conn, graph, inv);
      let updatedCount = 0;
      if (apply && report.drifted.length > 0) {
        const res = await conn.query(buildReconcileUpdateSql(table, inv, recomputeSql));
        updatedCount = res.rowCount ?? report.drifted.length;
      }
      invariants.push({ ...report, updatedCount });
    }
    const totalDrifted = invariants.reduce((sum, i) => sum + i.drifted.length, 0);
    const totalUpdated = invariants.reduce((sum, i) => sum + i.updatedCount, 0);
    return {
      ok: totalDrifted === 0 || (apply && totalUpdated === totalDrifted),
      applied: apply,
      totalDrifted,
      totalUpdated,
      invariants,
    };
  });
}
