/**
 * Core invariant: Queue lease-claiming (`FOR NO KEY UPDATE SKIP LOCKED`,
 * committing the `available_at` lease BEFORE any external delivery I/O) and
 * coalescing dirty-set `dirty_rev` CAS completion (strictly updating delivery
 * status without ever writing `revColumn`, re-queueing automatically if a new
 * write incremented `dirty_rev` during render/delivery).
 */

import { parsePgBigInt } from "./canonical-json.js";
import type { PgDriver } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { enterScopeOnConn, type ReadTraceEvent } from "./exec-read.js";
import { assertSqlIdentifier, ParamCollector, quoteDoubleIdent } from "./format-sql.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { RoundTripMetrics } from "./types.js";

function assertQueueTable(
  graph: Graph,
  tableName: string,
  requireCoalescing: boolean,
): AnyTableDef {
  const tbl = graph.tables[tableName];
  if (tbl === undefined) {
    throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown queue table "${tableName}"`);
  }
  if (tbl.lifecycle.kind !== "queue") {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_QUEUE_TABLE",
      `Table "${tbl.name}" has lifecycle "${tbl.lifecycle.kind}", expected "queue"`,
    );
  }
  if (requireCoalescing) {
    if (tbl.lifecycle.mode !== "coalescing" || tbl.lifecycle.revColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_NOT_COALESCING_QUEUE",
        `Table "${tbl.name}" is not declared as lifecycle: { kind: "queue", mode: "coalescing", revColumn }`,
      );
    }
  }
  return tbl;
}

export interface ClaimQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly limit: number;
  readonly leaseSeconds: number;
  readonly statusColumn?: string;
  readonly availableAtColumn?: string;
  readonly attemptsColumn?: string;
  readonly pendingStatus?: string;
  readonly processingStatus?: string;
  readonly selectColumns?: readonly string[];
  readonly orderByColumns?: readonly string[];
  readonly onTrace?: (event: ReadTraceEvent) => void;
}

export interface ClaimedQueueRow {
  readonly row: Readonly<Record<string, unknown>>;
}

/**
 * Claims up to `limit` pending queue items using `FOR NO KEY UPDATE SKIP LOCKED`,
 * advances `available_at` by `leaseSeconds`, and **commits** the lease before
 * returning so external I/O never holds open PostgreSQL transactions or locks.
 */
export async function claimQueueBatch(
  driver: PgDriver,
  graph: Graph,
  options: ClaimQueueOptions,
): Promise<{
  readonly items: readonly Readonly<Record<string, unknown>>[];
  readonly metrics: RoundTripMetrics;
}> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(graph, options.table, false);
  if (!Number.isInteger(options.limit) || options.limit < 1) {
    throw new PgCanonInvariantError("PGCANON_INVALID_LIMIT", `Queue limit must be >= 1`);
  }
  if (!Number.isFinite(options.leaseSeconds) || options.leaseSeconds <= 0) {
    throw new PgCanonInvariantError("PGCANON_INVALID_LEASE", `leaseSeconds must be > 0`);
  }

  const statusCol = assertSqlIdentifier(options.statusColumn ?? "status", "statusCol");
  const availCol = assertSqlIdentifier(options.availableAtColumn ?? "available_at", "availCol");
  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.columns["attempts"] !== undefined
        ? "attempts"
        : undefined;
  const pendingStatus = options.pendingStatus ?? "pending";
  const processingStatus = options.processingStatus ?? "processing";
  const pkCols = tbl.primaryKey.map((c) => assertSqlIdentifier(c, "pkCol"));
  const orderCols = (options.orderByColumns ?? [availCol, ...pkCols]).map((c) =>
    assertSqlIdentifier(c, "orderCol"),
  );
  const selectCols = options.selectColumns ?? Object.keys(tbl.columns);

  const returningParts = selectCols.map((c) => {
    const colDef = tbl.columns[c];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown column "${tbl.name}.${c}"`,
      );
    }
    const ident = assertSqlIdentifier(c, "retCol");
    return `${colDef.codec.sqlExpr(`t.${ident}`)} AS ${quoteDoubleIdent(c)}`;
  });

  const params = new ParamCollector();
  const pPending = params.add(pendingStatus, "text", false);
  const pProcessing = params.add(processingStatus, "text", false);
  const pLease = params.add(options.leaseSeconds, "double precision", false);
  const pLimit = params.add(options.limit, "integer", false);

  const pkJoin = pkCols.map((c) => `t.${c} = c.${c}`).join(" AND ");
  const setParts = [
    `${statusCol} = ${pProcessing}`,
    `${availCol} = pg_catalog.now() + pg_catalog.make_interval(secs => ${pLease})`,
    ...(attemptsCol !== undefined ? [`${attemptsCol} = ${attemptsCol} + 1`] : []),
  ];

  const op = `queue.claim.${tbl.name}`;
  const sql = [
    `/* pgcanon:op=${op} */`,
    `WITH claimed AS (`,
    `  SELECT ${pkCols.join(", ")}`,
    `    FROM ${tbl.schema}.${tbl.name}`,
    `   WHERE ${statusCol} = ${pPending}`,
    `     AND ${availCol} <= pg_catalog.now()`,
    `   ORDER BY ${orderCols.map((c) => `${c} ASC`).join(", ")}`,
    `   LIMIT ${pLimit}`,
    `     FOR NO KEY UPDATE SKIP LOCKED`,
    `)`,
    `UPDATE ${tbl.schema}.${tbl.name} t`,
    `   SET ${setParts.join(", ")}`,
    `  FROM claimed c`,
    ` WHERE ${pkJoin}`,
    `RETURNING ${returningParts.join(", ")}`,
  ].join("\n");

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const conn = await driver.connect();
  let txOpen = false;
  let destroy = false;

  try {
    envelopeRoundTrips += 1;
    await conn.query(`/* pgcanon:op=${op} */ BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
    txOpen = true;

    envelopeRoundTrips += 1;
    await enterScopeOnConn(conn, validScope, op);

    bodyRoundTrips += 1;
    options.onTrace?.({
      operation: op,
      label: op,
      sql,
      redactedParams: params.redactedParams,
    });
    const res = await conn.query<Readonly<Record<string, string | null>>>(sql, params.params);

    envelopeRoundTrips += 1;
    await conn.query("COMMIT");
    txOpen = false;

    const items = res.rows.map((raw) => {
      const decoded: Record<string, unknown> = {};
      for (const c of selectCols) {
        const colDef = tbl.columns[c];
        const v = raw[c];
        decoded[c] =
          v === null || v === undefined || colDef === undefined ? null : colDef.codec.decode(v);
      }
      return decoded;
    });
    return { items, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (error) {
    if (txOpen) {
      await conn.query("ROLLBACK").catch(() => {
        destroy = true;
      });
    }
    throw error;
  } finally {
    conn.release(destroy);
  }
}

export interface CompleteCoalescingOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly key: Readonly<Record<string, unknown>>;
  readonly claimedRev: bigint;
  readonly statusColumn?: string;
  readonly availableAtColumn?: string;
  readonly updatedAtColumn?: string;
  readonly doneStatus?: string;
  readonly pendingStatus?: string;
  readonly onTrace?: (event: ReadTraceEvent) => void;
}

export interface CompleteCoalescingResult {
  readonly found: boolean;
  readonly statusAfter?: string;
  readonly revAfter?: bigint;
  readonly requeued: boolean;
  readonly metrics: RoundTripMetrics;
}

/**
 * Revision-checked CAS completion for coalescing dirty-set outboxes
 * (`lifecycle: { kind: "queue", mode: "coalescing", revColumn }`).
 * Never writes `revColumn`; marks `'done'` strictly when `revColumn = $claimedRev`,
 * otherwise atomically returns status to `'pending'` so concurrent invalidations
 * during CDN/tile rendering are never lost.
 */
export async function completeCoalescingItem(
  driver: PgDriver,
  graph: Graph,
  options: CompleteCoalescingOptions,
): Promise<CompleteCoalescingResult> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(graph, options.table, true);
  const revColName = tbl.lifecycle.kind === "queue" ? tbl.lifecycle.revColumn : undefined;
  if (revColName === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_COALESCING_QUEUE",
      `Missing revColumn on "${tbl.name}"`,
    );
  }

  const revCol = assertSqlIdentifier(revColName, "revCol");
  const statusCol = assertSqlIdentifier(options.statusColumn ?? "status", "statusCol");
  const availCol =
    options.availableAtColumn !== undefined
      ? assertSqlIdentifier(options.availableAtColumn, "availCol")
      : tbl.columns["available_at"] !== undefined
        ? "available_at"
        : undefined;
  const updatedAtCol =
    options.updatedAtColumn !== undefined
      ? assertSqlIdentifier(options.updatedAtColumn, "updatedAtCol")
      : tbl.columns["updated_at"] !== undefined
        ? "updated_at"
        : undefined;

  const doneStatus = options.doneStatus ?? "done";
  const pendingStatus = options.pendingStatus ?? "pending";

  const params = new ParamCollector();
  const pClaimedRev = params.add(options.claimedRev.toString(), "bigint", false);
  const pDone = params.add(doneStatus, "text", false);
  const pPending = params.add(pendingStatus, "text", false);

  const whereParts: string[] = [];
  for (const pkCol of tbl.primaryKey) {
    const val = options.key[pkCol];
    const colDef = tbl.columns[pkCol];
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeCoalescingItem requires primary key column "${tbl.name}.${pkCol}"`,
      );
    }
    const pKey = params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive);
    whereParts.push(`${assertSqlIdentifier(pkCol, "pkKey")} = ${pKey}`);
  }

  const setParts = [
    `${statusCol} = CASE WHEN ${revCol} = ${pClaimedRev} THEN ${pDone} ELSE ${pPending} END`,
    ...(availCol !== undefined
      ? [
          `${availCol} = CASE WHEN ${revCol} = ${pClaimedRev} THEN ${availCol} ELSE pg_catalog.now() END`,
        ]
      : []),
    ...(updatedAtCol !== undefined ? [`${updatedAtCol} = pg_catalog.now()`] : []),
  ];

  const op = `queue.complete_coalescing.${tbl.name}`;
  const sql = [
    `/* pgcanon:op=${op} */`,
    `UPDATE ${tbl.schema}.${tbl.name}`,
    `   SET ${setParts.join(",\n       ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${statusCol}::text AS status_after, ${revCol}::text AS rev_after`,
  ].join("\n");

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const conn = await driver.connect();
  let txOpen = false;
  let destroy = false;

  try {
    envelopeRoundTrips += 1;
    await conn.query(`/* pgcanon:op=${op} */ BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
    txOpen = true;

    envelopeRoundTrips += 1;
    await enterScopeOnConn(conn, validScope, op);

    bodyRoundTrips += 1;
    options.onTrace?.({ operation: op, label: op, sql, redactedParams: params.redactedParams });
    const res = await conn.query<{ readonly status_after: string; readonly rev_after: string }>(
      sql,
      params.params,
    );

    envelopeRoundTrips += 1;
    await conn.query("COMMIT");
    txOpen = false;

    const row = res.rows[0];
    if (row === undefined) {
      return { found: false, requeued: false, metrics: { envelopeRoundTrips, bodyRoundTrips } };
    }
    const revAfter = parsePgBigInt(row.rev_after, "rev_after");
    return {
      found: true,
      statusAfter: row.status_after,
      revAfter,
      requeued: row.status_after === pendingStatus,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    if (txOpen) {
      if (!isPgDatabaseError(error) || (error.code !== "25P03" && error.code !== "25P04")) {
        await conn.query("ROLLBACK").catch(() => {
          destroy = true;
        });
      } else {
        destroy = true;
      }
    }
    throw error;
  } finally {
    conn.release(destroy);
  }
}

export interface CompleteQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly key: Readonly<Record<string, unknown>>;
  readonly status: "delivered" | "failed" | "pending";
  readonly statusColumn?: string;
  readonly availableAtColumn?: string;
  readonly retryDelaySeconds?: number;
  readonly lastErrorColumn?: string;
  readonly lastError?: string | null;
  readonly onTrace?: (event: ReadTraceEvent) => void;
}

/** Completes or requeues an append-only queue item after external delivery I/O finishes. */
export async function completeQueueItem(
  driver: PgDriver,
  graph: Graph,
  options: CompleteQueueOptions,
): Promise<{ readonly updated: boolean; readonly metrics: RoundTripMetrics }> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(graph, options.table, false);

  const statusCol = assertSqlIdentifier(options.statusColumn ?? "status", "statusCol");
  const availCol =
    options.availableAtColumn !== undefined
      ? assertSqlIdentifier(options.availableAtColumn, "availCol")
      : tbl.columns["available_at"] !== undefined
        ? "available_at"
        : undefined;

  const params = new ParamCollector();
  const setParts = [`${statusCol} = ${params.add(options.status, "text", false)}`];
  if (options.retryDelaySeconds !== undefined && availCol !== undefined) {
    const pDelay = params.add(options.retryDelaySeconds, "double precision", false);
    setParts.push(`${availCol} = pg_catalog.now() + pg_catalog.make_interval(secs => ${pDelay})`);
  }
  if (options.lastErrorColumn !== undefined && options.lastError !== undefined) {
    const errCol = assertSqlIdentifier(options.lastErrorColumn, "lastErrorCol");
    setParts.push(`${errCol} = ${params.add(options.lastError, "text", false)}`);
  }

  const whereParts: string[] = [];
  for (const pkCol of tbl.primaryKey) {
    const val = options.key[pkCol];
    const colDef = tbl.columns[pkCol];
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeQueueItem requires primary key column "${tbl.name}.${pkCol}"`,
      );
    }
    whereParts.push(
      `${assertSqlIdentifier(pkCol, "pkKey")} = ${params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive)}`,
    );
  }

  const op = `queue.complete.${tbl.name}`;
  const sql = [
    `/* pgcanon:op=${op} */`,
    `UPDATE ${tbl.schema}.${tbl.name}`,
    `   SET ${setParts.join(", ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
  ].join("\n");

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const conn = await driver.connect();
  let txOpen = false;
  let destroy = false;

  try {
    envelopeRoundTrips += 1;
    await conn.query(`/* pgcanon:op=${op} */ BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
    txOpen = true;

    envelopeRoundTrips += 1;
    await enterScopeOnConn(conn, validScope, op);

    bodyRoundTrips += 1;
    options.onTrace?.({ operation: op, label: op, sql, redactedParams: params.redactedParams });
    const res = await conn.query(sql, params.params);

    envelopeRoundTrips += 1;
    await conn.query("COMMIT");
    txOpen = false;

    return { updated: (res.rowCount ?? 0) > 0, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (error) {
    if (txOpen) {
      await conn.query("ROLLBACK").catch(() => {
        destroy = true;
      });
    }
    throw error;
  } finally {
    conn.release(destroy);
  }
}
