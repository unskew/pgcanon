/**
 * Core invariant: Queue lease-claiming (`FOR NO KEY UPDATE SKIP LOCKED`,
 * committing the `available_at` lease BEFORE any external delivery I/O,
 * reclaiming expired `processing` leases), fenced completion (`status =
 * 'processing'` + optional claimed `attempts` fence, `delivered_at` stamped) and
 * coalescing dirty-set `dirty_rev` CAS completion (strictly updating delivery
 * status without ever writing `revColumn`, resetting `attempts` to `0` on
 * `done`, and re-queueing automatically if a new write incremented `dirty_rev`
 * during render/delivery).
 */

import { assertCanonicalPgInstant, parsePgBigInt } from "./canonical-json.js";
import type { PgDriver, PgQueryResult } from "./driver.js";
import { isConnectionLossError, isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import {
  enterScopeOnConn,
  prepareScopedTransaction,
  type ReadTraceEvent,
  securityBreachToThrow,
} from "./exec-scope.js";
import { assertSqlIdentifier, opComment, ParamCollector, quoteDoubleIdent } from "./format-sql.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { PgInstant, RoundTripMetrics } from "./types.js";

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

/**
 * Runs ONE queue statement inside an operation-owned `READ COMMITTED READ WRITE`
 * transaction: verified scope entry (system scope via pre-committed audit
 * ticket), `COMMIT` tag verification, and connection poisoning rules (`PGCxx`,
 * fatal timeouts and connection loss always destroy the connection).
 */
async function runQueueStatement<TRow>(
  driver: PgDriver,
  scope: AnyScope,
  op: string,
  sql: string,
  params: readonly unknown[],
  redactedParams: readonly unknown[],
  onTrace: ((event: ReadTraceEvent) => void) | undefined,
): Promise<{ readonly res: PgQueryResult<TRow>; readonly metrics: RoundTripMetrics }> {
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const conn = await driver.connect();
  let txOpen = false;
  let destroy = false;

  try {
    const plan = await prepareScopedTransaction(conn, scope, op, {
      readOnly: false,
      onEnvelopeQuery: onEnvelope,
      onTrace,
    });
    onEnvelope();
    await conn.query(`${opComment(op)} BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
    txOpen = true;

    onEnvelope();
    const entry = await enterScopeOnConn(conn, scope, op, onTrace, plan.ticket);
    if (entry === null) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_ENTRY_FAILED",
        `Scope entry returned zero rows for queue operation "${op}"`,
      );
    }

    bodyRoundTrips += 1;
    onTrace?.({ operation: op, label: op, sql, redactedParams, phase: "body" });
    const res = await conn.query<TRow>(sql, params);

    onEnvelope();
    const commitRes = await conn.query("COMMIT");
    txOpen = false;
    if (commitRes.command !== "COMMIT") {
      throw new PgCanonInvariantError(
        "PGCANON_UNEXPECTED_COMMIT_TAG",
        `COMMIT for "${op}" answered command tag ${JSON.stringify(commitRes.command ?? null)}`,
      );
    }
    return { res, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (error) {
    const breach = securityBreachToThrow(error);
    if (breach !== undefined) {
      destroy = true;
      throw breach;
    }
    if (isConnectionLossError(error)) {
      destroy = true;
    } else if (txOpen) {
      if (isPgDatabaseError(error) && (error.code === "25P03" || error.code === "25P04")) {
        destroy = true;
      } else {
        await conn.query("ROLLBACK").catch(() => {
          destroy = true;
        });
      }
    }
    throw error;
  } finally {
    conn.release(destroy);
  }
}

export interface ClaimQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly limit: number;
  readonly leaseSeconds: number;
  readonly statusColumn?: string;
  readonly availableAtColumn?: string;
  readonly attemptsColumn?: string;
  /** Excludes rows whose `attempts` count has reached or exceeded this cap (dead-letter cutoff). */
  readonly maxAttempts?: number | undefined;
  readonly pendingStatus?: string;
  readonly processingStatus?: string;
  /** Defaults to `delivered_at` when the table declares it (claimable rows require `IS NULL`). */
  readonly deliveredAtColumn?: string;
  readonly selectColumns?: readonly string[];
  readonly orderByColumns?: readonly string[];
  readonly onTrace?: (event: ReadTraceEvent) => void;
}

export interface ClaimedQueueRow {
  readonly row: Readonly<Record<string, unknown>>;
}

/**
 * Claims up to `limit` claimable queue items using `FOR NO KEY UPDATE SKIP LOCKED`:
 * `pending` rows that are due AND `processing` rows whose lease expired
 * (`available_at <= now()`, i.e. a crashed/stalled worker), excluding delivered
 * rows (`delivered_at IS NULL` when declared). Advances `available_at` by
 * `leaseSeconds`, increments `attempts` (the completion fence), and **commits**
 * the lease before returning so external I/O never holds open transactions.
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
  if (options.maxAttempts !== undefined) {
    if (!Number.isInteger(options.maxAttempts) || options.maxAttempts < 1) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_MAX_ATTEMPTS",
        "maxAttempts must be a positive integer",
      );
    }
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_MAX_ATTEMPTS",
        `Queue table "${tbl.name}" has no attempts column to enforce maxAttempts`,
      );
    }
  }
  const deliveredAtCol =
    options.deliveredAtColumn !== undefined
      ? assertSqlIdentifier(options.deliveredAtColumn, "deliveredAtCol")
      : tbl.columns["delivered_at"] !== undefined
        ? "delivered_at"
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
  const pMaxAttempts =
    options.maxAttempts !== undefined && attemptsCol !== undefined
      ? params.add(options.maxAttempts, "integer", false)
      : undefined;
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
    opComment(op),
    `WITH claimed AS (`,
    `  SELECT ${pkCols.join(", ")}`,
    `    FROM ${tbl.schema}.${tbl.name}`,
    `   WHERE ${statusCol} IN (${pPending}, ${pProcessing})`,
    `     AND ${availCol} <= pg_catalog.now()`,
    ...(deliveredAtCol !== undefined ? [`     AND ${deliveredAtCol} IS NULL`] : []),
    ...(pMaxAttempts !== undefined ? [`     AND ${attemptsCol} < ${pMaxAttempts}`] : []),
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

  const { res, metrics } = await runQueueStatement<Readonly<Record<string, string | null>>>(
    driver,
    validScope,
    op,
    sql,
    params.params,
    params.redactedParams,
    options.onTrace,
  );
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
  return { items, metrics };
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
  /** Precondition status of a leased row (default `'processing'`). */
  readonly processingStatus?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  /**
   * Lease fence: the `attempts` value returned by `claimQueueBatch`. Required whenever
   * the queue table declares an `attempts` column unless `unsafeAllowUnfenced: true`.
   */
  readonly expectedAttempts?: number | undefined;
  /** Explicit opt-out permitting completion without an `attempts` fence on tables with `attempts`. */
  readonly unsafeAllowUnfenced?: boolean | undefined;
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

  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.columns["attempts"] !== undefined
        ? "attempts"
        : undefined;
  if (options.expectedAttempts !== undefined) {
    if (!Number.isInteger(options.expectedAttempts) || options.expectedAttempts < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        "expectedAttempts must be a non-negative integer",
      );
    }
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no attempts column to fence completion on`,
      );
    }
  } else if (attemptsCol !== undefined && options.unsafeAllowUnfenced !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeCoalescingItem on "${tbl.name}" requires expectedAttempts because column "${attemptsCol}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  }

  const doneStatus = options.doneStatus ?? "done";
  const pendingStatus = options.pendingStatus ?? "pending";
  const processingStatus = options.processingStatus ?? "processing";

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
  whereParts.push(`${statusCol} = ${params.add(processingStatus, "text", false)}`);
  if (options.expectedAttempts !== undefined && attemptsCol !== undefined) {
    whereParts.push(`${attemptsCol} = ${params.add(options.expectedAttempts, "integer", false)}`);
  }

  const setParts = [
    `${statusCol} = CASE WHEN ${revCol} = ${pClaimedRev} THEN ${pDone} ELSE ${pPending} END`,
    ...(attemptsCol !== undefined
      ? [`${attemptsCol} = CASE WHEN ${revCol} = ${pClaimedRev} THEN 0 ELSE ${attemptsCol} END`]
      : []),
    ...(availCol !== undefined
      ? [
          `${availCol} = CASE WHEN ${revCol} = ${pClaimedRev} THEN ${availCol} ELSE pg_catalog.now() END`,
        ]
      : []),
    ...(updatedAtCol !== undefined ? [`${updatedAtCol} = pg_catalog.now()`] : []),
  ];

  const op = `queue.complete_coalescing.${tbl.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${tbl.schema}.${tbl.name}`,
    `   SET ${setParts.join(",\n       ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${statusCol}::text AS status_after, ${revCol}::text AS rev_after`,
  ].join("\n");

  const { res, metrics } = await runQueueStatement<{
    readonly status_after: string;
    readonly rev_after: string;
  }>(driver, validScope, op, sql, params.params, params.redactedParams, options.onTrace);
  const row = res.rows[0];
  if (row === undefined) {
    return { found: false, requeued: false, metrics };
  }
  const revAfter = parsePgBigInt(row.rev_after, "rev_after");
  return {
    found: true,
    statusAfter: row.status_after,
    revAfter,
    requeued: row.status_after === pendingStatus,
    metrics,
  };
}

export interface CompleteQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly key: Readonly<Record<string, unknown>>;
  /** Target status name, or logical key (`"delivered"` / `"failed"` / `"pending"`) mapped through `doneStatus`/`failedStatus`/`pendingStatus`. */
  readonly status?: "delivered" | "failed" | "pending" | (string & {}) | undefined;
  /** Alternative logical outcome mapped through `doneStatus` / `failedStatus` / `pendingStatus`. */
  readonly outcome?: "delivered" | "failed" | "retry" | undefined;
  readonly doneStatus?: string | undefined;
  readonly failedStatus?: string | undefined;
  readonly pendingStatus?: string | undefined;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  /** Precondition status of a leased row (default `'processing'`). */
  readonly processingStatus?: string | undefined;
  /** Defaults to `delivered_at` when declared; stamped `now()` on done/delivered completion. */
  readonly deliveredAtColumn?: string | undefined;
  /** Defaults to `updated_at` when declared; stamped `now()` on every completion update. */
  readonly updatedAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  /**
   * Lease fence: the `attempts` value returned by `claimQueueBatch`. Required whenever
   * the queue table declares an `attempts` column unless `unsafeAllowUnfenced: true`.
   */
  readonly expectedAttempts?: number | undefined;
  /** Explicit opt-out permitting completion without an `attempts` fence on tables with `attempts`. */
  readonly unsafeAllowUnfenced?: boolean | undefined;
  readonly retryDelaySeconds?: number | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly lastError?: string | null | undefined;
  readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
}

export interface CompleteQueueResult {
  readonly updated: boolean;
  readonly statusAfter?: string;
  readonly deliveredAt?: PgInstant | null;
  readonly updatedAt?: PgInstant | null;
  readonly metrics: RoundTripMetrics;
}

/**
 * Completes or requeues a LEASED queue item after external delivery I/O finishes.
 * Matches only rows still in `processing` (and, with `expectedAttempts`, still
 * holding the caller's lease); returns `updated: false` for stale workers.
 */
export async function completeQueueItem(
  driver: PgDriver,
  graph: Graph,
  options: CompleteQueueOptions,
): Promise<CompleteQueueResult> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(graph, options.table, false);
  if (tbl.lifecycle.kind === "queue" && tbl.lifecycle.mode === "coalescing") {
    throw new PgCanonInvariantError(
      "PGCANON_USE_COMPLETE_COALESCING",
      `Queue table "${tbl.name}" uses mode: "coalescing"; call completeCoalescingItem(...) so revColumn CAS is enforced.`,
    );
  }

  const doneStatus = options.doneStatus ?? "delivered";
  const failedStatus = options.failedStatus ?? "failed";
  const pendingStatus = options.pendingStatus ?? "pending";
  if (
    (options.status === undefined && options.outcome === undefined) ||
    (options.status !== undefined && options.outcome !== undefined)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      "completeQueueItem requires exactly one of `status` or `outcome`",
    );
  }
  const nextStatus =
    options.outcome !== undefined
      ? options.outcome === "delivered"
        ? doneStatus
        : options.outcome === "failed"
          ? failedStatus
          : pendingStatus
      : options.status === "delivered"
        ? doneStatus
        : options.status === "failed"
          ? failedStatus
          : options.status === "pending"
            ? pendingStatus
            : (options.status ?? doneStatus);
  const isDone = nextStatus === doneStatus;

  const statusCol = assertSqlIdentifier(options.statusColumn ?? "status", "statusCol");
  const availCol =
    options.availableAtColumn !== undefined
      ? assertSqlIdentifier(options.availableAtColumn, "availCol")
      : tbl.columns["available_at"] !== undefined
        ? "available_at"
        : undefined;
  const deliveredAtCol =
    options.deliveredAtColumn !== undefined
      ? assertSqlIdentifier(options.deliveredAtColumn, "deliveredAtCol")
      : tbl.columns["delivered_at"] !== undefined
        ? "delivered_at"
        : undefined;
  const updatedAtCol =
    options.updatedAtColumn !== undefined
      ? assertSqlIdentifier(options.updatedAtColumn, "updatedAtCol")
      : tbl.columns["updated_at"] !== undefined
        ? "updated_at"
        : undefined;
  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.columns["attempts"] !== undefined
        ? "attempts"
        : undefined;
  if (options.expectedAttempts !== undefined) {
    if (!Number.isInteger(options.expectedAttempts) || options.expectedAttempts < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        "expectedAttempts must be a non-negative integer",
      );
    }
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no attempts column to fence completion on`,
      );
    }
  } else if (attemptsCol !== undefined && options.unsafeAllowUnfenced !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${tbl.name}" requires expectedAttempts because column "${attemptsCol}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  }
  const processingStatus = options.processingStatus ?? "processing";

  const params = new ParamCollector();
  const setParts = [`${statusCol} = ${params.add(nextStatus, "text", false)}`];
  if (isDone && deliveredAtCol !== undefined) {
    setParts.push(`${deliveredAtCol} = pg_catalog.now()`);
  }
  if (updatedAtCol !== undefined) {
    setParts.push(`${updatedAtCol} = pg_catalog.now()`);
  }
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
  whereParts.push(`${statusCol} = ${params.add(processingStatus, "text", false)}`);
  if (options.expectedAttempts !== undefined && attemptsCol !== undefined) {
    whereParts.push(`${attemptsCol} = ${params.add(options.expectedAttempts, "integer", false)}`);
  }

  const returningParts = [
    `${statusCol}::text AS status_after`,
    ...(deliveredAtCol !== undefined
      ? [`app.canonical_instant(${deliveredAtCol}) AS delivered_at`]
      : []),
    ...(updatedAtCol !== undefined ? [`app.canonical_instant(${updatedAtCol}) AS updated_at`] : []),
  ];

  const op = `queue.complete.${tbl.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${tbl.schema}.${tbl.name}`,
    `   SET ${setParts.join(", ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${returningParts.join(", ")}`,
  ].join("\n");

  const { res, metrics } = await runQueueStatement<{
    readonly status_after: string;
    readonly delivered_at?: string | null;
    readonly updated_at?: string | null;
  }>(driver, validScope, op, sql, params.params, params.redactedParams, options.onTrace);
  const row = res.rows[0];
  if (row === undefined) {
    return { updated: false, metrics };
  }
  return {
    updated: true,
    statusAfter: row.status_after,
    ...(deliveredAtCol !== undefined
      ? {
          deliveredAt:
            row.delivered_at === null || row.delivered_at === undefined
              ? null
              : assertCanonicalPgInstant(row.delivered_at, deliveredAtCol),
        }
      : {}),
    ...(updatedAtCol !== undefined
      ? {
          updatedAt:
            row.updated_at === null || row.updated_at === undefined
              ? null
              : assertCanonicalPgInstant(row.updated_at, updatedAtCol),
        }
      : {}),
    metrics,
  };
}
