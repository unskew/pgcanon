/**
 * Core invariant: Lease-fenced queue executor (`claimQueueBatch` and
 * `completeQueueItem`) supporting both operation-owned standalone transactions
 * (on `PgDriver`, with tracked connection provenance, full envelope tracing,
 * and bounded pre-COMMIT retry) AND atomic in-transaction completion (on an
 * active `withScope` `ScopedTxQueryContext`, with zero extra `BEGIN`/`COMMIT`).
 */

import {
  type AnyScope,
  assertValidScope,
  classifyInsufficientPrivilege,
  isPgCanonCommitUnknownError,
  isPgDatabaseError,
  type OutputShapeSpec,
  PgCanonInvariantError,
  type PgDriver,
  type PgLeasedConnection,
  type RoundTripMetrics,
} from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";
import {
  FATAL_TIMEOUT_CODES,
  type SystemAuditTicket,
  securityBreachToThrow,
  wrapTraceObserver,
} from "./exec-scope.js";
import type { ScopedTxQueryContext } from "./exec-with-scope.js";
import {
  type ClaimQueueBatchOptions,
  type CompiledQueueStatement,
  type CompleteCoalescingQueueInTxOptions,
  type CompleteCoalescingQueueOptions,
  type CompleteCoalescingResult,
  type CompleteQueueItemInTxOptions,
  type CompleteQueueItemInTxResult,
  type CompleteQueueItemOptions,
  type CompleteQueueItemResult,
  type CompleteQueueResult,
  type CompleteStandardQueueInTxOptions,
  type CompleteStandardQueueOptions,
  compileClaimQueueBatch,
  compileCompleteCoalescing,
  compileCompleteStandard,
  type InTxStaleLeasePolicy,
  type QueueEnvelopeOptions,
} from "./queue-compile.js";
import {
  type ClaimedQueueItem,
  type ClaimedQueueRowOf,
  isQueueTableDescriptor,
  type QueueKeyOf,
  type QueueMode,
  type QueueTableDescriptor,
} from "./queue-descriptor.js";
import {
  commitScopedTransaction,
  createCommitUnknownError,
  findInCauseChain,
  getInternalTxLatch,
  inconclusiveCommitUnknownError,
  isErrorFromTrackedConn,
  openScopedTransaction,
  rollbackQuietly,
  sleepRetryBackoff,
  unexpectedRollbackCommitTagError,
  validateRetryAndLockTimeout,
  wrapTrackedConnection,
} from "./tx-attempt.js";
import {
  classifyDispatchedCommitError,
  isSessionLossBeforeCommit,
  TxLeaseController,
} from "./tx-lifecycle.js";
import { assertNoEnclosingScope } from "./tx-nesting.js";

function isScopedTxQueryContext(
  target: PgDriver | ScopedTxQueryContext,
): target is ScopedTxQueryContext {
  return (
    typeof target === "object" &&
    target !== null &&
    "conn" in target &&
    typeof target.conn === "object" &&
    target.conn !== null &&
    typeof target.conn.query === "function" &&
    "scope" in target &&
    !("connect" in target && typeof (target as { connect?: unknown }).connect === "function")
  );
}

function assertNoMismatchedTableOption(queue: QueueTableDescriptor, options: object): void {
  if (!("table" in options)) return;
  const provided = (options as { readonly table?: unknown }).table;
  if (provided === undefined) return;
  const qualified = `${queue.schema}.${queue.name}`;
  if (provided !== queue.name && provided !== qualified) {
    throw new PgCanonInvariantError(
      "PGCANON_QUEUE_TABLE_MISMATCH",
      `Queue options table "${String(provided)}" does not match descriptor "${qualified}"`,
    );
  }
}

function assertQueueDescriptorTarget(target: unknown): asserts target is QueueTableDescriptor {
  if (!isQueueTableDescriptor(target)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      "Expected a QueueTableDescriptor created via defineQueue(...) or queueFromOverlay(...)",
    );
  }
}

const FORBIDDEN_INTX_OPTIONS = [
  "scope",
  "maxRetries",
  "lockTimeoutMs",
  "applicationName",
  "onTrace",
  "onReleaseError",
  "independentTransaction",
] as const;

function assertNoEnvelopeOptionsInTx(options: object, op: string): void {
  const rec = options as Record<string, unknown>;
  for (const key of FORBIDDEN_INTX_OPTIONS) {
    if (rec[key] !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_OPTIONS",
        `In-transaction completeQueueItem(tx, ...) for "${op}" inherits scope and envelope settings from the active withScope transaction and cannot override "${key}"`,
      );
    }
  }
}

/**
 * Runs ONE compiled queue statement inside an operation-owned `READ COMMITTED
 * READ WRITE` transaction with tracked connection error provenance (so decoder
 * or `onTrace` errors can never be misclassified as DB retries), full envelope
 * tracing (`BEGIN`/`enter_*`/`body`/`COMMIT`/`ROLLBACK`), and `COMMIT` tag
 * verification.
 */
async function runQueueStatement<TRow, TOut>(
  driver: PgDriver,
  scope: AnyScope,
  compiled: CompiledQueueStatement<TRow, TOut>,
  envOptions: QueueEnvelopeOptions,
): Promise<{ readonly res: TOut; readonly metrics: RoundTripMetrics }> {
  const op = compiled.op;
  assertNoEnclosingScope(
    `Queue operation "${op}"`,
    envOptions.independentTransaction,
    "Complete the item atomically with completeQueueItem(tx, queue, ...), or claim before opening withScope.",
  );
  const maxRetries = envOptions.maxRetries ?? 2;
  const lockTimeoutMs = envOptions.lockTimeoutMs;
  validateRetryAndLockTimeout(`Queue operation "${op}"`, maxRetries, lockTimeoutMs);

  const applicationName = envOptions.applicationName;
  const onTrace = wrapTraceObserver(envOptions.onTrace);
  const onReleaseError = envOptions.onReleaseError;

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const RETRY_ATTEMPT = Symbol("pgcanon.queueRetry");

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let rawConn: PgLeasedConnection | undefined;
    const dbOriginErrors = new WeakSet<object>();
    const isFromThisConn = (e: unknown): boolean => isErrorFromTrackedConn(dbOriginErrors, e);
    const lease = new TxLeaseController();

    const attemptOutcome:
      | { readonly res: TOut; readonly metrics: RoundTripMetrics }
      | typeof RETRY_ATTEMPT = await (async () => {
      let trackedConn: ReturnType<typeof wrapTrackedConnection> | undefined;
      try {
        rawConn = await driver.connect();
        trackedConn = wrapTrackedConnection(rawConn, dbOriginErrors);

        const opened = await openScopedTransaction({
          conn: trackedConn,
          scope,
          operation: op,
          beginLabel: op,
          isolation: "READ COMMITTED",
          accessMode: "READ WRITE",
          ticket: systemTicket,
          onTicketIssued(issued) {
            systemTicket = issued;
          },
          localSettings: { lockTimeoutMs, applicationName },
          lease,
          onEnvelope,
          onTrace,
        });
        if (opened.entry === null) {
          throw new PgCanonInvariantError(
            "PGCANON_SCOPE_ENTRY_FAILED",
            `Scope entry returned zero rows for queue operation "${op}"`,
          );
        }

        bodyRoundTrips += 1;
        onTrace?.({
          operation: op,
          label: op,
          sql: compiled.sql,
          redactedParams: compiled.redactedParams,
          phase: "body",
        });
        const rawRes = await trackedConn.query<TRow>(compiled.sql, compiled.params);
        // Decode and validate returned rows BEFORE committing so codec or nullability
        // errors roll back the lease cleanly instead of stranding rows in `processing`.
        const decoded = compiled.decode(rawRes);

        const committed = await commitScopedTransaction({
          conn: trackedConn,
          operation: op,
          lease,
          onEnvelope,
          onTrace,
        });
        if (committed.outcome === "rolled_back") {
          throw unexpectedRollbackCommitTagError(op);
        }
        if (committed.outcome === "unknown") {
          throw inconclusiveCommitUnknownError(op, committed.command);
        }
        return { res: decoded, metrics: { envelopeRoundTrips, bodyRoundTrips } };
      } catch (error) {
        if (isPgCanonCommitUnknownError(error)) {
          lease.markPoisoned();
          throw error;
        }
        const breach = findInCauseChain(error, (e) =>
          isFromThisConn(e) ? securityBreachToThrow(e) : undefined,
        );
        if (breach !== undefined) {
          lease.markPoisoned();
          throw breach;
        }
        // Read only before COMMIT was sent; after it, the classification below decides.
        const connLost =
          findInCauseChain(error, (e) =>
            isFromThisConn(e) && isSessionLossBeforeCommit(e) ? true : undefined,
          ) === true;
        const pgError = findInCauseChain(error, (e) =>
          isFromThisConn(e) && isPgDatabaseError(e) ? e : undefined,
        );

        let retryable = false;
        if (lease.isCommitDispatched) {
          const classification = classifyDispatchedCommitError(error);
          if (classification === "commit_unknown" || pgError === undefined) {
            lease.markPoisoned();
            throw createCommitUnknownError(
              op,
              `COMMIT for "${op}" failed after dispatch without a definitive PostgreSQL rollback response; durable outcome is unknown and the connection was destroyed: ${error instanceof Error ? error.message : String(error)}`,
              { cause: error },
            );
          }
          if (classification === "aborted_fatal" || FATAL_TIMEOUT_CODES.has(pgError.code ?? "")) {
            lease.markPoisoned();
          } else {
            lease.markEnded();
          }
        } else if (connLost) {
          lease.markPoisoned();
          retryable = rawConn !== undefined;
        } else if (lease.isOpen && trackedConn !== undefined) {
          if (pgError !== undefined && FATAL_TIMEOUT_CODES.has(pgError.code ?? "")) {
            lease.markPoisoned();
          } else {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(activeConn, op, `${op}.error_rollback`, onEnvelope, onTrace),
            );
          }
          if (
            pgError !== undefined &&
            (pgError.code === "40001" || pgError.code === "40P01" || pgError.code === "55P03")
          ) {
            retryable = true;
          }
        } else if (lease.phase !== "clean" && lease.phase !== "ended") {
          lease.markPoisoned();
        }
        if (retryable && attempt < maxRetries) {
          return RETRY_ATTEMPT;
        }
        if (
          pgError !== undefined &&
          pgError.code === "42501" &&
          classifyInsufficientPrivilege(pgError) === "misconfig"
        ) {
          const isClaim = op.startsWith("queue.claim.");
          const isTablePerm = /\bpermission denied for (?:table|relation)\b/i.test(pgError.message);
          const actionLabel = isClaim ? "claim" : "completion";
          throw new PgCanonInvariantError(
            "PGCANON_PRIVILEGE_MISCONFIG",
            isClaim && isTablePerm
              ? `Queue claim "${op}" failed with PostgreSQL 42501 (${pgError.message}); claimQueueBatch binds system columns (tableoid, ctid) and requires table-level SELECT plus UPDATE on mutable delivery columns`
              : `Queue ${actionLabel} "${op}" failed with PostgreSQL 42501 privilege misconfiguration: ${pgError.message}`,
            {
              cause: pgError,
              remediation:
                isClaim && isTablePerm
                  ? "Grant table-level SELECT (not column-only SELECT) plus UPDATE on mutable delivery columns to the queue worker role."
                  : "Grant table-level SELECT plus UPDATE on all mutable delivery columns (status, available_at, attempts, lease_epoch, delivered_at, updated_at, last_error as applicable) to the queue worker role.",
            },
          );
        }
        throw error;
      } finally {
        safeReleaseConnection(rawConn, lease.shouldDestroy(), onReleaseError);
      }
    })();

    if (attemptOutcome !== RETRY_ATTEMPT) {
      return attemptOutcome;
    }
    await sleepRetryBackoff(attempt);
  }
  /* c8 ignore next -- loop returns or throws on final attempt (attempt === maxRetries) */
  throw new PgCanonInvariantError(
    "PGCANON_QUEUE_RETRY_EXHAUSTED",
    `Queue operation "${op}" exhausted retries`,
  );
}

/**
 * Claims up to `limit` claimable queue items using `FOR NO KEY UPDATE SKIP LOCKED`:
 * `pending` rows that are due AND `processing` rows whose lease expired
 * (`available_at <= now()`, i.e. a crashed/stalled worker), excluding delivered
 * rows (`delivered_at IS NULL` when declared). Advances `available_at` by
 * `leaseSeconds`, stamps/increments the lease fence, and **commits** the lease
 * before returning `{ row, claim }` items so external I/O never holds open
 * transactions.
 */
export async function claimQueueBatch<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
  const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: ClaimQueueBatchOptions<TCols, TSelect>,
): Promise<{
  readonly items: readonly ClaimedQueueItem<
    ClaimedQueueRowOf<TCols, TSelect>,
    QueueKeyOf<TCols, TPk>,
    TMode
  >[];
  readonly metrics: RoundTripMetrics;
}> {
  assertQueueDescriptorTarget(queue);
  assertNoMismatchedTableOption(queue, options);
  const validScope = assertValidScope(options.scope);
  const compiled = compileClaimQueueBatch(queue, {
    limit: options.limit,
    leaseSeconds: options.leaseSeconds,
    maxAttempts: options.maxAttempts,
    unsafeAllowRevisionBlindMaxAttempts: options.unsafeAllowRevisionBlindMaxAttempts,
    selectColumns: options.selectColumns,
    orderByColumns: options.orderByColumns,
  });
  const onTrace = options.onTrace !== undefined ? options.onTrace.bind(options) : undefined;
  const onReleaseError =
    options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined;
  const { res, metrics } = await runQueueStatement(driver, validScope, compiled, {
    maxRetries: options.maxRetries,
    lockTimeoutMs: options.lockTimeoutMs,
    applicationName: options.applicationName,
    onTrace,
    onReleaseError,
    independentTransaction: options.independentTransaction,
  });
  return { items: res, metrics } as unknown as {
    readonly items: readonly ClaimedQueueItem<
      ClaimedQueueRowOf<TCols, TSelect>,
      QueueKeyOf<TCols, TPk>,
      TMode
    >[];
    readonly metrics: RoundTripMetrics;
  };
}

/**
 * Completes or requeues a LEASED queue item after delivery work finishes.
 *
 * Accepts EITHER:
 * - a `PgDriver` (runs in its own operation-owned `READ COMMITTED` transaction with `scope`), OR
 * - an active `ScopedTxQueryContext` (`tx` from `withScope`, executing inside the caller's
 *   transaction atomically with domain writes and zero extra `BEGIN`/`COMMIT`).
 *
 * Handles both `"standard"` queues (discriminated `outcome: "delivered" | "failed" | "retry"`)
 * and `"coalescing"` queues (revision-checked CAS on `revColumn`). Pass `claim` directly from
 * `claimQueueBatch`, or manual `key` + fence for cross-process completion. Returns a
 * discriminated union (`updated: true | false`).
 */
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, "coalescing">,
  options: CompleteCoalescingQueueOptions<TCols, TPk>,
): Promise<CompleteCoalescingResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, "standard">,
  options: CompleteStandardQueueOptions<TCols, TPk>,
): Promise<CompleteQueueResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: CompleteQueueItemOptions<TCols, TPk, TMode>,
): Promise<CompleteQueueItemResult<TMode>>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TOnStale extends InTxStaleLeasePolicy = "abort",
>(
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, "coalescing">,
  options: CompleteCoalescingQueueInTxOptions<TCols, TPk, TOnStale>,
): Promise<CompleteQueueItemInTxResult<"coalescing", TOnStale>>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TOnStale extends InTxStaleLeasePolicy = "abort",
>(
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, "standard">,
  options: CompleteStandardQueueInTxOptions<TCols, TPk, TOnStale>,
): Promise<CompleteQueueItemInTxResult<"standard", TOnStale>>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
  TOnStale extends InTxStaleLeasePolicy = "abort",
>(
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: CompleteQueueItemInTxOptions<TCols, TPk, TMode, TOnStale>,
): Promise<CompleteQueueItemInTxResult<TMode, TOnStale>>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driverOrTx: PgDriver | ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, QueueMode>,
  options:
    | CompleteStandardQueueOptions<TCols, TPk>
    | CompleteCoalescingQueueOptions<TCols, TPk>
    | CompleteStandardQueueInTxOptions<TCols, TPk, InTxStaleLeasePolicy>
    | CompleteCoalescingQueueInTxOptions<TCols, TPk, InTxStaleLeasePolicy>,
): Promise<CompleteQueueResult | CompleteCoalescingResult> {
  assertQueueDescriptorTarget(queue);
  assertNoMismatchedTableOption(queue, options);
  const inTx = isScopedTxQueryContext(driverOrTx);
  const compiled =
    queue.lifecycle.mode === "coalescing"
      ? compileCompleteCoalescing(
          queue,
          options as CompleteCoalescingQueueInTxOptions<TCols, TPk, InTxStaleLeasePolicy>,
        )
      : compileCompleteStandard(
          queue,
          options as CompleteStandardQueueInTxOptions<TCols, TPk, InTxStaleLeasePolicy>,
        );

  if (inTx) {
    assertValidScope(driverOrTx.scope);
    assertNoEnvelopeOptionsInTx(options, compiled.op);
    const onStale = (options as { readonly onStale?: unknown }).onStale ?? "abort";
    if (onStale !== "abort" && onStale !== "return") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_OPTIONS",
        `completeQueueItem("${queue.schema}.${queue.name}") onStale must be "abort" or "return", got ${JSON.stringify(onStale)}`,
      );
    }
    const raw = await driverOrTx.conn.query(compiled.sql, compiled.params);
    const latch = getInternalTxLatch(driverOrTx);
    let decoded: { readonly updated: boolean } & Record<string, unknown>;
    try {
      decoded = compiled.decode(raw as never) as { readonly updated: boolean } & Record<
        string,
        unknown
      >;
    } catch (decodeErr) {
      // Latch post-dispatch validation/cardinality/inheritance errors onto the enclosing
      // transaction so a caller try/catch can never commit an anomalous completion.
      latch?.latchFatal(decodeErr);
      throw decodeErr;
    }
    if (!decoded.updated && onStale === "abort") {
      const qualified = `${queue.schema}.${queue.name}`;
      if (latch !== undefined) {
        latch.latchLeaseLost(qualified);
      }
      throw new PgCanonInvariantError(
        "PGCANON_QUEUE_LEASE_LOST",
        `In-transaction completeQueueItem("${qualified}") affected 0 rows because the queue lease was lost or already completed`,
        {
          remediation:
            'Run inside withScope(...) so lost leases automatically roll back domain writes as { status: "rejected", reason: { kind: "LeaseLost" } }, or pass onStale: "return" explicitly.',
        },
      );
    }
    return {
      ...decoded,
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 1 },
    } as unknown as CompleteQueueResult | CompleteCoalescingResult;
  }

  const driverOpts = options as
    | CompleteStandardQueueOptions<TCols, TPk>
    | CompleteCoalescingQueueOptions<TCols, TPk>;
  if ((options as { readonly onStale?: unknown }).onStale !== undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `Standalone completeQueueItem(driver, ...) for "${compiled.op}" does not accept "onStale"; "onStale" only applies to in-transaction completeQueueItem(tx, ...)`,
    );
  }
  const validScope = assertValidScope(driverOpts.scope);
  const onTrace =
    driverOpts.onTrace !== undefined ? driverOpts.onTrace.bind(driverOpts) : undefined;
  const onReleaseError =
    driverOpts.onReleaseError !== undefined
      ? driverOpts.onReleaseError.bind(driverOpts)
      : undefined;
  const { res, metrics } = await runQueueStatement(
    driverOrTx,
    validScope,
    compiled as CompiledQueueStatement<unknown, Record<string, unknown>>,
    {
      maxRetries: driverOpts.maxRetries,
      lockTimeoutMs: driverOpts.lockTimeoutMs,
      applicationName: driverOpts.applicationName,
      onTrace,
      onReleaseError,
      independentTransaction: driverOpts.independentTransaction,
    },
  );
  return { ...res, metrics } as unknown as CompleteQueueResult | CompleteCoalescingResult;
}

/** @internal Exposed solely for private `@pgcanon/kernel` Graph queue adapters. */
export { runQueueStatement as runInternalQueueStatement };
