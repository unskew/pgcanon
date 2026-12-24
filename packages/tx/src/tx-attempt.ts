/**
 * Core invariant: Shared transaction-attempt plumbing for `withScope` and
 * queue operations — connection error provenance tracking (`dbOriginErrors`),
 * bounded jittered retry backoff, cause-chain walking, folded `BEGIN` + scope
 * entry, quiet cleanup `ROLLBACK`, `COMMIT` tag reconciliation, and structured
 * `PgCanonCommitUnknownError` construction.
 */

import {
  type AnyScope,
  isPgDatabaseError,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  type PgConnection,
  type PgQueryResult,
  type PgRawQueryConfig,
  type PgRawQueryResult,
  type PgStatement,
  type TxIsolation,
} from "@pgcanon/core";
import { opComment, sessionEndedError } from "@pgcanon/core/internal";
import {
  enterScopeOnConn,
  type LocalTxSettings,
  prepareScopedTransaction,
  type ScopeEntryResult,
  type SystemAuditTicket,
  type TraceEvent,
  type TxAccessMode,
} from "./exec-scope.js";
import type { TxLeaseController } from "./tx-lifecycle.js";

const MAX_RETRY_BACKOFF_MS = 50;

export async function sleepRetryBackoff(attempt: number): Promise<void> {
  const capMs = Math.min(MAX_RETRY_BACKOFF_MS, 10 * (attempt + 1));
  const delayMs = Math.floor(Math.random() * capMs) + 1;
  await new Promise((resolve) => setTimeout(resolve, delayMs));
}

export function findInCauseChain<T>(
  error: unknown,
  match: (candidate: unknown) => T | undefined,
): T | undefined {
  const seen = new Set<unknown>();
  let cur: unknown = error;
  while (cur !== undefined && cur !== null && !seen.has(cur)) {
    seen.add(cur);
    const found = match(cur);
    if (found !== undefined) return found;
    if (typeof cur !== "object" || !("cause" in cur)) break;
    cur = (cur as { readonly cause?: unknown }).cause;
  }
  return undefined;
}

export function tagDbOriginError(dbOriginErrors: WeakSet<object>, error: unknown): void {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === "object" && current !== null && !seen.has(current)) {
    seen.add(current);
    dbOriginErrors.add(current);
    current = (current as { readonly cause?: unknown }).cause;
  }
}

export function isErrorFromTrackedConn(dbOriginErrors: WeakSet<object>, error: unknown): boolean {
  return typeof error === "object" && error !== null && dbOriginErrors.has(error);
}

/** The leased connection behind each tracked wrapper, and the set its errors go into. */
const TRACKED_CONNECTIONS = new WeakMap<
  PgConnection,
  { readonly raw: PgConnection; readonly dbOriginErrors: WeakSet<object> }
>();

/**
 * Wraps a leased connection so every error thrown by this attempt's database
 * connection is recorded in `dbOriginErrors`. Prevents external errors inside
 * callbacks, row decoders, or throwing `onTrace` observers from being
 * misclassified as this connection's socket loss or PostgreSQL SQLSTATE response.
 */
export function wrapTrackedConnection(
  conn: PgConnection,
  dbOriginErrors: WeakSet<object>,
): PgConnection {
  const singleStmtFn = conn.querySingleStatement;
  const rawFn = conn.queryRaw;
  const pipelineFn = conn.pipeline;
  const execScriptFn = conn.execScript;
  const tracked: PgConnection = {
    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      try {
        return await conn.query<TRow>(sql, params);
      } catch (err) {
        tagDbOriginError(dbOriginErrors, err);
        throw err;
      }
    },
    ...(singleStmtFn !== undefined
      ? {
          async querySingleStatement<TRow = Record<string, unknown>>(
            sql: string,
            params?: readonly unknown[],
          ): Promise<PgQueryResult<TRow>> {
            try {
              return (await singleStmtFn.call(conn, sql, params)) as PgQueryResult<TRow>;
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(rawFn !== undefined
      ? {
          async queryRaw<TRow = unknown>(
            config: PgRawQueryConfig,
            params?: readonly unknown[],
          ): Promise<PgRawQueryResult<TRow>> {
            try {
              return (await rawFn.call(conn, config, params)) as PgRawQueryResult<TRow>;
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(conn.supportsProtocolPipelining !== undefined
      ? { supportsProtocolPipelining: conn.supportsProtocolPipelining }
      : {}),
    ...(pipelineFn !== undefined
      ? {
          async pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
            try {
              return await pipelineFn.call(conn, queries);
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(execScriptFn !== undefined
      ? {
          async execScript(sql: string): Promise<void> {
            try {
              await execScriptFn.call(conn, sql);
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
  };
  TRACKED_CONNECTIONS.set(tracked, { raw: conn, dbOriginErrors });
  return tracked;
}

export function validateRetryAndLockTimeout(
  label: string,
  maxRetries: number,
  lockTimeoutMs: number | undefined,
): void {
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_MAX_RETRIES",
      `${label} maxRetries must be a non-negative integer, got ${String(maxRetries)}`,
    );
  }
  if (lockTimeoutMs !== undefined && (!Number.isInteger(lockTimeoutMs) || lockTimeoutMs <= 0)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `${label} lockTimeoutMs must be a positive integer, got ${String(lockTimeoutMs)}`,
    );
  }
}

export function unexpectedRollbackCommitTagError(operation: string): PgCanonInvariantError {
  return new PgCanonInvariantError(
    "PGCANON_UNEXPECTED_COMMIT_TAG",
    `COMMIT for "${operation}" answered command tag "ROLLBACK" (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
  );
}

export function inconclusiveCommitUnknownError(
  operation: string,
  command: string | undefined,
): PgCanonCommitUnknownError {
  return new PgCanonCommitUnknownError(
    operation,
    `COMMIT for "${operation}" returned missing or inconclusive command tag ${JSON.stringify(command ?? null)} (expected "COMMIT"); durable outcome is unknown and the connection was destroyed (transactional PgDriver adapters must populate PgQueryResult.command)`,
    { commandTag: command },
  );
}

export function createCommitUnknownError(
  operation: string,
  message: string,
  options?: { readonly cause?: unknown; readonly commandTag?: string | undefined },
): PgCanonCommitUnknownError {
  return new PgCanonCommitUnknownError(operation, message, options);
}

export function emitEnvelopeTrace(
  onTrace: ((event: TraceEvent) => void) | undefined,
  operation: string,
  label: string,
  sql: string,
  redactedParams: readonly unknown[],
): void {
  onTrace?.({
    operation,
    label,
    sql,
    redactedParams,
    phase: "envelope",
  });
}

export async function rollbackQuietly(
  conn: PgConnection,
  operation: string,
  label: string,
  onEnvelope: () => void,
  onTrace?: (event: TraceEvent) => void,
): Promise<void> {
  try {
    emitEnvelopeTrace(onTrace, operation, label, "ROLLBACK", []);
  } catch {
    // A throwing trace observer must never prevent rolling back an open transaction.
  }
  onEnvelope();
  await conn.query("ROLLBACK");
}

/**
 * Module-private rollback-only latch channel connecting `withScope` to in-transaction
 * helpers such as `completeQueueItem(tx, ...)` without exposing internal fields on `tx`.
 */
export interface InternalTxLatch {
  latchFatal(error: unknown): void;
  latchLeaseLost(queue: string): void;
}

const INTERNAL_TX_LATCHES = new WeakMap<object, InternalTxLatch>();

export function registerInternalTxLatch(tx: object, latch: InternalTxLatch): void {
  INTERNAL_TX_LATCHES.set(tx, latch);
}

export function getInternalTxLatch(tx: object): InternalTxLatch | undefined {
  return INTERNAL_TX_LATCHES.get(tx);
}

export interface OpenScopedTxOptions {
  readonly conn: PgConnection;
  readonly scope: AnyScope;
  readonly operation: string;
  readonly beginLabel: string;
  readonly isolation: TxIsolation;
  readonly accessMode: TxAccessMode;
  readonly ticket?: SystemAuditTicket | undefined;
  /** Invoked immediately after a system audit ticket is acknowledged, BEFORE `BEGIN`. */
  readonly onTicketIssued?: ((ticket: SystemAuditTicket) => void) | undefined;
  readonly localSettings?: LocalTxSettings | undefined;
  readonly lease: TxLeaseController;
  readonly onEnvelope: () => void;
  readonly onTrace?: ((event: TraceEvent) => void) | undefined;
}

export async function openScopedTransaction(opts: OpenScopedTxOptions): Promise<{
  readonly entry: ScopeEntryResult | null;
  readonly ticket?: SystemAuditTicket | undefined;
}> {
  const plan = await prepareScopedTransaction(opts.conn, opts.scope, opts.operation, {
    readOnly: opts.accessMode === "READ ONLY",
    ticket: opts.ticket,
    onEnvelopeQuery: opts.onEnvelope,
    onTrace: opts.onTrace,
  }).catch((error: unknown) => {
    // Without PostgreSQL's answer the audit statement may still be running on this connection.
    if (findInCauseChain(error, (e) => (isPgDatabaseError(e) ? e : undefined)) === undefined) {
      opts.lease.markPoisoned();
    }
    throw error;
  });
  if (plan.ticket !== undefined) {
    opts.onTicketIssued?.(plan.ticket);
  }

  const beginSql = `${opComment(opts.beginLabel)} BEGIN ISOLATION LEVEL ${opts.isolation} ${opts.accessMode}`;
  emitEnvelopeTrace(opts.onTrace, opts.operation, `${opts.beginLabel}.begin`, beginSql, []);
  opts.onEnvelope();
  opts.lease.markBeginDispatched();
  await (opts.conn.querySingleStatement !== undefined
    ? opts.conn.querySingleStatement(beginSql)
    : opts.conn.query(beginSql));
  opts.lease.markBeginConfirmed();

  opts.onEnvelope();
  const entry = await enterScopeOnConn(
    opts.conn,
    opts.scope,
    opts.operation,
    opts.onTrace,
    plan.ticket,
    opts.localSettings,
  );
  return { entry, ticket: plan.ticket };
}

export async function commitScopedTransaction(opts: {
  readonly conn: PgConnection;
  readonly operation: string;
  readonly lease: TxLeaseController;
  readonly onEnvelope: () => void;
  readonly onTrace?: ((event: TraceEvent) => void) | undefined;
}): Promise<{
  readonly outcome: "committed" | "rolled_back" | "unknown";
  readonly command: string | undefined;
}> {
  // A session the driver already knows has ended cannot take COMMIT: the driver would
  // refuse to send it, so PostgreSQL has rolled the transaction back. Fail before COMMIT
  // counts as dispatched, so the attempt is retried or reported as the loss it is.
  const tracked = TRACKED_CONNECTIONS.get(opts.conn);
  const ended = sessionEndedError(tracked?.raw ?? opts.conn);
  if (ended !== undefined) {
    if (tracked !== undefined) tagDbOriginError(tracked.dbOriginErrors, ended);
    throw ended;
  }
  emitEnvelopeTrace(opts.onTrace, opts.operation, `${opts.operation}.commit`, "COMMIT", []);
  opts.onEnvelope();
  opts.lease.markCommitDispatched();
  const commitRes = await opts.conn.query("COMMIT");
  const outcome = opts.lease.reconcileCommitResult(commitRes.command);
  return { outcome, command: commitRes.command };
}
