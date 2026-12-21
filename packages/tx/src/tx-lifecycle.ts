/**
 * Core invariant: Explicit transaction-connection lifecycle state machine
 * separating logical operation outcomes from physical PostgreSQL connection
 * hygiene. A leased connection is ONLY returned reusable (`release(false)`) in
 * proven `"clean"` or `"ended"` states; an unacknowledged `BEGIN` (e.g. client-
 * side `query_timeout`), unknown `COMMIT`, failed cleanup `ROLLBACK`, or
 * `PGCxx` security breach ALWAYS destroys the connection.
 */

import { isCommitOutcomeUnknownError, isPgDatabaseError } from "@pgcanon/core";
import { isKnownPgSqlStateClass, isVerifiedPgServerError } from "@pgcanon/core/internal";

export type TxConnPhase =
  "clean" | "begin_dispatched" | "open" | "commit_dispatched" | "ended" | "poisoned";

export type CommitErrorClassification = "commit_unknown" | "aborted_fatal" | "aborted_clean";

function findInErrorCauseChain<T>(
  error: unknown,
  match: (err: unknown) => T | undefined,
): T | undefined {
  const seen = new Set<unknown>();
  let cur: unknown = error;
  while (cur !== undefined && cur !== null && !seen.has(cur)) {
    seen.add(cur);
    const hit = match(cur);
    if (hit !== undefined) return hit;
    if (typeof cur === "object" && "cause" in cur) {
      cur = (cur as { readonly cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return undefined;
}

/**
 * Classifies an error thrown AFTER `COMMIT` was dispatched over the wire,
 * walking the entire `.cause` chain so wrapped connection-loss / unknown-resolution
 * SQLSTATEs (entire `08xxx` class including PgBouncer `08P01`, `08006`, `08007`,
 * `40003` `statement_completion_unknown`, `57P01`/`57P02`/`57P03`, or Node
 * `ECONNRESET` inside a custom wrapper even when the outer wrapper carries a
 * SQLSTATE such as `40001` or `DBERR`) ALWAYS surface as `"commit_unknown"`:
 * - Connection loss / `08xxx` / `40003` / `57P01-03` anywhere in cause chain,
 *   unverified custom 5-char driver codes (such as `"DBERR"` without PG wire
 *   provenance), or non-PG transport errors -> `"commit_unknown"`
 * - Fatal PG timeout SQLSTATEs (`25P03`/`25P04`) -> `"aborted_fatal"`
 * - Verified PostgreSQL server errors or official PostgreSQL 18 SQLSTATE classes
 *   (e.g. `40001`, deferred `23503`) -> `"aborted_clean"` (definitive server-side rollback).
 */
export function classifyDispatchedCommitError(error: unknown): CommitErrorClassification {
  if (isCommitOutcomeUnknownError(error)) {
    return "commit_unknown";
  }
  const pgErr = findInErrorCauseChain(error, (e) =>
    isVerifiedPgServerError(e) || (isPgDatabaseError(e) && isKnownPgSqlStateClass(e.code))
      ? e
      : undefined,
  );
  if (pgErr === undefined) {
    return "commit_unknown";
  }
  if (pgErr.code === "25P03" || pgErr.code === "25P04") {
    return "aborted_fatal";
  }
  return "aborted_clean";
}

export class TxLeaseController {
  private _phase: TxConnPhase = "clean";

  get phase(): TxConnPhase {
    return this._phase;
  }

  get isOpen(): boolean {
    return this._phase === "open";
  }

  get isCommitDispatched(): boolean {
    return this._phase === "commit_dispatched";
  }

  get isPoisoned(): boolean {
    return this._phase === "poisoned";
  }

  /**
   * Call immediately BEFORE dispatching `BEGIN` over the wire so a client-side
   * timeout or transport failure cannot release an unacknowledged transaction
   * back into the pool.
   */
  markBeginDispatched(): void {
    if (this._phase !== "poisoned") {
      this._phase = "begin_dispatched";
    }
  }

  markBeginConfirmed(): void {
    if (this._phase !== "poisoned") {
      this._phase = "open";
    }
  }

  /** Call immediately BEFORE dispatching `COMMIT` over the wire. */
  markCommitDispatched(): void {
    if (this._phase !== "poisoned") {
      this._phase = "commit_dispatched";
    }
  }

  /** Call only after PostgreSQL confirms `COMMIT` or a non-fatal PG SQLSTATE aborts `COMMIT`. */
  markEnded(): void {
    if (this._phase !== "poisoned") {
      this._phase = "ended";
    }
  }

  /**
   * Reconciles the command tag returned by PostgreSQL for `COMMIT` and transitions
   * the lease state atomically:
   * - `"COMMIT"` -> `"ended"` (`"committed"`)
   * - `"ROLLBACK"` -> `"ended"` (`"rolled_back"` — definitive server-side abort)
   * - missing / any other tag -> `"poisoned"` (`"unknown"` — durable outcome cannot
   *   be established, so the connection must be destroyed and callers must receive
   *   `CommitUnknown` rather than a false rollback).
   */
  reconcileCommitResult(command: string | undefined): "committed" | "rolled_back" | "unknown" {
    if (command === "COMMIT") {
      this.markEnded();
      return "committed";
    }
    if (command === "ROLLBACK") {
      this.markEnded();
      return "rolled_back";
    }
    this.markPoisoned();
    return "unknown";
  }

  /** Permanently marks the leased connection unusable; it will be destroyed on release. */
  markPoisoned(): void {
    this._phase = "poisoned";
  }

  /**
   * Best-effort cleanup `ROLLBACK` for an open transaction. Returns `true` if
   * PostgreSQL cleanly ended the transaction (or none was open), or `false` if
   * cleanup failed and the connection has been marked poisoned for destruction.
   * Never throws, so already-confirmed durable outcomes (such as a committed
   * receipt replay) survive cleanup failures intact.
   */
  async rollbackSafe(rollbackFn: () => Promise<void>): Promise<boolean> {
    if (this._phase === "clean" || this._phase === "ended") {
      return true;
    }
    if (this._phase !== "open") {
      this._phase = "poisoned";
      return false;
    }
    try {
      await rollbackFn();
      this._phase = "ended";
      return true;
    } catch {
      this._phase = "poisoned";
      return false;
    }
  }

  /** Fail-closed: destroy the connection unless proven `"clean"` or `"ended"`. */
  shouldDestroy(): boolean {
    return this._phase !== "clean" && this._phase !== "ended";
  }
}
