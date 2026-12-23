/**
 * Core invariant: Explicit transaction-connection lifecycle state machine
 * separating logical operation outcomes from physical PostgreSQL connection
 * hygiene. A leased connection is ONLY returned reusable (`release(false)`) in
 * proven `"clean"` or `"ended"` states; an unacknowledged `BEGIN` (e.g. client-
 * side `query_timeout`), unknown `COMMIT`, failed cleanup `ROLLBACK`, or
 * `PGCxx` security breach ALWAYS destroys the connection.
 */

import {
  isCommitOutcomeUnknownError,
  isConnectionLossError,
  isPgDatabaseError,
  type PgDatabaseError,
} from "@pgcanon/core";
import { isKnownPgSqlStateClass, isVerifiedPgServerError } from "@pgcanon/core/internal";
import { findInCauseChain } from "./tx-attempt.js";

export type TxConnPhase =
  "clean" | "begin_dispatched" | "open" | "commit_dispatched" | "ended" | "poisoned";

export type CommitErrorClassification = "commit_unknown" | "aborted_fatal" | "aborted_clean";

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
 * - Any other server error raised at `FATAL` or `PANIC`, anywhere in the cause chain ->
 *   `"commit_unknown"`: the backend died while handling COMMIT, possibly after its commit
 *   record reached disk (a failed WAL flush is a `PANIC`). pg passes on only the severity
 *   text as `lc_messages` translated it (a German server sends `PANIK`), so a severity
 *   other than `ERROR`, `FATAL` or `PANIC` is unknown too, unless its SQLSTATE is one that
 *   COMMIT raises only as an `ERROR` before the commit record (classes 23, 40 and P0).
 * - Verified PostgreSQL server errors or official PostgreSQL 18 SQLSTATE classes
 *   (e.g. `40001`, deferred `23503`) -> `"aborted_clean"` (definitive server-side rollback).
 */
export function classifyDispatchedCommitError(error: unknown): CommitErrorClassification {
  if (isCommitOutcomeUnknownError(error)) {
    return "commit_unknown";
  }
  const pgErr = findInCauseChain(error, (e) =>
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
  const backendMayHaveDied = findInCauseChain(error, (e) =>
    isPgDatabaseError(e) && mayHaveEndedBackend(e) ? true : undefined,
  );
  return backendMayHaveDied === true ? "commit_unknown" : "aborted_clean";
}

/** SQLSTATE classes that `COMMIT` raises only as an `ERROR`, before the commit record. */
const ERROR_ONLY_COMMIT_CLASSES: ReadonlySet<string> = new Set(["23", "40", "P0"]);

function mayHaveEndedBackend(error: PgDatabaseError): boolean {
  const severity = error.severity;
  if (severity === undefined || severity === "ERROR") return false;
  if (severity === "FATAL" || severity === "PANIC") return true;
  return !ERROR_ONLY_COMMIT_CLASSES.has((error.code ?? "").slice(0, 2).toUpperCase());
}

/**
 * Whether an error raised before `COMMIT` was sent means the session is gone, so the
 * operation may run again on a new connection. A server error raised at `ERROR` with a
 * `routine` (PostgreSQL names the function that raised it) ended only the transaction,
 * whatever its SQLSTATE: a bind parameter count mismatch is `08P01` at `ERROR`, and so is a
 * `RAISE`. PgBouncer before 1.16 labels the disconnects it causes `ERROR` without a
 * `routine`, so those still count as lost. `57P05` (`idle_session_timeout`) ends the
 * session like `57P01`. After `COMMIT` was sent, `classifyDispatchedCommitError` decides.
 */
export function isSessionLossBeforeCommit(error: unknown): boolean {
  if (isPgDatabaseError(error)) {
    if (error.severity === "ERROR" && typeof error.routine === "string") return false;
    if (error.code === "57P05") return error.severity !== "ERROR";
  }
  return isConnectionLossError(error);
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
