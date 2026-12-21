/**
 * Core invariant: Explicit transaction-connection lifecycle state machine
 * separating logical operation outcomes from physical PostgreSQL connection
 * hygiene. A leased connection is ONLY returned reusable (`release(false)`) in
 * proven `"clean"` or `"ended"` states; an unacknowledged `BEGIN` (e.g. client-
 * side `query_timeout`), unknown `COMMIT`, failed cleanup `ROLLBACK`, or
 * `PGCxx` security breach ALWAYS destroys the connection.
 */

export type TxConnPhase =
  "clean" | "begin_dispatched" | "open" | "commit_dispatched" | "ended" | "poisoned";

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
