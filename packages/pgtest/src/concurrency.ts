/**
 * Core invariant: Deterministic 2-connection concurrency tests synchronize via
 * PostgreSQL's own lock manager (`pg_blocking_pids()` and `pg_locks`) on direct
 * connections rather than arbitrary sleeps, failing loudly if a racing query
 * settles early instead of blocking.
 */

import {
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
} from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";

export interface ActiveLockRow {
  readonly pid: number;
  readonly locktype: string;
  readonly relation: string | null;
  readonly mode: string;
  readonly granted: boolean;
}

export interface SyncBarrier {
  arrive(): Promise<void>;
  /** Reject all current and future arrivals if the barrier has not opened yet. */
  abort(reason?: unknown): void;
}

/**
 * Deterministic N-party in-process barrier for interleaving multi-connection
 * schedules (especially negative controls proving unanchored snapshots race).
 */
export function createBarrier(
  parties: number,
  options?: { readonly timeoutMs?: number | undefined },
): SyncBarrier {
  if (!Number.isInteger(parties) || parties < 2) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_BARRIER",
      `Barrier requires at least 2 parties, got ${parties}`,
    );
  }

  const timeoutMs = options?.timeoutMs;
  if (
    timeoutMs !== undefined &&
    (!Number.isInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_BARRIER",
      "Barrier timeoutMs must be a positive timer duration",
    );
  }
  let arrived = 0;
  let finished = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const gate = Promise.withResolvers<void>();
  // abort() may precede the first arrival, including during failure cleanup.
  void gate.promise.catch(() => {});
  const abort = (
    reason: unknown = new PgCanonInvariantError("PGCANON_BARRIER_ABORTED", "Barrier aborted"),
  ) => {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    gate.reject(reason);
  };
  return {
    abort,
    arrive() {
      if (finished) return gate.promise;
      arrived += 1;
      if (arrived === parties) {
        finished = true;
        clearTimeout(timer);
        gate.resolve();
      } else if (arrived === 1 && timeoutMs !== undefined) {
        timer = setTimeout(
          () =>
            abort(
              new PgCanonInvariantError(
                "PGCANON_BARRIER_TIMEOUT",
                `Only ${arrived} of ${parties} parties reached the barrier in ${timeoutMs}ms`,
              ),
            ),
          timeoutMs,
        );
      }
      return gate.promise;
    },
  };
}

/** One connection that runs SQL: a `PgConnection`, `pg.PoolClient`, `pg.Client`, or `tx.pgClient`. */
export interface BackendPidConnection {
  query(sql: string): Promise<{ readonly rows: readonly unknown[] }>;
}

/**
 * Reads the backend PID of `conn`. Pass the connection itself: a pool or driver answers with
 * the PID of whichever connection it happens to use.
 */
export async function getBackendPid(conn: BackendPidConnection): Promise<number> {
  const result = await conn.query("SELECT pg_backend_pid()::text AS pid");
  const raw = (result.rows[0] as { readonly pid?: unknown } | undefined)?.pid;
  const pid = typeof raw === "string" ? Number.parseInt(raw, 10) : Number.NaN;
  if (!Number.isInteger(pid)) {
    throw new PgCanonInvariantError(
      "PGCANON_PID_READ",
      `Failed to read pg_backend_pid(): ${String(raw)}`,
    );
  }
  return pid;
}

function parseIntArray(pgArrayText: string): readonly number[] {
  const trimmed = pgArrayText.trim();
  if (trimmed === "{}" || trimmed === "") {
    return [];
  }
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    throw new PgCanonInvariantError(
      "PGCANON_INT_ARRAY",
      `Unexpected PostgreSQL int[] literal: ${pgArrayText}`,
    );
  }
  return trimmed
    .slice(1, -1)
    .split(",")
    .map((part) => Number.parseInt(part, 10))
    .filter((num) => Number.isInteger(num));
}

export interface WaitBlockedOptions {
  readonly observer: PgDriver | PgConnection;
  readonly blockedPid: number;
  readonly expectedBlockerPid: number | readonly number[];
  readonly racingPromise: Promise<unknown>;
  readonly timeoutMs?: number;
}

const OBSERVER_TIMEOUT = Symbol("pgcanon.observerTimeout");

async function raceWithTimeoutAndSettlement<T, TEarly>(
  operationPromise: Promise<T>,
  settledPromise: Promise<TEarly> | undefined,
  remainingMs: number,
): Promise<T | TEarly | typeof OBSERVER_TIMEOUT> {
  // Suppress unhandled rejection if the underlying operation fails after timeout or early settlement wins.
  operationPromise.catch(() => {});
  if (remainingMs <= 0) return OBSERVER_TIMEOUT;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      ...(settledPromise === undefined ? [] : [settledPromise]),
      operationPromise,
      new Promise<typeof OBSERVER_TIMEOUT>((resolve) => {
        timer = setTimeout(() => resolve(OBSERVER_TIMEOUT), remainingMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function sleepOrEarlySettle<TEarly>(
  sleepMs: number,
  settledPromise: Promise<TEarly>,
): Promise<TEarly | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), sleepMs);
      }),
      settledPromise,
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

/**
 * Waits until PostgreSQL reports `expectedBlockerPid` (or any PID in the array, e.g. MultiXact
 * `FOR SHARE` holders) in `pg_blocking_pids(blockedPid)`.
 * Immediately fails if `racingPromise` settles before entering the lock queue.
 *
 * Important: `observer` must have a free connection (use a separate observer connection/pool
 * or a pool with `max >= 3` when two connections are already leased by the racing transactions).
 */
export async function waitUntilBlockedBy(options: WaitBlockedOptions): Promise<readonly number[]> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const deadline = Date.now() + timeoutMs;
  const expectedPids = Array.isArray(options.expectedBlockerPid)
    ? options.expectedBlockerPid
    : [options.expectedBlockerPid];
  const expectedDesc = expectedPids.join(" or ");

  let settledEarly = false;
  let earlyError: unknown;
  let earlyResult: unknown;
  const EARLY_SETTLED = Symbol("pgcanon/racing-settled-early");

  // Observe racingPromise without creating unhandled rejections, and expose a
  // notification promise so a pending observer query wakes immediately on early settlement.
  const settledPromise: Promise<typeof EARLY_SETTLED> = options.racingPromise.then(
    (value) => {
      settledEarly = true;
      earlyResult = value;
      return EARLY_SETTLED;
    },
    (error) => {
      settledEarly = true;
      earlyError = error;
      return EARLY_SETTLED;
    },
  );

  const formatEarlyResult = (value: unknown): string => {
    try {
      const seen = new WeakSet<object>();
      const rendered = JSON.stringify(value, (_key, v: unknown) => {
        if (typeof v === "bigint") return `${v}n`;
        if (typeof v === "symbol") return v.toString();
        if (typeof v === "object" && v !== null) {
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }
        return v;
      });
      if (rendered === undefined) return String(value);
      return rendered.length > 512 ? `${rendered.slice(0, 512)}…` : rendered;
    } catch {
      return String(value);
    }
  };

  const throwDidNotBlock = (): never => {
    throw new PgCanonInvariantError(
      "PGCANON_DID_NOT_BLOCK",
      earlyError !== undefined
        ? `Expected pid ${options.blockedPid} to block on ${expectedDesc}, but it failed early: ${earlyError instanceof Error ? earlyError.message : String(earlyError)}`
        : `Expected pid ${options.blockedPid} to block on ${expectedDesc}, but it completed early with: ${formatEarlyResult(earlyResult)}`,
      { cause: earlyError },
    );
  };

  // Yield one microtask so an already-settled `racingPromise` fails immediately
  // without issuing an observer query or arming any timer.
  await Promise.resolve();

  const blockTimeout = () =>
    new PgCanonInvariantError(
      "PGCANON_BLOCK_TIMEOUT",
      `Timed out after ${timeoutMs}ms waiting for pid ${options.blockedPid} to be blocked by pid ${expectedDesc}`,
      {
        remediation:
          "Ensure the observer uses an independent connection or a pool with max >= 3 when two connections are already leased by the racing transactions.",
      },
    );
  if (settledEarly) return throwDidNotBlock();
  let observerLease: PgLeasedConnection | undefined;
  let destroy = true;
  try {
    if ("connect" in options.observer && "close" in options.observer) {
      const checkout = options.observer.connect();
      const winner = await raceWithTimeoutAndSettlement(
        checkout,
        settledPromise,
        deadline - Date.now(),
      );
      if (winner === OBSERVER_TIMEOUT || winner === EARLY_SETTLED) {
        void checkout.then(
          (late) => safeReleaseConnection(late, true),
          () => {},
        );
        if (settledEarly) return throwDidNotBlock();
        throw blockTimeout();
      }
      observerLease = winner;
    }
    const observer = observerLease ?? options.observer;
    while (Date.now() < deadline) {
      if (settledEarly) {
        throwDidNotBlock();
      }

      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;

      const queryPromise = observer.query<{ readonly blockers: string }>(
        "SELECT pg_blocking_pids($1::int)::text AS blockers",
        [options.blockedPid],
      );

      const res = await raceWithTimeoutAndSettlement(queryPromise, settledPromise, remainingMs);
      if (res === EARLY_SETTLED) {
        return throwDidNotBlock();
      }
      if (res === OBSERVER_TIMEOUT) {
        if (settledEarly) {
          return throwDidNotBlock();
        }
        break;
      }
      if (settledEarly) {
        return throwDidNotBlock();
      }
      const blockers = parseIntArray(res.rows[0]?.blockers ?? "{}");
      if (expectedPids.some((pid) => blockers.includes(pid))) {
        destroy = false;
        return blockers;
      }

      const sleepMs = Math.min(10, Math.max(0, deadline - Date.now()));
      if (sleepMs > 0) {
        const slept = await sleepOrEarlySettle(sleepMs, settledPromise);
        if (slept === EARLY_SETTLED || settledEarly) {
          throwDidNotBlock();
        }
      }
    }

    if (settledEarly) {
      throwDidNotBlock();
    }

    throw blockTimeout();
  } finally {
    safeReleaseConnection(observerLease, destroy);
  }
}

export async function inspectActiveLocks(
  observer: PgDriver | PgConnection,
  pids: readonly number[],
): Promise<readonly ActiveLockRow[]> {
  const res = await observer.query<{
    readonly pid: string;
    readonly locktype: string;
    readonly relation: string | null;
    readonly mode: string;
    readonly granted: string;
  }>(
    `SELECT l.pid::text AS pid,
            l.locktype,
            c.relname AS relation,
            l.mode,
            l.granted::text AS granted
       FROM pg_catalog.pg_locks l
       LEFT JOIN pg_catalog.pg_class c
         ON c.oid = l.relation
        AND l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
      WHERE l.pid = ANY($1::int[])
      ORDER BY l.pid, l.locktype, c.relname NULLS LAST, l.mode`,
    [pids],
  );

  return res.rows.map((row) => ({
    pid: Number.parseInt(row.pid, 10),
    locktype: row.locktype,
    relation: row.relation,
    mode: row.mode,
    granted: row.granted === "t" || row.granted === "true",
  }));
}

export interface TwoConnectionsContext {
  readonly c1: PgLeasedConnection;
  readonly c2: PgLeasedConnection;
  readonly pid1: number;
  readonly pid2: number;
  /**
   * Registers an in-flight racing query promise (e.g. a blocked `c2.query(...)`) so
   * `withTwoConnections` settles it cleanly after rolling back any open transactions
   * if the callback exits early or throws — preventing hung teardowns and unhandled rejections.
   */
  track<TResult>(promise: Promise<TResult>): Promise<TResult>;
}

export interface WithTwoConnectionsOptions {
  /** Total milliseconds to lease both connections and read both backend PIDs (default `10_000`). */
  readonly acquireTimeoutMs?: number | undefined;
  /** Unified teardown deadline covering rollback and tracked query settlement (default `3_000`). */
  readonly teardownTimeoutMs?: number | undefined;
}

async function acquireBounded<T>(
  work: Promise<T>,
  deadline: number,
  timeoutMs: number,
  onLate?: (value: T) => void,
): Promise<T> {
  const winner = await raceWithTimeoutAndSettlement<T, never>(
    work,
    undefined,
    deadline - Date.now(),
  );
  if (winner !== OBSERVER_TIMEOUT) return winner;
  if (onLate !== undefined) void work.then(onLate, () => {});
  throw new PgCanonInvariantError(
    "PGCANON_CONCURRENCY_ACQUIRE_TIMEOUT",
    `withTwoConnections timed out after ${timeoutMs}ms acquiring two connections and their backend PIDs`,
    {
      remediation:
        "Configure the test PgDriver with max >= 3 (2 racing connections plus observer headroom).",
    },
  );
}

/**
 * Leases two direct PostgreSQL connections (`c1`, `c2`) with their backend PIDs
 * (`pid1`, `pid2`) for deterministic concurrency testing, bounding connection
 * acquisition and enforcing one unified teardown deadline across rollback and
 * tracked racing query settlement so stuck locks or undersized pools never hang.
 */
export async function withTwoConnections<T>(
  driver: PgDriver,
  fn: (ctx: TwoConnectionsContext) => Promise<T>,
  options?: WithTwoConnectionsOptions,
): Promise<T> {
  const acquireTimeoutMs = options?.acquireTimeoutMs ?? 10_000;
  const teardownTimeoutMs = options?.teardownTimeoutMs ?? 3_000;
  const deadline = Date.now() + acquireTimeoutMs;
  const connect = () =>
    acquireBounded(driver.connect(), deadline, acquireTimeoutMs, (late) =>
      safeReleaseConnection(late, false),
    );
  const c1 = await connect();
  let acquired = false;
  let c2: PgLeasedConnection | undefined;
  let c1Destroy = true;
  let c2Destroy = true;
  const trackedPending = new Set<Promise<unknown>>();
  let hadError = false;
  let teardownTimedOut = false;
  let ownershipEnded = false;
  let result!: T;

  const track = <TResult>(promise: Promise<TResult>): Promise<TResult> => {
    trackedPending.add(promise);
    const cleanup = (): void => {
      trackedPending.delete(promise);
    };
    promise.then(cleanup, cleanup);
    return promise;
  };

  const safeTxStatus = (conn: PgLeasedConnection): string | undefined => {
    try {
      return conn.txStatus?.();
    } catch {
      return undefined;
    }
  };

  try {
    c2 = await connect();
    const [pid1, pid2] = await acquireBounded(
      Promise.all([getBackendPid(c1), getBackendPid(c2)]),
      deadline,
      acquireTimeoutMs,
    );
    acquired = true;
    result = await fn({ c1, c2, pid1, pid2, track });
  } catch (err) {
    hadError = true;
    throw err;
  } finally {
    const runBoundedCleanup = async (): Promise<void> => {
      // A PID read may still be pending. Destroy both leases immediately
      // instead of queuing rollback behind an unanswered query.
      if (!acquired || ownershipEnded) return;
      if (trackedPending.size > 0) {
        c1Destroy = true;
        c2Destroy = true;
        const rollbacks: Promise<unknown>[] = [];
        const s1 = safeTxStatus(c1);
        if (!ownershipEnded && (s1 === "T" || s1 === "E")) {
          rollbacks.push(c1.query("ROLLBACK").catch(() => {}));
        }
        const s2 = c2 !== undefined ? safeTxStatus(c2) : undefined;
        if (!ownershipEnded && c2 !== undefined && (s2 === "T" || s2 === "E")) {
          rollbacks.push(c2.query("ROLLBACK").catch(() => {}));
        }
        await Promise.allSettled(rollbacks);
        if (!ownershipEnded) {
          await Promise.allSettled([...trackedPending]);
        }
        return;
      }

      const cleanupConn = async (conn: PgLeasedConnection): Promise<boolean> => {
        try {
          if (ownershipEnded) return true;
          const status = safeTxStatus(conn);
          if (status === "I" && !hadError) {
            return false;
          }
          if (status === "T" || status === "E") {
            if (ownershipEnded) return true;
            await conn.query("ROLLBACK");
            return safeTxStatus(conn) !== "I";
          }
          if (hadError && status === undefined) {
            if (ownershipEnded) return true;
            await conn.query("ROLLBACK");
            return true;
          }
          return status !== "I";
        } catch {
          return true;
        }
      };

      // Clean up both connections concurrently so a hung or throwing adapter never starves the other.
      const [r1, r2] = await Promise.allSettled([
        cleanupConn(c1),
        c2 !== undefined ? cleanupConn(c2) : Promise.resolve(false),
      ]);
      if (!ownershipEnded) {
        c1Destroy = r1.status === "fulfilled" ? r1.value : true;
        c2Destroy = r2.status === "fulfilled" ? r2.value : true;
      }
    };

    const CLEANUP_TIMEOUT = Symbol("pgcanon.cleanupTimeout");
    let teardownTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      const cleanupWork = runBoundedCleanup().catch(() => {
        c1Destroy = true;
        c2Destroy = true;
      });
      const outcome = await Promise.race([
        cleanupWork,
        new Promise<typeof CLEANUP_TIMEOUT>((resolve) => {
          teardownTimer = setTimeout(
            () => resolve(CLEANUP_TIMEOUT),
            Math.max(1, teardownTimeoutMs),
          );
        }),
      ]);
      if (outcome === CLEANUP_TIMEOUT) {
        teardownTimedOut = true;
        c1Destroy = true;
        c2Destroy = true;
      }
    } finally {
      if (teardownTimer !== undefined) {
        clearTimeout(teardownTimer);
      }
      ownershipEnded = true;
      if (c2 !== undefined) {
        safeReleaseConnection(c2, c2Destroy);
      }
      safeReleaseConnection(c1, c1Destroy);
    }
  }
  if (teardownTimedOut && !hadError) {
    throw new PgCanonInvariantError(
      "PGCANON_CONCURRENCY_TEARDOWN_TIMEOUT",
      `withTwoConnections teardown exceeded ${teardownTimeoutMs}ms deadline (connections were forcibly destroyed)`,
      {
        remediation:
          "Ensure both connections commit or roll back open transactions (or settle tracked racing promises) before returning from withTwoConnections, or increase teardownTimeoutMs.",
      },
    );
  }
  return result;
}
