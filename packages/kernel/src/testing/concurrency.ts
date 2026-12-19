/**
 * Core invariant: Deterministic 2-connection concurrency tests synchronize via
 * PostgreSQL's own lock manager (`pg_blocking_pids()` and `pg_locks`) on direct
 * connections rather than arbitrary sleeps, failing loudly if a racing query
 * settles early instead of blocking.
 */

import type { PgConnection, PgDriver } from "../driver.js";
import { PgCanonInvariantError } from "../errors.js";

export interface ActiveLockRow {
  readonly pid: number;
  readonly locktype: string;
  readonly relation: string | null;
  readonly mode: string;
  readonly granted: boolean;
}

export interface SyncBarrier {
  arrive(): Promise<void>;
}

/**
 * Deterministic N-party in-process barrier for interleaving multi-connection
 * schedules (especially negative controls proving unanchored snapshots race).
 */
export function createBarrier(parties: number): SyncBarrier {
  if (!Number.isInteger(parties) || parties < 2) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_BARRIER",
      `Barrier requires at least 2 parties, got ${parties}`,
    );
  }

  let arrived = 0;
  let releaseAll: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => {
    releaseAll = resolve;
  });

  return {
    async arrive(): Promise<void> {
      arrived += 1;
      if (arrived === parties) {
        releaseAll?.();
      }
      await gate;
    },
  };
}

export async function getBackendPid(conn: PgConnection): Promise<number> {
  const result = await conn.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid");
  const raw = result.rows[0]?.pid;
  const pid = raw === undefined ? Number.NaN : Number.parseInt(raw, 10);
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

/**
 * Waits until PostgreSQL reports `expectedBlockerPid` (or any PID in the array, e.g. MultiXact
 * `FOR SHARE` holders) in `pg_blocking_pids(blockedPid)`.
 * Immediately fails if `racingPromise` settles before entering the lock queue.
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

  // Observe racingPromise without creating unhandled rejections.
  options.racingPromise.then(
    (value) => {
      settledEarly = true;
      earlyResult = value;
    },
    (error) => {
      settledEarly = true;
      earlyError = error;
    },
  );

  while (Date.now() < deadline) {
    if (settledEarly) {
      throw new PgCanonInvariantError(
        "PGCANON_DID_NOT_BLOCK",
        earlyError !== undefined
          ? `Expected pid ${options.blockedPid} to block on ${expectedDesc}, but it failed early: ${earlyError instanceof Error ? earlyError.message : String(earlyError)}`
          : `Expected pid ${options.blockedPid} to block on ${expectedDesc}, but it completed early with: ${JSON.stringify(earlyResult)}`,
        { cause: earlyError },
      );
    }

    const res = await options.observer.query<{ readonly blockers: string }>(
      "SELECT pg_blocking_pids($1::int)::text AS blockers",
      [options.blockedPid],
    );
    const blockers = parseIntArray(res.rows[0]?.blockers ?? "{}");
    if (expectedPids.some((pid) => blockers.includes(pid))) {
      return blockers;
    }

    await new Promise<void>((resolve) => setTimeout(resolve, 10));
  }

  throw new PgCanonInvariantError(
    "PGCANON_BLOCK_TIMEOUT",
    `Timed out after ${timeoutMs}ms waiting for pid ${options.blockedPid} to be blocked by pid ${expectedDesc}`,
  );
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
