/**
 * Core invariant: Every oracle operation owns its full `BEGIN ... COMMIT/ROLLBACK`
 * lifecycle with explicit isolation level, tracks `envelopeRoundTrips` separately
 * from `bodyRoundTrips`, maps expected PG SQLSTATEs to typed outcomes, and throws
 * loudly on security breaches (`PGC01`) or unmapped database errors.
 */

import type {
  PgConnection,
  PgDriver,
  PgLeasedConnection,
  PgQueryResult,
  ReadFailure,
  ReadResult,
  RoundTripMetrics,
  TransitionFailure,
  TransitionResult,
} from "@pgcanon/kernel";
import { isPgDatabaseError, PgCanonInvariantError } from "@pgcanon/kernel";

export interface TxContext {
  readonly conn: PgConnection;
  /** Execute an envelope statement (entry function, SET LOCAL, etc.). */
  envelopeQuery<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  /** Execute a domain body statement (counted in bodyRoundTrips). */
  bodyQuery<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
}

export interface TxOptions {
  readonly operation: string;
  readonly accessMode: "READ ONLY" | "READ WRITE";
  readonly isolationLevel?: "READ COMMITTED" | "REPEATABLE READ";
  readonly rollbackOnly?: boolean;
  readonly lockTimeoutMs?: number;
}

const FATAL_TIMEOUT_CODES = new Set(["25P03", "25P04"]);

function mapOperationalSqlState(
  code: string | undefined,
):
  | { readonly kind: "NotFound" }
  | { readonly kind: "Forbidden" }
  | { readonly kind: "Contended"; readonly code: "40001" | "40P01" | "55P03" }
  | { readonly kind: "TimedOut"; readonly code: "57014" | "25P03" | "25P04" }
  | undefined {
  switch (code) {
    case "P0002":
      return { kind: "NotFound" };
    case "42501":
      return { kind: "Forbidden" };
    case "40001":
    case "40P01":
    case "55P03":
      return { kind: "Contended", code };
    case "57014":
    case "25P03":
    case "25P04":
      return { kind: "TimedOut", code };
    default:
      return undefined;
  }
}

function assertNotSecurityBreach(error: unknown): void {
  if (isPgDatabaseError(error) && error.code?.startsWith("PGC")) {
    throw new PgCanonInvariantError(
      error.code,
      `Security/kernel invariant breach (${error.code}): ${error.message}`,
      { cause: error },
    );
  }
}

export async function runReadTx<TValue>(
  driver: PgDriver,
  options: TxOptions,
  fn: (ctx: TxContext) => Promise<ReadResult<TValue>>,
): Promise<ReadResult<TValue> & { readonly metrics: RoundTripMetrics }> {
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;

  const conn: PgLeasedConnection = await driver.connect();
  let destroyOnRelease = false;
  let txOpen = false;

  const ctx: TxContext = {
    conn,
    async envelopeQuery<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      envelopeRoundTrips += 1;
      return await conn.query<TRow>(sql, params);
    },
    async bodyQuery<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      bodyRoundTrips += 1;
      return await conn.query<TRow>(sql, params);
    },
  };

  try {
    const isolation = options.isolationLevel ?? "READ COMMITTED";
    envelopeRoundTrips += 1;
    await conn.query(
      `/* pgcanon:op=${options.operation} */ BEGIN ISOLATION LEVEL ${isolation} ${options.accessMode}`,
    );
    txOpen = true;

    const outcome = await fn(ctx);

    envelopeRoundTrips += 1;
    if (options.rollbackOnly || outcome.status === "failed") {
      await conn.query("ROLLBACK");
    } else {
      await conn.query("COMMIT");
    }
    txOpen = false;

    return {
      ...outcome,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    assertNotSecurityBreach(error);

    if (txOpen) {
      try {
        if (!isPgDatabaseError(error) || !FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
          envelopeRoundTrips += 1;
          await conn.query("ROLLBACK");
        } else {
          destroyOnRelease = true;
        }
      } catch {
        destroyOnRelease = true;
      }
      txOpen = false;
    }

    if (isPgDatabaseError(error)) {
      const mapped = mapOperationalSqlState(error.code);
      if (mapped !== undefined) {
        const reason: ReadFailure = mapped;
        return {
          status: "failed",
          reason,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
    }
    throw error;
  } finally {
    conn.release(destroyOnRelease);
  }
}

export async function runWriteTx<TValue, TGuard extends string, TConstraint extends string = never>(
  driver: PgDriver,
  options: TxOptions & {
    readonly constraintMap?: Readonly<Record<string, TConstraint>>;
  },
  fn: (ctx: TxContext) => Promise<TransitionResult<TValue, TGuard, TConstraint>>,
): Promise<TransitionResult<TValue, TGuard, TConstraint> & { readonly metrics: RoundTripMetrics }> {
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;

  const conn: PgLeasedConnection = await driver.connect();
  let destroyOnRelease = false;
  let txOpen = false;

  const ctx: TxContext = {
    conn,
    async envelopeQuery<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      envelopeRoundTrips += 1;
      return await conn.query<TRow>(sql, params);
    },
    async bodyQuery<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      bodyRoundTrips += 1;
      return await conn.query<TRow>(sql, params);
    },
  };

  try {
    const isolation = options.isolationLevel ?? "READ COMMITTED";
    envelopeRoundTrips += 1;
    await conn.query(
      `/* pgcanon:op=${options.operation} */ BEGIN ISOLATION LEVEL ${isolation} ${options.accessMode}`,
    );
    txOpen = true;

    if (options.lockTimeoutMs !== undefined) {
      envelopeRoundTrips += 1;
      await conn.query("SELECT pg_catalog.set_config('lock_timeout', $1::text, true)", [
        `${options.lockTimeoutMs}ms`,
      ]);
    }

    const outcome = await fn(ctx);

    if (options.rollbackOnly) {
      if (outcome.status === "applied") {
        // Verify deferred constraints fire identically in preview mode before rollback.
        envelopeRoundTrips += 1;
        await conn.query("SET CONSTRAINTS ALL IMMEDIATE");
      }
      envelopeRoundTrips += 1;
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        ...outcome,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    envelopeRoundTrips += 1;
    if (outcome.status === "rejected") {
      await conn.query("ROLLBACK");
    } else {
      await conn.query("COMMIT");
    }
    txOpen = false;

    return {
      ...outcome,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    assertNotSecurityBreach(error);

    if (txOpen) {
      try {
        if (!isPgDatabaseError(error) || !FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
          envelopeRoundTrips += 1;
          await conn.query("ROLLBACK");
        } else {
          destroyOnRelease = true;
        }
      } catch {
        destroyOnRelease = true;
      }
      txOpen = false;
    }

    if (isPgDatabaseError(error)) {
      if (
        (error.code === "23505" || error.code === "23503" || error.code === "23514") &&
        error.constraint !== undefined &&
        options.constraintMap !== undefined
      ) {
        const mappedConstraint = options.constraintMap[error.constraint];
        if (mappedConstraint !== undefined) {
          const reason: TransitionFailure<TGuard, TConstraint> = {
            kind: "ConstraintViolation",
            code: mappedConstraint,
            constraint: error.constraint,
          };
          return {
            status: "rejected",
            reason,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }

      const mapped = mapOperationalSqlState(error.code);
      if (mapped !== undefined) {
        return {
          status: "rejected",
          reason: mapped,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
    }

    throw error;
  } finally {
    conn.release(destroyOnRelease);
  }
}
