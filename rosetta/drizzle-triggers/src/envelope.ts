/**
 * Core invariant: Hand-authored Drizzle transaction envelope implementing
 * explicit `BEGIN ISOLATION LEVEL`, `app.enter_*()` session setup, SQLSTATE
 * constraint mapping, split envelope/body round-trip counting, and lossless
 * per-pool raw-text PG wire parsing (no global `pg.types.setTypeParser`).
 */

import type { WithMetrics } from "@pgcanon/example-anti-todo";
import {
  isPgDatabaseError,
  type ReadResult,
  type TransitionFailure,
  type TransitionResult,
} from "@pgcanon/kernel";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import pg from "pg";
import { drizzleSchema } from "./schema.js";

export type DrizzleDb = NodePgDatabase<typeof drizzleSchema>;

const RAW_TEXT_TYPES: pg.CustomTypesConfig = {
  getTypeParser: () => (val: string) => val,
};

export function createDrizzlePool(connectionString: string, applicationName: string): pg.Pool {
  const pool = new pg.Pool({
    connectionString,
    max: 10,
    application_name: applicationName,
    types: RAW_TEXT_TYPES,
  });
  pool.on("error", () => {});
  return pool;
}

export interface DrizzleTxContext {
  readonly db: DrizzleDb;
  readonly client: pg.PoolClient;
  envelopeQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
    sqlText: string,
    params?: readonly unknown[],
  ): Promise<pg.QueryResult<TRow>>;
  bodyQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
    sqlText: string,
    params?: readonly unknown[],
  ): Promise<pg.QueryResult<TRow>>;
  countBodyQuery(): void;
  getBackendPid(): Promise<number>;
  /** Committed `system_access_log` id when opened with `systemAudit`. */
  readonly systemAuditId: string | undefined;
}

/**
 * Rollback-proof audited system scope: `app.issue_system_audit` commits the audit row
 * in its own autocommit statement BEFORE `BEGIN`, then `app.attach_system_audit` (READ
 * ONLY safe) pins the transaction to the tenant, so the audit survives any ROLLBACK.
 */
export interface SystemAuditRequest {
  readonly tenantId: string;
  readonly actor: string;
  readonly reason: string;
}

const ISSUE_SYSTEM_AUDIT_SQL =
  "SELECT audit_id::text AS audit_id, proof FROM app.issue_system_audit($1::uuid, $2::text, $3::text)";
const ATTACH_SYSTEM_AUDIT_SQL =
  "SELECT tenant_id::text AS tenant_id FROM app.attach_system_audit($1::uuid, $2::text, $3::uuid, $4::text)";

interface IssuedSystemAudit {
  readonly auditId: string;
  readonly proof: string;
}

async function issueSystemAudit(
  client: pg.PoolClient,
  request: SystemAuditRequest,
): Promise<IssuedSystemAudit> {
  const res = await client.query<{ readonly audit_id: string; readonly proof: string }>(
    ISSUE_SYSTEM_AUDIT_SQL,
    [request.tenantId, request.actor, request.reason],
  );
  const row = res.rows[0];
  if (row === undefined) throw new Error("app.issue_system_audit returned no row");
  return { auditId: row.audit_id, proof: row.proof };
}

async function attachSystemAudit(
  client: pg.PoolClient,
  request: SystemAuditRequest,
  issued: IssuedSystemAudit,
): Promise<void> {
  await client.query(ATTACH_SYSTEM_AUDIT_SQL, [
    request.tenantId,
    request.actor,
    issued.auditId,
    issued.proof,
  ]);
}

const FATAL_CODES = new Set(["25P03", "25P04"]);

function mapWriteError<TGuard extends string, TConstraint extends string>(
  err: unknown,
  constraintMap: Readonly<Record<string, TConstraint>>,
): TransitionFailure<TGuard, TConstraint> | undefined {
  if (!isPgDatabaseError(err)) return undefined;
  if (
    (err.code === "23505" || err.code === "23503" || err.code === "23514") &&
    err.constraint !== undefined
  ) {
    const mapped = constraintMap[err.constraint];
    if (mapped !== undefined) {
      return { kind: "ConstraintViolation", code: mapped, constraint: err.constraint };
    }
  }
  switch (err.code) {
    case "P0002":
      return { kind: "NotFound" };
    case "42501":
      return { kind: "Forbidden" };
    case "40001":
    case "40P01":
    case "55P03":
      return { kind: "Contended", code: err.code };
    case "57014":
    case "25P03":
    case "25P04":
      return { kind: "TimedOut", code: err.code };
    default:
      return undefined;
  }
}

export async function withDrizzleRead<TValue>(
  pool: pg.Pool,
  opts: {
    readonly isolation?: "READ COMMITTED" | "REPEATABLE READ";
    readonly accessMode?: "READ ONLY" | "READ WRITE";
    readonly systemAudit?: SystemAuditRequest;
  },
  fn: (ctx: DrizzleTxContext) => Promise<ReadResult<TValue>>,
): Promise<ReadResult<TValue> & WithMetrics> {
  const client = await pool.connect();
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let txOpen = false;
  let destroy = false;

  try {
    let issued: IssuedSystemAudit | undefined;
    if (opts.systemAudit !== undefined) {
      envelopeRoundTrips += 1;
      issued = await issueSystemAudit(client, opts.systemAudit);
    }
    envelopeRoundTrips += 1;
    await client.query(
      `BEGIN ISOLATION LEVEL ${opts.isolation ?? "READ COMMITTED"} ${opts.accessMode ?? "READ ONLY"}`,
    );
    txOpen = true;
    if (opts.systemAudit !== undefined && issued !== undefined) {
      envelopeRoundTrips += 1;
      await attachSystemAudit(client, opts.systemAudit, issued);
    }

    const db = drizzle(client, { schema: drizzleSchema });
    const ctx: DrizzleTxContext = {
      db,
      client,
      systemAuditId: issued?.auditId,
      async envelopeQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
        sqlText: string,
        params?: readonly unknown[],
      ) {
        envelopeRoundTrips += 1;
        return await client.query<TRow>(sqlText, params ? [...params] : undefined);
      },
      async bodyQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
        sqlText: string,
        params?: readonly unknown[],
      ) {
        bodyRoundTrips += 1;
        return await client.query<TRow>(sqlText, params ? [...params] : undefined);
      },
      countBodyQuery() {
        bodyRoundTrips += 1;
      },
      async getBackendPid() {
        const res = await client.query<{ readonly pid: string }>(
          "SELECT pg_catalog.pg_backend_pid()::text AS pid",
        );
        return Number.parseInt(res.rows[0]?.pid ?? "0", 10);
      },
    };

    const result = await fn(ctx);
    envelopeRoundTrips += 1;
    await client.query(result.status === "ok" ? "COMMIT" : "ROLLBACK");
    txOpen = false;
    return { ...result, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (err) {
    if (txOpen) {
      if (!isPgDatabaseError(err) || !FATAL_CODES.has(err.code ?? "")) {
        envelopeRoundTrips += 1;
        await client.query("ROLLBACK").catch(() => {
          destroy = true;
        });
      } else {
        destroy = true;
      }
    }
    if (isPgDatabaseError(err)) {
      if (err.code === "P0002") {
        return {
          status: "failed",
          reason: { kind: "NotFound" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (err.code === "42501") {
        return {
          status: "failed",
          reason: { kind: "Forbidden" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (err.code === "57014" || err.code === "25P03" || err.code === "25P04") {
        return {
          status: "failed",
          reason: { kind: "TimedOut", code: err.code },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
    }
    throw err;
  } finally {
    client.release(destroy);
  }
}

export async function withDrizzleWrite<
  TValue,
  TGuard extends string = never,
  TConstraint extends string = never,
>(
  pool: pg.Pool,
  opts: {
    readonly constraintMap?: Readonly<Record<string, TConstraint>>;
    readonly rollbackOnly?: boolean;
    readonly systemAudit?: SystemAuditRequest;
  },
  fn: (ctx: DrizzleTxContext) => Promise<TransitionResult<TValue, TGuard, TConstraint>>,
): Promise<TransitionResult<TValue, TGuard, TConstraint> & WithMetrics> {
  const client = await pool.connect();
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let txOpen = false;
  let destroy = false;

  try {
    let issued: IssuedSystemAudit | undefined;
    if (opts.systemAudit !== undefined) {
      envelopeRoundTrips += 1;
      issued = await issueSystemAudit(client, opts.systemAudit);
    }
    envelopeRoundTrips += 1;
    await client.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
    txOpen = true;
    if (opts.systemAudit !== undefined && issued !== undefined) {
      envelopeRoundTrips += 1;
      await attachSystemAudit(client, opts.systemAudit, issued);
    }

    const db = drizzle(client, { schema: drizzleSchema });
    const ctx: DrizzleTxContext = {
      db,
      client,
      systemAuditId: issued?.auditId,
      async envelopeQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
        sqlText: string,
        params?: readonly unknown[],
      ) {
        envelopeRoundTrips += 1;
        return await client.query<TRow>(sqlText, params ? [...params] : undefined);
      },
      async bodyQuery<TRow extends pg.QueryResultRow = Record<string, string | null>>(
        sqlText: string,
        params?: readonly unknown[],
      ) {
        bodyRoundTrips += 1;
        return await client.query<TRow>(sqlText, params ? [...params] : undefined);
      },
      countBodyQuery() {
        bodyRoundTrips += 1;
      },
      async getBackendPid() {
        const res = await client.query<{ readonly pid: string }>(
          "SELECT pg_catalog.pg_backend_pid()::text AS pid",
        );
        return Number.parseInt(res.rows[0]?.pid ?? "0", 10);
      },
    };

    const result = await fn(ctx);
    if (opts.rollbackOnly === true) {
      envelopeRoundTrips += 1;
      await client.query("SET CONSTRAINTS ALL IMMEDIATE");
      envelopeRoundTrips += 1;
      await client.query("ROLLBACK");
    } else {
      envelopeRoundTrips += 1;
      await client.query(result.status === "applied" ? "COMMIT" : "ROLLBACK");
    }
    txOpen = false;
    return { ...result, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (err) {
    if (txOpen) {
      if (!isPgDatabaseError(err) || !FATAL_CODES.has(err.code ?? "")) {
        envelopeRoundTrips += 1;
        await client.query("ROLLBACK").catch(() => {
          destroy = true;
        });
      } else {
        destroy = true;
      }
    }
    const mapped = mapWriteError<TGuard, TConstraint>(err, opts.constraintMap ?? {});
    if (mapped !== undefined) {
      return {
        status: "rejected",
        reason: mapped,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }
    throw err;
  } finally {
    client.release(destroy);
  }
}
