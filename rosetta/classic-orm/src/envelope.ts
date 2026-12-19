/**
 * Core invariant: TypeORM `DataSource` & `QueryRunner` transaction envelope
 * wrapping `BEGIN ISOLATION LEVEL`, `app.enter_*()`, SQLSTATE error extraction
 * from TypeORM's `QueryFailedError.driverError`, and split round-trip metrics.
 */

import type { WithMetrics } from "@pgcanon/example-anti-todo";
import {
  isPgDatabaseError,
  type ReadResult,
  type TransitionFailure,
  type TransitionResult,
} from "@pgcanon/kernel";
import { DataSource, type EntityManager, type QueryRunner } from "typeorm";
import { allOrmEntities } from "./entities.js";

export async function createOrmDataSource(
  url: string,
  applicationName: string,
): Promise<DataSource> {
  const ds = new DataSource({
    type: "postgres",
    url,
    applicationName,
    synchronize: false,
    logging: false,
    extra: { max: 10 },
    entities: allOrmEntities,
  });
  await ds.initialize();
  return ds;
}

export interface OrmTxContext {
  readonly qr: QueryRunner;
  readonly manager: EntityManager;
  envelopeQuery<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<readonly TRow[]>;
  bodyQuery<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<readonly TRow[]>;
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
  qr: QueryRunner,
  request: SystemAuditRequest,
): Promise<IssuedSystemAudit> {
  const rows = (await qr.query(ISSUE_SYSTEM_AUDIT_SQL, [
    request.tenantId,
    request.actor,
    request.reason,
  ])) as readonly { readonly audit_id: string; readonly proof: string }[];
  const row = rows[0];
  if (row === undefined) throw new Error("app.issue_system_audit returned no row");
  return { auditId: row.audit_id, proof: row.proof };
}

async function attachSystemAudit(
  qr: QueryRunner,
  request: SystemAuditRequest,
  issued: IssuedSystemAudit,
): Promise<void> {
  await qr.query(ATTACH_SYSTEM_AUDIT_SQL, [
    request.tenantId,
    request.actor,
    issued.auditId,
    issued.proof,
  ]);
}

function unwrapPgError(err: unknown): unknown {
  if (typeof err === "object" && err !== null && "driverError" in err) {
    return (err as { readonly driverError?: unknown }).driverError ?? err;
  }
  return err;
}

const FATAL_CODES = new Set(["25P03", "25P04"]);

function mapWriteError<TGuard extends string, TConstraint extends string>(
  rawErr: unknown,
  constraintMap: Readonly<Record<string, TConstraint>>,
): TransitionFailure<TGuard, TConstraint> | undefined {
  const err = unwrapPgError(rawErr);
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

export async function withOrmRead<TValue>(
  ds: DataSource,
  opts: {
    readonly isolation?: "READ COMMITTED" | "REPEATABLE READ";
    readonly accessMode?: "READ ONLY" | "READ WRITE";
    readonly systemAudit?: SystemAuditRequest;
  },
  fn: (ctx: OrmTxContext) => Promise<ReadResult<TValue>>,
): Promise<ReadResult<TValue> & WithMetrics> {
  const qr = ds.createQueryRunner();
  await qr.connect();
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let txOpen = false;

  try {
    let issued: IssuedSystemAudit | undefined;
    if (opts.systemAudit !== undefined) {
      envelopeRoundTrips += 1;
      issued = await issueSystemAudit(qr, opts.systemAudit);
    }
    envelopeRoundTrips += 1;
    await qr.query(
      `BEGIN ISOLATION LEVEL ${opts.isolation ?? "READ COMMITTED"} ${opts.accessMode ?? "READ ONLY"}`,
    );
    txOpen = true;
    if (opts.systemAudit !== undefined && issued !== undefined) {
      envelopeRoundTrips += 1;
      await attachSystemAudit(qr, opts.systemAudit, issued);
    }

    const ctx: OrmTxContext = {
      qr,
      manager: qr.manager,
      systemAuditId: issued?.auditId,
      async envelopeQuery<TRow = Record<string, unknown>>(
        sql: string,
        params?: readonly unknown[],
      ) {
        envelopeRoundTrips += 1;
        return (await qr.query(sql, params ? [...params] : undefined)) as readonly TRow[];
      },
      async bodyQuery<TRow = Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        bodyRoundTrips += 1;
        return (await qr.query(sql, params ? [...params] : undefined)) as readonly TRow[];
      },
      countBodyQuery() {
        bodyRoundTrips += 1;
      },
      async getBackendPid() {
        const rows = (await qr.query(
          "SELECT pg_catalog.pg_backend_pid()::text AS pid",
        )) as readonly { readonly pid: string }[];
        return Number.parseInt(rows[0]?.pid ?? "0", 10);
      },
    };

    const result = await fn(ctx);
    envelopeRoundTrips += 1;
    await qr.query(result.status === "ok" ? "COMMIT" : "ROLLBACK");
    txOpen = false;
    return { ...result, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (rawErr) {
    const err = unwrapPgError(rawErr);
    if (txOpen) {
      if (!isPgDatabaseError(err) || !FATAL_CODES.has(err.code ?? "")) {
        envelopeRoundTrips += 1;
        await qr.query("ROLLBACK").catch(() => undefined);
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
    throw rawErr;
  } finally {
    await qr.release().catch(() => undefined);
  }
}

export async function withOrmWrite<
  TValue,
  TGuard extends string = never,
  TConstraint extends string = never,
>(
  ds: DataSource,
  opts: {
    readonly constraintMap?: Readonly<Record<string, TConstraint>>;
    readonly rollbackOnly?: boolean;
    readonly systemAudit?: SystemAuditRequest;
  },
  fn: (ctx: OrmTxContext) => Promise<TransitionResult<TValue, TGuard, TConstraint>>,
): Promise<TransitionResult<TValue, TGuard, TConstraint> & WithMetrics> {
  const qr = ds.createQueryRunner();
  await qr.connect();
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let txOpen = false;

  try {
    let issued: IssuedSystemAudit | undefined;
    if (opts.systemAudit !== undefined) {
      envelopeRoundTrips += 1;
      issued = await issueSystemAudit(qr, opts.systemAudit);
    }
    envelopeRoundTrips += 1;
    await qr.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
    txOpen = true;
    if (opts.systemAudit !== undefined && issued !== undefined) {
      envelopeRoundTrips += 1;
      await attachSystemAudit(qr, opts.systemAudit, issued);
    }

    const ctx: OrmTxContext = {
      qr,
      manager: qr.manager,
      systemAuditId: issued?.auditId,
      async envelopeQuery<TRow = Record<string, unknown>>(
        sql: string,
        params?: readonly unknown[],
      ) {
        envelopeRoundTrips += 1;
        return (await qr.query(sql, params ? [...params] : undefined)) as readonly TRow[];
      },
      async bodyQuery<TRow = Record<string, unknown>>(sql: string, params?: readonly unknown[]) {
        bodyRoundTrips += 1;
        return (await qr.query(sql, params ? [...params] : undefined)) as readonly TRow[];
      },
      countBodyQuery() {
        bodyRoundTrips += 1;
      },
      async getBackendPid() {
        const rows = (await qr.query(
          "SELECT pg_catalog.pg_backend_pid()::text AS pid",
        )) as readonly { readonly pid: string }[];
        return Number.parseInt(rows[0]?.pid ?? "0", 10);
      },
    };

    const result = await fn(ctx);
    if (opts.rollbackOnly === true) {
      envelopeRoundTrips += 1;
      await qr.query("SET CONSTRAINTS ALL IMMEDIATE");
      envelopeRoundTrips += 1;
      await qr.query("ROLLBACK");
    } else {
      envelopeRoundTrips += 1;
      await qr.query(result.status === "applied" ? "COMMIT" : "ROLLBACK");
    }
    txOpen = false;
    return { ...result, metrics: { envelopeRoundTrips, bodyRoundTrips } };
  } catch (rawErr) {
    const err = unwrapPgError(rawErr);
    if (txOpen) {
      if (!isPgDatabaseError(err) || !FATAL_CODES.has(err.code ?? "")) {
        envelopeRoundTrips += 1;
        await qr.query("ROLLBACK").catch(() => undefined);
      }
    }
    const mapped = mapWriteError<TGuard, TConstraint>(rawErr, opts.constraintMap ?? {});
    if (mapped !== undefined) {
      return {
        status: "rejected",
        reason: mapped,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }
    throw rawErr;
  } finally {
    await qr.release().catch(() => undefined);
  }
}
