/**
 * Core invariant: Operation-owned read executors (`run` and declarative `runAll`)
 * with `WeakSet` scope validation, pre-`BEGIN` Standard Schema input validation,
 * explicit isolation levels (`READ COMMITTED READ ONLY` for `lateral` and
 * audited `asSystem` tenant reads after pre-`BEGIN` `app.issue_system_audit`,
 * `REPEATABLE READ READ ONLY` for `batched` and `runAll`), automatic bounded
 * `40001` retries, strict `42501` RLS-vs-GRANT classification, `minLsn` replica
 * routing & lag checking, optional single-flush pipelining, `sensitive` trace
 * redaction, and split round-trip metrics.
 */

import type {
  PgConnection,
  PgDriver,
  PgLeasedConnection,
  PgStatement,
  RoundTripMetrics,
} from "@pgcanon/core";
import {
  type AnyScope,
  assertValidScope,
  classifyInsufficientPrivilege,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgDatabaseError,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import {
  FATAL_TIMEOUT_CODES,
  type PgReplicaRoutingDriver,
  safeReleaseConnection,
} from "@pgcanon/core/internal";
import {
  applyLocalApplicationName,
  buildApplicationNameStatement,
  buildPreEntryRuntimeContext,
  buildScopeEntryStatement,
  enterScopeOnConn,
  prepareScopedTransaction,
  type ReadTraceEvent,
  type ScopeEntryResult,
  type SystemAuditTicket,
  securityBreachToThrow,
  validateRetryAndLockTimeout,
} from "@pgcanon/tx/internal";
import { assertOperationLabel, opComment } from "./format-sql.js";
import { validateStandardSchema } from "./standard-schema.js";
import type { ReadFailure, ReadResult, ValidationIssue } from "./types/kernel-result-types.js";
import type {
  AnyProjection,
  CompiledProjectionPlan,
  Projection,
  ProjectionCardinality,
  ProjectionStrategy,
  ScopeRuntimeContext,
} from "./types/projection-types.js";

// Import compatibility re-exports for `packages/kernel/src/index.ts`.
export type { TxAccessMode } from "@pgcanon/tx";
export type { ReadTraceEvent, SystemAuditTicket } from "@pgcanon/tx/internal";
export {
  applyLocalApplicationName,
  enterScopeOnConn,
  enterSystemScopeWithAudit,
  issueSystemAuditTicket,
  prepareScopedTransaction,
  type ScopedTxPlan,
  type ScopeEntryResult,
  securityBreachToThrow,
} from "@pgcanon/tx/internal";

const PG_LSN_RE = /^[0-9A-Fa-f]+\/[0-9A-Fa-f]+$/;

export interface RunReadOptions {
  readonly strategy?: ProjectionStrategy | undefined;
  /**
   * Read-your-writes replica routing target (validated PG LSN `X/Y`).
   * Selects a connection via `driver.selectConnectionForLsn(minLsn)` when
   * provided, and on standbys (`pg_is_in_recovery()`) fails cleanly with
   * `{ kind: "ReplicaLag", requiredLsn, replayedLsn }` if replay trails `minLsn`.
   */
  readonly minLsn?: string | undefined;
  /**
   * When `true`, sends `BEGIN` + optional `application_name` + `enter_*` +
   * `SELECT` + `COMMIT` in one pipelined flush on single-statement non-system
   * `READ ONLY` projections (`strategy: "lateral"` and scopes whose runtime
   * context is known pre-entry: `user`, `tenant`, `worker`, `guest`, `actor`).
   * Counted as `envelopeRoundTrips: 1, bodyRoundTrips: 0` when pipelined.
   */
  readonly pipeline?: boolean | undefined;
  /** Maximum automatic retries on `40001` read recovery / serialization conflicts (default 2). */
  readonly maxRetries?: number | undefined;
  /** When set (`string` or `true` -> `pgcanon:<op>`), issues transaction-local `SET LOCAL application_name`. */
  readonly applicationName?: string | boolean | undefined;
  /** Optional hook receiving redacted SQL query traces (`sensitive: true` values replaced). */
  readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
}

export type RunReadResult<TValue> = ReadResult<TValue> & {
  readonly metrics: RoundTripMetrics;
  readonly entry?: ScopeEntryResult | undefined;
};

export type RunAllEntry<TParams = unknown, TOutput = unknown> = readonly [
  projection: Projection<TParams, TOutput, unknown, ProjectionCardinality>,
  params: TParams,
];

export type RunAllEntries = Readonly<Record<string, readonly [AnyProjection, unknown]>>;

export type RunAllOutput<TEntries extends RunAllEntries> = {
  readonly [K in keyof TEntries]: TEntries[K] extends readonly [
    Projection<unknown, infer TOut, unknown, ProjectionCardinality>,
    unknown,
  ]
    ? TOut
    : never;
};

function assertValidLsn(minLsn: string | undefined): void {
  if (minLsn !== undefined && !PG_LSN_RE.test(minLsn)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LSN",
      `Invalid PostgreSQL LSN for minLsn: ${JSON.stringify(minLsn)} (expected "hex/hex")`,
    );
  }
}

function mapReadSqlState(error: PgDatabaseError): ReadFailure | undefined {
  switch (error.code) {
    case "P0002":
      return { kind: "NotFound" };
    case "P0403":
      return { kind: "Forbidden" };
    case "42501":
      if (classifyInsufficientPrivilege(error) === "misconfig") {
        throw toPrivilegeMisconfigError(error);
      }
      return { kind: "Forbidden" };
    case "40001":
    case "40P01":
    case "55P03":
      return { kind: "Contended", code: error.code };
    case "57014":
    case "25P03":
    case "25P04":
      return { kind: "TimedOut", code: error.code };
    default:
      return undefined;
  }
}

async function checkMinLsnOnConn(
  conn: PgConnection,
  operation: string,
  minLsn: string,
  onEnvelope: () => void,
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<ReadFailure | null> {
  const sql = `${opComment(`${operation}.check_min_lsn`)}
         SELECT pg_catalog.pg_is_in_recovery()::text AS in_recovery,
                pg_catalog.pg_last_wal_replay_lsn()::text AS replayed_lsn,
                (CASE WHEN NOT pg_catalog.pg_is_in_recovery() THEN true
                      WHEN pg_catalog.pg_last_wal_replay_lsn() IS NULL THEN false
                      ELSE pg_catalog.pg_last_wal_replay_lsn() >= $1::pg_lsn
                 END)::text AS caught_up`;
  onTrace?.({
    operation,
    label: `${operation}.check_min_lsn`,
    sql,
    redactedParams: [minLsn],
    phase: "envelope",
  });
  onEnvelope();
  const res = await conn.query<{
    readonly in_recovery: string | null;
    readonly replayed_lsn: string | null;
    readonly caught_up: string | null;
  }>(sql, [minLsn]);
  const row = res.rows[0];
  if (row === undefined) {
    return null;
  }
  const inRecovery = row.in_recovery === "t" || row.in_recovery === "true";
  if (!inRecovery) {
    return null;
  }
  const caughtUp = row.caught_up === "t" || row.caught_up === "true";
  if (caughtUp) {
    return null;
  }
  return {
    kind: "ReplicaLag",
    requiredLsn: minLsn,
    replayedLsn: row.replayed_lsn ?? null,
  };
}

async function executeCompiledPlan<TOutput>(
  conn: PgConnection,
  plan: CompiledProjectionPlan<TOutput>,
  onBodyQuery: () => void,
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<TOutput> {
  if (plan.strategy === "lateral") {
    onTrace?.({
      operation: plan.operation,
      label: plan.query.label,
      sql: plan.query.sql,
      redactedParams: plan.query.redactedParams,
    });
    onBodyQuery();
    const res = await conn.query<Readonly<Record<string, string | null>>>(
      plan.query.sql,
      plan.query.params,
    );
    return plan.decodeRows(res.rows);
  }

  onTrace?.({
    operation: plan.operation,
    label: plan.rootQuery.label,
    sql: plan.rootQuery.sql,
    redactedParams: plan.rootQuery.redactedParams,
  });
  onBodyQuery();
  const rootRes = await conn.query<Readonly<Record<string, string | null>>>(
    plan.rootQuery.sql,
    plan.rootQuery.params,
  );
  if (rootRes.rows.length === 0) {
    return plan.stitch([], {});
  }

  const branchRows: Record<string, readonly Readonly<Record<string, string | null>>[]> = {};
  for (const branch of plan.branches) {
    const childQuery = branch.buildChildQuery(rootRes.rows);
    if (childQuery === null) {
      branchRows[branch.fieldKey] = [];
      continue;
    }
    onTrace?.({
      operation: plan.operation,
      label: childQuery.label,
      sql: childQuery.sql,
      redactedParams: childQuery.redactedParams,
    });
    onBodyQuery();
    const childRes = await conn.query<Readonly<Record<string, string | null>>>(
      childQuery.sql,
      childQuery.params,
    );
    branchRows[branch.fieldKey] = childRes.rows;
  }

  return plan.stitch(rootRes.rows, branchRows);
}

async function runPipelinedSingleRead<TParams, TOutput, TWire, TCard extends ProjectionCardinality>(
  conn: PgLeasedConnection,
  projection: Projection<TParams, TOutput, TWire, TCard>,
  scope: Exclude<AnyScope, { readonly kind: "system" }>,
  validatedParams: TParams,
  runtimeContext: NonNullable<ReturnType<typeof buildPreEntryRuntimeContext>>,
  config: {
    readonly applicationName?: string | boolean | undefined;
    readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
  },
  onEnvelope: () => void,
): Promise<{
  readonly result: ReadResult<TOutput>;
  readonly entry?: ScopeEntryResult | undefined;
}> {
  const pipelineFn = conn.pipeline;
  if (pipelineFn === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_PIPELINE_UNSUPPORTED",
      "runPipelinedSingleRead called without PgLeasedConnection.pipeline",
    );
  }
  const operation = projection.name;
  const plan = projection.compile(scope, validatedParams, {
    strategy: "lateral",
    runtimeContext,
  });
  if (plan.strategy !== "lateral") {
    throw new PgCanonInvariantError(
      "PGCANON_PIPELINE_STRATEGY",
      `Expected lateral plan for pipelined projection "${operation}"`,
    );
  }

  const beginSql = `${opComment(operation)} BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`;
  const appNameStmt = buildApplicationNameStatement(operation, config.applicationName);
  const entryStmt = buildScopeEntryStatement(scope, operation);
  const stmts: PgStatement[] = [{ sql: beginSql }];
  if (appNameStmt !== null) {
    stmts.push({ sql: appNameStmt.sql, params: appNameStmt.params });
  }
  const entryIdx = stmts.length;
  stmts.push(
    entryStmt.params !== undefined
      ? { sql: entryStmt.sql, params: entryStmt.params }
      : { sql: entryStmt.sql },
  );
  const bodyIdx = stmts.length;
  stmts.push({ sql: plan.query.sql, params: plan.query.params });
  const commitIdx = stmts.length;
  stmts.push({ sql: "COMMIT" });

  if (appNameStmt !== null) {
    config.onTrace?.({
      operation,
      label: appNameStmt.label,
      sql: appNameStmt.sql,
      redactedParams: appNameStmt.params,
      phase: "envelope",
    });
  }
  config.onTrace?.({
    operation,
    label: entryStmt.label,
    sql: entryStmt.sql,
    redactedParams: entryStmt.redactedParams,
    phase: "envelope",
  });
  config.onTrace?.({
    operation,
    label: plan.query.label,
    sql: plan.query.sql,
    redactedParams: plan.query.redactedParams,
    phase: "body",
  });

  onEnvelope();
  const results = await pipelineFn.call(conn, stmts);
  const commitRes = results[commitIdx];
  if (commitRes?.command !== "COMMIT") {
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_COMMIT_TAG",
      `Pipelined COMMIT for "${operation}" answered command tag ${JSON.stringify(commitRes?.command ?? null)} (expected "COMMIT")`,
    );
  }
  const entryRow = results[entryIdx]?.rows[0];
  if (entryRow === undefined) {
    return { result: { status: "failed", reason: { kind: "NotFound" } } };
  }
  const entry = entryStmt.decodeRow(entryRow);
  const bodyRows = (results[bodyIdx]?.rows ?? []) as readonly Readonly<
    Record<string, string | null>
  >[];
  const decoded = plan.decodeRows(bodyRows);
  if (projection.cardinality === "one" && decoded === undefined) {
    return { result: { status: "failed", reason: { kind: "NotFound" } }, entry };
  }
  return { result: { status: "ok", value: decoded }, entry };
}

async function runWithReadRetries<TValue>(
  driver: PgDriver,
  scope: AnyScope,
  config: {
    readonly operation: string;
    readonly isolationLevel: "READ COMMITTED" | "REPEATABLE READ";
    readonly maxRetries: number;
    readonly minLsn?: string | undefined;
    readonly applicationName?: string | boolean | undefined;
    readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
  },
  body: (
    conn: PgConnection,
    entry: ScopeEntryResult,
    onBodyQuery: () => void,
  ) => Promise<ReadResult<TValue>>,
  tryPipeline?: (
    conn: PgLeasedConnection,
    onEnvelope: () => void,
  ) => Promise<{
    readonly result: ReadResult<TValue>;
    readonly entry?: ScopeEntryResult | undefined;
  } | null>,
): Promise<RunReadResult<TValue>> {
  assertOperationLabel(config.operation);
  validateRetryAndLockTimeout(config.operation, config.maxRetries, undefined);
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  let systemTicket: SystemAuditTicket | undefined;

  for (let attempt = 0; attempt <= config.maxRetries; attempt += 1) {
    const routingDriver = driver as PgReplicaRoutingDriver;
    const conn: PgLeasedConnection =
      config.minLsn !== undefined && routingDriver.selectConnectionForLsn !== undefined
        ? await routingDriver.selectConnectionForLsn(config.minLsn)
        : await driver.connect();
    let destroyOnRelease = false;
    let txOpen = false;
    try {
      if (config.minLsn !== undefined) {
        const lag = await checkMinLsnOnConn(
          conn,
          config.operation,
          config.minLsn,
          onEnvelope,
          config.onTrace,
        );
        if (lag !== null) {
          return {
            status: "failed",
            reason: lag,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }

      if (tryPipeline !== undefined) {
        txOpen = true;
        const piped = await tryPipeline(conn, onEnvelope);
        if (piped !== null) {
          txOpen = false;
          return {
            ...piped.result,
            ...(piped.entry !== undefined ? { entry: piped.entry } : {}),
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        txOpen = false;
      }

      const plan = await prepareScopedTransaction(conn, scope, config.operation, {
        readOnly: true,
        ticket: systemTicket,
        onEnvelopeQuery: onEnvelope,
        onTrace: config.onTrace,
      });
      systemTicket = plan.ticket;

      onEnvelope();
      await conn.query(
        `${opComment(config.operation)} BEGIN ISOLATION LEVEL ${config.isolationLevel} ${plan.accessMode}`,
      );
      txOpen = true;

      await applyLocalApplicationName(
        conn,
        config.operation,
        config.applicationName,
        onEnvelope,
        config.onTrace,
      );

      onEnvelope();
      const entry = await enterScopeOnConn(
        conn,
        scope,
        config.operation,
        config.onTrace,
        plan.ticket,
      );
      if (entry === null) {
        envelopeRoundTrips += 1;
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "failed",
          reason: { kind: "NotFound" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      const outcome = await body(conn, entry, () => {
        bodyRoundTrips += 1;
      });

      envelopeRoundTrips += 1;
      if (outcome.status === "failed") {
        await conn.query("ROLLBACK");
      } else {
        await conn.query("COMMIT");
      }
      txOpen = false;
      return {
        ...outcome,
        entry,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      const breach = securityBreachToThrow(error);
      if (breach !== undefined) {
        // Aborted, never-rolled-back transaction: the connection must never be reused.
        destroyOnRelease = true;
        txOpen = false;
        throw breach;
      }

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
        if (error.code === "40001" && attempt < config.maxRetries) {
          continue;
        }
        const mapped = mapReadSqlState(error);
        if (mapped !== undefined) {
          return {
            status: "failed",
            reason: mapped,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }
      throw error;
    } finally {
      safeReleaseConnection(conn, destroyOnRelease);
    }
  }

  return {
    status: "failed",
    reason: { kind: "Contended", code: "40001" },
    metrics: { envelopeRoundTrips, bodyRoundTrips },
  };
}

export interface RunProjectionOnConnOptions {
  readonly strategy?: ProjectionStrategy | undefined;
  readonly runtimeContext?: ScopeRuntimeContext | undefined;
  readonly snapshotIsolated?: boolean | undefined;
  readonly onBodyQuery?: (() => void) | undefined;
  readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
}

/**
 * Executes a `Projection` on an active scoped transaction connection without
 * issuing `BEGIN`/`COMMIT` or `enter_*`. Shares the transaction's snapshot and
 * locks, validates scope + `allowedScopes` + Standard Schema input, supports
 * both `lateral` and `batched` plans, counts body round-trips accurately, and
 * emits redacted `phase: "body"` traces. Returns `null` when a `cardinality: "one"`
 * projection matches zero rows.
 */
export async function runProjectionOnConn<
  TParams,
  TOutput,
  TWire,
  TCard extends ProjectionCardinality,
>(
  conn: PgConnection,
  projection: Projection<TParams, TOutput, TWire, TCard>,
  scope: AnyScope,
  params: TParams,
  options?: RunProjectionOnConnOptions,
): Promise<TCard extends "one" ? TOutput | null : TOutput> {
  const validScope = assertValidScope(scope);
  if (!projection.allowedScopes.includes(validScope.kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_NOT_ALLOWED",
      `Projection "${projection.name}" allows scopes [${projection.allowedScopes.join(", ")}], received "${validScope.kind}"`,
    );
  }

  let validatedParams = params;
  if (projection.inputSchema !== undefined) {
    const check = await validateStandardSchema(projection.inputSchema, params);
    if (!check.ok) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_PROJECTION_INPUT",
        `Projection "${projection.name}" input validation failed: ${check.issues.map((i) => `${i.path.join(".") || "<root>"}: ${i.message}`).join("; ")}`,
      );
    }
    validatedParams = check.value;
  }

  const strategy = options?.strategy ?? projection.defaultStrategy;
  if (strategy === "batched" && options?.snapshotIsolated !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_BATCHED_REQUIRES_SNAPSHOT",
      "Batched projections inside an active transaction require REPEATABLE READ or SERIALIZABLE snapshot isolation; use strategy: 'lateral' under READ COMMITTED.",
    );
  }
  const plan = projection.compile(validScope, validatedParams, {
    strategy,
    runtimeContext: options?.runtimeContext,
  });
  const onBody = options?.onBodyQuery ?? (() => {});
  const bodyTrace =
    options?.onTrace !== undefined
      ? (event: ReadTraceEvent): void => {
          options.onTrace?.({ ...event, phase: event.phase ?? "body" });
        }
      : undefined;
  const decoded = await executeCompiledPlan(conn, plan, onBody, bodyTrace);
  if (projection.cardinality === "one" && decoded === undefined) {
    return null as TCard extends "one" ? TOutput | null : TOutput;
  }
  return decoded as TCard extends "one" ? TOutput | null : TOutput;
}

/**
 * Executes one `Projection` under an operation-owned transaction:
 * - `strategy: "lateral"` -> `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`
 * - `strategy: "batched"` -> `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`
 */
export async function run<TParams, TOutput, TWire, TCard extends ProjectionCardinality>(
  driver: PgDriver,
  projection: Projection<TParams, TOutput, TWire, TCard>,
  scope: AnyScope,
  params: TParams,
  options?: RunReadOptions,
): Promise<RunReadResult<TOutput>> {
  const validScope = assertValidScope(scope);
  assertValidLsn(options?.minLsn);

  if (!projection.allowedScopes.includes(validScope.kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_NOT_ALLOWED",
      `Projection "${projection.name}" allows scopes [${projection.allowedScopes.join(", ")}], received "${validScope.kind}"`,
    );
  }

  // Pre-BEGIN Standard Schema validation (zero DB connection held).
  let validatedParams = params;
  if (projection.inputSchema !== undefined) {
    const check = await validateStandardSchema(projection.inputSchema, params);
    if (!check.ok) {
      return {
        status: "failed",
        reason: { kind: "InvalidInput", issues: check.issues },
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      };
    }
    validatedParams = check.value;
  }

  const strategy = options?.strategy ?? projection.defaultStrategy;
  const isolationLevel = strategy === "batched" ? "REPEATABLE READ" : "READ COMMITTED";
  const preEntryRuntime =
    options?.pipeline === true && strategy === "lateral" && validScope.kind !== "system"
      ? buildPreEntryRuntimeContext(validScope)
      : null;

  const tryPipeline =
    preEntryRuntime !== null && validScope.kind !== "system"
      ? async (conn: PgLeasedConnection, onEnvelope: () => void) => {
          if (typeof conn.pipeline !== "function") {
            return null;
          }
          return await runPipelinedSingleRead(
            conn,
            projection,
            validScope,
            validatedParams,
            preEntryRuntime,
            { applicationName: options?.applicationName, onTrace: options?.onTrace },
            onEnvelope,
          );
        }
      : undefined;

  return await runWithReadRetries<TOutput>(
    driver,
    validScope,
    {
      operation: projection.name,
      isolationLevel,
      maxRetries: options?.maxRetries ?? 2,
      minLsn: options?.minLsn,
      applicationName: options?.applicationName,
      onTrace: options?.onTrace,
    },
    async (conn, entry, onBodyQuery) => {
      const plan = projection.compile(validScope, validatedParams, {
        strategy,
        runtimeContext: entry.runtimeContext,
      });
      const decoded = await executeCompiledPlan(conn, plan, onBodyQuery, options?.onTrace);
      if (projection.cardinality === "one" && decoded === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }
      return { status: "ok", value: decoded };
    },
    tryPipeline,
  );
}

/**
 * Declaratively executes multiple projections in one consistent
 * `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` transaction with zero
 * callback boilerplate.
 */
export async function runAll<TEntries extends RunAllEntries>(
  driver: PgDriver,
  scope: AnyScope,
  entries: TEntries,
  options?: Omit<RunReadOptions, "strategy" | "pipeline"> & { readonly operation?: string },
): Promise<RunReadResult<RunAllOutput<TEntries>>> {
  const validScope = assertValidScope(scope);
  assertValidLsn(options?.minLsn);

  const pairs = Object.entries(entries);
  const validatedParamsByKey: Record<string, unknown> = {};
  const allIssues: ValidationIssue[] = [];

  for (const [key, [proj, rawParams]] of pairs) {
    if (!proj.allowedScopes.includes(validScope.kind)) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_NOT_ALLOWED",
        `Projection "${proj.name}" in runAll["${key}"] allows scopes [${proj.allowedScopes.join(", ")}], received "${validScope.kind}"`,
      );
    }
    if (proj.inputSchema !== undefined) {
      const check = await validateStandardSchema(proj.inputSchema, rawParams);
      if (!check.ok) {
        for (const issue of check.issues) {
          allIssues.push({ path: [key, ...issue.path], message: issue.message });
        }
      } else {
        validatedParamsByKey[key] = check.value;
      }
    } else {
      validatedParamsByKey[key] = rawParams;
    }
  }

  if (allIssues.length > 0) {
    return {
      status: "failed",
      reason: { kind: "InvalidInput", issues: allIssues },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  const operation =
    options?.operation ??
    (pairs.length > 0
      ? `runAll.${pairs.map(([k]) => k.replaceAll(/[^A-Za-z0-9_.:-]/g, "_")).join(".")}`.slice(
          0,
          200,
        )
      : "runAll");

  return await runWithReadRetries<RunAllOutput<TEntries>>(
    driver,
    validScope,
    {
      operation,
      isolationLevel: "REPEATABLE READ",
      maxRetries: options?.maxRetries ?? 2,
      minLsn: options?.minLsn,
      applicationName: options?.applicationName,
      onTrace: options?.onTrace,
    },
    async (conn, entry, onBodyQuery) => {
      const result: Record<string, unknown> = {};
      for (const [key, [proj]] of pairs) {
        const plan = proj.compile(validScope, validatedParamsByKey[key], {
          strategy: proj.defaultStrategy,
          runtimeContext: entry.runtimeContext,
        });
        const decoded = await executeCompiledPlan(conn, plan, onBodyQuery, options?.onTrace);
        if (proj.cardinality === "one" && decoded === undefined) {
          return { status: "failed", reason: { kind: "NotFound" } };
        }
        result[key] = decoded;
      }
      return { status: "ok", value: result as RunAllOutput<TEntries> };
    },
  );
}
