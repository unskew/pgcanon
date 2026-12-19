/**
 * Core invariant: Operation-owned read executors (`run` and declarative `runAll`)
 * with `WeakSet` scope validation, pre-`BEGIN` Standard Schema input validation,
 * explicit isolation levels (`READ COMMITTED READ ONLY` for `lateral`, `READ WRITE`
 * on primary for audited `asSystem` tenant reads, `REPEATABLE READ READ ONLY` for
 * `batched` and `runAll`), automatic bounded `40001` retries, typed operational
 * failures, optional `minLsn`, `sensitive` trace redaction, and split round-trip metrics.
 */

import { assertCanonicalPgInstant } from "./canonical-json.js";
import type { PgConnection, PgDriver, PgLeasedConnection } from "./driver.js";
import { assertNever, isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import type {
  AnyProjection,
  CompiledProjectionPlan,
  Projection,
  ProjectionCardinality,
  ProjectionStrategy,
  ScopeRuntimeContext,
} from "./types/projection-types.js";
import { validateStandardSchema } from "./types/standard-schema.js";
import type {
  PgInstant,
  ReadFailure,
  ReadResult,
  RoundTripMetrics,
  ValidationIssue,
} from "./types.js";

const PG_LSN_RE = /^[0-9A-Fa-f]+\/[0-9A-Fa-f]+$/;
const FATAL_TIMEOUT_CODES = new Set(["25P03", "25P04"]);

export interface ScopeEntryResult {
  readonly nowUtc: PgInstant;
  readonly runtimeContext: ScopeRuntimeContext;
  readonly actorRole?: string | undefined;
  readonly auditId?: string | undefined;
}

export interface ReadTraceEvent {
  readonly operation: string;
  readonly label: string;
  readonly sql: string;
  readonly redactedParams: readonly unknown[];
  readonly phase?: "envelope" | "body" | undefined;
}

export interface RunReadOptions {
  readonly strategy?: ProjectionStrategy | undefined;
  /** Reserved for read-your-writes replica routing (validated PG LSN `X/Y`). */
  readonly minLsn?: string | undefined;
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

function mapReadSqlState(code: string | undefined): ReadFailure | undefined {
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

export async function applyLocalApplicationName(
  conn: PgConnection,
  operation: string,
  applicationName: string | boolean | undefined,
  onEnvelopeQuery: () => void,
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<void> {
  if (applicationName === undefined || applicationName === false) return;
  const resolved = (applicationName === true ? `pgcanon:${operation}` : applicationName).slice(
    0,
    63,
  );
  const sql = `/* pgcanon:op=${operation}.application_name */ SELECT pg_catalog.set_config('application_name', $1::text, true)`;
  onTrace?.({
    operation,
    label: `${operation}.application_name`,
    sql,
    redactedParams: [resolved],
    phase: "envelope",
  });
  onEnvelopeQuery();
  await conn.query(sql, [resolved]);
}

export async function enterScopeOnConn(
  conn: PgConnection,
  scope: AnyScope,
  operation: string,
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<ScopeEntryResult | null> {
  switch (scope.kind) {
    case "user": {
      const sql = `/* pgcanon:op=${operation}.enter_user */
         SELECT now_utc, user_id::text AS user_id
           FROM app.enter_user($1::uuid)`;
      onTrace?.({
        operation,
        label: `${operation}.enter_user`,
        sql,
        redactedParams: [scope.userId],
        phase: "envelope",
      });
      const res = await conn.query<{
        readonly now_utc: string;
        readonly user_id: string;
      }>(sql, [scope.userId]);
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_user.now_utc"),
        runtimeContext: { userId: row.user_id },
      };
    }

    case "tenant": {
      const sql = `/* pgcanon:op=${operation}.enter_tenant_user */
         SELECT now_utc, actor_role
           FROM app.enter_tenant_user($1::uuid, $2::uuid, $3::text[])`;
      onTrace?.({
        operation,
        label: `${operation}.enter_tenant_user`,
        sql,
        redactedParams: [scope.tenantId, scope.userId, scope.requiredRoles ?? null],
        phase: "envelope",
      });
      const res = await conn.query<{
        readonly now_utc: string;
        readonly actor_role: string;
      }>(sql, [scope.tenantId, scope.userId, scope.requiredRoles ?? null]);
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_tenant_user.now_utc"),
        runtimeContext: { tenantId: scope.tenantId, userId: scope.userId },
        actorRole: row.actor_role,
      };
    }

    case "share": {
      const sql = `/* pgcanon:op=${operation}.enter_share_token */
         SELECT now_utc, tenant_id::text AS tenant_id, proposal_id::text AS proposal_id
           FROM app.enter_share_token($1::text)`;
      onTrace?.({
        operation,
        label: `${operation}.enter_share_token`,
        sql,
        redactedParams: ["[REDACTED]"],
        phase: "envelope",
      });
      const res = await conn.query<{
        readonly now_utc: string;
        readonly tenant_id: string;
        readonly proposal_id: string;
      }>(sql, [scope.token]);
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_share_token.now_utc"),
        runtimeContext: { tenantId: row.tenant_id, shareProposalId: row.proposal_id },
      };
    }

    case "invite": {
      const sql = `/* pgcanon:op=${operation}.enter_invitation */
         SELECT now_utc, tenant_id::text AS tenant_id, invitation_id::text AS invitation_id
           FROM app.enter_invitation($1::uuid, $2::text)`;
      onTrace?.({
        operation,
        label: `${operation}.enter_invitation`,
        sql,
        redactedParams: [scope.userId, "[REDACTED]"],
        phase: "envelope",
      });
      const res = await conn.query<{
        readonly now_utc: string;
        readonly tenant_id: string;
        readonly invitation_id: string;
      }>(sql, [scope.userId, scope.token]);
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_invitation.now_utc"),
        runtimeContext: {
          tenantId: row.tenant_id,
          userId: scope.userId,
          inviteId: row.invitation_id,
        },
      };
    }

    case "worker": {
      const res = await conn.query<{ readonly now_utc: string }>(
        `/* pgcanon:op=${operation}.enter_worker */
         SELECT now_utc FROM app.enter_worker($1::text)`,
        [scope.actor],
      );
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_worker.now_utc"),
        runtimeContext: { actor: scope.actor },
      };
    }

    case "system": {
      const res = await conn.query<{
        readonly now_utc: string;
        readonly audit_id: string;
      }>(
        `/* pgcanon:op=${operation}.enter_tenant_system */
         SELECT now_utc, audit_id::text AS audit_id
           FROM app.enter_tenant_system($1::uuid, $2::text, $3::text)`,
        [scope.tenantId, scope.actor, scope.reason],
      );
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_tenant_system.now_utc"),
        runtimeContext: { tenantId: scope.tenantId, actor: scope.actor },
        auditId: row.audit_id,
      };
    }

    case "guest": {
      const res = await conn.query<{ readonly now_utc: string }>(
        `/* pgcanon:op=${operation}.enter_guest */
         SELECT now_utc FROM app.enter_guest()`,
      );
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_guest.now_utc"),
        runtimeContext: {},
      };
    }

    case "actor": {
      const res = await conn.query<{ readonly now_utc: string }>(
        `/* pgcanon:op=${operation}.enter_actor */
         SELECT now_utc FROM app.enter_actor($1::uuid)`,
        [scope.actorId],
      );
      const row = res.rows[0];
      if (row === undefined) return null;
      return {
        nowUtc: assertCanonicalPgInstant(row.now_utc, "enter_actor.now_utc"),
        runtimeContext: { actor: scope.actorId, userId: scope.actorId },
      };
    }

    default:
      return assertNever(scope);
  }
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

async function runWithReadRetries<TValue>(
  driver: PgDriver,
  scope: AnyScope,
  config: {
    readonly operation: string;
    readonly isolationLevel: "READ COMMITTED" | "REPEATABLE READ";
    readonly maxRetries: number;
    readonly applicationName?: string | boolean | undefined;
    readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
  },
  body: (
    conn: PgConnection,
    entry: ScopeEntryResult,
    onBodyQuery: () => void,
  ) => Promise<ReadResult<TValue>>,
): Promise<RunReadResult<TValue>> {
  const accessMode = scope.kind === "system" ? "READ WRITE" : "READ ONLY";
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;

  for (let attempt = 0; attempt <= config.maxRetries; attempt += 1) {
    const conn: PgLeasedConnection = await driver.connect();
    let destroyOnRelease = false;
    let txOpen = false;
    try {
      envelopeRoundTrips += 1;
      await conn.query(
        `/* pgcanon:op=${config.operation} */ BEGIN ISOLATION LEVEL ${config.isolationLevel} ${accessMode}`,
      );
      txOpen = true;

      await applyLocalApplicationName(
        conn,
        config.operation,
        config.applicationName,
        () => {
          envelopeRoundTrips += 1;
        },
        config.onTrace,
      );

      envelopeRoundTrips += 1;
      const entry = await enterScopeOnConn(conn, scope, config.operation, config.onTrace);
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
        if (error.code === "40001" && attempt < config.maxRetries) {
          continue;
        }
        const mapped = mapReadSqlState(error.code);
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
      conn.release(destroyOnRelease);
    }
  }

  return {
    status: "failed",
    reason: { kind: "Contended", code: "40001" },
    metrics: { envelopeRoundTrips, bodyRoundTrips },
  };
}

/**
 * Executes one `Projection` under an operation-owned transaction:
 * - `strategy: "lateral"` -> `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`
 *   (or `READ WRITE` on primary for audited `asSystem(actor).forTenant(...)` reads)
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

  return await runWithReadRetries<TOutput>(
    driver,
    validScope,
    {
      operation: projection.name,
      isolationLevel,
      maxRetries: options?.maxRetries ?? 2,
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
  );
}

/**
 * Declaratively executes multiple projections in one consistent
 * `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` transaction (or `READ WRITE`
 * for audited `asSystem` tenant reads) with zero callback boilerplate.
 */
export async function runAll<TEntries extends RunAllEntries>(
  driver: PgDriver,
  scope: AnyScope,
  entries: TEntries,
  options?: Omit<RunReadOptions, "strategy"> & { readonly operation?: string },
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

  const operation = options?.operation ?? `runAll(${pairs.map(([k]) => k).join(",")})`;

  return await runWithReadRetries<RunAllOutput<TEntries>>(
    driver,
    validScope,
    {
      operation,
      isolationLevel: "REPEATABLE READ",
      maxRetries: options?.maxRetries ?? 2,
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
