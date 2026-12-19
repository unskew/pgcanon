/**
 * Core invariant: Shared write-execution helpers for `Transition` runners —
 * SQLSTATE/constraint mapping, security breach & fatal-timeout classification,
 * counter/footprint anchor verification (declared anchor keys + write-lock
 * strength, zero domain literals), lock execution, and poison-tracked 3-tier
 * (`sql` / `locked` / `definer`) body execution that verifies every executed
 * effect stays inside `touchesTables` and never reports a swallowed failure
 * or a zero-row OCC update as `applied`.
 */

import { compileCteStatement, compileEffect, compileLockStatement } from "./compile-write.js";
import type { PgConnection, PgQueryResult } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { type KernelReceiptDescriptor, mintUuidV7 } from "./exec-receipts.js";
import { assertQualifiedFunctionName, ParamCollector } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { Graph } from "./types/graph-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  AnyTransition,
  CanReadExecutor,
  CteStageSpec,
  EffectNode,
  IdempotencyDescriptor,
  LockSpec,
  SqlTraceEvent,
  Transition,
  TransitionContext,
  TransitionIsolation,
} from "./types/transition-types.js";
import type { TransitionFailure } from "./types.js";

export const FATAL_TIMEOUT_CODES = new Set(["25P03", "25P04"]);

/** Default receipt table + `UNIQUE NULLS NOT DISTINCT` idempotency constraint name. */
export const DEFAULT_RECEIPT_TABLE = "public.command_receipts";
export const RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_idempotency_unique";

export interface ReceiptStoreConfig {
  /** Schema-qualified receipt table (`schema.table`). */
  readonly table: string;
  /** Unique constraint whose `23505` signals a concurrent receipt insert (safe replay retry). */
  readonly uniqueConstraint: string;
}

const QUALIFIED_TABLE_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const PLAIN_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;

/**
 * Resolves the receipt store from the optional Graph-level
 * `receipts: { table?, uniqueConstraint? }` declaration (validated identifiers),
 * defaulting to `public.command_receipts` / `command_receipts_idempotency_unique`.
 */
export function resolveReceiptStore(graph: Graph): ReceiptStoreConfig {
  const declared = (graph.spec as { readonly receipts?: unknown }).receipts;
  if (declared === undefined) {
    return { table: DEFAULT_RECEIPT_TABLE, uniqueConstraint: RECEIPT_UNIQUE_CONSTRAINT };
  }
  if (typeof declared !== "object" || declared === null) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      "Graph receipts declaration must be an object { table?, uniqueConstraint? }",
    );
  }
  const { table, uniqueConstraint } = declared as {
    readonly table?: unknown;
    readonly uniqueConstraint?: unknown;
  };
  const resolvedTable = table === undefined ? DEFAULT_RECEIPT_TABLE : table;
  const resolvedConstraint =
    uniqueConstraint === undefined ? RECEIPT_UNIQUE_CONSTRAINT : uniqueConstraint;
  if (typeof resolvedTable !== "string" || !QUALIFIED_TABLE_RE.test(resolvedTable)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Graph receipts.table must be a schema-qualified lower-case identifier, got ${JSON.stringify(resolvedTable)}`,
    );
  }
  if (typeof resolvedConstraint !== "string" || !PLAIN_IDENT_RE.test(resolvedConstraint)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Graph receipts.uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(resolvedConstraint)}`,
    );
  }
  return { table: resolvedTable, uniqueConstraint: resolvedConstraint };
}

/** Asserts PostgreSQL answered `COMMIT` with the `COMMIT` command tag (never `ROLLBACK`). */
export function assertCommitTag(res: PgQueryResult<unknown>, operation: string): void {
  if (res.command !== "COMMIT") {
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_COMMIT_TAG",
      `COMMIT for "${operation}" answered command tag ${JSON.stringify(res.command ?? null)} (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
    );
  }
}

/**
 * Enforces `transition.requiredRoles` on the role actually resolved by the DB
 * entry function. Applies to tenant scope (the only scope with tenant roles);
 * a missing actor role under tenant scope fails closed.
 */
export function actorRoleSatisfies(
  transition: Pick<AnyTransition, "requiredRoles">,
  scopeKind: AnyScope["kind"],
  actorRole: string | undefined,
): boolean {
  const required = transition.requiredRoles;
  if (required === undefined || required.length === 0) return true;
  if (scopeKind !== "tenant") return true;
  return actorRole !== undefined && required.includes(actorRole);
}

/**
 * Intersects caller `requireRole(...)` roles with `transition.requiredRoles`.
 * Returns `null` when the intersection is empty (statically `Forbidden`).
 */
export function intersectRequiredRoles(
  scope: AnyScope,
  transitionRoles: readonly string[] | undefined,
): AnyScope | null {
  if (scope.kind !== "tenant" || transitionRoles === undefined || transitionRoles.length === 0) {
    return scope;
  }
  const callerRoles = scope.requiredRoles;
  const effective =
    callerRoles === undefined
      ? [...transitionRoles]
      : callerRoles.filter((r) => transitionRoles.includes(r));
  if (effective.length === 0) return null;
  return scope.requireRole(...effective);
}

export function mapWriteSqlState<TGuard extends string, TConstraint extends string>(
  error: unknown,
  onConstraint: Readonly<Record<string, TConstraint>>,
): TransitionFailure<TGuard, TConstraint> | undefined {
  if (!isPgDatabaseError(error)) return undefined;
  if (
    (error.code === "23505" || error.code === "23503" || error.code === "23514") &&
    error.constraint !== undefined
  ) {
    const mapped = onConstraint[error.constraint];
    if (mapped !== undefined) {
      return { kind: "ConstraintViolation", code: mapped, constraint: error.constraint };
    }
  }
  switch (error.code) {
    case "P0002":
      return { kind: "NotFound" };
    case "42501":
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

export function toKernelReceiptDescriptor(
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  transitionName: string,
  idem: IdempotencyDescriptor,
  store: ReceiptStoreConfig = {
    table: DEFAULT_RECEIPT_TABLE,
    uniqueConstraint: RECEIPT_UNIQUE_CONSTRAINT,
  },
): KernelReceiptDescriptor {
  if (scope.kind !== "tenant" && scope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_RECEIPT_SCOPE",
      `Idempotency receipts require tenant or system scope, got "${scope.kind}"`,
    );
  }
  const tenantId = runtime.tenantId;
  if (tenantId === undefined) {
    throw new PgCanonInvariantError("PGCANON_MISSING_TENANT_ID", "Missing tenantId for receipt");
  }
  const principalKey =
    idem.scope === "shared"
      ? null
      : scope.kind === "tenant"
        ? `user:${scope.userId}`
        : `actor:${scope.actor}`;
  return {
    tenantId,
    scopeKind: scope.kind,
    principalKey,
    transitionName,
    idempotencyKey: idem.key,
    canonicalInput: idem.canonicalInput,
    outcomeSchemaVersion: idem.outcomeSchemaVersion ?? 1,
    table: store.table,
  };
}

const ANCHOR_PLACEHOLDER_RE = /<([a-z_]+)>/g;

/** Resolves `<tenant_id>` / `<user_id>` / `<actor>` placeholders in a declared footprint anchor. */
export function resolveFootprintAnchorKey(
  template: string,
  runtime: ScopeRuntimeContext,
  footprintName: string,
): string {
  return template.replace(ANCHOR_PLACEHOLDER_RE, (_match, name: string) => {
    const value =
      name === "tenant_id"
        ? runtime.tenantId
        : name === "user_id"
          ? runtime.userId
          : name === "actor"
            ? runtime.actor
            : undefined;
    if (value === undefined || value === "") {
      throw new PgCanonInvariantError(
        "PGCANON_FOOTPRINT_ANCHOR_TEMPLATE",
        `Footprint "${footprintName}" anchor placeholder <${name}> cannot be resolved in this scope`,
      );
    }
    return value;
  });
}

const WRITE_LOCK_STRENGTHS = new Set(["FOR NO KEY UPDATE", "FOR UPDATE"]);

function lockStrengthOf(lock: Exclude<LockSpec, { readonly kind: "advisoryLock" }>): string {
  return lock.kind === "scopeLock" ? (lock.strength ?? "FOR NO KEY UPDATE") : lock.strength;
}

/**
 * Verifies declared anchors BEFORE any lock is taken (zero domain literals):
 * - `counterOnAnchor`: touching `sourceTable` requires a row lock on `anchorTable`
 *   with write strength (`FOR NO KEY UPDATE` / `FOR UPDATE`, never `FOR SHARE`).
 * - `footprint` (under `READ COMMITTED`): touching any covered table requires the
 *   declared anchor. Advisory anchors (`advisory:<key template>`) must match the
 *   resolved key exactly; writers of the aggregate root (`covers[0]`) must hold it
 *   exclusively, writers of other covered tables may hold it `shared`. Table anchors
 *   (`table:<name>` or `<name>`) require a row lock on that table (write strength
 *   for aggregate-root writers).
 */
export function assertCounterAnchorsLocked(
  transition: AnyTransition,
  locks: readonly LockSpec[],
  scopeKind: AnyScope["kind"],
  runtime: ScopeRuntimeContext,
  effectiveIsolation: TransitionIsolation = transition.isolation,
): void {
  if (transition.tier === "definer" || scopeKind === "invite") return;
  const rowLocks = locks.filter(
    (l): l is Exclude<LockSpec, { readonly kind: "advisoryLock" }> => l.kind !== "advisoryLock",
  );
  const advisoryLocks = locks.filter(
    (l): l is Extract<LockSpec, { readonly kind: "advisoryLock" }> => l.kind === "advisoryLock",
  );
  const touches = new Set(transition.touchesTables);

  for (const inv of transition.graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor") {
      if (!touches.has(inv.sourceTable)) continue;
      const anchorLocks = rowLocks.filter((l) => l.table === inv.anchorTable);
      if (anchorLocks.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_ANCHOR_LOCK",
          `Transition "${transition.name}" touches counter-covered table "${inv.sourceTable}" without pre-locking anchor "${inv.anchorTable}"`,
        );
      }
      if (!anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(lockStrengthOf(l)))) {
        throw new PgCanonInvariantError(
          "PGCANON_WEAK_ANCHOR_LOCK",
          `Transition "${transition.name}" locks counter anchor "${inv.anchorTable}" without write strength (FOR NO KEY UPDATE / FOR UPDATE required, FOR SHARE allows concurrent counter writers)`,
        );
      }
      continue;
    }

    if (inv.kind !== "footprint" || effectiveIsolation === "SERIALIZABLE") continue;
    const touchedCovered = inv.covers.filter((t) => touches.has(t));
    if (touchedCovered.length === 0) continue;
    const writesAggregateRoot = inv.covers[0] !== undefined && touches.has(inv.covers[0]);

    if (inv.anchor.startsWith("advisory:")) {
      const expectedKey = resolveFootprintAnchorKey(
        inv.anchor.slice("advisory:".length),
        runtime,
        inv.name,
      );
      const matching = advisoryLocks.filter((l) => l.key === expectedKey);
      if (matching.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_FOOTPRINT_ANCHOR",
          `Transition "${transition.name}" touches footprint "${inv.name}" tables [${touchedCovered.join(", ")}] without acquiring advisory anchor "${inv.anchor}" (expected key ${JSON.stringify(expectedKey)})`,
        );
      }
      if (writesAggregateRoot && !matching.some((l) => l.shared !== true)) {
        throw new PgCanonInvariantError(
          "PGCANON_SHARED_FOOTPRINT_ANCHOR",
          `Transition "${transition.name}" writes footprint "${inv.name}" aggregate root "${inv.covers[0] ?? ""}" and must hold advisory anchor "${inv.anchor}" exclusively (not shared)`,
        );
      }
      continue;
    }

    const anchorTable = inv.anchor.startsWith("table:")
      ? inv.anchor.slice("table:".length)
      : inv.anchor;
    const anchorLocks = rowLocks.filter((l) => l.table === anchorTable);
    if (anchorLocks.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_FOOTPRINT_ANCHOR",
        `Transition "${transition.name}" touches footprint "${inv.name}" tables [${touchedCovered.join(", ")}] without locking anchor table "${anchorTable}"`,
      );
    }
    if (
      writesAggregateRoot &&
      !anchorLocks.some((l) => WRITE_LOCK_STRENGTHS.has(lockStrengthOf(l)))
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_WEAK_ANCHOR_LOCK",
        `Transition "${transition.name}" writes footprint "${inv.name}" aggregate root and must lock anchor table "${anchorTable}" with write strength`,
      );
    }
  }
}

export async function getBackendPidOnConn(conn: PgConnection): Promise<number> {
  const res = await conn.query<{ readonly pid: string }>(
    "SELECT pg_catalog.pg_backend_pid()::text AS pid",
  );
  return Number.parseInt(res.rows[0]?.pid ?? "0", 10);
}

export async function executeLocksOnConn(
  conn: PgConnection,
  transition: AnyTransition,
  orderedLocks: readonly LockSpec[],
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  onBodyQuery: () => void,
  onTrace?: (event: SqlTraceEvent) => void,
): Promise<
  | {
      readonly ok: true;
      readonly rows: readonly (readonly Readonly<Record<string, string | null>>[])[];
    }
  | { readonly ok: false; readonly reason: { readonly kind: "NotFound" } }
> {
  const lockedRows: (readonly Readonly<Record<string, string | null>>[])[] = [];
  for (const lock of orderedLocks) {
    const stmt = compileLockStatement(transition.graph, lock, scope, runtime, transition.name);
    onTrace?.({
      operation: transition.name,
      label: stmt.label,
      sql: stmt.sql,
      redactedParams: stmt.redactedParams,
      phase: "body",
    });
    onBodyQuery();
    const res = await conn.query<Readonly<Record<string, string | null>>>(stmt.sql, stmt.params);
    if (lock.kind === "scopeLock") {
      // Default `assertExactlyOne: true` (fail closed); opt out explicitly for NotFound semantics.
      const assertExactlyOne = lock.assertExactlyOne ?? true;
      if (assertExactlyOne && res.rows.length !== 1) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_CARDINALITY",
          `scopeLock on "${lock.table}" expected exactly 1 row, got ${String(res.rows.length)}`,
        );
      }
      if (!assertExactlyOne && res.rows.length === 0) {
        return { ok: false, reason: { kind: "NotFound" } };
      }
    }
    lockedRows.push(res.rows);
  }
  return { ok: true, rows: lockedRows };
}

type BodyOutcome<TValue, TGuard extends string, TConstraint extends string> =
  | { readonly kind: "applied"; readonly value: TValue }
  | { readonly kind: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> };

function assertTouchDeclared(transition: AnyTransition, table: string, via: string): void {
  if (!transition.touchesTables.includes(table)) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDECLARED_TOUCH",
      `Transition "${transition.name}" writes "${table}" via ${via} but declares touchesTables [${transition.touchesTables.join(", ")}]`,
    );
  }
}

export async function executeTransitionBody<
  TInput,
  TValue,
  TGuard extends string,
  TConstraint extends string,
>(
  conn: PgConnection,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  txCtx: TransitionContext<TInput>,
  lockedRows: readonly (readonly Readonly<Record<string, string | null>>[])[],
  mode: "apply" | "preview",
  onBodyQuery: () => void,
  onTrace?: (event: SqlTraceEvent) => void,
): Promise<BodyOutcome<TValue, TGuard, TConstraint>> {
  const anyTransition = transition as AnyTransition;

  // Poison tracking: the first failed statement aborts the PostgreSQL transaction.
  // Even if author code swallows it, the body can never report `applied`.
  let poison: { readonly error: unknown } | undefined;
  let staleRejection: TransitionFailure<TGuard, TConstraint> | undefined;
  const tracked: PgConnection = {
    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      if (poison !== undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_POISONED_TRANSACTION",
          `Transition "${transition.name}" issued SQL after a failed statement aborted the transaction`,
          { cause: poison.error },
        );
      }
      try {
        return await conn.query<TRow>(sql, params);
      } catch (error) {
        poison = { error };
        throw error;
      }
    },
  };

  const finish = (
    outcome: BodyOutcome<TValue, TGuard, TConstraint>,
  ): BodyOutcome<TValue, TGuard, TConstraint> => {
    if (poison !== undefined) throw poison.error;
    if (staleRejection !== undefined) return { kind: "rejected", reason: staleRejection };
    return outcome;
  };

  const lookupStale = async (
    effect: Extract<EffectNode, { readonly kind: "update" }>,
    expected: number,
  ): Promise<TransitionFailure<TGuard, TConstraint>> => {
    const column = effect.expectedVersion?.column ?? "";
    const stmt = compileLockStatement(
      transition.graph,
      {
        kind: "scopeLock",
        table: effect.table,
        where: effect.where,
        strength: "FOR SHARE",
        assertExactlyOne: false,
        selectColumns: [column],
      },
      txCtx.scope,
      txCtx.runtime,
      `${transition.name}.stale_version`,
    );
    onTrace?.({
      operation: transition.name,
      label: stmt.label,
      sql: stmt.sql,
      redactedParams: stmt.redactedParams,
      phase: "body",
    });
    onBodyQuery();
    const res = await tracked.query<Readonly<Record<string, string | null>>>(stmt.sql, stmt.params);
    const raw = res.rows[0]?.[column];
    if (raw === undefined || raw === null) return { kind: "NotFound" };
    const current = Number.parseInt(raw, 10);
    return { kind: "StaleVersion", expected, current: Number.isFinite(current) ? current : -1 };
  };

  const runEffect = async (
    effect: EffectNode,
  ): Promise<readonly Readonly<Record<string, string | null>>[]> => {
    assertTouchDeclared(anyTransition, effect.table, `runEffect(${effect.kind})`);
    const queries = compileEffect(
      transition.graph,
      effect,
      txCtx.scope,
      txCtx.runtime,
      transition.name,
    );
    let lastRows: readonly Readonly<Record<string, string | null>>[] = [];
    let lastRowCount: number | null = null;
    for (const q of queries) {
      onTrace?.({
        operation: transition.name,
        label: q.label,
        sql: q.sql,
        redactedParams: q.redactedParams,
        phase: "body",
      });
      onBodyQuery();
      const res = await tracked.query<Readonly<Record<string, string | null>>>(q.sql, q.params);
      lastRows = res.rows;
      lastRowCount = res.rowCount;
    }
    if (
      effect.kind === "update" &&
      effect.expectedVersion !== undefined &&
      (lastRowCount ?? lastRows.length) === 0
    ) {
      staleRejection = await lookupStale(effect, effect.expectedVersion.value);
      throw new PgCanonInvariantError(
        "PGCANON_STALE_VERSION",
        `OCC update on "${effect.table}" matched zero rows at expected ${effect.expectedVersion.column} = ${effect.expectedVersion.value}`,
      );
    }
    return lastRows;
  };

  const readExec: CanReadExecutor = {
    async query<TRow = Readonly<Record<string, string | null>>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<readonly TRow[]> {
      onBodyQuery();
      const res = await tracked.query<TRow>(sql, params);
      return res.rows;
    },
  };

  // Converts the internal OCC signal (thrown out of `runEffect`) into a typed rejection.
  const guard = async (
    body: () => Promise<BodyOutcome<TValue, TGuard, TConstraint>>,
  ): Promise<BodyOutcome<TValue, TGuard, TConstraint>> => {
    try {
      return finish(await body());
    } catch (error) {
      if (poison !== undefined) throw poison.error;
      // A zero-row OCC update (signalled as PGCANON_STALE_VERSION) is a typed rejection,
      // even if author code caught the signal and threw something else.
      if (staleRejection !== undefined) return { kind: "rejected", reason: staleRejection };
      throw error;
    }
  };

  const spec = transition.spec;
  if (spec.tier === "sql") {
    const queryCte = async (
      label: string,
      stages: readonly CteStageSpec[],
      finalSelectSql: string,
      finalParams?: readonly {
        readonly value: unknown;
        readonly pgType: string;
        readonly sensitive?: boolean;
      }[],
    ): Promise<readonly Readonly<Record<string, string | null>>[]> => {
      for (const stage of stages) {
        if (stage.writesTable !== undefined) {
          assertTouchDeclared(anyTransition, stage.writesTable, `queryCte stage "${stage.name}"`);
        }
      }
      const compiled = compileCteStatement(
        transition.graph,
        label,
        stages,
        finalSelectSql,
        finalParams,
      );
      onTrace?.({
        operation: transition.name,
        label: compiled.label,
        sql: compiled.sql,
        redactedParams: compiled.redactedParams,
        phase: "body",
      });
      onBodyQuery();
      const res = await tracked.query<Readonly<Record<string, string | null>>>(
        compiled.sql,
        compiled.params,
      );
      return res.rows;
    };

    return await guard(async () => {
      const result = await spec.execute({
        ...txCtx,
        lockedRows,
        preview: mode === "preview",
        queryCte,
        runEffect,
      });
      return result as BodyOutcome<TValue, TGuard, TConstraint>;
    });
  }

  if (spec.tier === "locked") {
    return await guard(async () => {
      const state = await spec.loadState({ ...txCtx, lockedRows, read: readExec });
      if (state === null) {
        return { kind: "rejected", reason: { kind: "NotFound" } };
      }
      const decision = spec.decide({
        state,
        input: txCtx.input,
        scope: txCtx.scope,
        runtime: txCtx.runtime,
        actorRole: txCtx.actorRole,
        now: txCtx.now,
        newId: () => mintUuidV7(),
      });
      if (
        typeof decision === "object" &&
        decision !== null &&
        "then" in decision &&
        typeof (decision as { readonly then?: unknown }).then === "function"
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_ASYNC_DECIDE",
          `lockedTransition "${transition.name}" decide() must be strictly synchronous and deterministic (returned a Promise)`,
        );
      }

      switch (decision.kind) {
        case "notFound":
          return { kind: "rejected", reason: { kind: "NotFound" } };
        case "forbidden":
          return {
            kind: "rejected",
            reason:
              decision.policy !== undefined
                ? { kind: "Forbidden", policy: decision.policy }
                : { kind: "Forbidden" },
          };
        case "staleVersion":
          return {
            kind: "rejected",
            reason: {
              kind: "StaleVersion",
              expected: decision.expected,
              current: decision.current,
            },
          };
        case "invalidInput":
          return {
            kind: "rejected",
            reason: { kind: "InvalidInput", issues: decision.issues },
          };
        case "guardFailed":
          return {
            kind: "rejected",
            reason: {
              kind: "GuardFailed",
              guard: decision.guard,
              ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
            },
          };
        case "apply": {
          const effectRows: (readonly Readonly<Record<string, string | null>>[])[] = [];
          for (const eff of decision.effects) {
            effectRows.push(await runEffect(eff));
          }
          const value = decision.buildValue({ effectRows, now: txCtx.now }) as TValue;
          return { kind: "applied", value };
        }
      }
    });
  }

  // Tier 3: `definerTransition` — zero-DML SECURITY DEFINER RPC call
  const fnName = assertQualifiedFunctionName(spec.functionName);
  const rawArgs = spec.args(txCtx);
  if (rawArgs.length !== spec.argTypes.length) {
    throw new PgCanonInvariantError(
      "PGCANON_DEFINER_ARITY",
      `definerTransition "${transition.name}" expected ${spec.argTypes.length} args, got ${rawArgs.length}`,
    );
  }
  const params = new ParamCollector();
  const argPlaceholders = rawArgs.map((val, idx) => {
    const pgType = spec.argTypes[idx] ?? "text";
    if (val === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Undefined argument at index ${idx} for ${fnName}`,
      );
    }
    return params.add(val, pgType, false);
  });
  const selectSql = spec.selectColumns.map((c) => `${c.sqlExpr} AS "${c.alias}"`).join(", ");
  const rpcSql = `/* pgcanon:op=${transition.name} */\nSELECT ${selectSql}\n  FROM ${fnName}(${argPlaceholders.join(", ")})`;
  onTrace?.({
    operation: transition.name,
    label: transition.name,
    sql: rpcSql,
    redactedParams: params.redactedParams,
    phase: "body",
  });
  onBodyQuery();
  const res = await tracked.query<Readonly<Record<string, string | null>>>(rpcSql, params.params);
  const row = res.rows[0];
  if (row === undefined) {
    return { kind: "rejected", reason: { kind: "NotFound" } };
  }
  const value = (
    spec.decodeRow !== undefined ? spec.decodeRow(row, txCtx) : transition.output.decodeRow(row)
  ) as TValue;
  return { kind: "applied", value };
}
