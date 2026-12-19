/**
 * Core invariant: Shared write-execution helpers for `Transition` runners —
 * SQLSTATE/constraint mapping, security breach & fatal-timeout classification,
 * counter-anchor verification, lock execution, and 3-tier (`sql` / `locked` /
 * `definer`) body execution.
 */

import { compileCteStatement, compileEffect, compileLockStatement } from "./compile-write.js";
import type { PgConnection } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { type KernelReceiptDescriptor, mintUuidV7 } from "./exec-receipts.js";
import { assertQualifiedFunctionName, ParamCollector } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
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
} from "./types/transition-types.js";
import type { TransitionFailure } from "./types.js";

export const FATAL_TIMEOUT_CODES = new Set(["25P03", "25P04"]);
export const RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_scope_principal_key_unique";

export function assertNotSecurityBreach(error: unknown): void {
  if (isPgDatabaseError(error) && error.code?.startsWith("PGC")) {
    throw new PgCanonInvariantError(
      error.code,
      `Security/kernel invariant breach (${error.code}): ${error.message}`,
      { cause: error },
    );
  }
}

export function isSocketOrConnectionDrop(error: unknown): boolean {
  if (isPgDatabaseError(error)) {
    return (
      error.code === "57P01" ||
      error.code === "57P02" ||
      error.code === "57P03" ||
      error.code === "08006" ||
      error.code === "08003"
    );
  }
  if (error instanceof Error) {
    const msg = error.message.toLowerCase();
    return (
      msg.includes("connection terminated") ||
      msg.includes("econnreset") ||
      msg.includes("socket") ||
      msg.includes("broken pipe") ||
      msg.includes("connection ended")
    );
  }
  return false;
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
    outcomeSchemaVersion: idem.outcomeSchemaVersion,
  };
}

export function assertCounterAnchorsLocked(
  transition: AnyTransition,
  locks: readonly LockSpec[],
  scopeKind: AnyScope["kind"],
): void {
  if (transition.tier === "definer" || scopeKind === "invite") return;
  const lockedTables = new Set(locks.filter((l) => l.kind !== "advisoryLock").map((l) => l.table));
  const advisoryLocked = locks.some((l) => l.kind === "advisoryLock");

  for (const inv of transition.graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor") {
      if (
        transition.touchesTables.includes(inv.sourceTable) &&
        !lockedTables.has(inv.anchorTable)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_ANCHOR_LOCK",
          `Transition "${transition.name}" touches counter-covered table "${inv.sourceTable}" without pre-locking anchor "${inv.anchorTable}"`,
        );
      }
    }
    if (inv.kind === "footprint" && transition.isolation !== "SERIALIZABLE") {
      const touchesCovered = transition.touchesTables.some((t) => inv.covers.includes(t));
      if (touchesCovered && inv.anchor.startsWith("advisory:") && !advisoryLocked) {
        if (
          transition.touchesTables.includes("export_batches") ||
          transition.touchesTables.includes("export_batch_items")
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_MISSING_FOOTPRINT_ANCHOR",
            `Transition "${transition.name}" touches footprint "${inv.name}" without acquiring advisory anchor "${inv.anchor}"`,
          );
        }
      }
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
      if (lock.assertExactlyOne === true && res.rowCount !== 1) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_CARDINALITY",
          `scopeLock on "${lock.table}" expected exactly 1 row, got ${String(res.rowCount)}`,
        );
      }
      if (lock.assertExactlyOne !== true && res.rows.length === 0) {
        return { ok: false, reason: { kind: "NotFound" } };
      }
    }
    lockedRows.push(res.rows);
  }
  return { ok: true, rows: lockedRows };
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
): Promise<
  | { readonly kind: "applied"; readonly value: TValue }
  | { readonly kind: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
> {
  const runEffect = async (
    effect: EffectNode,
  ): Promise<readonly Readonly<Record<string, string | null>>[]> => {
    const queries = compileEffect(
      transition.graph,
      effect,
      txCtx.scope,
      txCtx.runtime,
      transition.name,
    );
    let lastRows: readonly Readonly<Record<string, string | null>>[] = [];
    for (const q of queries) {
      onTrace?.({
        operation: transition.name,
        label: q.label,
        sql: q.sql,
        redactedParams: q.redactedParams,
        phase: "body",
      });
      onBodyQuery();
      const res = await conn.query<Readonly<Record<string, string | null>>>(q.sql, q.params);
      lastRows = res.rows;
    }
    return lastRows;
  };

  const readExec: CanReadExecutor = {
    async query<TRow = Readonly<Record<string, string | null>>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<readonly TRow[]> {
      onBodyQuery();
      const res = await conn.query<TRow>(sql, params);
      return res.rows;
    },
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
      const res = await conn.query<Readonly<Record<string, string | null>>>(
        compiled.sql,
        compiled.params,
      );
      return res.rows;
    };

    const result = await spec.execute({
      ...txCtx,
      lockedRows,
      preview: mode === "preview",
      queryCte,
      runEffect,
    });
    return result as
      | { readonly kind: "applied"; readonly value: TValue }
      | { readonly kind: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> };
  }

  if (spec.tier === "locked") {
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
  const res = await conn.query<Readonly<Record<string, string | null>>>(rpcSql, params.params);
  const row = res.rows[0];
  if (row === undefined) {
    return { kind: "rejected", reason: { kind: "NotFound" } };
  }
  const value = (
    spec.decodeRow !== undefined ? spec.decodeRow(row, txCtx) : transition.output.decodeRow(row)
  ) as TValue;
  return { kind: "applied", value };
}
