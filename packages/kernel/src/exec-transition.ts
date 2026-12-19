/**
 * Core invariant: Operation-owned `Transition` executor implementing the fixed
 * 9-phase lifecycle (`validate` -> `BEGIN` -> `enter_*` -> advisory receipt lock
 * -> receipt lookup -> anchor/peer locks -> body/effects -> receipt insert ->
 * `COMMIT`) and all 4 derived verbs (`apply`, `can`, `canApply`, `preview`).
 */

import { planLockOrder } from "./compile-write.js";
import type { PgDriver, PgLeasedConnection } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { applyLocalApplicationName, enterScopeOnConn, type ScopeEntryResult } from "./exec-read.js";
import {
  insertCommandReceipt,
  type KernelReceiptDescriptor,
  lockAndLookupReceipt,
} from "./exec-receipts.js";
import {
  assertCounterAnchorsLocked,
  assertNotSecurityBreach,
  executeLocksOnConn,
  executeTransitionBody,
  FATAL_TIMEOUT_CODES,
  getBackendPidOnConn,
  isSocketOrConnectionDrop,
  mapWriteSqlState,
  RECEIPT_UNIQUE_CONSTRAINT,
  toKernelReceiptDescriptor,
} from "./exec-transition-core.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import { validateStandardSchema } from "./types/standard-schema.js";
import type {
  AnyTransition,
  CanEvaluationResult,
  Transition,
  TransitionContext,
  TransitionRunOptions,
  TransitionRunResult,
} from "./types/transition-types.js";
import type { ReadResult, RoundTripMetrics, TransitionFailure } from "./types.js";

export type { AtomicStep } from "./exec-atomic.js";
export { atomic, unsafeSql } from "./exec-atomic.js";

async function executeTransition<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: TInput,
  mode: "apply" | "preview",
  options?: TransitionRunOptions,
): Promise<TransitionRunResult<TValue, TGuard, TConstraint>> {
  const validScope = assertValidScope(scope);
  if (!transition.scopes.includes(validScope.kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_NOT_ALLOWED",
      `Transition "${transition.name}" allows scopes [${transition.scopes.join(", ")}], received "${validScope.kind}"`,
    );
  }

  const effectiveScope: AnyScope =
    validScope.kind === "tenant" &&
    validScope.requiredRoles === undefined &&
    transition.requiredRoles !== undefined &&
    transition.requiredRoles.length > 0
      ? validScope.requireRole(...transition.requiredRoles)
      : validScope;

  // Phase 1: Pre-BEGIN Standard Schema validation (0 DB connections held).
  let validatedInput = input;
  if (transition.inputSchema !== undefined) {
    const check = await validateStandardSchema(transition.inputSchema, input);
    if (!check.ok) {
      return {
        status: "rejected",
        reason: { kind: "InvalidInput", issues: check.issues },
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      };
    }
    validatedInput = check.value;
  }

  const maxRetries = options?.maxRetries ?? (mode === "preview" ? 0 : 2);
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const conn: PgLeasedConnection = await driver.connect();
    let destroyOnRelease = false;
    let txOpen = false;
    let commitSent = false;
    let isKeyedIdempotent = false;

    const onEnvelope = (): void => {
      envelopeRoundTrips += 1;
    };
    const onBody = (): void => {
      bodyRoundTrips += 1;
    };

    try {
      // Phase 2: Explicit isolation level on every BEGIN.
      onEnvelope();
      await conn.query(
        `/* pgcanon:op=${transition.name}${mode === "preview" ? ".preview" : ""} */ BEGIN ISOLATION LEVEL ${transition.isolation} READ WRITE`,
      );
      txOpen = true;

      const lockTimeoutMs = options?.lockTimeoutMs ?? (mode === "preview" ? 500 : undefined);
      if (lockTimeoutMs !== undefined) {
        onEnvelope();
        await conn.query("SELECT pg_catalog.set_config('lock_timeout', $1::text, true)", [
          `${lockTimeoutMs}ms`,
        ]);
      }

      await applyLocalApplicationName(
        conn,
        transition.name,
        options?.applicationName,
        onEnvelope,
        options?.onTrace,
      );

      // Phase 3: Scope entry returning DB canonical `nowUtc`.
      onEnvelope();
      const entry: ScopeEntryResult | null = await enterScopeOnConn(
        conn,
        effectiveScope,
        transition.name,
        options?.onTrace,
      );
      if (entry === null) {
        onEnvelope();
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "rejected",
          reason: { kind: "NotFound" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      const hookCtx = { getBackendPid: () => getBackendPidOnConn(conn) };
      await options?.testHooks?.afterEntry?.(hookCtx);

      // Phases 4–5: Advisory idempotency lock + receipt lookup.
      let receiptDesc: KernelReceiptDescriptor | undefined;
      let fingerprint: string | undefined;
      const idem = transition.spec.idempotency?.({
        scope: effectiveScope,
        runtime: entry.runtimeContext,
        input: validatedInput,
      });
      if (idem !== undefined) {
        isKeyedIdempotent = true;
        receiptDesc = toKernelReceiptDescriptor(
          effectiveScope,
          entry.runtimeContext,
          transition.name,
          idem,
        );
        const lookup = await lockAndLookupReceipt(
          conn,
          receiptDesc,
          (w) => transition.output.fromWire(w) as TValue,
          { preview: mode === "preview", onEnvelopeQuery: onEnvelope, onBodyQuery: onBody },
        );
        if (lookup.kind === "contended") {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "Contended", code: "55P03" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "conflict") {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: idem.key },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "replay") {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "replayed",
            value: lookup.value,
            receiptId: lookup.receiptId,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        fingerprint = lookup.fingerprint;
      }

      const txCtx: TransitionContext<TInput> = {
        scope: effectiveScope,
        runtime: entry.runtimeContext,
        input: validatedInput,
        actorRole: entry.actorRole,
        now: entry.nowUtc,
      };

      // Phases 6–7: Anchor pre-locks + row/peer locks in topological + lockOrder order.
      let lockedRows: readonly (readonly Readonly<Record<string, string | null>>[])[] = [];
      const rawLocks =
        transition.spec.tier === "sql"
          ? (transition.spec.locks?.(txCtx) ?? [])
          : transition.spec.tier === "locked"
            ? transition.spec.locks(txCtx)
            : [];

      assertCounterAnchorsLocked(transition as AnyTransition, rawLocks, effectiveScope.kind);
      const orderedLocks = planLockOrder(transition.graph, rawLocks, {
        strictDeclaredOrder: true,
      });

      if (orderedLocks.length > 0) {
        const lockOutcome = await executeLocksOnConn(
          conn,
          transition as AnyTransition,
          orderedLocks,
          effectiveScope,
          entry.runtimeContext,
          onBody,
          options?.onTrace,
        );
        if (!lockOutcome.ok) {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: lockOutcome.reason,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        lockedRows = lockOutcome.rows;
      }
      await options?.testHooks?.afterAnchorLock?.(hookCtx);

      // Phase 8: Body / Effects.
      const bodyOutcome = await executeTransitionBody(
        conn,
        transition,
        txCtx,
        lockedRows,
        mode,
        onBody,
        options?.onTrace,
      );

      if (bodyOutcome.kind === "rejected") {
        onEnvelope();
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "rejected",
          reason: bodyOutcome.reason,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      // Phase 9: Preview (SET CONSTRAINTS ALL IMMEDIATE once -> ROLLBACK) vs Apply (receipt -> COMMIT).
      if (mode === "preview") {
        onEnvelope();
        await conn.query("SET CONSTRAINTS ALL IMMEDIATE");
        await options?.testHooks?.beforeCommit?.(hookCtx);
        onEnvelope();
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "applied",
          value: bodyOutcome.value,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      let receiptId: string | undefined;
      if (receiptDesc !== undefined && fingerprint !== undefined) {
        receiptId = await insertCommandReceipt(
          conn,
          receiptDesc,
          fingerprint,
          transition.output.toWire(bodyOutcome.value as never),
          onBody,
        );
      }

      await options?.testHooks?.beforeCommit?.(hookCtx);

      let commitLsn: string | undefined;
      if (options?.includeCommitLsn === true) {
        onEnvelope();
        const lsnRes = await conn.query<{ readonly lsn: string }>(
          "SELECT pg_catalog.pg_current_wal_lsn()::text AS lsn",
        );
        commitLsn = lsnRes.rows[0]?.lsn;
      }

      commitSent = true;
      onEnvelope();
      await conn.query("COMMIT");
      txOpen = false;

      return {
        status: "applied",
        value: bodyOutcome.value,
        ...(receiptId !== undefined ? { receiptId } : {}),
        ...(commitLsn !== undefined ? { commitLsn } : {}),
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      assertNotSecurityBreach(error);

      const isDrop = isSocketOrConnectionDrop(error);
      if (isDrop) {
        destroyOnRelease = true;
        txOpen = false;
        if (!commitSent) {
          if (attempt < maxRetries) continue;
          return {
            status: "rejected",
            reason: { kind: "Contended", code: "40001" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (isKeyedIdempotent && attempt < maxRetries) {
          continue;
        }
        return {
          status: "rejected",
          reason: { kind: "CommitUnknown" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      if (txOpen) {
        try {
          if (!isPgDatabaseError(error) || !FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
            onEnvelope();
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
          error.code === "23505" &&
          error.constraint === RECEIPT_UNIQUE_CONSTRAINT &&
          attempt < maxRetries
        ) {
          continue;
        }
        if ((error.code === "40001" || error.code === "40P01") && attempt < maxRetries) {
          continue;
        }
        const mapped = mapWriteSqlState<TGuard, TConstraint>(error, transition.onConstraint);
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

  return {
    status: "rejected",
    reason: { kind: "Contended", code: "40001" },
    metrics: { envelopeRoundTrips, bodyRoundTrips },
  };
}

/** Verb 1: Full operation-owned execution (`BEGIN ... COMMIT`). */
export async function apply<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: NoInfer<TInput>,
  options?: TransitionRunOptions,
): Promise<TransitionRunResult<TValue, TGuard, TConstraint>> {
  return await executeTransition(driver, transition, scope, input, "apply", options);
}

/** Verb 4: Speculative execution (`BEGIN ... SET CONSTRAINTS ALL IMMEDIATE ... ROLLBACK`). */
export async function preview<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: NoInfer<TInput>,
  options?: TransitionRunOptions,
): Promise<TransitionRunResult<TValue, TGuard, TConstraint>> {
  return await executeTransition(driver, transition, scope, input, "preview", options);
}

/** Verb 2: Derived read-only `can` check (`READ COMMITTED READ ONLY`, zero locks). */
export async function can<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  target: Partial<NoInfer<TInput>>,
): Promise<ReadResult<CanEvaluationResult<TGuard>> & { readonly metrics: RoundTripMetrics }> {
  const validScope = assertValidScope(scope);
  if (!transition.scopes.includes(validScope.kind)) {
    return {
      status: "ok",
      value: { allowed: false, reason: { kind: "Forbidden" } },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const conn = await driver.connect();
  let txOpen = false;
  let destroyOnRelease = false;

  try {
    envelopeRoundTrips += 1;
    await conn.query(
      `/* pgcanon:op=${transition.name}.can */ BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`,
    );
    txOpen = true;

    envelopeRoundTrips += 1;
    const entry = await enterScopeOnConn(conn, validScope, `${transition.name}.can`);
    if (entry === null) {
      envelopeRoundTrips += 1;
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        status: "ok",
        value: { allowed: false, reason: { kind: "NotFound" } },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    if (
      transition.requiredRoles !== undefined &&
      transition.requiredRoles.length > 0 &&
      entry.actorRole !== undefined &&
      !transition.requiredRoles.includes(entry.actorRole)
    ) {
      envelopeRoundTrips += 1;
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        status: "ok",
        value: { allowed: false, reason: { kind: "Forbidden" } },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    let result: CanEvaluationResult<TGuard> = { allowed: true };
    if (transition.spec.evaluateCan !== undefined) {
      result = await transition.spec.evaluateCan({
        read: {
          async query<TRow = Readonly<Record<string, string | null>>>(
            sql: string,
            params?: readonly unknown[],
          ): Promise<readonly TRow[]> {
            bodyRoundTrips += 1;
            const res = await conn.query<TRow>(sql, params);
            return res.rows;
          },
        },
        scope: validScope,
        runtime: entry.runtimeContext,
        actorRole: entry.actorRole,
        target,
      });
    }

    envelopeRoundTrips += 1;
    await conn.query("ROLLBACK");
    txOpen = false;
    return {
      status: "ok",
      value: result,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    assertNotSecurityBreach(error);
    if (txOpen) {
      await conn.query("ROLLBACK").catch(() => {
        destroyOnRelease = true;
      });
    }
    if (isPgDatabaseError(error)) {
      if (error.code === "P0002") {
        return {
          status: "ok",
          value: { allowed: false, reason: { kind: "NotFound" } },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (error.code === "42501") {
        return {
          status: "ok",
          value: { allowed: false, reason: { kind: "Forbidden" } },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (error.code === "57014" || error.code === "25P03" || error.code === "25P04") {
        if (FATAL_TIMEOUT_CODES.has(error.code)) destroyOnRelease = true;
        return {
          status: "failed",
          reason: { kind: "TimedOut", code: error.code },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
    }
    throw error;
  } finally {
    conn.release(destroyOnRelease);
  }
}

/** Verb 3: Pre-BEGIN input validation + read-only `can` evaluation returning all failures. */
export async function canApply<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: NoInfer<TInput>,
): Promise<{
  readonly allowed: boolean;
  readonly reasons: readonly TransitionFailure<TGuard, TConstraint>[];
  readonly detail?: Readonly<Record<string, unknown>> | undefined;
  readonly metrics: RoundTripMetrics;
}> {
  const reasons: TransitionFailure<TGuard, TConstraint>[] = [];
  let validatedInput = input;
  if (transition.inputSchema !== undefined) {
    const check = await validateStandardSchema(transition.inputSchema, input);
    if (!check.ok) {
      return {
        allowed: false,
        reasons: [{ kind: "InvalidInput", issues: check.issues }],
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      };
    }
    validatedInput = check.value;
  }

  const canRes = await can(driver, transition, scope, validatedInput as Partial<TInput>);
  if (canRes.status === "failed") {
    return {
      allowed: false,
      reasons: [canRes.reason],
      metrics: canRes.metrics,
    };
  }
  if (!canRes.value.allowed) {
    reasons.push(canRes.value.reason);
  }
  return {
    allowed: reasons.length === 0,
    reasons,
    detail: canRes.value.detail,
    metrics: canRes.metrics,
  };
}
