/**
 * Core invariant: Single-tenant lock-hoisting `atomic([...])` composition
 * (forced `READ COMMITTED`, canonical upfront lock acquisition, intra-tx
 * snapshot refresh for step `i > 0`, never flipping deferred constraints
 * mid-step) and traced `unsafeSql(...)` escape hatch inside verified scopes.
 */

import { assertValidCodec, type PgCodec } from "./codecs.js";
import { planLockOrder } from "./compile-write.js";
import type { PgDriver } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { applyLocalApplicationName, enterScopeOnConn } from "./exec-read.js";
import {
  assertCounterAnchorsLocked,
  assertNotSecurityBreach,
  executeLocksOnConn,
  executeTransitionBody,
  FATAL_TIMEOUT_CODES,
  isSocketOrConnectionDrop,
  mapWriteSqlState,
} from "./exec-transition-core.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import { validateStandardSchema } from "./types/standard-schema.js";
import type {
  AnyTransition,
  LockSpec,
  SqlTraceEvent,
  Transition,
  TransitionContext,
  TransitionRunResult,
} from "./types/transition-types.js";

export type AtomicStep<TInput = unknown, TValue = unknown> = readonly [
  transition: Transition<TInput, TValue, string, string>,
  input: TInput,
];

/**
 * Single-tenant, forced `READ COMMITTED` multi-step atomic composition.
 * Hoists all declared anchor/row locks across steps into phases 6–7 via
 * `planLockOrder` and runs step bodies sequentially without mid-step
 * `SET CONSTRAINTS ALL IMMEDIATE`.
 */
export async function atomic(
  driver: PgDriver,
  scope: AnyScope,
  steps: readonly AtomicStep[],
  options?: {
    readonly maxRetries?: number;
    readonly operation?: string;
    readonly applicationName?: string | boolean;
    readonly onTrace?: (event: SqlTraceEvent) => void;
  },
): Promise<TransitionRunResult<readonly unknown[], string, string>> {
  const validScope = assertValidScope(scope);
  if (steps.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_ATOMIC",
      "atomic(...) requires at least one step",
    );
  }

  const validatedInputs: unknown[] = [];
  const mergedConstraintMap: Record<string, string> = {};
  for (const [stepIdx, [tr, rawInput]] of steps.entries()) {
    if (!tr.scopes.includes(validScope.kind)) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_NOT_ALLOWED",
        `Step ${stepIdx} ("${tr.name}") does not allow scope "${validScope.kind}"`,
      );
    }
    Object.assign(mergedConstraintMap, tr.onConstraint);
    if (tr.inputSchema !== undefined) {
      const check = await validateStandardSchema(tr.inputSchema, rawInput);
      if (!check.ok) {
        return {
          status: "rejected",
          reason: { kind: "InvalidInput", issues: check.issues },
          metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
        };
      }
      validatedInputs.push(check.value);
    } else {
      validatedInputs.push(rawInput);
    }
  }

  const maxRetries = options?.maxRetries ?? 2;
  const opName = options?.operation ?? `atomic(${steps.map(([t]) => t.name).join("+")})`;
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const conn = await driver.connect();
    let txOpen = false;
    let commitSent = false;
    let destroyOnRelease = false;
    const onEnvelope = (): void => {
      envelopeRoundTrips += 1;
    };
    const onBody = (): void => {
      bodyRoundTrips += 1;
    };

    try {
      onEnvelope();
      await conn.query(
        `/* pgcanon:op=${opName} */ BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`,
      );
      txOpen = true;

      await applyLocalApplicationName(
        conn,
        opName,
        options?.applicationName,
        onEnvelope,
        options?.onTrace,
      );

      onEnvelope();
      const entry = await enterScopeOnConn(conn, validScope, opName, options?.onTrace);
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

      for (const [tr] of steps) {
        if (
          tr.requiredRoles !== undefined &&
          tr.requiredRoles.length > 0 &&
          entry.actorRole !== undefined &&
          !tr.requiredRoles.includes(entry.actorRole)
        ) {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "Forbidden" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }

      const stepContexts: TransitionContext<unknown>[] = [];
      const stepRawLocks: (readonly LockSpec[])[] = [];
      const hoistedLocks: {
        readonly stepIdx: number;
        readonly lockIdx: number;
        readonly lock: LockSpec;
      }[] = [];
      const primaryGraph = steps[0]?.[0].graph;

      for (let i = 0; i < steps.length; i += 1) {
        const pair = steps[i];
        if (pair === undefined) continue;
        const [tr] = pair;
        const ctx: TransitionContext<unknown> = {
          scope: validScope,
          runtime: entry.runtimeContext,
          input: validatedInputs[i],
          actorRole: entry.actorRole,
          now: entry.nowUtc,
        };
        stepContexts.push(ctx);
        const rawLocks =
          tr.spec.tier === "sql"
            ? (tr.spec.locks?.(ctx) ?? [])
            : tr.spec.tier === "locked"
              ? tr.spec.locks(ctx)
              : [];
        assertCounterAnchorsLocked(tr as AnyTransition, rawLocks, validScope.kind);
        stepRawLocks.push(rawLocks);
        for (let li = 0; li < rawLocks.length; li += 1) {
          const lock = rawLocks[li];
          if (lock !== undefined) hoistedLocks.push({ stepIdx: i, lockIdx: li, lock });
        }
      }

      const stepLockedRows: (readonly Readonly<Record<string, string | null>>[])[][] = steps.map(
        () => [],
      );
      if (primaryGraph !== undefined && hoistedLocks.length > 0) {
        const ordered = planLockOrder(
          primaryGraph,
          hoistedLocks.map((h) => h.lock),
        );
        const orderedWithMeta = ordered.map((lock) => {
          const match = hoistedLocks.find((h) => h.lock === lock);
          return { lock, stepIdx: match?.stepIdx ?? 0, lockIdx: match?.lockIdx ?? 0 };
        });

        for (const item of orderedWithMeta) {
          const tr = steps[item.stepIdx]?.[0];
          if (tr === undefined) continue;
          const res = await executeLocksOnConn(
            conn,
            tr as AnyTransition,
            [item.lock],
            validScope,
            entry.runtimeContext,
            onBody,
            options?.onTrace,
          );
          if (!res.ok) {
            onEnvelope();
            await conn.query("ROLLBACK");
            txOpen = false;
            return {
              status: "rejected",
              reason: res.reason,
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }
          const targetArr = stepLockedRows[item.stepIdx];
          if (targetArr !== undefined && res.rows[0] !== undefined) {
            targetArr[item.lockIdx] = res.rows[0];
          }
        }
      }

      const values: unknown[] = [];
      for (let i = 0; i < steps.length; i += 1) {
        const pair = steps[i];
        const ctx = stepContexts[i];
        if (pair === undefined || ctx === undefined) continue;
        const [tr] = pair;

        let currentLockedRows = stepLockedRows[i] ?? [];
        const rawLocks = stepRawLocks[i] ?? [];
        if (
          i > 0 &&
          rawLocks.some(
            (l) =>
              l.kind !== "advisoryLock" &&
              l.selectColumns !== undefined &&
              l.selectColumns.length > 0,
          )
        ) {
          const refreshed = await executeLocksOnConn(
            conn,
            tr as AnyTransition,
            rawLocks,
            validScope,
            entry.runtimeContext,
            onBody,
          );
          if (!refreshed.ok) {
            onEnvelope();
            await conn.query("ROLLBACK");
            txOpen = false;
            return {
              status: "rejected",
              reason: refreshed.reason,
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }
          currentLockedRows = [...refreshed.rows];
        }

        const outcome = await executeTransitionBody(
          conn,
          tr,
          ctx,
          currentLockedRows,
          "apply",
          onBody,
          options?.onTrace,
        );
        if (outcome.kind === "rejected") {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: outcome.reason,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        values.push(outcome.value);
      }

      commitSent = true;
      onEnvelope();
      await conn.query("COMMIT");
      txOpen = false;
      return {
        status: "applied",
        value: values,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      assertNotSecurityBreach(error);
      if (isSocketOrConnectionDrop(error)) {
        destroyOnRelease = true;
        txOpen = false;
        if (!commitSent && attempt < maxRetries) continue;
        return {
          status: "rejected",
          reason: commitSent ? { kind: "CommitUnknown" } : { kind: "Contended", code: "40001" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (txOpen) {
        if (!isPgDatabaseError(error) || !FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
          await conn.query("ROLLBACK").catch(() => {
            destroyOnRelease = true;
          });
        } else {
          destroyOnRelease = true;
        }
        txOpen = false;
      }
      if (isPgDatabaseError(error)) {
        if ((error.code === "40001" || error.code === "40P01") && attempt < maxRetries) {
          continue;
        }
        const mapped = mapWriteSqlState<string, string>(error, mergedConstraintMap);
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

/** Traced write escape hatch strictly inside the verified capability envelope. */
export async function unsafeSql<TValue>(
  driver: PgDriver,
  scope: AnyScope,
  sql: string,
  params: readonly unknown[],
  codec: PgCodec<TValue, unknown>,
  options?: {
    readonly operation?: string;
    readonly applicationName?: string | boolean;
    readonly onTrace?: (event: SqlTraceEvent) => void;
  },
): Promise<TransitionRunResult<readonly TValue[], never, never>> {
  const validScope = assertValidScope(scope);
  assertValidCodec(codec, "unsafeSql");
  for (let i = 0; i < params.length; i += 1) {
    if (params[i] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Undefined parameter at index ${i} in unsafeSql`,
      );
    }
  }

  const operation = options?.operation ?? "unsafe_sql";
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const conn = await driver.connect();
  let txOpen = false;
  let destroyOnRelease = false;

  try {
    envelopeRoundTrips += 1;
    await conn.query(
      `/* pgcanon:op=${operation} */ BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`,
    );
    txOpen = true;

    await applyLocalApplicationName(
      conn,
      operation,
      options?.applicationName,
      () => {
        envelopeRoundTrips += 1;
      },
      options?.onTrace,
    );

    envelopeRoundTrips += 1;
    const entry = await enterScopeOnConn(conn, validScope, operation, options?.onTrace);
    if (entry === null) {
      envelopeRoundTrips += 1;
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        status: "rejected",
        reason: { kind: "NotFound" },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    bodyRoundTrips += 1;
    const res = await conn.query<Readonly<Record<string, string | null>>>(
      `/* pgcanon:op=${operation} */\n${sql}`,
      params,
    );
    const decoded = res.rows.map((row) => {
      const firstVal = Object.values(row)[0];
      if (firstVal === null || firstVal === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSAFE_SQL_NULL",
          "unsafeSql returned NULL column",
        );
      }
      return codec.decode(firstVal);
    });

    envelopeRoundTrips += 1;
    await conn.query("COMMIT");
    txOpen = false;
    return {
      status: "applied",
      value: decoded,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    assertNotSecurityBreach(error);
    if (txOpen) {
      await conn.query("ROLLBACK").catch(() => {
        destroyOnRelease = true;
      });
    }
    const mapped = mapWriteSqlState<never, never>(error, {});
    if (mapped !== undefined) {
      return {
        status: "rejected",
        reason: mapped,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }
    throw error;
  } finally {
    conn.release(destroyOnRelease);
  }
}
