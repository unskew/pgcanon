/**
 * Core invariant: Single-tenant lock-hoisting `atomic([...])` composition
 * (`READ COMMITTED`, or `SERIALIZABLE` when any step requires it; canonical
 * upfront lock acquisition; intra-tx snapshot refresh for step `i > 0`; never
 * flipping deferred constraints mid-step) with ONE shared advisory-locked
 * idempotency receipt (step or call-level descriptors must agree; conflicting
 * descriptors fail closed), and the traced `unsafeSql(...)` escape hatch.
 */

import {
  type AnyScope,
  assertValidCodec,
  assertValidScope,
  canonicalJsonStringify,
  isConnectionLossError,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgCodec,
  type PgDriver,
  type PgLeasedConnection,
} from "@pgcanon/core";
import { FATAL_TIMEOUT_CODES, safeReleaseConnection } from "@pgcanon/core/internal";
import {
  applyLocalApplicationName,
  assertReceiptIsolation,
  bindReceiptCodec,
  enterScopeOnConn,
  insertCommandReceiptWithCanonicalJson,
  isReceiptCollision,
  isSessionLossBeforeCommit,
  type LockedIdempotency,
  lockAndLookupReceipt,
  pinIdempotency,
  prepareScopedTransaction,
  type ReceiptQueryObserver,
  type SystemAuditTicket,
  securityBreachToThrow,
  serializeReceiptOutcome,
  validateRetryAndLockTimeout,
} from "@pgcanon/tx/internal";
import { executeTransitionBody } from "./exec-effects.js";
import {
  assertCounterAnchorsLocked,
  executeLocksOnConn,
  snapshotLocks,
  type TableAnchor,
} from "./exec-locks.js";
import {
  actorRoleSatisfies,
  assertCommitTag,
  commitOutcomeUnknown,
  intersectRequiredRoles,
  mapWriteSqlState,
  resolveReceiptStore,
  rollbackAfterDurableOutcome,
  throwIfSessionEnded,
} from "./exec-transition-core.js";
import { assertOperationLabel, opComment } from "./format-sql.js";
import { validateStandardSchema } from "./standard-schema.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  AnyTransition,
  IdempotencyDescriptor,
  LockSpec,
  SqlTraceEvent,
  Transition,
  TransitionContext,
  TransitionIsolation,
  TransitionRunResult,
} from "./types/transition-types.js";

export type AtomicStep<TInput = unknown, TValue = unknown> = readonly [
  transition: Transition<TInput, TValue, string, string>,
  input: TInput,
];

export interface AtomicOptions {
  readonly maxRetries?: number;
  readonly operation?: string;
  readonly applicationName?: string | boolean;
  readonly onTrace?: (event: SqlTraceEvent) => void;
  /** Call-level idempotency descriptor for the whole composition (one shared receipt). */
  readonly idempotency?: IdempotencyDescriptor;
  /**
   * Optional composition-level constraint mapping used to disambiguate commit-time
   * conflicts when multiple steps map the same constraint to different codes.
   * During each step's own execution, that step's `onConstraint` still takes priority.
   */
  readonly onConstraint?: Readonly<Record<string, string>>;
}

/** Highest isolation demanded by any step (`SERIALIZABLE` wins over `READ COMMITTED`). */
export function resolveAtomicIsolation(
  transitions: readonly Pick<AnyTransition, "isolation">[],
): TransitionIsolation {
  return transitions.some((t) => t.isolation === "SERIALIZABLE")
    ? "SERIALIZABLE"
    : "READ COMMITTED";
}

function idempotencyIdentity(idem: IdempotencyDescriptor): string {
  return canonicalJsonStringify({
    key: idem.key,
    scope: idem.scope ?? "principal",
    outcomeSchemaVersion: idem.outcomeSchemaVersion ?? 1,
    canonicalInput: idem.canonicalInput,
  });
}

/**
 * Merges call-level + step-level idempotency descriptors into ONE shared
 * receipt descriptor. Any disagreement fails closed (never silently dropped).
 */
export function resolveAtomicIdempotency(
  opName: string,
  callLevel: IdempotencyDescriptor | undefined,
  stepLevel: readonly { readonly stepIdx: number; readonly idem: IdempotencyDescriptor }[],
): IdempotencyDescriptor | undefined {
  const all = [
    ...(callLevel !== undefined ? [{ source: "options.idempotency", idem: callLevel }] : []),
    ...stepLevel.map((s) => ({ source: `step ${s.stepIdx}`, idem: s.idem })),
  ];
  const first = all[0];
  if (first === undefined) return undefined;
  const identity = idempotencyIdentity(first.idem);
  for (const other of all.slice(1)) {
    if (idempotencyIdentity(other.idem) !== identity) {
      throw new PgCanonInvariantError(
        "PGCANON_ATOMIC_IDEMPOTENCY_CONFLICT",
        `${opName}: ${other.source} declares an idempotency descriptor (key ${JSON.stringify(other.idem.key)}) that conflicts with ${first.source} (key ${JSON.stringify(first.idem.key)}); pass one options.idempotency for the whole composition`,
      );
    }
  }
  return first.idem;
}

/**
 * Single-tenant multi-step atomic composition. Hoists all declared anchor/row
 * locks across steps into phases 6–7 via `planLockOrder`, runs step bodies
 * sequentially without mid-step `SET CONSTRAINTS ALL IMMEDIATE`, and honours
 * step isolation and idempotency (shared receipt keyed on the composition name).
 */
export async function atomic(
  driver: PgDriver,
  scope: AnyScope,
  requestedSteps: readonly AtomicStep[],
  options?: AtomicOptions,
): Promise<TransitionRunResult<readonly unknown[], string, string>> {
  const validScope = assertValidScope(scope);
  const steps = requestedSteps.map(([tr, input]) => [tr, input] as const);
  const primaryGraph = steps[0]?.[0].graph;
  if (primaryGraph === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_ATOMIC",
      "atomic(...) requires at least one step",
    );
  }
  const maxRetries = options?.maxRetries ?? 2;
  const opName = options?.operation ?? `atomic(${steps.map(([t]) => t.name).join("+")})`;
  validateRetryAndLockTimeout(opName, maxRetries, undefined);
  const callIdempotency = options?.idempotency;
  const stepIdempotency = steps.map(([tr]) => tr.spec.idempotency?.bind(tr.spec));
  const outputCodecs = steps.map(([tr]) => bindReceiptCodec(tr.output));
  let lockedIdempotency: LockedIdempotency<typeof outputCodecs> | undefined;

  const validatedInputs: unknown[] = [];
  const explicitOnConstraint = options?.onConstraint ?? {};
  const mergedConstraintMap: Record<string, string> = {};
  for (const [stepIdx, [tr, rawInput]] of steps.entries()) {
    if (!tr.scopes.includes(validScope.kind)) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_NOT_ALLOWED",
        `Step ${stepIdx} ("${tr.name}") does not allow scope "${validScope.kind}"`,
      );
    }
    if (tr.graph !== primaryGraph) {
      throw new PgCanonInvariantError(
        "PGCANON_ATOMIC_MIXED_GRAPH",
        `Step ${stepIdx} ("${tr.name}") belongs to a different Graph; atomic(...) lock planning requires one Graph`,
      );
    }
    assertOperationLabel(tr.name);
    for (const [key, code] of Object.entries(tr.onConstraint)) {
      const existing = Object.hasOwn(mergedConstraintMap, key)
        ? mergedConstraintMap[key]
        : undefined;
      if (
        existing !== undefined &&
        existing !== code &&
        !Object.hasOwn(explicitOnConstraint, key)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_ATOMIC_CONSTRAINT_CONFLICT",
          `atomic(...) constraint mapping conflict for "${key}": earlier step maps it to "${existing}", step ${stepIdx} ("${tr.name}") maps it to "${code}"; pass options.onConstraint to disambiguate`,
        );
      }
      mergedConstraintMap[key] = Object.hasOwn(explicitOnConstraint, key)
        ? (explicitOnConstraint[key] as string)
        : code;
    }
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

  const transitions = steps.map(([t]) => t as AnyTransition);
  let effectiveScope: AnyScope = validScope;
  for (const tr of transitions) {
    const next = intersectRequiredRoles(effectiveScope, tr.requiredRoles);
    if (next === null) {
      return {
        status: "rejected",
        reason: { kind: "Forbidden" },
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      };
    }
    effectiveScope = next;
  }
  const isolation = resolveAtomicIsolation(transitions);
  const mixedIsolation =
    isolation === "SERIALIZABLE" && transitions.some((t) => t.isolation !== "SERIALIZABLE");
  if (callIdempotency !== undefined || stepIdempotency.some((factory) => factory !== undefined)) {
    assertReceiptIsolation(isolation, opName);
  }
  if (isolation === "SERIALIZABLE") {
    for (const tr of transitions) {
      for (const inv of primaryGraph.spec.invariants) {
        if (inv.kind !== "footprint") continue;
        const touched = inv.covers.filter((t) => tr.touchesTables.includes(t));
        if (touched.length === 0) continue;
        if (inv.anchor.startsWith("advisory:")) {
          throw new PgCanonInvariantError(
            "PGCANON_ATOMIC_ISOLATION_CONFLICT",
            `${opName}: step "${tr.name}" touches advisory-anchored footprint "${inv.name}" (${touched.join(", ")}) under SERIALIZABLE (advisory lock wait retains a stale pre-wait snapshot)`,
          );
        }
        if (mixedIsolation) {
          throw new PgCanonInvariantError(
            "PGCANON_ATOMIC_ISOLATION_CONFLICT",
            `${opName}: cannot mix READ COMMITTED and SERIALIZABLE steps when step "${tr.name}" touches footprint "${inv.name}" (${touched.join(", ")})`,
          );
        }
      }
    }
  }
  const sqlOpLabel =
    options?.operation !== undefined
      ? assertOperationLabel(options.operation)
      : assertOperationLabel(`atomic:${steps.map(([t]) => t.name).join(":")}`.slice(0, 200));
  const receiptStore = resolveReceiptStore(primaryGraph);
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  let commitUncertain = false;

  const resolveIdempotency = (runtime: ScopeRuntimeContext): IdempotencyDescriptor | undefined => {
    const stepLevel: { readonly stepIdx: number; readonly idem: IdempotencyDescriptor }[] = [];
    for (let i = 0; i < steps.length; i += 1) {
      const idem = stepIdempotency[i]?.({
        scope: effectiveScope,
        runtime,
        input: validatedInputs[i],
      });
      if (idem !== undefined) stepLevel.push({ stepIdx: i, idem });
    }
    const baseIdem = resolveAtomicIdempotency(opName, callIdempotency, stepLevel);
    if (baseIdem === undefined) return undefined;
    return {
      ...baseIdem,
      canonicalInput: {
        compositionKeyInput: baseIdem.canonicalInput,
        steps: steps.map(([tr], i) => {
          const input = validatedInputs[i];
          return input !== undefined ? { transition: tr.name, input } : { transition: tr.name };
        }),
      },
    };
  };

  const decodeReplay = (wire: unknown): readonly unknown[] => {
    if (!Array.isArray(wire) || wire.length !== steps.length) {
      throw new PgCanonInvariantError(
        "PGCANON_RECEIPT_SHAPE",
        `${opName}: stored receipt outcome is not a ${steps.length}-element step array`,
      );
    }
    return outputCodecs.map((codec, i) => codec.fromWire(wire[i]));
  };

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let conn: PgLeasedConnection | undefined;
    let txOpen = false;
    let commitSent = false;
    let destroyOnRelease = false;
    let insertingReceipt = false;
    const onEnvelope = (): void => {
      envelopeRoundTrips += 1;
    };
    const onBody = (): void => {
      bodyRoundTrips += 1;
    };
    const rollbackWith = async (
      activeConn: PgLeasedConnection,
      reason: Extract<
        TransitionRunResult<readonly unknown[], string, string>,
        { readonly status: "rejected" }
      >["reason"],
    ): Promise<TransitionRunResult<readonly unknown[], string, string>> => {
      onEnvelope();
      await activeConn.query("ROLLBACK");
      txOpen = false;
      return { status: "rejected", reason, metrics: { envelopeRoundTrips, bodyRoundTrips } };
    };

    const receiptObserver: ReceiptQueryObserver = {
      operation: sqlOpLabel,
      onTrace: options?.onTrace,
      onEnvelopeQuery: onEnvelope,
      onBodyQuery: onBody,
    };

    let activeStepConstraintMap: Readonly<Record<string, string>> | undefined;
    try {
      conn = await driver.connect();
      const plan = await prepareScopedTransaction(conn, effectiveScope, sqlOpLabel, {
        readOnly: false,
        ticket: systemTicket,
        onEnvelopeQuery: onEnvelope,
        onTrace: options?.onTrace,
      });
      systemTicket = plan.ticket;

      onEnvelope();
      await conn.query(`${opComment(sqlOpLabel)} BEGIN ISOLATION LEVEL ${isolation} READ WRITE`);
      txOpen = true;

      await applyLocalApplicationName(
        conn,
        sqlOpLabel,
        options?.applicationName,
        onEnvelope,
        options?.onTrace,
      );

      onEnvelope();
      const entry = await enterScopeOnConn(
        conn,
        effectiveScope,
        sqlOpLabel,
        options?.onTrace,
        plan.ticket,
      );
      if (entry === null) {
        return await rollbackWith(
          conn,
          commitUncertain ? { kind: "CommitUnknown" } : { kind: "NotFound" },
        );
      }

      for (const tr of transitions) {
        if (!actorRoleSatisfies(tr, effectiveScope.kind, entry.actorRole)) {
          return await rollbackWith(
            conn,
            commitUncertain ? { kind: "CommitUnknown" } : { kind: "Forbidden" },
          );
        }
      }

      // Shared idempotency receipt (advisory lock + lookup BEFORE any anchor lock).
      lockedIdempotency ??= pinIdempotency(
        effectiveScope,
        entry.runtimeContext,
        opName,
        resolveIdempotency(entry.runtimeContext),
        receiptStore,
        outputCodecs,
      );
      if (lockedIdempotency.hasIdempotency) {
        const { desc: receiptDesc, fingerprint } = lockedIdempotency;
        const lookup = await lockAndLookupReceipt(conn, receiptDesc, decodeReplay, {
          preview: false,
          observer: receiptObserver,
          precomputedFingerprint: fingerprint,
        });
        if (lookup.kind === "contended") {
          return await rollbackWith(
            conn,
            commitUncertain ? { kind: "CommitUnknown" } : { kind: "Contended", code: "55P03" },
          );
        }
        if (lookup.kind === "conflict") {
          commitUncertain = false;
          onEnvelope();
          destroyOnRelease = !(await rollbackAfterDurableOutcome(conn));
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: receiptDesc.idempotencyKey },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "replay") {
          commitUncertain = false;
          onEnvelope();
          destroyOnRelease = !(await rollbackAfterDurableOutcome(conn));
          txOpen = false;
          return {
            status: "replayed",
            value: lookup.value,
            receiptId: lookup.receiptId,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }

      const stepContexts: TransitionContext<unknown>[] = [];
      const stepRawLocks: (readonly LockSpec[])[] = [];
      const anchors: TableAnchor[] = [];

      for (let i = 0; i < steps.length; i += 1) {
        const pair = steps[i];
        if (pair === undefined) continue;
        const [tr] = pair;
        const ctx: TransitionContext<unknown> = {
          scope: effectiveScope,
          runtime: entry.runtimeContext,
          input: validatedInputs[i],
          actorRole: entry.actorRole,
          now: entry.nowUtc,
        };
        stepContexts.push(ctx);
        const rawLocks = snapshotLocks(
          tr.spec.tier === "sql"
            ? (tr.spec.locks?.(ctx) ?? [])
            : tr.spec.tier === "locked"
              ? tr.spec.locks(ctx)
              : [],
        );
        if (mixedIsolation && rawLocks.some((l) => l.kind === "advisoryLock")) {
          throw new PgCanonInvariantError(
            "PGCANON_ATOMIC_ISOLATION_CONFLICT",
            `${opName}: cannot mix READ COMMITTED and SERIALIZABLE steps when step "${tr.name}" acquires an advisoryLock (stale pre-wait snapshot under SERIALIZABLE)`,
          );
        }
        // Footprint exemption only when the WHOLE composition actually runs SERIALIZABLE.
        anchors.push(
          ...assertCounterAnchorsLocked(
            tr as AnyTransition,
            rawLocks,
            effectiveScope.kind,
            entry.runtimeContext,
            isolation,
          ),
        );
        stepRawLocks.push(rawLocks);
      }

      const hoisted = await executeLocksOnConn(
        conn,
        primaryGraph,
        sqlOpLabel,
        stepRawLocks.flat(),
        anchors,
        effectiveScope,
        entry.runtimeContext,
        onBody,
        options?.onTrace,
      );
      if (!hoisted.ok) return await rollbackWith(conn, hoisted.reason);
      const heldLocks = [...hoisted.heldLocks];
      let offset = 0;
      const values: unknown[] = [];
      for (let i = 0; i < steps.length; i += 1) {
        const pair = steps[i];
        const ctx = stepContexts[i];
        if (pair === undefined || ctx === undefined) continue;
        const [tr] = pair;

        const rawLocks = stepRawLocks[i] ?? [];
        let currentLockedRows = hoisted.rows.slice(offset, offset + rawLocks.length);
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
            primaryGraph,
            tr.name,
            rawLocks,
            anchors,
            effectiveScope,
            entry.runtimeContext,
            onBody,
            options?.onTrace,
          );
          if (!refreshed.ok) {
            return await rollbackWith(conn, refreshed.reason);
          }
          currentLockedRows = [...refreshed.rows];
          heldLocks.splice(offset, rawLocks.length, ...refreshed.heldLocks);
        }
        offset += rawLocks.length;

        activeStepConstraintMap = tr.onConstraint;
        const outcome = await executeTransitionBody(
          conn,
          tr,
          ctx,
          currentLockedRows,
          "apply",
          onBody,
          options?.onTrace,
          { heldLocks, anchors, effectiveIsolation: isolation },
        );
        activeStepConstraintMap = undefined;
        if (outcome.kind === "rejected") {
          return await rollbackWith(conn, outcome.reason);
        }
        values.push(outcome.value);
      }

      let receiptId: string | undefined;
      let appliedValues = values;
      if (lockedIdempotency.hasIdempotency) {
        const { desc: receiptDesc, fingerprint, output } = lockedIdempotency;
        const wire = output.map((codec, i) => codec.toWire(values[i] as never));
        const serializedOutcome = serializeReceiptOutcome(wire);
        decodeReplay(JSON.parse(serializedOutcome));
        insertingReceipt = true;
        const insertedReceipt = await insertCommandReceiptWithCanonicalJson(
          conn,
          receiptDesc,
          fingerprint,
          serializedOutcome,
          receiptObserver,
        );
        insertingReceipt = false;
        receiptId = insertedReceipt.id;
        const canonicalWire = JSON.parse(insertedReceipt.outcomeJson) as readonly unknown[];
        appliedValues = [...decodeReplay(canonicalWire)];
      }

      throwIfSessionEnded(conn);
      commitSent = true;
      onEnvelope();
      const commitRes = await conn.query("COMMIT");
      txOpen = false;
      assertCommitTag(commitRes, opName);
      commitUncertain = false;
      return {
        status: "applied",
        value: appliedValues,
        ...(receiptId !== undefined ? { receiptId } : {}),
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      const breach = securityBreachToThrow(error);
      if (breach !== undefined) {
        destroyOnRelease = true;
        txOpen = false;
        if (commitUncertain) {
          return {
            status: "rejected",
            reason: { kind: "CommitUnknown", cause: breach },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        throw breach;
      }
      if (conn === undefined) {
        if (commitUncertain) {
          if (attempt < maxRetries) continue;
          return {
            status: "rejected",
            reason: { kind: "CommitUnknown" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        throw error;
      }
      // Before COMMIT, an 08xxx at ERROR is an ordinary error.
      if (
        (commitSent ? isConnectionLossError(error) : isSessionLossBeforeCommit(error)) ||
        commitOutcomeUnknown(error, commitSent, txOpen)
      ) {
        destroyOnRelease = true;
        txOpen = false;
        if (commitSent) {
          commitUncertain = true;
        }
        if (!commitSent) {
          if (attempt < maxRetries) continue;
          return {
            status: "rejected",
            reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "ConnectionLost" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lockedIdempotency?.hasIdempotency && attempt < maxRetries) continue;
        return {
          status: "rejected",
          reason: { kind: "CommitUnknown" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (txOpen) {
        if (!isPgDatabaseError(error) || !FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
          onEnvelope();
          await conn.query("ROLLBACK").catch(() => {
            destroyOnRelease = true;
          });
        } else {
          destroyOnRelease = true;
        }
        txOpen = false;
      }
      if (isPgDatabaseError(error)) {
        if (isReceiptCollision(error, receiptStore, insertingReceipt) && attempt < maxRetries) {
          continue;
        }
        if ((error.code === "40001" || error.code === "40P01") && attempt < maxRetries) {
          continue;
        }
        if (commitUncertain) {
          return {
            status: "rejected",
            reason: { kind: "CommitUnknown" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        const mapped =
          (activeStepConstraintMap !== undefined
            ? mapWriteSqlState<string, string>(error, activeStepConstraintMap)
            : undefined) ?? mapWriteSqlState<string, string>(error, mergedConstraintMap);
        if (mapped !== undefined) {
          return {
            status: "rejected",
            reason: mapped,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }
      if (commitUncertain) {
        return {
          status: "rejected",
          reason: isPgDatabaseError(error)
            ? { kind: "CommitUnknown" }
            : { kind: "CommitUnknown", cause: error },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      throw error;
    } finally {
      safeReleaseConnection(conn, destroyOnRelease);
    }
  }

  return {
    status: "rejected",
    reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "Contended", code: "40001" },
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

  const operation = assertOperationLabel(options?.operation ?? "unsafe_sql");
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const conn = await driver.connect();
  let txOpen = false;
  let commitSent = false;
  let destroyOnRelease = false;

  try {
    const plan = await prepareScopedTransaction(conn, validScope, operation, {
      readOnly: false,
      onEnvelopeQuery: onEnvelope,
      onTrace: options?.onTrace,
    });
    onEnvelope();
    await conn.query(`${opComment(operation)} BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
    txOpen = true;

    await applyLocalApplicationName(
      conn,
      operation,
      options?.applicationName,
      onEnvelope,
      options?.onTrace,
    );

    onEnvelope();
    const entry = await enterScopeOnConn(
      conn,
      validScope,
      operation,
      options?.onTrace,
      plan.ticket,
    );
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

    const bodySql = `${opComment(operation)}\n${sql}`;
    // Opus L4: the escape-hatch body is always traced; raw params carry no
    // sensitivity metadata, so every value is redacted (fail closed).
    options?.onTrace?.({
      operation,
      label: `${operation}.unsafe_sql`,
      sql: bodySql,
      redactedParams: params.map(() => "[REDACTED]"),
      phase: "body",
    });
    bodyRoundTrips += 1;
    const res = await conn.query<Readonly<Record<string, string | null>>>(bodySql, params);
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
    throwIfSessionEnded(conn);
    commitSent = true;
    const commitRes = await conn.query("COMMIT");
    txOpen = false;
    assertCommitTag(commitRes, operation);
    return {
      status: "applied",
      value: decoded,
      metrics: { envelopeRoundTrips, bodyRoundTrips },
    };
  } catch (error) {
    const breach = securityBreachToThrow(error);
    if (breach !== undefined) {
      destroyOnRelease = true;
      txOpen = false;
      throw breach;
    }
    // Before COMMIT, an 08xxx at ERROR is an ordinary error.
    if (
      (commitSent ? isConnectionLossError(error) : isSessionLossBeforeCommit(error)) ||
      commitOutcomeUnknown(error, commitSent, txOpen)
    ) {
      destroyOnRelease = true;
      return {
        status: "rejected",
        reason: commitSent ? { kind: "CommitUnknown" } : { kind: "ConnectionLost" },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }
    if (txOpen) {
      if (isPgDatabaseError(error) && FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
        destroyOnRelease = true;
      } else {
        await conn.query("ROLLBACK").catch(() => {
          destroyOnRelease = true;
        });
      }
      txOpen = false;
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
    safeReleaseConnection(conn, destroyOnRelease);
  }
}
