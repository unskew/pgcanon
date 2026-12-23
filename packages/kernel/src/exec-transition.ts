/**
 * Core invariant: Operation-owned `Transition` executor implementing the fixed
 * 9-phase lifecycle (`validate` -> `BEGIN` -> `enter_*` -> advisory receipt lock
 * -> receipt lookup -> anchor/peer locks -> body/effects -> receipt insert ->
 * `COMMIT`) and all 4 derived verbs (`apply`, `can`, `canApply`, `preview`).
 */

import type { PgConnection, PgDriver, PgLeasedConnection, RoundTripMetrics } from "@pgcanon/core";
import {
  type AnyScope,
  assertValidScope,
  classifyInsufficientPrivilege,
  isConnectionLossError,
  isPgDatabaseError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";
import {
  applyLocalApplicationName,
  enterScopeOnConn,
  FATAL_TIMEOUT_CODES,
  insertCommandReceiptWithCanonicalJson,
  isSessionLossBeforeCommit,
  type KernelReceiptDescriptor,
  lockAndLookupReceipt,
  prepareScopedTransaction,
  type ReceiptQueryObserver,
  type ScopeEntryResult,
  type SystemAuditTicket,
  securityBreachToThrow,
  serializeReceiptOutcome,
} from "@pgcanon/tx/internal";
import { planLockOrderWithIndices } from "./compile-write.js";
import { executeTransitionBody } from "./exec-effects.js";
import {
  assertCounterAnchorsLocked,
  executeLocksOnConn,
  getBackendPidOnConn,
} from "./exec-locks.js";
import { runProjectionOnConn } from "./exec-read.js";
import {
  actorRoleSatisfies,
  assertCommitTag,
  commitOutcomeUnknown,
  intersectRequiredRoles,
  mapWriteSqlState,
  resolveReceiptStore,
  rollbackAfterDurableOutcome,
  throwIfSessionEnded,
  toKernelReceiptDescriptor,
} from "./exec-transition-core.js";
import {
  assertOperationLabel,
  assertSqlIdentifier,
  opComment,
  ParamCollector,
} from "./format-sql.js";
import { validateStandardSchema } from "./standard-schema.js";
import type { ReadFailure, TransitionFailure } from "./types/kernel-result-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  AnyTransition,
  CanEvaluationResult,
  DerivedCanAnchorSpec,
  Transition,
  TransitionContext,
  TransitionRunOptions,
  TransitionRunResult,
} from "./types/transition-types.js";

export type { AtomicStep } from "./exec-atomic.js";
export { atomic, unsafeSql } from "./exec-atomic.js";

const PREDICATE_TOKEN_RE = /'(?:''|[^'])*'|\$([a-z_][a-z0-9_]*)\b/gi;

function addPredicateParam(params: ParamCollector, value: unknown, name: string): string {
  if (typeof value === "bigint") {
    return params.add(value.toString(), "bigint", false);
  }
  if (typeof value === "number") {
    return Number.isInteger(value)
      ? params.add(String(value), "bigint", false)
      : params.add(String(value), "numeric", false);
  }
  if (typeof value === "boolean") {
    return params.add(value, "boolean", false);
  }
  if (typeof value === "string") {
    return params.add(value, "text", false);
  }
  if (value === null) {
    return params.add(null, "text", false);
  }
  throw new PgCanonInvariantError(
    "PGCANON_MISSING_PREDICATE_PARAM",
    `Unsupported value type for derivedCanAnchors parameter "$${name}"`,
  );
}

async function evaluateDerivedCanAnchors<
  TInput,
  TValue,
  TGuard extends string,
  TConstraint extends string,
>(
  conn: PgConnection,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  anchors: readonly DerivedCanAnchorSpec<TInput, TGuard>[],
  ctx: {
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly target: Partial<TInput>;
  },
  onBodyQuery: () => void,
): Promise<CanEvaluationResult<TGuard> | null> {
  for (const anchor of anchors) {
    const rawWhere = anchor.where(ctx);
    if (rawWhere === null) continue;
    const inv = transition.graph.spec.invariants.find(
      (i) => i.kind === "counterOnAnchor" && i.name === anchor.invariantName,
    );
    if (inv === undefined || inv.kind !== "counterOnAnchor") {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_INVARIANT",
        `Transition "${transition.name}" references unknown counterOnAnchor invariant "${anchor.invariantName}"`,
      );
    }
    const tbl = transition.graph.tables[inv.anchorTable];
    if (tbl === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Invariant "${inv.name}" references unknown anchor table "${inv.anchorTable}"`,
      );
    }

    const params = new ParamCollector();
    const whereClauses: string[] = [];
    const seenCols = new Set<string>();

    if (
      tbl.scope.kind === "tenant" &&
      (ctx.scope.kind === "tenant" || ctx.scope.kind === "system") &&
      ctx.runtime.tenantId !== undefined
    ) {
      const tenantCol = tbl.scope.tenantKey ?? (tbl.columns["tenant_id"] ? "tenant_id" : undefined);
      if (tenantCol !== undefined && tbl.columns[tenantCol] !== undefined) {
        const provided = rawWhere[tenantCol];
        if (provided !== undefined && provided !== ctx.runtime.tenantId) {
          throw new PgCanonInvariantError(
            "PGCANON_CROSS_TENANT_WHERE",
            `derivedCanAnchors "${inv.name}" passed ${tenantCol} outside active scope`,
          );
        }
        const pTenant = params.add(ctx.runtime.tenantId, "uuid", false);
        whereClauses.push(`${assertSqlIdentifier(tenantCol, "tenantCol")} = ${pTenant}`);
        seenCols.add(tenantCol);
      }
    }

    for (const [colName, val] of Object.entries(rawWhere)) {
      if (seenCols.has(colName)) continue;
      const colDef = tbl.columns[colName];
      if (colDef === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_COLUMN",
          `derivedCanAnchors "${inv.name}" references unknown column "${tbl.name}.${colName}"`,
        );
      }
      if (val === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNDEFINED_PARAM",
          `derivedCanAnchors "${inv.name}" bound undefined for column "${tbl.name}.${colName}"`,
        );
      }
      const ident = assertSqlIdentifier(colName, "whereCol");
      if (val === null) {
        whereClauses.push(`${ident} IS NULL`);
      } else {
        const p = params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive);
        whereClauses.push(`${ident} = ${p}`);
      }
    }

    const boundRaw = anchor.params !== undefined ? anchor.params(ctx) : undefined;
    if (anchor.params !== undefined && boundRaw === null) {
      continue;
    }
    const bound = boundRaw ?? {};
    const boundPlaceholders = new Map<string, string>();
    const predicateSql = inv.readPredicateSql.replace(
      PREDICATE_TOKEN_RE,
      (match: string, name: string | undefined) => {
        if (name === undefined) {
          return match;
        }
        const existing = boundPlaceholders.get(name);
        if (existing !== undefined) {
          return existing;
        }
        if (!(name in bound) || bound[name] === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_MISSING_PREDICATE_PARAM",
            `Invariant "${inv.name}" readPredicateSql requires parameter "$${name}" for transition "${transition.name}"`,
          );
        }
        const placeholder = addPredicateParam(params, bound[name], name);
        boundPlaceholders.set(name, placeholder);
        return placeholder;
      },
    );

    const sql = `${opComment(`${transition.name}.can.${inv.name}`)}
SELECT COALESCE((${predicateSql}), false)::text AS allowed
  FROM ${tbl.schema}.${tbl.name}${whereClauses.length > 0 ? `\n WHERE ${whereClauses.join(" AND ")}` : ""}
 LIMIT 2`;
    onBodyQuery();
    const res = await conn.query<{ readonly allowed: string | null }>(sql, params.params);
    if (res.rows.length > 1) {
      throw new PgCanonInvariantError(
        "PGCANON_AMBIGUOUS_CAN_ANCHOR",
        `derivedCanAnchors "${inv.name}" for transition "${transition.name}" matched more than one row on "${tbl.schema}.${tbl.name}"`,
      );
    }
    const row = res.rows[0];
    if (row === undefined) {
      return { allowed: false, reason: { kind: "NotFound" } };
    }
    if (row.allowed !== "t" && row.allowed !== "true") {
      return {
        allowed: false,
        reason: {
          kind: "GuardFailed",
          guard: anchor.guard,
          ...(anchor.detail !== undefined ? { detail: anchor.detail } : {}),
        },
      };
    }
  }
  return null;
}

async function executeTransition<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: TInput,
  mode: "apply",
  options?: TransitionRunOptions,
): Promise<TransitionRunResult<TValue, TGuard, TConstraint>>;
async function executeTransition<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: TInput,
  mode: "preview",
  options?: TransitionRunOptions,
): Promise<
  (
    | { readonly status: "previewed"; readonly value: TValue }
    | { readonly status: "replayed"; readonly value: TValue; readonly receiptId: string }
    | { readonly status: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
  ) & { readonly metrics: RoundTripMetrics }
>;
async function executeTransition<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  input: TInput,
  mode: "apply" | "preview",
  options?: TransitionRunOptions,
): Promise<
  | TransitionRunResult<TValue, TGuard, TConstraint>
  | ((
      | { readonly status: "previewed"; readonly value: TValue }
      | { readonly status: "replayed"; readonly value: TValue; readonly receiptId: string }
      | { readonly status: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
    ) & { readonly metrics: RoundTripMetrics })
> {
  const validScope = assertValidScope(scope);
  assertOperationLabel(transition.name);
  if (!transition.scopes.includes(validScope.kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_NOT_ALLOWED",
      `Transition "${transition.name}" allows scopes [${transition.scopes.join(", ")}], received "${validScope.kind}"`,
    );
  }

  // D1: caller `requireRole(...)` roles are INTERSECTED with `transition.requiredRoles`
  // (never replace them); the DB entry function then enforces the intersection.
  const effectiveScope = intersectRequiredRoles(validScope, transition.requiredRoles);
  if (effectiveScope === null) {
    return {
      status: "rejected",
      reason: { kind: "Forbidden" },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  const receiptStore = resolveReceiptStore(transition.graph);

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
  let systemTicket: SystemAuditTicket | undefined;
  let commitUncertain = false;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let conn: PgLeasedConnection | undefined;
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
    const receiptObserver: ReceiptQueryObserver = {
      operation: transition.name,
      onTrace: options?.onTrace,
      onEnvelopeQuery: onEnvelope,
      onBodyQuery: onBody,
    };

    try {
      conn = await driver.connect();
      // Phase 1b (system scope): pre-committed audit ticket, issued once per operation.
      const plan = await prepareScopedTransaction(conn, effectiveScope, transition.name, {
        readOnly: false,
        ticket: systemTicket,
        onEnvelopeQuery: onEnvelope,
        onTrace: options?.onTrace,
      });
      systemTicket = plan.ticket;

      // Phase 2: Explicit isolation level on every BEGIN.
      onEnvelope();
      await conn.query(
        `${opComment(`${transition.name}${mode === "preview" ? ".preview" : ""}`)} BEGIN ISOLATION LEVEL ${transition.isolation} READ WRITE`,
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
        plan.ticket,
      );
      if (entry === null) {
        onEnvelope();
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "rejected",
          reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "NotFound" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      // D1: re-verify the DB-resolved actor role against the transition's own roles.
      if (!actorRoleSatisfies(transition, effectiveScope.kind, entry.actorRole)) {
        onEnvelope();
        await conn.query("ROLLBACK");
        txOpen = false;
        return {
          status: "rejected",
          reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "Forbidden" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      const activeConn = conn;
      const hookCtx = { getBackendPid: () => getBackendPidOnConn(activeConn) };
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
          receiptStore,
        );
        const lookup = await lockAndLookupReceipt(
          conn,
          receiptDesc,
          (w) => transition.output.fromWire(w) as TValue,
          { preview: mode === "preview", observer: receiptObserver },
        );
        if (lookup.kind === "contended") {
          onEnvelope();
          await conn.query("ROLLBACK");
          txOpen = false;
          return {
            status: "rejected",
            reason: commitUncertain
              ? { kind: "CommitUnknown" }
              : { kind: "Contended", code: "55P03" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "conflict") {
          commitUncertain = false;
          onEnvelope();
          destroyOnRelease = !(await rollbackAfterDurableOutcome(conn));
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: idem.key },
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

      assertCounterAnchorsLocked(
        transition as AnyTransition,
        rawLocks,
        effectiveScope.kind,
        entry.runtimeContext,
      );
      const orderedPlan = planLockOrderWithIndices(transition.graph, rawLocks, {
        strictDeclaredOrder: true,
      });
      const orderedLocks = orderedPlan.map((item) => item.lock);

      if (orderedPlan.length > 0) {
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
        const rowsByDeclaredOrder: (readonly Readonly<Record<string, string | null>>[])[] =
          new Array(rawLocks.length);
        for (let i = 0; i < orderedPlan.length; i += 1) {
          const item = orderedPlan[i];
          const rows = lockOutcome.rows[i];
          if (item !== undefined && rows !== undefined) {
            rowsByDeclaredOrder[item.originalIndex] = rows;
          }
        }
        lockedRows = rowsByDeclaredOrder;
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
        { heldLocks: orderedLocks, effectiveIsolation: transition.isolation },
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
          status: "previewed",
          value: bodyOutcome.value,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      let receiptId: string | undefined;
      let appliedValue = bodyOutcome.value;
      if (receiptDesc !== undefined && fingerprint !== undefined) {
        const wireOutcome = transition.output.toWire(bodyOutcome.value as never);
        const serializedOutcome = serializeReceiptOutcome(wireOutcome);
        transition.output.fromWire(JSON.parse(serializedOutcome));
        const insertedReceipt = await insertCommandReceiptWithCanonicalJson(
          conn,
          receiptDesc,
          fingerprint,
          serializedOutcome,
          receiptObserver,
        );
        receiptId = insertedReceipt.id;
        appliedValue = transition.output.fromWire(
          JSON.parse(insertedReceipt.outcomeJson),
        ) as TValue;
      }

      await options?.testHooks?.beforeCommit?.(hookCtx);

      throwIfSessionEnded(conn);
      commitSent = true;
      onEnvelope();
      const commitRes = await conn.query("COMMIT");
      txOpen = false;
      // U7: PostgreSQL answers COMMIT on an aborted transaction with tag ROLLBACK (no error).
      assertCommitTag(commitRes, transition.name);
      commitUncertain = false;

      // D12: the WAL position is read AFTER COMMIT on the same connection, so it is
      // >= the commit record (safe for replica read-your-writes routing).
      let commitLsn: string | undefined;
      if (options?.includeCommitLsn === true) {
        try {
          onEnvelope();
          const lsnRes = await conn.query<{ readonly lsn: string }>(
            `${opComment(`${transition.name}.commit_lsn`)} SELECT pg_catalog.pg_current_wal_lsn()::text AS lsn`,
          );
          commitLsn = lsnRes.rows[0]?.lsn;
        } catch (lsnError) {
          // Committed already: never misreport the outcome; omit commitLsn instead.
          if (isConnectionLossError(lsnError)) destroyOnRelease = true;
        }
      }

      return {
        status: "applied",
        value: appliedValue,
        ...(receiptId !== undefined ? { receiptId } : {}),
        ...(commitLsn !== undefined ? { commitLsn } : {}),
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      const breach = securityBreachToThrow(error);
      if (breach !== undefined) {
        // U2: aborted, never-rolled-back transaction -> destroy, never return to the pool.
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

      // Before COMMIT, an 08xxx at ERROR is an ordinary error and 57P05 ends the session.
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
          error.constraint === receiptStore.uniqueConstraint &&
          attempt < maxRetries
        ) {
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
        const mapped = mapWriteSqlState<TGuard, TConstraint>(error, transition.onConstraint);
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
): Promise<
  (
    | { readonly status: "previewed"; readonly value: TValue }
    | { readonly status: "replayed"; readonly value: TValue; readonly receiptId: string }
    | { readonly status: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
  ) & { readonly metrics: RoundTripMetrics }
> {
  return await executeTransition(driver, transition, scope, input, "preview", options);
}

/** Verb 2: Derived read-only `can` check (`READ COMMITTED READ ONLY`, zero locks). */
export async function can<TInput, TValue, TGuard extends string, TConstraint extends string>(
  driver: PgDriver,
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  scope: AnyScope,
  target: Partial<NoInfer<TInput>>,
): Promise<
  (
    | { readonly status: "ok"; readonly value: CanEvaluationResult<TGuard> }
    | {
        readonly status: "failed";
        readonly reason: Exclude<ReadFailure, { readonly kind: "ReplicaLag" }>;
      }
  ) & { readonly metrics: RoundTripMetrics }
> {
  const validScope = assertValidScope(scope);
  assertOperationLabel(transition.name);
  if (!transition.scopes.includes(validScope.kind)) {
    return {
      status: "ok",
      value: { allowed: false, reason: { kind: "Forbidden" } },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  // D1: intersect caller roles with transition roles (empty intersection -> Forbidden).
  const effectiveScope = intersectRequiredRoles(validScope, transition.requiredRoles);
  if (effectiveScope === null) {
    return {
      status: "ok",
      value: { allowed: false, reason: { kind: "Forbidden" } },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  const operation = assertOperationLabel(`${transition.name}.can`);
  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const conn = await driver.connect();
  let txOpen = false;
  let destroyOnRelease = false;

  try {
    // U6: system scope attaches a pre-committed audit ticket so `READ ONLY` works.
    const plan = await prepareScopedTransaction(conn, effectiveScope, operation, {
      readOnly: true,
      onEnvelopeQuery: onEnvelope,
    });
    onEnvelope();
    await conn.query(
      `${opComment(operation)} BEGIN ISOLATION LEVEL READ COMMITTED ${plan.accessMode}`,
    );
    txOpen = true;

    onEnvelope();
    const entry = await enterScopeOnConn(conn, effectiveScope, operation, undefined, plan.ticket);
    if (entry === null) {
      onEnvelope();
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        status: "ok",
        value: { allowed: false, reason: { kind: "NotFound" } },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    if (!actorRoleSatisfies(transition, effectiveScope.kind, entry.actorRole)) {
      onEnvelope();
      await conn.query("ROLLBACK");
      txOpen = false;
      return {
        status: "ok",
        value: { allowed: false, reason: { kind: "Forbidden" } },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    }

    let result: CanEvaluationResult<TGuard> = { allowed: true };
    const canCtx = {
      scope: effectiveScope,
      runtime: entry.runtimeContext,
      actorRole: entry.actorRole,
      target,
    };
    if (
      transition.spec.derivedCanAnchors !== undefined &&
      transition.spec.derivedCanAnchors.length > 0
    ) {
      const anchorOutcome = await evaluateDerivedCanAnchors(
        conn,
        transition,
        transition.spec.derivedCanAnchors,
        canCtx,
        () => {
          bodyRoundTrips += 1;
        },
      );
      if (anchorOutcome !== null) {
        result = anchorOutcome;
      }
    }
    if (result.allowed && transition.spec.evaluateCan !== undefined) {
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
          async readProjection(projection, params, opts) {
            return await runProjectionOnConn(conn, projection, effectiveScope, params, {
              strategy: opts?.strategy,
              runtimeContext: entry.runtimeContext,
              onBodyQuery: () => {
                bodyRoundTrips += 1;
              },
            });
          },
        },
        ...canCtx,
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
    const breach = securityBreachToThrow(error);
    if (breach !== undefined) {
      destroyOnRelease = true;
      txOpen = false;
      throw breach;
    }
    if (isConnectionLossError(error)) {
      destroyOnRelease = true;
      txOpen = false;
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
    if (isPgDatabaseError(error)) {
      if (error.code === "P0002") {
        return {
          status: "ok",
          value: { allowed: false, reason: { kind: "NotFound" } },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (error.code === "P0403") {
        return {
          status: "ok",
          value: { allowed: false, reason: { kind: "Forbidden" } },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }
      if (error.code === "42501") {
        if (classifyInsufficientPrivilege(error) === "misconfig") {
          throw toPrivilegeMisconfigError(error);
        }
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
    safeReleaseConnection(conn, destroyOnRelease);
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
