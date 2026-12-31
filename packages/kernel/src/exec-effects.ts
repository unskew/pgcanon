/**
 * Core invariant: Poison-tracked 3-tier (`sql` / `locked` / `definer`)
 * transition body executor that verifies every executed effect stays inside
 * `touchesTables`, rejects async `decide()` callbacks, and never reports a
 * swallowed SQL failure or a zero-row OCC update as `applied`.
 */

import type { PgConnection, PgQueryResult } from "@pgcanon/core";
import { canonicalJsonStringify, PgCanonInvariantError } from "@pgcanon/core";
import { mintUuidV7 } from "@pgcanon/tx/internal";
import { assertReadOnlySql, compileCteStatementWithAnalysis } from "./compile-cte.js";
import { buildTenantWhereForTable, getTableOrThrow, type HeldLock } from "./compile-locks.js";
import { compileEffect, compileLockStatement, createEffectBuilders } from "./compile-write.js";
import { assertCounterAnchorsLocked, type TableAnchor } from "./exec-locks.js";
import { runProjectionOnConn } from "./exec-read.js";
import { assertQualifiedFunctionName, ParamCollector } from "./format-sql.js";
import type { TransitionFailure } from "./types/kernel-result-types.js";
import type {
  AnyTransition,
  CanReadExecutor,
  CteStageSpec,
  EffectNode,
  SqlTraceEvent,
  Transition,
  TransitionContext,
  TransitionIsolation,
} from "./types/transition-types.js";

export type BodyOutcome<TValue, TGuard extends string, TConstraint extends string> =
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

/** The compiler and the anchor check must read the same values, including accessor-backed inputs. */
function snapshotAnchorEffect(request: EffectNode): EffectNode {
  const effect = { ...request };
  switch (effect.kind) {
    case "insert":
      return { ...effect, values: { ...effect.values } };
    case "insertMany":
      return {
        ...effect,
        columns: [...effect.columns],
        rows: effect.rows.map((row) => ({ ...row })),
      };
    case "delete":
      return { ...effect, where: { ...effect.where } };
    case "update":
      return {
        ...effect,
        where: { ...effect.where },
        set: { ...effect.set },
        ...(effect.setExprs === undefined ? {} : { setExprs: { ...effect.setExprs } }),
      };
    case "reconcileChildren":
      return {
        ...effect,
        parentKey: { ...effect.parentKey },
        columns: [...effect.columns],
        rows: effect.rows.map((row) => ({ id: row.id, values: { ...row.values } })),
      };
  }
}

/** The structured write must identify each old and new FK target it can affect. */
function effectAnchorKeys(
  effect: EffectNode,
  columns: readonly string[],
): readonly Readonly<Record<string, unknown>>[] {
  switch (effect.kind) {
    case "insert":
      return [effect.values];
    case "insertMany":
      return effect.rows.map((row) =>
        Object.fromEntries(effect.columns.map((col) => [col, row[col]])),
      );
    case "delete":
      return [effect.where];
    case "update": {
      const next = { ...effect.where };
      for (const col of columns) {
        if (effect.set[col] !== undefined) next[col] = effect.set[col];
        if (effect.setExprs?.[col] !== undefined) next[col] = undefined;
      }
      return [effect.where, next];
    }
    case "reconcileChildren":
      return [
        effect.parentKey,
        ...effect.rows.map((row) => ({
          ...effect.parentKey,
          ...Object.fromEntries(effect.columns.map((col) => [col, row.values[col]])),
        })),
      ];
  }
}

function assertEffectAnchors(
  transition: AnyTransition,
  ctx: TransitionContext<unknown>,
  effect: EffectNode,
  anchors: readonly TableAnchor[],
  locks: readonly HeldLock[],
): void {
  for (const { sourceTable, anchorTable, foreignKey } of anchors) {
    if (sourceTable !== effect.table || foreignKey === undefined) continue;
    const source = getTableOrThrow(transition.graph, sourceTable);
    const anchor = getTableOrThrow(transition.graph, anchorTable);
    const missing = () =>
      new PgCanonInvariantError(
        "PGCANON_MISSING_ANCHOR_LOCK",
        `Transition "${transition.name}" must acquire the "${anchorTable}" row referenced by "${sourceTable}.${foreignKey.name}" before ${effect.kind}`,
      );
    const acquired = new Set<string>();
    for (const lock of locks) {
      if (lock.kind === "advisoryLock" || lock.table !== anchorTable) continue;
      for (const row of lock.acquiredRows ?? []) {
        const key = foreignKey.referencesColumns.map((name) => {
          const column = anchor.columns[name];
          const raw = row[name];
          if (column === undefined || raw == null) throw missing();
          return column.codec.encode(column.codec.decode(raw));
        });
        acquired.add(canonicalJsonStringify(key));
      }
    }
    for (const values of effectAnchorKeys(effect, foreignKey.columns)) {
      const scoped = buildTenantWhereForTable(source, values, ctx.scope, ctx.runtime);
      const target = foreignKey.columns.map((name) => {
        const column = source.columns[name];
        const value = scoped[name];
        if (column === undefined || value == null) throw missing();
        return column.codec.encode(value);
      });
      if (target.length === 0 || !acquired.has(canonicalJsonStringify(target))) throw missing();
    }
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
  options?: {
    readonly heldLocks?: readonly HeldLock[] | undefined;
    readonly anchors?: readonly TableAnchor[];
    readonly effectiveIsolation?: TransitionIsolation | undefined;
  },
): Promise<BodyOutcome<TValue, TGuard, TConstraint>> {
  const anyTransition = transition as AnyTransition;
  const heldLocks = options?.heldLocks;
  const effectiveIsolation = options?.effectiveIsolation ?? transition.isolation;

  // Poison tracking: the first failed statement aborts the PostgreSQL transaction.
  // Even if author code swallows it, the body can never report `applied`.
  let poison: { readonly error: unknown } | undefined;
  let staleRejection: TransitionFailure<TGuard, TConstraint> | undefined;
  // In-flight tracking: prevents COMMIT/ROLLBACK from racing unawaited async ops
  // and rejects executor calls captured and invoked after the body callback exits.
  let inFlight = 0;
  const pendingOps = new Set<Promise<unknown>>();
  let bodyFinished = false;

  const trackOp = <T>(label: string, fn: () => Promise<T>): Promise<T> => {
    if (bodyFinished) {
      return Promise.reject(
        new PgCanonInvariantError(
          "PGCANON_ESCAPED_TRANSACTION",
          `Transition "${transition.name}" invoked ${label} after its callback already returned`,
        ),
      );
    }
    inFlight += 1;
    let inner: Promise<T>;
    try {
      inner = fn();
    } catch (syncError) {
      inFlight -= 1;
      return Promise.reject(syncError);
    }
    const op = inner.finally(() => {
      inFlight -= 1;
      pendingOps.delete(op);
    });
    pendingOps.add(op);
    void op.catch(() => {});
    return op;
  };

  const tracked: PgConnection = {
    query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      return trackOp("tracked.query", async () => {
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
      });
    },
  };

  const finish = async (
    outcome: BodyOutcome<TValue, TGuard, TConstraint>,
  ): Promise<BodyOutcome<TValue, TGuard, TConstraint>> => {
    bodyFinished = true;
    if (inFlight > 0) {
      const remaining = inFlight;
      await Promise.allSettled([...pendingOps]);
      const err = new PgCanonInvariantError(
        "PGCANON_UNAWAITED_EFFECT",
        `Transition "${transition.name}" returned while ${remaining} async effect(s) were still in flight`,
        poison !== undefined ? { cause: poison.error } : undefined,
      );
      if (poison === undefined) poison = { error: err };
      throw err;
    }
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

  const runEffect = (
    request: EffectNode,
  ): Promise<readonly Readonly<Record<string, string | null>>[]> =>
    trackOp(`runEffect(${request.kind})`, async () => {
      const anchors = options?.anchors ?? [];
      const effect = anchors.length === 0 ? request : snapshotAnchorEffect(request);
      assertTouchDeclared(anyTransition, effect.table, `runEffect(${effect.kind})`);
      const queries = compileEffect(
        transition.graph,
        effect,
        txCtx.scope,
        txCtx.runtime,
        transition.name,
        heldLocks,
      );
      if (queries.length === 0) {
        return [];
      }
      try {
        assertEffectAnchors(anyTransition, txCtx, effect, anchors, heldLocks ?? []);
      } catch (error) {
        poison ??= { error };
        throw error;
      }
      const expectedUpdateCount =
        effect.kind === "reconcileChildren" ? effect.rows.filter((r) => r.id !== null).length : 0;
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
        if (effect.kind === "reconcileChildren" && expectedUpdateCount > 0) {
          const mode = effect.mode ?? "three-step";
          if (mode === "merge" && q.label.includes(".reconcile_merge.")) {
            const updatedCount = res.rows.filter((r) => r["merge_action"] === "UPDATE").length;
            if (updatedCount !== expectedUpdateCount) {
              const err = new PgCanonInvariantError(
                "PGCANON_RECONCILE_UNKNOWN_ID",
                `reconcileChildren (merge) on "${effect.table}" expected ${expectedUpdateCount} matched UPDATE row(s), got ${updatedCount}`,
              );
              poison = { error: err };
              throw err;
            }
          } else if (mode === "three-step" && q.label.includes(".reconcile_3step.update.")) {
            const updatedCount = res.rowCount ?? res.rows.length;
            if (updatedCount !== expectedUpdateCount) {
              const err = new PgCanonInvariantError(
                "PGCANON_RECONCILE_UNKNOWN_ID",
                `reconcileChildren (three-step) on "${effect.table}" expected ${expectedUpdateCount} matched UPDATE row(s), got ${updatedCount}`,
              );
              poison = { error: err };
              throw err;
            }
          }
        }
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
    });

  const effects = createEffectBuilders(transition.graph);

  const readExec: CanReadExecutor = {
    query<TRow = Readonly<Record<string, string | null>>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<readonly TRow[]> {
      return trackOp("read.query", async () => {
        assertReadOnlySql(transition.graph, sql, `${transition.name}.read.query`);
        onBodyQuery();
        const res = await tracked.query<TRow>(sql, params);
        return res.rows;
      });
    },
    readProjection(projection, params, opts) {
      return trackOp("read.readProjection", async () => {
        return await runProjectionOnConn(tracked, projection, txCtx.scope, params, {
          strategy: opts?.strategy,
          runtimeContext: txCtx.runtime,
          snapshotIsolated: effectiveIsolation === "SERIALIZABLE",
          onBodyQuery,
          onTrace,
        });
      });
    },
  };

  // Converts the internal OCC signal (thrown out of `runEffect`) into a typed rejection.
  const guard = async (
    body: () => Promise<BodyOutcome<TValue, TGuard, TConstraint>>,
  ): Promise<BodyOutcome<TValue, TGuard, TConstraint>> => {
    try {
      return await finish(await body());
    } catch (error) {
      bodyFinished = true;
      if (inFlight > 0) {
        const remaining = inFlight;
        await Promise.allSettled([...pendingOps]);
        const err = new PgCanonInvariantError(
          "PGCANON_UNAWAITED_EFFECT",
          `Transition "${transition.name}" exited while ${remaining} async effect(s) were still in flight`,
          { cause: error },
        );
        if (poison === undefined) poison = { error: err };
        throw err;
      }
      if (poison !== undefined) throw poison.error;
      // A zero-row OCC update (signalled as PGCANON_STALE_VERSION) is a typed rejection,
      // even if author code caught the signal and threw something else.
      if (staleRejection !== undefined) return { kind: "rejected", reason: staleRejection };
      throw error;
    }
  };

  const spec = transition.spec;
  if (spec.tier === "sql") {
    const queryCte = (
      label: string,
      stages: readonly CteStageSpec[],
      finalSelectSql: string,
      finalParams?: readonly {
        readonly value: unknown;
        readonly pgType: string;
        readonly sensitive?: boolean;
      }[],
    ): Promise<readonly Readonly<Record<string, string | null>>[]> =>
      trackOp(`queryCte(${label})`, async () => {
        for (const stage of stages) {
          if (stage.writesTable !== undefined) {
            assertTouchDeclared(anyTransition, stage.writesTable, `queryCte stage "${stage.name}"`);
          }
        }
        const compiled = compileCteStatementWithAnalysis(
          transition.graph,
          label,
          stages,
          finalSelectSql,
          finalParams,
        );
        for (const writtenTable of compiled.writtenTables) {
          assertTouchDeclared(anyTransition, writtenTable, `queryCte("${label}")`);
        }
        if (compiled.writtenTables.length > 0 && heldLocks !== undefined) {
          assertCounterAnchorsLocked(
            { ...anyTransition, touchesTables: compiled.writtenTables },
            heldLocks,
            txCtx.scope.kind,
            txCtx.runtime,
            effectiveIsolation,
          );
        }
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
      });

    return await guard(async () => {
      const result = await spec.execute({
        ...txCtx,
        lockedRows,
        preview: mode === "preview",
        effects,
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
        effects,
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
