/**
 * Core invariant: Pure, I/O-free write SQL compiler and fail-closed AST
 * assertion engine (`insert`, `insertMany` via `unnest`, `update` with runtime
 * `undefined`-omit + OCC + PG 18 `RETURNING OLD/NEW`, `delete`, child
 * reconciliation, and multi-CTE validation banning sibling RAW, unconsumed
 * locking CTEs, `sink` `RETURNING`, counter writes, and `appendOnly` mutations).
 */

import {
  buildTenantWhereForTable,
  encodeColValue,
  formatReturningSelectList,
  getTableOrThrow,
  isAppendOnlyTable,
} from "./compile-locks.js";
import { compileReconcileChildren } from "./compile-reconcile.js";
import { assertNever, PgCanonInvariantError } from "./errors.js";
import {
  AliasRegistry,
  assertSqlIdentifier,
  type FormatContext,
  formatExpr,
  ParamCollector,
} from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  CteStageSpec,
  DeleteEffectNode,
  EffectNode,
  InsertEffectNode,
  InsertManyEffectNode,
  UpdateEffectNode,
} from "./types/transition-types.js";

export { compileLockStatement, deriveLockStrength, planLockOrder } from "./compile-locks.js";

function assertMutationAllowed(
  graph: Graph,
  tbl: AnyTableDef,
  op: "insert" | "update" | "delete" | "reconcile",
  scope: AnyScope,
  updatedCols?: readonly string[],
  hasReturning?: boolean,
): void {
  if (op !== "insert" && isAppendOnlyTable(tbl)) {
    throw new PgCanonInvariantError(
      "PGCANON_APPEND_ONLY_MUTATION",
      `${op.toUpperCase()} is forbidden on append-only table "${tbl.name}"`,
    );
  }
  if (op === "insert" && tbl.scope.kind === "sink" && hasReturning === true) {
    throw new PgCanonInvariantError(
      "PGCANON_SINK_RETURNING",
      `RETURNING clause is forbidden on sink table "${tbl.name}" inserts (app_web holds INSERT only, zero SELECT)`,
    );
  }
  if (op === "update" && updatedCols !== undefined) {
    for (const inv of graph.spec.invariants) {
      if (inv.kind === "counterOnAnchor" && inv.anchorTable === tbl.name) {
        if (updatedCols.includes(inv.counterColumn)) {
          throw new PgCanonInvariantError(
            "PGCANON_COUNTER_COLUMN_WRITE",
            `Direct UPDATE to counter column "${tbl.name}.${inv.counterColumn}" is forbidden (maintained strictly by ${inv.ownerRole})`,
          );
        }
      }
    }
    if (
      scope.roleTier === "app_worker" &&
      tbl.lifecycle.kind === "queue" &&
      tbl.lifecycle.mode === "coalescing" &&
      tbl.lifecycle.revColumn !== undefined &&
      updatedCols.includes(tbl.lifecycle.revColumn)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_COUNTER_COLUMN_WRITE",
        `Worker UPDATE to coalescing revColumn "${tbl.name}.${tbl.lifecycle.revColumn}" is forbidden`,
      );
    }
  }
}

function compileInsert(
  graph: Graph,
  effect: InsertEffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): CompiledSqlQuery {
  const tbl = getTableOrThrow(graph, effect.table);
  const hasRet = effect.returning !== undefined && effect.returning.length > 0;
  assertMutationAllowed(graph, tbl, "insert", scope, undefined, hasRet);

  const values = buildTenantWhereForTable(tbl, effect.values, scope, runtimeCtx);
  const params = new ParamCollector();
  const colIdents: string[] = [];
  const valExprs: string[] = [];

  for (const [col, val] of Object.entries(values)) {
    if (val === undefined) continue;
    const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
    colIdents.push(assertSqlIdentifier(col, "insertCol"));
    valExprs.push(params.add(encoded, pgType, sensitive));
  }
  if (colIdents.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_INSERT",
      `INSERT into "${tbl.name}" has zero defined columns`,
    );
  }

  const returningSql = hasRet
    ? `RETURNING ${formatReturningSelectList(tbl, effect.returning, undefined, undefined)}`
    : "";

  return {
    label: `${operation}.insert.${tbl.name}`,
    sql: [
      `/* pgcanon:op=${operation}.insert.${tbl.name} */`,
      `INSERT INTO ${tbl.schema}.${tbl.name} (${colIdents.join(", ")})`,
      `VALUES (${valExprs.join(", ")})`,
      ...(returningSql !== "" ? [returningSql] : []),
    ].join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
  };
}

function compileInsertMany(
  graph: Graph,
  effect: InsertManyEffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): CompiledSqlQuery[] {
  const tbl = getTableOrThrow(graph, effect.table);
  const hasRet = effect.returning !== undefined && effect.returning.length > 0;
  assertMutationAllowed(graph, tbl, "insert", scope, undefined, hasRet);
  if (effect.rows.length === 0) return [];

  const params = new ParamCollector();
  const autoTenant =
    (tbl.scope.kind === "tenant" || tbl.scope.kind === "sink") &&
    (scope.kind === "tenant" || scope.kind === "system") &&
    runtimeCtx.tenantId !== undefined &&
    !effect.columns.includes("tenant_id");

  const targetCols = autoTenant ? ["tenant_id", ...effect.columns] : [...effect.columns];
  const unnestCols = effect.columns;
  const unnestArgs: string[] = [];
  const selectParts: string[] = [];

  if (autoTenant && runtimeCtx.tenantId !== undefined) {
    selectParts.push(params.add(runtimeCtx.tenantId, "uuid", false));
  }

  for (const col of unnestCols) {
    const colDef = tbl.columns[col];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown column "${tbl.name}.${col}"`,
      );
    }
    const ident = assertSqlIdentifier(col, "insertManyCol");
    const arr = effect.rows.map((row) => encodeColValue(tbl, col, row[col]).encoded);
    unnestArgs.push(params.add(arr, `${colDef.codec.pgType}[]`, colDef.isSensitive));
    selectParts.push(`u.${ident}`);
  }

  const returningSql = hasRet
    ? `RETURNING ${formatReturningSelectList(tbl, effect.returning, undefined, undefined)}`
    : "";

  return [
    {
      label: `${operation}.insert_many.${tbl.name}`,
      sql: [
        `/* pgcanon:op=${operation}.insert_many.${tbl.name} */`,
        `INSERT INTO ${tbl.schema}.${tbl.name} (${targetCols.map((c) => assertSqlIdentifier(c, "col")).join(", ")})`,
        `SELECT ${selectParts.join(", ")}`,
        `FROM unnest(${unnestArgs.join(", ")}) AS u(${unnestCols.map((c) => assertSqlIdentifier(c, "col")).join(", ")})`,
        ...(returningSql !== "" ? [returningSql] : []),
      ].join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    },
  ];
}

function compileUpdate(
  graph: Graph,
  effect: UpdateEffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): CompiledSqlQuery[] {
  const tbl = getTableOrThrow(graph, effect.table);

  const definedSetEntries = Object.entries(effect.set).filter(([, v]) => v !== undefined);
  const exprSetEntries = Object.entries(effect.setExprs ?? {});
  const updatedColNames = [...definedSetEntries.map(([k]) => k), ...exprSetEntries.map(([k]) => k)];

  assertMutationAllowed(graph, tbl, "update", scope, updatedColNames);
  if (updatedColNames.length === 0) return [];

  const params = new ParamCollector();
  const fmtCtx: FormatContext = {
    graph,
    scope,
    params,
    aliases: new AliasRegistry(),
  };

  const setParts: string[] = [];
  for (const [col, val] of definedSetEntries) {
    const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
    setParts.push(
      `${assertSqlIdentifier(col, "setCol")} = ${params.add(encoded, pgType, sensitive)}`,
    );
  }
  for (const [col, exprNode] of exprSetEntries) {
    if (tbl.columns[col] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown column "${tbl.name}.${col}"`,
      );
    }
    setParts.push(
      `${assertSqlIdentifier(col, "setExprCol")} = ${formatExpr(exprNode, fmtCtx, "predicate")}`,
    );
  }

  const fullWhere = buildTenantWhereForTable(tbl, effect.where, scope, runtimeCtx);
  const whereParts: string[] = [];
  for (const [col, val] of Object.entries(fullWhere)) {
    const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
    whereParts.push(
      `${assertSqlIdentifier(col, "whereCol")} = ${params.add(encoded, pgType, sensitive)}`,
    );
  }
  if (effect.expectedVersion !== undefined) {
    const { encoded, pgType } = encodeColValue(
      tbl,
      effect.expectedVersion.column,
      effect.expectedVersion.value,
    );
    whereParts.push(
      `${assertSqlIdentifier(effect.expectedVersion.column, "versionCol")} = ${params.add(encoded, pgType, false)}`,
    );
  }

  const returningList = formatReturningSelectList(
    tbl,
    effect.returning,
    effect.returningOldNew,
    undefined,
  );

  return [
    {
      label: `${operation}.update.${tbl.name}`,
      sql: [
        `/* pgcanon:op=${operation}.update.${tbl.name} */`,
        `UPDATE ${tbl.schema}.${tbl.name}`,
        `   SET ${setParts.join(",\n       ")}`,
        ` WHERE ${whereParts.join("\n   AND ")}`,
        ...(returningList !== "" ? [`RETURNING ${returningList}`] : []),
      ].join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    },
  ];
}

function compileDelete(
  graph: Graph,
  effect: DeleteEffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): CompiledSqlQuery {
  const tbl = getTableOrThrow(graph, effect.table);
  assertMutationAllowed(graph, tbl, "delete", scope);

  const params = new ParamCollector();
  const fullWhere = buildTenantWhereForTable(tbl, effect.where, scope, runtimeCtx);
  const whereParts: string[] = [];
  for (const [col, val] of Object.entries(fullWhere)) {
    const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
    whereParts.push(
      `${assertSqlIdentifier(col, "delWhere")} = ${params.add(encoded, pgType, sensitive)}`,
    );
  }
  const returningList = formatReturningSelectList(
    tbl,
    effect.returning,
    undefined,
    effect.returningOld,
  );

  return {
    label: `${operation}.delete.${tbl.name}`,
    sql: [
      `/* pgcanon:op=${operation}.delete.${tbl.name} */`,
      `DELETE FROM ${tbl.schema}.${tbl.name}`,
      ` WHERE ${whereParts.join("\n   AND ")}`,
      ...(returningList !== "" ? [`RETURNING ${returningList}`] : []),
    ].join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
  };
}

export function compileEffect(
  graph: Graph,
  effect: EffectNode,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): readonly CompiledSqlQuery[] {
  switch (effect.kind) {
    case "insert":
      return [compileInsert(graph, effect, scope, runtimeCtx, operation)];
    case "insertMany":
      return compileInsertMany(graph, effect, scope, runtimeCtx, operation);
    case "update":
      return compileUpdate(graph, effect, scope, runtimeCtx, operation);
    case "delete":
      return [compileDelete(graph, effect, scope, runtimeCtx, operation)];
    case "reconcileChildren":
      return compileReconcileChildren(graph, effect, scope, runtimeCtx, operation, (tbl) =>
        assertMutationAllowed(graph, tbl, "reconcile", scope, effect.columns),
      );
    default:
      return assertNever(effect);
  }
}

/**
 * Compiles a multi-CTE `sqlTransition` statement after running fail-closed AST
 * assertions (zero `appendOnly` mutations/locks, zero `sink` `RETURNING`, zero
 * sibling-CTE RAW, every locking CTE consumed downstream, unique `<= 63`-byte names).
 */
export function compileCteStatement(
  graph: Graph,
  label: string,
  stages: readonly CteStageSpec[],
  finalSelectSql: string,
  finalParams?: readonly {
    readonly value: unknown;
    readonly pgType: string;
    readonly sensitive?: boolean;
  }[],
): CompiledSqlQuery {
  const aliases = new AliasRegistry();
  const writtenTables = new Map<string, string>();

  for (const stage of stages) {
    aliases.register(stage.name, `cte:${label}`);

    if (stage.locksTable !== undefined) {
      const lockTbl = getTableOrThrow(graph, stage.locksTable);
      if (isAppendOnlyTable(lockTbl)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_LOCK",
          `Locking CTE "${stage.name}" cannot lock append-only table "${lockTbl.name}"`,
        );
      }
    }

    if (stage.writesTable !== undefined) {
      const writeTbl = getTableOrThrow(graph, stage.writesTable);
      if (writeTbl.scope.kind === "sink" && stage.hasReturning === true) {
        throw new PgCanonInvariantError(
          "PGCANON_SINK_RETURNING",
          `CTE "${stage.name}" cannot use RETURNING on sink table "${writeTbl.name}"`,
        );
      }
      if (isAppendOnlyTable(writeTbl) && /\b(UPDATE|DELETE|MERGE)\b/i.test(stage.sql)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_MUTATION",
          `CTE "${stage.name}" cannot UPDATE/DELETE/MERGE append-only table "${writeTbl.name}"`,
        );
      }
      writtenTables.set(writeTbl.name, stage.name);
    }
  }

  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i];
    if (stage === undefined) continue;
    for (const readTable of stage.readsTables) {
      const writerStage = writtenTables.get(readTable);
      if (writerStage !== undefined && writerStage !== stage.name) {
        throw new PgCanonInvariantError(
          "PGCANON_SIBLING_CTE_RAW",
          `Sibling CTE "${stage.name}" reads table "${readTable}" modified by sibling CTE "${writerStage}" in the same statement (PostgreSQL CTEs share one MVCC snapshot)`,
        );
      }
    }

    if (stage.locksTable !== undefined) {
      const downstreamText = [...stages.slice(i + 1).map((s) => s.sql), finalSelectSql].join("\n");
      const refRe = new RegExp(`\\b${stage.name}\\b`);
      if (!refRe.test(downstreamText)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNCONSUMED_LOCK_CTE",
          `Locking CTE "${stage.name}" (locking "${stage.locksTable}") is never consumed downstream`,
        );
      }
    }
  }

  const params = new ParamCollector();
  const renumberPlaceholders = (
    sql: string,
    stageParams?: readonly {
      readonly value: unknown;
      readonly pgType: string;
      readonly sensitive?: boolean;
    }[],
  ): string => {
    if (stageParams === undefined || stageParams.length === 0) return sql;
    const mapping = stageParams.map((p) => params.add(p.value, p.pgType, p.sensitive === true));
    return sql.replaceAll(/\$(\d+)(?:::[a-z0-9_[\]]+)?/gi, (match, numStr: string) => {
      const idx = Number.parseInt(numStr, 10) - 1;
      const mapped = mapping[idx];
      return mapped ?? match;
    });
  };

  const renderedStages = stages.map((s) => {
    const body = renumberPlaceholders(s.sql, s.params);
    return `${s.name} AS (\n  ${body.trim().replaceAll("\n", "\n  ")}\n)`;
  });
  const renderedFinal = renumberPlaceholders(finalSelectSql, finalParams);

  return {
    label,
    sql: [
      `/* pgcanon:op=${label} */`,
      `WITH ${renderedStages.join(",\n")}`,
      renderedFinal.trim(),
    ].join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
  };
}
