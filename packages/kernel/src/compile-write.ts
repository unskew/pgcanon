/**
 * Core invariant: Pure, I/O-free write SQL compiler (`insert`, `insertMany` via
 * `unnest`, `update` with runtime `undefined`-omit + OCC + PG 18 `RETURNING
 * OLD/NEW`, `delete`, child reconciliation) plus graph-typed `createEffectBuilders`
 * wiring `WriteSurfaceOf` to statically ban `global` mutations, `appendOnly`
 * updates/deletes, `sink` `RETURNING`, and `counterOnAnchor` counter columns.
 */

import type { AnyScope } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import { assertNever } from "@pgcanon/core/internal";
import type { AnyExprNode } from "./ast.js";
import {
  assertDiscriminatingWhere,
  assertLockStrengthCoversUpdate,
  buildTenantWhereForTable,
  deriveLockStrength,
  encodeColValue,
  formatReturningSelectList,
  getTableOrThrow,
  isAppendOnlyTable,
} from "./compile-locks.js";
import { compileReconcileChildren } from "./compile-reconcile.js";
import {
  AliasRegistry,
  assertSqlIdentifier,
  type FormatContext,
  formatExpr,
  opComment,
  ParamCollector,
} from "./format-sql.js";
import type {
  AnyTableDef,
  Graph,
  GraphTables,
  RowOf,
  WriteSurfaceOf,
} from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  DeleteEffectNode,
  EffectNode,
  InsertEffectNode,
  InsertManyEffectNode,
  LockSpec,
  ReconcileChildrenEffectNode,
  UpdateEffectNode,
} from "./types/transition-types.js";

export { type CompileCteOptions, compileCteStatement } from "./compile-cte.js";
export {
  assertLockStrengthCoversUpdate,
  compareCodeUnits,
  compileLockStatement,
  deriveLockStrength,
  type PlannedLockWithIndex,
  planLockOrder,
  planLockOrderWithIndices,
} from "./compile-locks.js";

function assertHeldLockNotShare(
  tbl: AnyTableDef,
  heldLocks: readonly LockSpec[],
  op: "DELETE" | "reconcileChildren",
): void {
  for (const lock of heldLocks) {
    if (lock.kind === "advisoryLock" || lock.table !== tbl.name) continue;
    const held =
      lock.kind === "scopeLock"
        ? (lock.strength ?? deriveLockStrength(tbl, "update"))
        : lock.strength;
    if (held === "FOR SHARE") {
      throw new PgCanonInvariantError(
        "PGCANON_LOCK_STRENGTH_TOO_WEAK",
        `${op} on "${tbl.name}" requires stronger than FOR SHARE (share-to-exclusive upgrade deadlock risk)`,
      );
    }
  }
}

function assertNotCounterColumns(
  graph: Graph,
  tbl: AnyTableDef,
  op: "insert" | "update",
  columns: readonly string[],
): void {
  for (const inv of graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor" && inv.anchorTable === tbl.name) {
      if (columns.includes(inv.counterColumn)) {
        throw new PgCanonInvariantError(
          "PGCANON_COUNTER_COLUMN_WRITE",
          `Direct ${op.toUpperCase()} to counter column "${tbl.name}.${inv.counterColumn}" is forbidden (maintained strictly by ${inv.ownerRole})`,
        );
      }
    }
  }
}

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
    assertNotCounterColumns(graph, tbl, "update", updatedCols);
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
      opComment(`${operation}.insert.${tbl.name}`),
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
        opComment(`${operation}.insert_many.${tbl.name}`),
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
  heldLocks?: readonly LockSpec[],
): CompiledSqlQuery[] {
  const tbl = getTableOrThrow(graph, effect.table);

  const definedSetEntries = Object.entries(effect.set).filter(([, v]) => v !== undefined);
  const exprSetEntries = Object.entries(effect.setExprs ?? {});
  const updatedColNames = [...definedSetEntries.map(([k]) => k), ...exprSetEntries.map(([k]) => k)];

  assertMutationAllowed(graph, tbl, "update", scope, updatedColNames);
  if (updatedColNames.length === 0) return [];
  if (heldLocks !== undefined) {
    assertLockStrengthCoversUpdate(graph, heldLocks, tbl.name, updatedColNames);
  }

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
  assertDiscriminatingWhere(tbl, fullWhere, "UPDATE");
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
        opComment(`${operation}.update.${tbl.name}`),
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
  heldLocks?: readonly LockSpec[],
): CompiledSqlQuery {
  const tbl = getTableOrThrow(graph, effect.table);
  assertMutationAllowed(graph, tbl, "delete", scope);
  if (heldLocks !== undefined) {
    assertHeldLockNotShare(tbl, heldLocks, "DELETE");
  }

  const params = new ParamCollector();
  const fullWhere = buildTenantWhereForTable(tbl, effect.where, scope, runtimeCtx);
  assertDiscriminatingWhere(tbl, fullWhere, "DELETE");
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
      opComment(`${operation}.delete.${tbl.name}`),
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
  heldLocks?: readonly LockSpec[],
): readonly CompiledSqlQuery[] {
  switch (effect.kind) {
    case "insert":
      return [compileInsert(graph, effect, scope, runtimeCtx, operation)];
    case "insertMany":
      return compileInsertMany(graph, effect, scope, runtimeCtx, operation);
    case "update":
      return compileUpdate(graph, effect, scope, runtimeCtx, operation, heldLocks);
    case "delete":
      return [compileDelete(graph, effect, scope, runtimeCtx, operation, heldLocks)];
    case "reconcileChildren":
      return compileReconcileChildren(graph, effect, scope, runtimeCtx, operation, (tbl) => {
        assertMutationAllowed(graph, tbl, "reconcile", scope, effect.columns);
        if (heldLocks !== undefined) {
          assertHeldLockNotShare(tbl, heldLocks, "reconcileChildren");
        }
      });
    default:
      return assertNever(effect);
  }
}

// ---------------------------------------------------------------------------
// Graph-Typed Write-Effect Builders (`WriteSurfaceOf` wired!)
// ---------------------------------------------------------------------------

type GraphTablesOf<TGraph extends Graph> =
  TGraph extends Graph<infer TTables> ? TTables : GraphTables;

type CounterColumnsOf<TGraph, TTableName extends string> = TGraph extends {
  readonly spec: { readonly invariants: readonly (infer TInv)[] };
}
  ? TInv extends {
      readonly kind: "counterOnAnchor";
      readonly anchorTable: TTableName;
      readonly counterColumn: infer TCol extends string;
    }
    ? TCol
    : never
  : never;

type AutoTenantKeyOf<TTable extends AnyTableDef> = TTable["scope"] extends {
  readonly kind: "tenant";
  readonly tenantKey: infer TKey extends string;
}
  ? TKey
  : TTable["scope"]["kind"] extends "tenant" | "sink"
    ? "tenant_id"
    : never;

type IsNonGlobalTable<TTable extends AnyTableDef> = TTable["scope"]["kind"] extends "global"
  ? false
  : true;

export type InsertableTableName<TGraph extends Graph> = {
  [K in keyof GraphTablesOf<TGraph> & string]: IsNonGlobalTable<
    GraphTablesOf<TGraph>[K]
  > extends true
    ? K
    : never;
}[keyof GraphTablesOf<TGraph> & string];

export type UpdatableTableName<TGraph extends Graph> = {
  [K in keyof GraphTablesOf<TGraph> & string]: IsNonGlobalTable<
    GraphTablesOf<TGraph>[K]
  > extends true
    ? "update" extends keyof WriteSurfaceOf<GraphTablesOf<TGraph>[K]>
      ? K
      : never
    : never;
}[keyof GraphTablesOf<TGraph> & string];

export type DeletableTableName<TGraph extends Graph> = {
  [K in keyof GraphTablesOf<TGraph> & string]: IsNonGlobalTable<
    GraphTablesOf<TGraph>[K]
  > extends true
    ? "delete" extends keyof WriteSurfaceOf<GraphTablesOf<TGraph>[K]>
      ? K
      : never
    : never;
}[keyof GraphTablesOf<TGraph> & string];

type WritableColumnKey<TGraph, TTable extends AnyTableDef, TTableName extends string> = Exclude<
  keyof TTable["columns"] & string,
  CounterColumnsOf<TGraph, TTableName>
>;

type ForbidCounterKeys<TGraph, TTableName extends string> = {
  readonly [K in CounterColumnsOf<TGraph, TTableName>]?: never;
};

type InsertValuesOf<TGraph, TTable extends AnyTableDef, TTableName extends string> =
  WriteSurfaceOf<TTable> extends { readonly insert: infer TIns }
    ? Omit<TIns, AutoTenantKeyOf<TTable> | CounterColumnsOf<TGraph, TTableName>> & {
        readonly [K in AutoTenantKeyOf<TTable> & keyof TTable["columns"]]?:
          | RowOf<TTable>[K]
          | undefined;
      } & ForbidCounterKeys<TGraph, TTableName>
    : never;

type UpdateSetOf<TGraph, TTable extends AnyTableDef, TTableName extends string> =
  WriteSurfaceOf<TTable> extends { readonly update: infer TUpd }
    ? Omit<TUpd, CounterColumnsOf<TGraph, TTableName>> & ForbidCounterKeys<TGraph, TTableName>
    : never;

type TableWhereOf<TTable extends AnyTableDef> = {
  readonly [K in keyof TTable["columns"]]?: RowOf<TTable>[K] | undefined;
};

type InsertOptionsOf<TTable extends AnyTableDef> = TTable["scope"]["kind"] extends "sink"
  ? { readonly returning?: never }
  : { readonly returning?: readonly (keyof TTable["columns"] & string)[] | undefined };

export interface UpdateEffectOptions<
  TGraph,
  TTable extends AnyTableDef,
  TTableName extends string,
> {
  readonly setExprs?:
    | (Partial<Readonly<Record<WritableColumnKey<TGraph, TTable, TTableName>, AnyExprNode>>> &
        ForbidCounterKeys<TGraph, TTableName>)
    | undefined;
  readonly expectedVersion?:
    | { readonly column: keyof TTable["columns"] & string; readonly value: number }
    | undefined;
  readonly returning?: readonly (keyof TTable["columns"] & string)[] | undefined;
  readonly returningOldNew?: readonly (keyof TTable["columns"] & string)[] | undefined;
}

export interface DeleteEffectOptions<TTable extends AnyTableDef> {
  readonly returning?: readonly (keyof TTable["columns"] & string)[] | undefined;
  readonly returningOld?: readonly (keyof TTable["columns"] & string)[] | undefined;
}

export interface ReconcileChildrenEffectOptions {
  readonly mode?: "three-step" | "merge" | undefined;
  readonly deferConstraint?: string | undefined;
}

export interface EffectBuilders<TGraph extends Graph> {
  insert<TTableName extends InsertableTableName<TGraph>>(
    table: TTableName,
    values: InsertValuesOf<TGraph, GraphTablesOf<TGraph>[TTableName], TTableName>,
    opts?: InsertOptionsOf<GraphTablesOf<TGraph>[TTableName]>,
  ): InsertEffectNode;
  bulkInsert<
    TTableName extends InsertableTableName<TGraph>,
    TCol extends WritableColumnKey<TGraph, GraphTablesOf<TGraph>[TTableName], TTableName>,
  >(
    table: TTableName,
    columns: readonly TCol[],
    rows: readonly Pick<RowOf<GraphTablesOf<TGraph>[TTableName]>, TCol>[],
    opts?: InsertOptionsOf<GraphTablesOf<TGraph>[TTableName]>,
  ): InsertManyEffectNode;
  update<TTableName extends UpdatableTableName<TGraph>>(
    table: TTableName,
    set: UpdateSetOf<TGraph, GraphTablesOf<TGraph>[TTableName], TTableName>,
    where: TableWhereOf<GraphTablesOf<TGraph>[TTableName]>,
    opts?: UpdateEffectOptions<TGraph, GraphTablesOf<TGraph>[TTableName], TTableName>,
  ): UpdateEffectNode;
  delete<TTableName extends DeletableTableName<TGraph>>(
    table: TTableName,
    where: TableWhereOf<GraphTablesOf<TGraph>[TTableName]>,
    opts?: DeleteEffectOptions<GraphTablesOf<TGraph>[TTableName]>,
  ): DeleteEffectNode;
  reconcileChildren<
    TTableName extends UpdatableTableName<TGraph> & DeletableTableName<TGraph>,
    TCol extends WritableColumnKey<TGraph, GraphTablesOf<TGraph>[TTableName], TTableName>,
  >(
    table: TTableName,
    spec: {
      readonly parentKey: TableWhereOf<GraphTablesOf<TGraph>[TTableName]>;
      readonly idColumn: keyof GraphTablesOf<TGraph>[TTableName]["columns"] & string;
      readonly columns: readonly TCol[];
      readonly rows: readonly {
        readonly id: string | null;
        readonly values: Pick<RowOf<GraphTablesOf<TGraph>[TTableName]>, TCol>;
      }[];
      readonly mode?: "three-step" | "merge" | undefined;
      readonly deferConstraint?: string | undefined;
    },
  ): ReconcileChildrenEffectNode;
}

/**
 * Creates graph-typed write-effect builders returning standard `EffectNode`s while
 * constraining table writability via `WriteSurfaceOf`, rejecting `global` tables,
 * forbidding `sink` `RETURNING`, and forbidding declared `counterOnAnchor` columns
 * both statically (when `graph.spec.invariants` preserves literal types) and at runtime.
 */
export function createEffectBuilders<TGraph extends Graph>(graph: TGraph): EffectBuilders<TGraph> {
  const assertWritable = (tbl: AnyTableDef, op: "insert" | "update" | "delete"): void => {
    if (tbl.scope.kind === "global") {
      throw new PgCanonInvariantError(
        "PGCANON_GLOBAL_READ_ONLY",
        `${op.toUpperCase()} is forbidden on global read-only table "${tbl.name}"`,
      );
    }
    if (op !== "insert" && isAppendOnlyTable(tbl)) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_MUTATION",
        `${op.toUpperCase()} is forbidden on append-only table "${tbl.name}"`,
      );
    }
  };

  const builders: EffectBuilders<TGraph> = {
    insert(table, values, opts) {
      const tbl = getTableOrThrow(graph, table);
      assertWritable(tbl, "insert");
      const valRecord = values as Readonly<Record<string, unknown>>;
      assertNotCounterColumns(graph, tbl, "insert", Object.keys(valRecord));
      if (tbl.scope.kind === "sink" && opts?.returning !== undefined && opts.returning.length > 0) {
        throw new PgCanonInvariantError(
          "PGCANON_SINK_RETURNING",
          `RETURNING clause is forbidden on sink table "${tbl.name}" inserts`,
        );
      }
      return {
        kind: "insert",
        table,
        values: valRecord,
        ...(opts?.returning !== undefined ? { returning: opts.returning } : {}),
      };
    },

    bulkInsert(table, columns, rows, opts) {
      const tbl = getTableOrThrow(graph, table);
      assertWritable(tbl, "insert");
      assertNotCounterColumns(graph, tbl, "insert", columns);
      if (tbl.scope.kind === "sink" && opts?.returning !== undefined && opts.returning.length > 0) {
        throw new PgCanonInvariantError(
          "PGCANON_SINK_RETURNING",
          `RETURNING clause is forbidden on sink table "${tbl.name}" inserts`,
        );
      }
      return {
        kind: "insertMany",
        table,
        columns,
        rows: rows as readonly Readonly<Record<string, unknown>>[],
        ...(opts?.returning !== undefined ? { returning: opts.returning } : {}),
      };
    },

    update(table, set, where, opts) {
      const tbl = getTableOrThrow(graph, table);
      assertWritable(tbl, "update");
      const setRecord = set as Readonly<Record<string, unknown>>;
      const setExprsRecord = opts?.setExprs as Readonly<Record<string, AnyExprNode>> | undefined;
      assertNotCounterColumns(graph, tbl, "update", [
        ...Object.keys(setRecord),
        ...Object.keys(setExprsRecord ?? {}),
      ]);
      return {
        kind: "update",
        table,
        set: setRecord,
        where: where as Readonly<Record<string, unknown>>,
        ...(setExprsRecord !== undefined ? { setExprs: setExprsRecord } : {}),
        ...(opts?.expectedVersion !== undefined ? { expectedVersion: opts.expectedVersion } : {}),
        ...(opts?.returning !== undefined ? { returning: opts.returning } : {}),
        ...(opts?.returningOldNew !== undefined ? { returningOldNew: opts.returningOldNew } : {}),
      };
    },

    delete(table, where, opts) {
      const tbl = getTableOrThrow(graph, table);
      assertWritable(tbl, "delete");
      return {
        kind: "delete",
        table,
        where: where as Readonly<Record<string, unknown>>,
        ...(opts?.returning !== undefined ? { returning: opts.returning } : {}),
        ...(opts?.returningOld !== undefined ? { returningOld: opts.returningOld } : {}),
      };
    },

    reconcileChildren(table, spec) {
      const tbl = getTableOrThrow(graph, table);
      assertWritable(tbl, "update");
      assertWritable(tbl, "delete");
      assertNotCounterColumns(graph, tbl, "update", spec.columns);
      return {
        kind: "reconcileChildren",
        table,
        parentKey: spec.parentKey as Readonly<Record<string, unknown>>,
        idColumn: spec.idColumn,
        columns: spec.columns,
        rows: spec.rows.map((r) => ({
          id: r.id,
          values: r.values as Readonly<Record<string, unknown>>,
        })),
        ...(spec.mode !== undefined ? { mode: spec.mode } : {}),
        ...(spec.deferConstraint !== undefined ? { deferConstraint: spec.deferConstraint } : {}),
      };
    },
  };
  return Object.freeze(builders);
}
