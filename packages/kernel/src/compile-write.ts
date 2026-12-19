/**
 * Core invariant: Pure, I/O-free write SQL compiler and fail-closed AST
 * assertion engine (`insert`, `insertMany` via `unnest`, `update` with runtime
 * `undefined`-omit + OCC + PG 18 `RETURNING OLD/NEW`, `delete`, child
 * reconciliation, and multi-CTE validation banning sibling RAW, unconsumed
 * locking CTEs, `sink` `RETURNING`, counter writes, and `appendOnly` mutations).
 */

import {
  assertDiscriminatingWhere,
  assertLockStrengthCoversUpdate,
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
  opComment,
  ParamCollector,
} from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import { mapSqlCodeSegments, stripSqlLiterals } from "./sql-fragment-check.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  CteStageSpec,
  DeleteEffectNode,
  EffectNode,
  InsertEffectNode,
  InsertManyEffectNode,
  LockSpec,
  UpdateEffectNode,
} from "./types/transition-types.js";

export {
  assertLockStrengthCoversUpdate,
  compareCodeUnits,
  compileLockStatement,
  deriveLockStrength,
  planLockOrder,
} from "./compile-locks.js";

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
): CompiledSqlQuery {
  const tbl = getTableOrThrow(graph, effect.table);
  assertMutationAllowed(graph, tbl, "delete", scope);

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
      return [compileDelete(graph, effect, scope, runtimeCtx, operation)];
    case "reconcileChildren":
      return compileReconcileChildren(graph, effect, scope, runtimeCtx, operation, (tbl) =>
        assertMutationAllowed(graph, tbl, "reconcile", scope, effect.columns),
      );
    default:
      return assertNever(effect);
  }
}

const CTE_TOKEN_RE = /[a-z_][a-z0-9_$]*|[(),;.]|[^\s(),;.]+/gi;
const CTE_IDENT_RE = /^[a-z_][a-z0-9_$]*$/i;
const SQL_CLAUSE_STOPWORDS = new Set([
  "as",
  "where",
  "join",
  "inner",
  "left",
  "right",
  "full",
  "cross",
  "natural",
  "on",
  "using",
  "set",
  "values",
  "select",
  "order",
  "group",
  "having",
  "limit",
  "offset",
  "fetch",
  "for",
  "union",
  "intersect",
  "except",
  "returning",
  "when",
  "window",
  "only",
]);

interface CteWriteTarget {
  readonly table: AnyTableDef;
  readonly op: "insert" | "update" | "delete" | "merge";
}

interface CteSqlAnalysis {
  readonly stripped: string;
  readonly writes: readonly CteWriteTarget[];
  readonly reads: ReadonlySet<string>;
  readonly lockedTables: ReadonlySet<string>;
  readonly hasReturning: boolean;
  readonly onConflictDoUpdate: boolean;
  readonly hasRowLock: boolean;
}

function resolveGraphTableRef(
  graph: Graph,
  tokens: readonly string[],
  startIdx: number,
  knownCtes: ReadonlySet<string>,
): {
  readonly table: AnyTableDef | null;
  readonly nextIdx: number;
  readonly alias: string | null;
} {
  let idx = startIdx;
  if (tokens[idx]?.toLowerCase() === "only") idx += 1;
  const first = tokens[idx];
  if (first === undefined || !CTE_IDENT_RE.test(first)) {
    return { table: null, nextIdx: idx, alias: null };
  }
  let schema: string | undefined;
  let name: string;
  let qualified = false;
  if (
    tokens[idx + 1] === "." &&
    tokens[idx + 2] !== undefined &&
    CTE_IDENT_RE.test(tokens[idx + 2] ?? "")
  ) {
    schema = first.toLowerCase();
    name = (tokens[idx + 2] ?? "").toLowerCase();
    qualified = true;
    idx += 3;
  } else {
    name = first.toLowerCase();
    idx += 1;
  }

  let table: AnyTableDef | null = null;
  if (qualified) {
    for (const t of Object.values(graph.tables)) {
      if (t.schema.toLowerCase() === schema && t.name.toLowerCase() === name) {
        table = t;
        break;
      }
    }
  } else if (!knownCtes.has(name)) {
    for (const t of Object.values(graph.tables)) {
      if (t.name.toLowerCase() === name) {
        table = t;
        break;
      }
    }
  }

  let alias: string | null = null;
  const maybeAs = tokens[idx]?.toLowerCase();
  if (maybeAs === "as") {
    const nextAlias = tokens[idx + 1];
    if (nextAlias !== undefined && CTE_IDENT_RE.test(nextAlias)) {
      alias = nextAlias.toLowerCase();
      idx += 2;
    }
  } else if (
    maybeAs !== undefined &&
    CTE_IDENT_RE.test(maybeAs) &&
    !SQL_CLAUSE_STOPWORDS.has(maybeAs)
  ) {
    alias = maybeAs;
    idx += 1;
  }
  return { table, nextIdx: idx, alias };
}

function analyzeCteSql(
  graph: Graph,
  sql: string,
  precedingCtes: ReadonlySet<string>,
  label: string,
): CteSqlAnalysis {
  const stripped = stripSqlLiterals(sql);
  const tokens = [...stripped.matchAll(CTE_TOKEN_RE)].map((m) => m[0]);

  if (tokens.includes(";")) {
    throw new PgCanonInvariantError(
      "PGCANON_SQL_FRAGMENT_MULTI_STMT",
      `Statement terminator ';' is forbidden inside CTE SQL "${label}"`,
    );
  }

  // Track stage-local CTE aliases (`WITH local_name AS (...)`) so they are not misread as base tables.
  const knownCtes = new Set(precedingCtes);
  for (let i = 0; i + 2 < tokens.length; i += 1) {
    const name = tokens[i];
    if (
      name !== undefined &&
      CTE_IDENT_RE.test(name) &&
      tokens[i + 1]?.toLowerCase() === "as" &&
      tokens[i + 2] === "("
    ) {
      knownCtes.add(name.toLowerCase());
    }
  }

  const writes: CteWriteTarget[] = [];
  const reads = new Set<string>();
  const aliasToTable = new Map<string, string>();
  const lockedAliases = new Set<string>();
  let hasReturning = false;
  let onConflictDoUpdate = false;
  let hasRowLock = false;
  let hasLockOf = false;

  const recordRead = (ref: ReturnType<typeof resolveGraphTableRef>): void => {
    if (ref.table !== null) {
      reads.add(ref.table.name);
      aliasToTable.set(ref.table.name.toLowerCase(), ref.table.name);
      if (ref.alias !== null) aliasToTable.set(ref.alias, ref.table.name);
    }
  };

  for (let i = 0; i < tokens.length; i += 1) {
    const lower = tokens[i]?.toLowerCase() ?? "";
    const prev = tokens[i - 1]?.toLowerCase() ?? "";
    const next = tokens[i + 1]?.toLowerCase() ?? "";
    const next2 = tokens[i + 2]?.toLowerCase() ?? "";
    const next3 = tokens[i + 3]?.toLowerCase() ?? "";

    if (lower === "returning") {
      hasReturning = true;
      continue;
    }

    if (lower === "insert" && next === "into") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes);
      if (ref.table !== null) writes.push({ table: ref.table, op: "insert" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }

    if (lower === "delete" && next === "from") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes);
      if (ref.table !== null) writes.push({ table: ref.table, op: "delete" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }

    if (lower === "merge" && next === "into") {
      const ref = resolveGraphTableRef(graph, tokens, i + 2, knownCtes);
      if (ref.table !== null) writes.push({ table: ref.table, op: "merge" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }

    if (lower === "update") {
      if (prev === "do") {
        onConflictDoUpdate = true;
        continue;
      }
      if (prev === "for" || prev === "key") {
        hasRowLock = true;
        continue;
      }
      if (next === "set" || next === "of" || next === ")" || next === "") continue;
      const ref = resolveGraphTableRef(graph, tokens, i + 1, knownCtes);
      if (ref.table !== null) writes.push({ table: ref.table, op: "update" });
      i = Math.max(i, ref.nextIdx - 1);
      continue;
    }

    if (lower === "for") {
      let lockEnd = -1;
      if (next === "share" || next === "update") lockEnd = i + 2;
      else if (next === "key" && next2 === "share") lockEnd = i + 3;
      else if (next === "no" && next2 === "key" && next3 === "update") lockEnd = i + 4;
      if (lockEnd !== -1) {
        hasRowLock = true;
        if (tokens[lockEnd]?.toLowerCase() === "of") {
          hasLockOf = true;
          let j = lockEnd + 1;
          while (j < tokens.length) {
            const ident = tokens[j];
            if (ident === undefined || !CTE_IDENT_RE.test(ident)) break;
            lockedAliases.add(ident.toLowerCase());
            j += 1;
            if (tokens[j] === ",") j += 1;
            else break;
          }
        }
      }
      continue;
    }

    if (lower === "from" || lower === "join" || lower === "using") {
      const ref = resolveGraphTableRef(graph, tokens, i + 1, knownCtes);
      recordRead(ref);
      let cursor = ref.nextIdx;
      // Handle comma-separated FROM lists (`FROM public.a, public.b`).
      while (lower === "from" && tokens[cursor] === ",") {
        const more = resolveGraphTableRef(graph, tokens, cursor + 1, knownCtes);
        recordRead(more);
        if (more.nextIdx <= cursor + 1) break;
        cursor = more.nextIdx;
      }
      i = Math.max(i, cursor - 1);
    }
  }

  const lockedTables = new Set<string>();
  if (hasRowLock) {
    if (hasLockOf) {
      for (const a of lockedAliases) {
        const tblName = aliasToTable.get(a);
        if (tblName !== undefined) lockedTables.add(tblName);
      }
    } else {
      for (const r of reads) lockedTables.add(r);
    }
  }

  return { stripped, writes, reads, lockedTables, hasReturning, onConflictDoUpdate, hasRowLock };
}

/**
 * Compiles a multi-CTE `sqlTransition` statement after running fail-closed SQL
 * analysis (never trusting self-declared metadata alone): bans `appendOnly`
 * mutations/locks, `sink` `RETURNING`, DML in `finalSelectSql`, sibling-CTE
 * read-after-write on mutated base tables (while allowing pre-write reads/locks
 * and preceding CTE aliases), unconsumed locking CTEs, out-of-range placeholders,
 * and duplicate / `> 63`-byte names.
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
  const writtenByStageIdx = new Map<string, { readonly stageName: string; readonly idx: number }>();
  const precedingCtes = new Set<string>();
  const stageAnalyses: CteSqlAnalysis[] = [];

  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i];
    if (stage === undefined) continue;
    aliases.register(stage.name, `cte:${label}`);

    const analysis = analyzeCteSql(graph, stage.sql, precedingCtes, `${label}.${stage.name}`);
    stageAnalyses.push(analysis);

    if (stage.locksTable !== undefined) {
      const lockTbl = getTableOrThrow(graph, stage.locksTable);
      if (isAppendOnlyTable(lockTbl)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_LOCK",
          `Locking CTE "${stage.name}" cannot lock append-only table "${lockTbl.name}"`,
        );
      }
    }
    for (const lockedName of analysis.lockedTables) {
      const lockTbl = getTableOrThrow(graph, lockedName);
      if (isAppendOnlyTable(lockTbl)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_LOCK",
          `CTE "${stage.name}" locks append-only table "${lockTbl.name}"`,
        );
      }
    }

    const declaredWrite =
      stage.writesTable !== undefined ? getTableOrThrow(graph, stage.writesTable) : undefined;
    const writeTables = new Map<string, AnyTableDef>();
    if (declaredWrite !== undefined) writeTables.set(declaredWrite.name, declaredWrite);
    for (const w of analysis.writes) {
      writeTables.set(w.table.name, w.table);
      if (w.op !== "insert" && isAppendOnlyTable(w.table)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_MUTATION",
          `CTE "${stage.name}" cannot ${w.op.toUpperCase()} append-only table "${w.table.name}"`,
        );
      }
      if (w.op === "insert" && analysis.onConflictDoUpdate && isAppendOnlyTable(w.table)) {
        throw new PgCanonInvariantError(
          "PGCANON_APPEND_ONLY_MUTATION",
          `CTE "${stage.name}" cannot INSERT ... ON CONFLICT DO UPDATE append-only table "${w.table.name}"`,
        );
      }
    }
    if (
      declaredWrite !== undefined &&
      isAppendOnlyTable(declaredWrite) &&
      (/\b(UPDATE|DELETE|MERGE)\b/i.test(analysis.stripped) || analysis.onConflictDoUpdate)
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_MUTATION",
        `CTE "${stage.name}" cannot UPDATE/DELETE/MERGE append-only table "${declaredWrite.name}"`,
      );
    }
    for (const writeTbl of writeTables.values()) {
      if (
        writeTbl.scope.kind === "sink" &&
        (stage.hasReturning === true || analysis.hasReturning)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_SINK_RETURNING",
          `CTE "${stage.name}" cannot use RETURNING on sink table "${writeTbl.name}"`,
        );
      }
      if (!writtenByStageIdx.has(writeTbl.name)) {
        writtenByStageIdx.set(writeTbl.name, { stageName: stage.name, idx: i });
      }
    }

    precedingCtes.add(stage.name.toLowerCase());
  }

  // Final SELECT must be read-only (no DML) and must not read a base table mutated by a CTE.
  const finalAnalysis = analyzeCteSql(graph, finalSelectSql, precedingCtes, `${label}.final`);
  if (finalAnalysis.writes.length > 0) {
    const first = finalAnalysis.writes[0];
    throw new PgCanonInvariantError(
      "PGCANON_FINAL_SELECT_DML",
      `CTE finalSelectSql in "${label}" must be a SELECT query, found ${first?.op.toUpperCase()} on "${first?.table.name}"`,
    );
  }
  for (const lockedName of finalAnalysis.lockedTables) {
    const lockTbl = getTableOrThrow(graph, lockedName);
    if (isAppendOnlyTable(lockTbl)) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_LOCK",
        `CTE finalSelectSql in "${label}" locks append-only table "${lockTbl.name}"`,
      );
    }
  }

  for (let i = 0; i < stages.length; i += 1) {
    const stage = stages[i];
    const analysis = stageAnalyses[i];
    if (stage === undefined || analysis === undefined) continue;

    // Sibling read-after-write: a later CTE reading a base table mutated by an earlier CTE.
    // Pre-write reads/locks (readerIdx < writerIdx) and preceding CTE aliases are permitted.
    const allReads = new Set([...stage.readsTables, ...analysis.reads]);
    for (const readTable of allReads) {
      const writer = writtenByStageIdx.get(readTable);
      if (writer !== undefined && writer.idx < i) {
        throw new PgCanonInvariantError(
          "PGCANON_SIBLING_CTE_RAW",
          `Sibling CTE "${stage.name}" reads base table "${readTable}" modified by earlier CTE "${writer.stageName}" in the same statement (PostgreSQL CTEs share one MVCC snapshot; read the CTE alias instead)`,
        );
      }
    }

    if (stage.locksTable !== undefined) {
      const downstreamStripped = [
        ...stageAnalyses.slice(i + 1).map((a) => a.stripped),
        finalAnalysis.stripped,
      ].join("\n");
      const refRe = new RegExp(`\\b${stage.name}\\b`);
      if (!refRe.test(downstreamStripped)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNCONSUMED_LOCK_CTE",
          `Locking CTE "${stage.name}" (locking "${stage.locksTable}") is never consumed downstream`,
        );
      }
    }
  }

  for (const readTable of finalAnalysis.reads) {
    const writer = writtenByStageIdx.get(readTable);
    if (writer !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_SIBLING_CTE_RAW",
        `CTE finalSelectSql in "${label}" reads base table "${readTable}" modified by CTE "${writer.stageName}" in the same statement (read the CTE alias instead)`,
      );
    }
  }

  const params = new ParamCollector();
  const renumberPlaceholders = (
    sql: string,
    stageLabel: string,
    stageParams?: readonly {
      readonly value: unknown;
      readonly pgType: string;
      readonly sensitive?: boolean;
    }[],
  ): string => {
    const mapping = (stageParams ?? []).map((p) =>
      params.add(p.value, p.pgType, p.sensitive === true),
    );
    return mapSqlCodeSegments(sql, (code) =>
      code.replaceAll(
        /(?<![A-Za-z0-9_$])\$(\d+)(?:::[a-z0-9_.[\]]+)?/gi,
        (_match, numStr: string) => {
          const idx = Number.parseInt(numStr, 10) - 1;
          const mapped = mapping[idx];
          if (mapped === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_CTE_PLACEHOLDER_OUT_OF_RANGE",
              `Placeholder $${numStr} in CTE "${stageLabel}" is out of range for ${mapping.length} declared parameter(s)`,
            );
          }
          return mapped;
        },
      ),
    );
  };

  const renderedStages = stages.map((s) => {
    const body = renumberPlaceholders(s.sql, `${label}.${s.name}`, s.params);
    return `${s.name} AS (\n  ${body.trim().replaceAll("\n", "\n  ")}\n)`;
  });
  const renderedFinal = renumberPlaceholders(finalSelectSql, `${label}.final`, finalParams);

  return {
    label,
    sql: [opComment(label), `WITH ${renderedStages.join(",\n")}`, renderedFinal.trim()].join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
  };
}
