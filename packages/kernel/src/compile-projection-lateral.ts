/**
 * Core invariant: Pure `strategy: "lateral"` SQL compiler for `Projection`.
 * Wraps root `ORDER BY ... LIMIT` inside a semantic `WITH root_<alias>` CTE
 * before joining `LEFT JOIN LATERAL (...)` + `coalesce(pg_catalog.json_agg(...), '[]'::json)`,
 * uses `to_json(subselect)` automatically past 50 fields, and decodes top-level
 * and nested JSON values through the exact same `PgCodec`s.
 */

import type { AnyScope } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import type { AnyExprNode, OrderBySpec } from "./ast.js";
import { expr } from "./expr.js";
import {
  type AliasRegistry,
  assertSqlIdentifier,
  type FormatContext,
  formatExpr,
  formatJsonObject,
  formatOrderBy,
  formatProjectedExpr,
  type JsonObjectField,
  opComment,
  ParamCollector,
  quoteDoubleIdent,
} from "./format-sql.js";
import { decodeExprJson, decodeExprTopLevel, isPresenceGroup } from "./projection-decode.js";
import {
  effectiveBranchOrderBy,
  formatJoinOnClause,
  type ResolvedJoin,
  resolveOneJoins,
  resolveRelation,
} from "./projection-joins.js";
import {
  buildSoftArchivePredicate,
  buildTableScopePredicate,
  weaveExprScopes,
} from "./projection-scope.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type {
  CompiledLateralPlan,
  GroupFieldNode,
  ManyFieldNode,
  OneFieldNode,
  ProjectionCardinality,
  ScopeRuntimeContext,
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";

export interface ResolvedProjectionTree {
  readonly name: string;
  readonly graph: Graph;
  readonly rootTable: AnyTableDef;
  readonly rootAlias: string;
  readonly cardinality: ProjectionCardinality;
  readonly includeArchived: boolean;
  readonly joins: readonly ResolvedJoin[];
  readonly distinctOn?: readonly AnyExprNode[] | undefined;
  readonly where: AnyExprNode | undefined;
  readonly readPolicy: AnyExprNode | undefined;
  readonly groupBy?: readonly AnyExprNode[] | undefined;
  readonly having?: AnyExprNode | undefined;
  readonly orderBy: readonly OrderBySpec[];
  readonly limit: number | undefined;
  readonly shape: SelectShape;
  readonly scope: AnyScope;
  readonly runtimeCtx: ScopeRuntimeContext;
}

interface LateralJoinSql {
  readonly fieldKey: string;
  readonly branchAlias: string;
  readonly jsonColumnAlias: string;
  readonly sql: string;
}

function buildJoinClauses(joins: readonly ResolvedJoin[], ctx: FormatContext): readonly string[] {
  return joins.map((j) => {
    const onParts = [formatJoinOnClause(j)];
    if (j.scopePredicate !== null) {
      onParts.push(formatExpr(j.scopePredicate, ctx, "predicate"));
    }
    if (j.archivePredicate !== null) {
      onParts.push(formatExpr(j.archivePredicate, ctx, "predicate"));
    }
    return `${j.joinType} JOIN ${j.targetTable.schema}.${j.targetTable.name} ${j.alias} ON ${onParts.join(" AND ")}`;
  });
}

function buildJsonObjectFields(
  shape: SelectShape,
  parentTable: AnyTableDef,
  parentAlias: string,
  ctx: FormatContext,
  runtimeCtx: ScopeRuntimeContext,
  lateralAccumulator: LateralJoinSql[],
): readonly JsonObjectField[] {
  const fields: JsonObjectField[] = [];
  for (const [key, field] of Object.entries(shape)) {
    if (field.kind === "group") {
      fields.push({ key, sql: formatGroupJson(field, parentTable, parentAlias, ctx, runtimeCtx) });
    } else if (field.kind === "one") {
      fields.push({
        key,
        sql: formatNestedOneJson(field, parentTable, parentAlias, ctx, runtimeCtx),
      });
    } else if (field.kind === "many") {
      const lat = compileManyLateral(key, field, parentTable, parentAlias, ctx, runtimeCtx);
      lateralAccumulator.push(lat);
      fields.push({ key, sql: `${lat.branchAlias}.${lat.jsonColumnAlias}` });
    } else {
      const woven = weaveExprScopes(field, ctx.graph, ctx.scope, runtimeCtx);
      fields.push({ key, sql: formatProjectedExpr(woven, ctx, "json") });
    }
  }
  return fields;
}

function formatGroupJson(
  group: GroupFieldNode<SelectShape, boolean>,
  parentTable: AnyTableDef,
  parentAlias: string,
  ctx: FormatContext,
  runtimeCtx: ScopeRuntimeContext,
): string {
  const nestedLat: LateralJoinSql[] = [];
  const objFields = buildJsonObjectFields(
    group.fields,
    parentTable,
    parentAlias,
    ctx,
    runtimeCtx,
    nestedLat,
  );
  if (nestedLat.length > 0) {
    throw new PgCanonInvariantError(
      "PGCANON_GROUP_MANY_UNSUPPORTED",
      "Nested `many` branches inside `group(...)` are not supported; attach `many` directly on a table node.",
    );
  }
  const objSql = formatJsonObject(objFields);
  if (group.presenceExpr === null) {
    return objSql;
  }
  const presSql = formatExpr(
    weaveExprScopes(group.presenceExpr, ctx.graph, ctx.scope, runtimeCtx),
    ctx,
    "predicate",
  );
  return `CASE WHEN ${presSql} IS NULL THEN NULL ELSE ${objSql} END`;
}

function formatNestedOneJson(
  oneNode: OneFieldNode<SelectShape, boolean>,
  parentTable: AnyTableDef,
  parentAlias: string,
  ctx: FormatContext,
  runtimeCtx: ScopeRuntimeContext,
): string {
  const subCtx: FormatContext =
    ctx.sharedExprSql !== undefined ? { ...ctx, sharedExprSql: undefined } : ctx;
  const rel = resolveRelation(subCtx.graph, parentTable.name, oneNode.relation, "one");
  const targetTable = subCtx.graph.tables[rel.toTable];
  if (targetTable === undefined) {
    throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown table "${rel.toTable}"`);
  }
  const alias = subCtx.aliases.register(oneNode.alias, `one:${oneNode.relation}`);
  const { joins } = resolveOneJoins(
    subCtx.graph,
    targetTable,
    alias,
    oneNode.joins,
    subCtx.scope,
    runtimeCtx,
    subCtx.aliases,
    true,
  );

  const nestedLaterals: LateralJoinSql[] = [];
  const objFields = buildJsonObjectFields(
    oneNode.fields,
    targetTable,
    alias,
    subCtx,
    runtimeCtx,
    nestedLaterals,
  );
  const joinClauses = buildJoinClauses(joins, subCtx);
  const latClauses = nestedLaterals.map((l) => l.sql);

  const corrParts = rel.fromColumns.map((fc, i) => {
    const tc = rel.toColumns[i];
    if (tc === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_JOIN_ARITY",
        `Relation "${oneNode.relation}" arity mismatch`,
      );
    }
    return `${alias}.${tc} = ${parentAlias}.${fc}`;
  });
  const scopePred = buildTableScopePredicate(
    subCtx.graph,
    targetTable,
    alias,
    subCtx.scope,
    runtimeCtx,
  );
  const archivePred = buildSoftArchivePredicate(
    targetTable,
    alias,
    oneNode.includeArchived ?? true,
  );
  if (scopePred !== null) corrParts.push(formatExpr(scopePred, subCtx, "predicate"));
  if (archivePred !== null) corrParts.push(formatExpr(archivePred, subCtx, "predicate"));

  const objSql = formatJsonObject(objFields);
  return `(SELECT ${objSql} FROM ${targetTable.schema}.${targetTable.name} ${alias} ${[...joinClauses, ...latClauses].join(" ")} WHERE ${corrParts.join(" AND ")} LIMIT 1)`;
}

function toSnakeIdent(name: string): string {
  return name.replaceAll(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}

function compileManyLateral(
  fieldKey: string,
  manyNode: ManyFieldNode<SelectShape>,
  parentTable: AnyTableDef,
  parentAlias: string,
  ctx: FormatContext,
  runtimeCtx: ScopeRuntimeContext,
): LateralJoinSql {
  const subCtx: FormatContext =
    ctx.sharedExprSql !== undefined ? { ...ctx, sharedExprSql: undefined } : ctx;
  const rel = resolveRelation(subCtx.graph, parentTable.name, manyNode.relation, "many");
  const childTable = subCtx.graph.tables[rel.toTable];
  if (childTable === undefined) {
    throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown table "${rel.toTable}"`);
  }

  const snakeKey = toSnakeIdent(fieldKey);
  const branchAlias = subCtx.aliases.register(`${snakeKey}_branch`, `lateral:${fieldKey}`);
  const childAlias = subCtx.aliases.register(manyNode.alias, `many:${fieldKey}`);
  const jsonColumnAlias = assertSqlIdentifier(`${snakeKey}_json`, `jsonCol:${fieldKey}`);

  const { joins } = resolveOneJoins(
    subCtx.graph,
    childTable,
    childAlias,
    manyNode.joins,
    subCtx.scope,
    runtimeCtx,
    subCtx.aliases,
  );

  const nestedLaterals: LateralJoinSql[] = [];
  const objFields = buildJsonObjectFields(
    manyNode.fields,
    childTable,
    childAlias,
    subCtx,
    runtimeCtx,
    nestedLaterals,
  );
  const joinClauses = buildJoinClauses(joins, subCtx);
  const latClauses = nestedLaterals.map((l) => l.sql);

  const whereParts: string[] = [];
  for (let i = 0; i < rel.fromColumns.length; i += 1) {
    const fc = rel.fromColumns[i];
    const tc = rel.toColumns[i];
    if (fc === undefined || tc === undefined) continue;
    whereParts.push(`${childAlias}.${tc} = ${parentAlias}.${fc}`);
  }
  const scopePred = buildTableScopePredicate(
    subCtx.graph,
    childTable,
    childAlias,
    subCtx.scope,
    runtimeCtx,
  );
  const archPred = buildSoftArchivePredicate(
    childTable,
    childAlias,
    manyNode.includeArchived ?? false,
  );
  if (scopePred !== null) whereParts.push(formatExpr(scopePred, subCtx, "predicate"));
  if (archPred !== null) whereParts.push(formatExpr(archPred, subCtx, "predicate"));
  if (manyNode.where !== undefined) {
    whereParts.push(
      formatExpr(
        weaveExprScopes(manyNode.where, subCtx.graph, subCtx.scope, runtimeCtx),
        subCtx,
        "predicate",
      ),
    );
  }

  const branchOrderBy = effectiveBranchOrderBy(manyNode, childTable, childAlias);
  const orderBySql =
    branchOrderBy.length > 0 ? ` ORDER BY ${formatOrderBy(branchOrderBy, subCtx)}` : "";
  const objSql = formatJsonObject(objFields);
  const fromJoined = [
    `${childTable.schema}.${childTable.name} ${childAlias}`,
    ...joinClauses,
    ...latClauses,
  ].join("\n    ");

  let innerSql: string;
  if (manyNode.limit !== undefined) {
    const limitParam = subCtx.params.add(manyNode.limit, "int", false);
    const subAlias = subCtx.aliases.register(`${childAlias}_limited`, `limitSub:${fieldKey}`);
    innerSql = [
      `SELECT coalesce(pg_catalog.json_agg(${subAlias}.__obj${orderBySql ? ` ORDER BY ${subAlias}.__ord` : ""}), '[]'::json) AS ${jsonColumnAlias}`,
      "  FROM (",
      `    SELECT ${objSql} AS __obj${orderBySql ? `, row_number() OVER (${orderBySql}) AS __ord` : ""}`,
      `    FROM ${fromJoined}`,
      `    WHERE ${whereParts.join(" AND ")}`,
      `${orderBySql}`,
      `    LIMIT ${limitParam}`,
      `  ) ${subAlias}`,
    ].join("\n  ");
  } else {
    innerSql = [
      `SELECT coalesce(pg_catalog.json_agg(${objSql}${orderBySql}), '[]'::json) AS ${jsonColumnAlias}`,
      `FROM ${fromJoined}`,
      `WHERE ${whereParts.join(" AND ")}`,
    ].join("\n  ");
  }

  return {
    fieldKey,
    branchAlias,
    jsonColumnAlias,
    sql: `LEFT JOIN LATERAL (\n  ${innerSql}\n) ${branchAlias} ON true`,
  };
}

function decodeJsonShape(shape: SelectShape, raw: unknown, presentGroup = false): unknown {
  if (raw === null || raw === undefined) return null;
  const obj = raw as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const v = obj[key];
    if (field.kind === "many") {
      const arr = (v ?? []) as readonly unknown[];
      out[key] = arr.map((item) => decodeJsonShape(field.fields, item));
    } else if (field.kind === "group" || field.kind === "one") {
      out[key] =
        v === null || v === undefined
          ? null
          : decodeJsonShape(field.fields, v, isPresenceGroup(field));
    } else {
      out[key] = decodeExprJson(field, v, presentGroup);
    }
  }
  return out;
}

function findNestedRelationKind(shape: SelectShape): "many" | "one" | null {
  for (const field of Object.values(shape)) {
    if (field.kind === "many" || field.kind === "one") return field.kind;
    if (field.kind === "group") {
      const nested = findNestedRelationKind(field.fields);
      if (nested !== null) return nested;
    }
  }
  return null;
}

export function compileLateralProjection<TOutput>(
  tree: ResolvedProjectionTree,
  aliases: AliasRegistry,
): CompiledLateralPlan<TOutput> {
  const params = new ParamCollector();
  const baseCtx: FormatContext = {
    graph: tree.graph,
    scope: tree.scope,
    params,
    aliases,
  };

  const distinctOnNodes = tree.distinctOn;
  const hasDistinctOn = distinctOnNodes !== undefined && distinctOnNodes.length > 0;
  const groupByNodes = tree.groupBy;
  const hasGroupBy = groupByNodes !== undefined && groupByNodes.length > 0;
  const ctx: FormatContext =
    hasDistinctOn || hasGroupBy ? { ...baseCtx, sharedExprSql: new Map() } : baseCtx;

  if (tree.having !== undefined && !hasGroupBy) {
    throw new PgCanonInvariantError(
      "PGCANON_HAVING_WITHOUT_GROUP_BY",
      `Projection "${tree.name}" declares \`having\` without \`groupBy\``,
    );
  }
  if (hasGroupBy) {
    const nestedRel = findNestedRelationKind(tree.shape);
    if (nestedRel !== null) {
      throw new PgCanonInvariantError(
        "PGCANON_GROUP_BY_UNSUPPORTED_FEATURE",
        `Projection "${tree.name}" cannot combine \`groupBy\` with nested "${nestedRel}" relation branches`,
      );
    }
  }
  if (hasDistinctOn && tree.orderBy.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_DISTINCT_ON_ORDER_BY",
      `Projection "${tree.name}" declares \`distinctOn\` without a non-empty \`orderBy\`; PostgreSQL requires ORDER BY to lead with the DISTINCT ON expressions`,
    );
  }

  const rootDistinctOnSql = hasDistinctOn
    ? distinctOnNodes
        .map((node) =>
          formatExpr(
            weaveExprScopes(node, tree.graph, tree.scope, tree.runtimeCtx),
            ctx,
            "predicate",
          ),
        )
        .join(", ")
    : undefined;

  // Root visibility + soft-archive + readPolicy + user where
  const rootScopePred = buildTableScopePredicate(
    tree.graph,
    tree.rootTable,
    tree.rootAlias,
    tree.scope,
    tree.runtimeCtx,
  );
  const rootArchPred = buildSoftArchivePredicate(
    tree.rootTable,
    tree.rootAlias,
    tree.includeArchived,
  );
  const wovenReadPolicy =
    tree.readPolicy !== undefined
      ? weaveExprScopes(tree.readPolicy, tree.graph, tree.scope, tree.runtimeCtx)
      : undefined;
  const wovenWhere =
    tree.where !== undefined
      ? weaveExprScopes(tree.where, tree.graph, tree.scope, tree.runtimeCtx)
      : undefined;

  const rootPred = expr.and(rootScopePred, rootArchPred, wovenReadPolicy, wovenWhere);
  const rootWhereSql = rootPred !== undefined ? formatExpr(rootPred, baseCtx, "predicate") : "true";
  const rootGroupBySql = hasGroupBy
    ? groupByNodes
        .map((node) =>
          formatExpr(
            weaveExprScopes(node, tree.graph, tree.scope, tree.runtimeCtx),
            ctx,
            "predicate",
          ),
        )
        .join(", ")
    : undefined;
  const rootHavingSql =
    tree.having !== undefined
      ? formatExpr(
          weaveExprScopes(tree.having, tree.graph, tree.scope, tree.runtimeCtx),
          ctx,
          "predicate",
        )
      : undefined;
  const wovenOrderBy = tree.orderBy.map((item) => ({
    ...item,
    expr: weaveExprScopes(item.expr, tree.graph, tree.scope, tree.runtimeCtx),
  }));
  const rootOrderBySql = wovenOrderBy.length > 0 ? formatOrderBy(wovenOrderBy, ctx) : undefined;
  const rootJoinClauses = buildJoinClauses(tree.joins, baseCtx);

  // Wrap root ORDER BY ... LIMIT inside a CTE before LATERAL joins (also when the root has
  // `one` joins: they are re-applied inside the CTE so join-dependent filters/ordering hold,
  // and per-row lateral aggregation runs only for the limited root rows).
  const hasManyBranches = Object.values(tree.shape).some((f) => f.kind === "many");
  const useRootCte = tree.cardinality === "many" && hasManyBranches;

  let cteSql = "";
  let fromClause = `${tree.rootTable.schema}.${tree.rootTable.name} ${tree.rootAlias}`;
  let outerWhereClause = `WHERE ${rootWhereSql}`;
  let outerLimitClause = "";

  if (useRootCte) {
    const cteName = aliases.register(`root_${tree.rootTable.name}`, "rootCte");
    const rootCols = Object.keys(tree.rootTable.columns)
      .map((c) => `${tree.rootAlias}.${assertSqlIdentifier(c, "rootCol")}`)
      .join(", ");
    const limitParam =
      tree.limit !== undefined ? ctx.params.add(tree.limit, "int", false) : undefined;
    cteSql = [
      `WITH ${cteName} AS (`,
      `  SELECT ${rootDistinctOnSql !== undefined ? `DISTINCT ON (${rootDistinctOnSql}) ` : ""}${rootCols}`,
      `  FROM ${tree.rootTable.schema}.${tree.rootTable.name} ${tree.rootAlias}`,
      ...rootJoinClauses.map((j) => `  ${j}`),
      `  WHERE ${rootWhereSql}`,
      ...(rootOrderBySql !== undefined ? [`  ORDER BY ${rootOrderBySql}`] : []),
      ...(limitParam !== undefined ? [`  LIMIT ${limitParam}`] : []),
      ")",
    ].join("\n");
    fromClause = `${cteName} ${tree.rootAlias}`;
    outerWhereClause = "";
  } else {
    const effectiveLimit = tree.cardinality === "one" ? 1 : tree.limit;
    if (effectiveLimit !== undefined) {
      outerLimitClause = `LIMIT ${ctx.params.add(effectiveLimit, "int", false)}`;
    }
  }

  // Compile SELECT projections & LATERAL joins
  const selectClauses: string[] = [];
  const lateralJoins: LateralJoinSql[] = [];
  const colMapping: { readonly key: string; readonly field: SelectFieldNode }[] = [];

  for (const [key, field] of Object.entries(tree.shape)) {
    const quotedAlias = quoteDoubleIdent(key);
    if (field.kind === "many") {
      const lat = compileManyLateral(
        key,
        field,
        tree.rootTable,
        tree.rootAlias,
        ctx,
        tree.runtimeCtx,
      );
      lateralJoins.push(lat);
      selectClauses.push(`${lat.branchAlias}.${lat.jsonColumnAlias}::text AS ${quotedAlias}`);
    } else if (field.kind === "group") {
      const jsonSql = formatGroupJson(field, tree.rootTable, tree.rootAlias, ctx, tree.runtimeCtx);
      selectClauses.push(`(${jsonSql})::text AS ${quotedAlias}`);
    } else if (field.kind === "one") {
      const jsonSql = formatNestedOneJson(
        field,
        tree.rootTable,
        tree.rootAlias,
        ctx,
        tree.runtimeCtx,
      );
      selectClauses.push(`(${jsonSql})::text AS ${quotedAlias}`);
    } else {
      const woven = weaveExprScopes(field, tree.graph, tree.scope, tree.runtimeCtx);
      selectClauses.push(`${formatProjectedExpr(woven, ctx, "topLevel")} AS ${quotedAlias}`);
    }
    colMapping.push({ key, field });
  }

  const outerOrderByClause = rootOrderBySql !== undefined ? `ORDER BY ${rootOrderBySql}` : "";

  const sqlLines = [
    opComment(tree.name),
    ...(cteSql !== "" ? [cteSql] : []),
    !useRootCte && rootDistinctOnSql !== undefined
      ? `SELECT DISTINCT ON (${rootDistinctOnSql})`
      : "SELECT",
    `  ${selectClauses.join(",\n  ")}`,
    `FROM ${fromClause}`,
    ...rootJoinClauses,
    ...lateralJoins.map((l) => l.sql),
    ...(outerWhereClause !== "" ? [outerWhereClause] : []),
    ...(rootGroupBySql !== undefined ? [`GROUP BY ${rootGroupBySql}`] : []),
    ...(rootHavingSql !== undefined ? [`HAVING ${rootHavingSql}`] : []),
    ...(outerOrderByClause !== "" ? [outerOrderByClause] : []),
    ...(outerLimitClause !== "" ? [outerLimitClause] : []),
  ];

  const decodeSingleRow = (
    row: Readonly<Record<string, string | null>>,
  ): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    for (const item of colMapping) {
      const raw = row[item.key] ?? null;
      const field = item.field;
      if (field.kind === "many") {
        const parsed = raw === null ? [] : (JSON.parse(raw) as readonly unknown[]);
        out[item.key] = parsed.map((el) => decodeJsonShape(field.fields, el));
      } else if (field.kind === "group" || field.kind === "one") {
        out[item.key] =
          raw === null
            ? null
            : decodeJsonShape(field.fields, JSON.parse(raw), isPresenceGroup(field));
      } else {
        out[item.key] = decodeExprTopLevel(field, raw);
      }
    }
    return out;
  };

  return {
    strategy: "lateral",
    operation: tree.name,
    query: {
      label: tree.name,
      sql: sqlLines.join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    },
    decodeRows(rows) {
      if (tree.cardinality === "one") {
        const first = rows[0];
        return (first === undefined ? undefined : decodeSingleRow(first)) as TOutput;
      }
      return rows.map(decodeSingleRow) as unknown as TOutput;
    },
  };
}
