/**
 * Core invariant: Pure `strategy: "batched"` SQL compiler for `Projection`.
 * Emits 1 root query plus 1 `= ANY($n::type[])` query per `many` child branch
 * (intended for `REPEATABLE READ READ ONLY`), stitching child rows onto parents
 * in JS through the exact same `PgCodec`s so `batched` and `lateral` return
 * bit-for-bit identical values — including per-parent branch `limit`s, applied
 * via `row_number() OVER (PARTITION BY <fk cols> ORDER BY <orderBy | pk>) <= $n`.
 */

import { PgCanonInvariantError } from "@pgcanon/core";
import type { ResolvedProjectionTree } from "./compile-projection-lateral.js";
import { expr } from "./expr.js";
import {
  AliasRegistry,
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
import type { AnyTableDef } from "./types/graph-types.js";
import type {
  CompiledBatchedBranchPlan,
  CompiledBatchedPlan,
  CompiledSqlQuery,
  GroupFieldNode,
  ManyFieldNode,
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";

const RESERVED_PK_PREFIX = "__pgcanon_pk_";

function assertNotReservedSelectKey(projectionName: string, key: string): void {
  if (key.startsWith(RESERVED_PK_PREFIX)) {
    throw new PgCanonInvariantError(
      "PGCANON_RESERVED_ALIAS",
      `Projection "${projectionName}" select field "${key}" uses reserved prefix "${RESERVED_PK_PREFIX}"`,
    );
  }
}

function encodeJoinKeyTuple(
  row: Readonly<Record<string, string | null>>,
  keys: readonly string[],
): string | null {
  const parts: string[] = [];
  for (const key of keys) {
    const value = row[key];
    if (value === null || value === undefined) {
      return null;
    }
    parts.push(value);
  }
  return JSON.stringify(parts);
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

function formatGroupJsonForBatch(
  group: GroupFieldNode<SelectShape, boolean>,
  ctx: FormatContext,
  tree: ResolvedProjectionTree,
): string {
  const fields: JsonObjectField[] = [];
  for (const [k, f] of Object.entries(group.fields)) {
    if (f.kind === "group") {
      fields.push({ key: k, sql: formatGroupJsonForBatch(f, ctx, tree) });
    } else if (f.kind === "many" || f.kind === "one") {
      throw new PgCanonInvariantError(
        "PGCANON_BATCHED_NESTED_UNSUPPORTED",
        `Nested "${f.kind}" inside group is unsupported in batched projection`,
      );
    } else {
      const woven = weaveExprScopes(f, tree.graph, tree.scope, tree.runtimeCtx);
      fields.push({ key: k, sql: formatProjectedExpr(woven, ctx, "json") });
    }
  }
  const objSql = formatJsonObject(fields);
  if (group.presenceExpr === null) return objSql;
  const presSql = formatExpr(
    weaveExprScopes(group.presenceExpr, tree.graph, tree.scope, tree.runtimeCtx),
    ctx,
    "predicate",
  );
  return `CASE WHEN ${presSql} IS NULL THEN NULL ELSE ${objSql} END`;
}

function decodeJsonGroup(shape: SelectShape, raw: unknown, presentGroup = false): unknown {
  if (raw === null || raw === undefined) return null;
  const obj = raw as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const v = obj[key];
    if (field.kind === "group" || field.kind === "one") {
      out[key] =
        v === null || v === undefined
          ? null
          : decodeJsonGroup(field.fields, v, isPresenceGroup(field));
    } else if (field.kind === "many") {
      out[key] = [];
    } else {
      out[key] = decodeExprJson(field, v, presentGroup);
    }
  }
  return out;
}

function compileChildBranch(
  fieldKey: string,
  manyNode: ManyFieldNode<SelectShape>,
  tree: ResolvedProjectionTree,
  parentKeyCols: readonly string[],
): CompiledBatchedBranchPlan {
  const rel = resolveRelation(tree.graph, tree.rootTable.name, manyNode.relation, "many");
  const childTable: AnyTableDef | undefined = tree.graph.tables[rel.toTable];
  if (childTable === undefined) {
    throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown table "${rel.toTable}"`);
  }

  const parentJoinKeyIndices = rel.fromColumns.map((fc) => {
    const idx = parentKeyCols.indexOf(fc);
    if (idx < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_BATCHED_KEY_MISSING",
        `Parent join column "${fc}" missing for batched branch "${fieldKey}"`,
      );
    }
    return idx;
  });

  const childFkColumnAliases = rel.toColumns.map((_tc, i) => `__pgcanon_fk_${i}`);
  const colMapping: { readonly key: string; readonly field: SelectFieldNode }[] = [];
  for (const [k, f] of Object.entries(manyNode.fields)) {
    assertNotReservedSelectKey(tree.name, k);
    if (f.kind === "many" || f.kind === "one") {
      throw new PgCanonInvariantError(
        "PGCANON_BATCHED_NESTED_UNSUPPORTED",
        `Use joins + group(...) for nested one-relations or strategy: "lateral" for nested "${f.kind}" in batched branch "${fieldKey}"`,
      );
    }
    colMapping.push({ key: k, field: f });
  }

  return {
    fieldKey,
    relationName: manyNode.relation,
    parentJoinKeyIndices,
    childFkColumnAliases,

    buildChildQuery(parentRows): CompiledSqlQuery | null {
      if (parentRows.length === 0) return null;

      const aliases = new AliasRegistry();
      const params = new ParamCollector();
      const ctx: FormatContext = {
        graph: tree.graph,
        scope: tree.scope,
        params,
        aliases,
      };
      const childAlias = aliases.register(manyNode.alias, `batched:${fieldKey}`);
      const { joins } = resolveOneJoins(
        tree.graph,
        childTable,
        childAlias,
        manyNode.joins,
        tree.scope,
        tree.runtimeCtx,
        aliases,
      );

      const whereParts: string[] = [];
      const scopePred = buildTableScopePredicate(
        tree.graph,
        childTable,
        childAlias,
        tree.scope,
        tree.runtimeCtx,
      );
      const archPred = buildSoftArchivePredicate(
        childTable,
        childAlias,
        manyNode.includeArchived ?? false,
      );
      if (scopePred !== null) whereParts.push(formatExpr(scopePred, ctx, "predicate"));
      if (archPred !== null) whereParts.push(formatExpr(archPred, ctx, "predicate"));
      if (manyNode.where !== undefined) {
        whereParts.push(
          formatExpr(
            weaveExprScopes(manyNode.where, tree.graph, tree.scope, tree.runtimeCtx),
            ctx,
            "predicate",
          ),
        );
      }

      // Bind distinct parent join key values:
      // - 1 discriminating column -> `col = ANY($n::<type>[])`
      // - 2+ columns (natural composite PKs) -> `INNER JOIN unnest($n::t1[], $m::t2[], ...) AS __pgcanon_k(k0, k1, ...)`
      //   to prevent cross-pair Cartesian false matches!
      const activeKeys: {
        readonly toCol: string;
        readonly parentKeyIdx: number;
        readonly pgType: string;
      }[] = [];
      for (let i = 0; i < rel.toColumns.length; i += 1) {
        const toCol = rel.toColumns[i];
        const parentKeyIdx = parentJoinKeyIndices[i];
        if (toCol === undefined || parentKeyIdx === undefined) continue;
        if (
          toCol === "tenant_id" &&
          (tree.scope.kind === "tenant" ||
            tree.scope.kind === "system" ||
            tree.scope.kind === "share")
        ) {
          continue;
        }
        const colDef = childTable.columns[toCol];
        if (colDef === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_UNKNOWN_COLUMN",
            `Unknown child FK column "${childTable.name}.${toCol}"`,
          );
        }
        activeKeys.push({ toCol, parentKeyIdx, pgType: colDef.codec.pgType });
      }

      const keyJoinClauses: string[] = [];
      if (activeKeys.length === 1 && activeKeys[0] !== undefined) {
        const only = activeKeys[0];
        const pColAlias = `__pgcanon_pk_${only.parentKeyIdx}`;
        const distinctValues = [
          ...new Set(
            parentRows
              .map((r) => r[pColAlias])
              .filter((v): v is string => v !== null && v !== undefined),
          ),
        ];
        if (distinctValues.length === 0) return null;
        const paramSql = params.add(distinctValues, `${only.pgType}[]`, false);
        whereParts.push(
          `${childAlias}.${assertSqlIdentifier(only.toCol, "fkCol")} = ANY(${paramSql})`,
        );
      } else if (activeKeys.length >= 2) {
        const seenTuples = new Set<string>();
        const colArrays: string[][] = activeKeys.map(() => []);
        for (const r of parentRows) {
          const vals = activeKeys.map((k) => r[`__pgcanon_pk_${k.parentKeyIdx}`]);
          if (vals.some((v) => v === null || v === undefined)) continue;
          const tupleStr = JSON.stringify(vals);
          if (seenTuples.has(tupleStr)) continue;
          seenTuples.add(tupleStr);
          for (let kIdx = 0; kIdx < vals.length; kIdx += 1) {
            const val = vals[kIdx];
            if (val !== null && val !== undefined) {
              colArrays[kIdx]?.push(val);
            }
          }
        }
        if (seenTuples.size === 0) return null;
        const unnestArgs = activeKeys.map((k, kIdx) =>
          params.add(colArrays[kIdx] ?? [], `${k.pgType}[]`, false),
        );
        const keyColAliases = activeKeys.map((_k, kIdx) => `k${kIdx}`);
        const onParts = activeKeys.map(
          (k, kIdx) =>
            `${childAlias}.${assertSqlIdentifier(k.toCol, "fkCol")} = __pgcanon_k.k${kIdx}`,
        );
        keyJoinClauses.push(
          `INNER JOIN unnest(${unnestArgs.join(", ")}) AS __pgcanon_k(${keyColAliases.join(", ")}) ON ${onParts.join(" AND ")}`,
        );
      }

      const selectParts: string[] = [];
      for (let i = 0; i < rel.toColumns.length; i += 1) {
        const tc = rel.toColumns[i];
        const fkAlias = childFkColumnAliases[i];
        if (tc === undefined || fkAlias === undefined) continue;
        selectParts.push(
          `${childAlias}.${assertSqlIdentifier(tc, "fkCol")}::text AS ${quoteDoubleIdent(fkAlias)}`,
        );
      }
      for (const item of colMapping) {
        const quoted = quoteDoubleIdent(item.key);
        if (item.field.kind === "group") {
          const jsonSql = formatGroupJsonForBatch(item.field, ctx, tree);
          selectParts.push(`(${jsonSql})::text AS ${quoted}`);
        } else if (item.field.kind !== "many" && item.field.kind !== "one") {
          const woven = weaveExprScopes(item.field, tree.graph, tree.scope, tree.runtimeCtx);
          selectParts.push(`${formatProjectedExpr(woven, ctx, "topLevel")} AS ${quoted}`);
        }
      }

      const joinClauses = [...keyJoinClauses, ...buildJoinClauses(joins, ctx)];
      const branchOrderBy = effectiveBranchOrderBy(manyNode, childTable, childAlias);
      const orderByList = branchOrderBy.length > 0 ? formatOrderBy(branchOrderBy, ctx) : "";
      const fromWhere = [
        `FROM ${childTable.schema}.${childTable.name} ${childAlias}`,
        ...joinClauses,
        ...(whereParts.length > 0 ? [`WHERE ${whereParts.join(" AND ")}`] : []),
      ];

      let sqlLines: string[];
      if (manyNode.limit !== undefined) {
        // Per-parent limit: rank children inside each parent key partition, exactly
        // mirroring lateral's `ORDER BY ... LIMIT $n` per parent row.
        const partitionBy = rel.toColumns
          .map((tc) => `${childAlias}.${assertSqlIdentifier(tc, "fkCol")}`)
          .join(", ");
        const limitParam = params.add(manyNode.limit, "int", false);
        const rankedAlias = "__pgcanon_ranked";
        const outerCols = [
          ...childFkColumnAliases.map((a) => `${rankedAlias}.${quoteDoubleIdent(a)}`),
          ...colMapping.map((m) => `${rankedAlias}.${quoteDoubleIdent(m.key)}`),
        ];
        sqlLines = [
          opComment(`${tree.name}.batched.${fieldKey}`),
          "SELECT",
          `  ${outerCols.join(",\n  ")}`,
          "FROM (",
          "  SELECT",
          `    ${selectParts.join(",\n    ")},`,
          `    pg_catalog.row_number() OVER (PARTITION BY ${partitionBy}${orderByList !== "" ? ` ORDER BY ${orderByList}` : ""}) AS __pgcanon_rn`,
          ...fromWhere.map((l) => `  ${l}`),
          `) ${rankedAlias}`,
          `WHERE ${rankedAlias}.__pgcanon_rn <= ${limitParam}`,
          `ORDER BY ${rankedAlias}.__pgcanon_rn`,
        ];
      } else {
        sqlLines = [
          opComment(`${tree.name}.batched.${fieldKey}`),
          "SELECT",
          `  ${selectParts.join(",\n  ")}`,
          ...fromWhere,
          ...(orderByList !== "" ? [`ORDER BY ${orderByList}`] : []),
        ];
      }

      return {
        label: `${tree.name}.batched.${fieldKey}`,
        sql: sqlLines.join("\n"),
        params: params.params,
        redactedParams: params.redactedParams,
      };
    },

    decodeChildRow(row) {
      const out: Record<string, unknown> = {};
      for (const item of colMapping) {
        const raw = row[item.key] ?? null;
        if (item.field.kind === "group") {
          out[item.key] =
            raw === null
              ? null
              : decodeJsonGroup(item.field.fields, JSON.parse(raw), isPresenceGroup(item.field));
        } else if (item.field.kind !== "many" && item.field.kind !== "one") {
          out[item.key] = decodeExprTopLevel(item.field, raw);
        }
      }
      return out;
    },
  };
}

export function compileBatchedProjection<TOutput>(
  tree: ResolvedProjectionTree,
  aliases: AliasRegistry,
): CompiledBatchedPlan<TOutput> {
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
  const ctx: FormatContext = hasDistinctOn ? { ...baseCtx, sharedExprSql: new Map() } : baseCtx;
  if (tree.having !== undefined && !hasGroupBy) {
    throw new PgCanonInvariantError(
      "PGCANON_HAVING_WITHOUT_GROUP_BY",
      `Projection "${tree.name}" declares \`having\` without \`groupBy\``,
    );
  }
  if (hasGroupBy) {
    throw new PgCanonInvariantError(
      "PGCANON_GROUP_BY_UNSUPPORTED_FEATURE",
      `Projection "${tree.name}" cannot combine \`groupBy\` with strategy "batched"; use strategy "lateral"`,
    );
  }
  if (hasDistinctOn && tree.orderBy.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_DISTINCT_ON_ORDER_BY",
      `Projection "${tree.name}" declares \`distinctOn\` without a non-empty \`orderBy\`; PostgreSQL requires ORDER BY to lead with the DISTINCT ON expressions`,
    );
  }

  // Collect all unique parent join key columns required by `many` child branches.
  const parentKeyCols: string[] = [];
  const manyFields: { readonly key: string; readonly node: ManyFieldNode<SelectShape> }[] = [];
  const rootScalarFields: { readonly key: string; readonly field: SelectFieldNode }[] = [];

  for (const [key, field] of Object.entries(tree.shape)) {
    assertNotReservedSelectKey(tree.name, key);
    if (field.kind === "many") {
      const rel = resolveRelation(tree.graph, tree.rootTable.name, field.relation, "many");
      for (const fc of rel.fromColumns) {
        if (!parentKeyCols.includes(fc)) {
          parentKeyCols.push(fc);
        }
      }
      manyFields.push({ key, node: field });
    } else if (field.kind === "one") {
      throw new PgCanonInvariantError(
        "PGCANON_BATCHED_NESTED_UNSUPPORTED",
        `Use joins + group(...) for root one-relations in batched mode ("${key}")`,
      );
    } else {
      rootScalarFields.push({ key, field });
    }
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
  const rootJoinClauses = buildJoinClauses(tree.joins, baseCtx);
  const wovenOrderBy = tree.orderBy.map((item) => ({
    ...item,
    expr: weaveExprScopes(item.expr, tree.graph, tree.scope, tree.runtimeCtx),
  }));
  const rootOrderBySql =
    wovenOrderBy.length > 0 ? `ORDER BY ${formatOrderBy(wovenOrderBy, ctx)}` : "";
  const effectiveLimit = tree.cardinality === "one" ? 1 : tree.limit;
  const limitSql =
    effectiveLimit !== undefined ? `LIMIT ${params.add(effectiveLimit, "int", false)}` : "";

  const selectClauses: string[] = [];
  for (let i = 0; i < parentKeyCols.length; i += 1) {
    const colName = parentKeyCols[i];
    if (colName === undefined) continue;
    selectClauses.push(
      `${tree.rootAlias}.${assertSqlIdentifier(colName, "pkCol")}::text AS ${quoteDoubleIdent(`__pgcanon_pk_${i}`)}`,
    );
  }
  for (const item of rootScalarFields) {
    const quoted = quoteDoubleIdent(item.key);
    if (item.field.kind === "group") {
      const jsonSql = formatGroupJsonForBatch(item.field, ctx, tree);
      selectClauses.push(`(${jsonSql})::text AS ${quoted}`);
    } else if (item.field.kind !== "many" && item.field.kind !== "one") {
      const woven = weaveExprScopes(item.field, tree.graph, tree.scope, tree.runtimeCtx);
      selectClauses.push(`${formatProjectedExpr(woven, ctx, "topLevel")} AS ${quoted}`);
    }
  }

  const rootSqlLines = [
    opComment(`${tree.name}.batched.root`),
    rootDistinctOnSql !== undefined ? `SELECT DISTINCT ON (${rootDistinctOnSql})` : "SELECT",
    `  ${selectClauses.join(",\n  ")}`,
    `FROM ${tree.rootTable.schema}.${tree.rootTable.name} ${tree.rootAlias}`,
    ...rootJoinClauses,
    `WHERE ${rootWhereSql}`,
    ...(rootOrderBySql !== "" ? [rootOrderBySql] : []),
    ...(limitSql !== "" ? [limitSql] : []),
  ];

  const branches = manyFields.map((m) => compileChildBranch(m.key, m.node, tree, parentKeyCols));

  return {
    strategy: "batched",
    operation: tree.name,
    rootQuery: {
      label: `${tree.name}.batched.root`,
      sql: rootSqlLines.join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    },
    branches,
    stitch(rootRows, branchRowsByField) {
      // Index decoded child rows per branch by collision-free composite key tuple.
      // Any NULL/undefined join-key column yields null and never matches (matching SQL `=`).
      const groupedByBranch = new Map<string, Map<string, unknown[]>>();
      const parentKeyAliasesByBranch = new Map<string, readonly string[]>();
      for (const branch of branches) {
        parentKeyAliasesByBranch.set(
          branch.fieldKey,
          branch.parentJoinKeyIndices.map((idx) => `${RESERVED_PK_PREFIX}${idx}`),
        );
        const rawChildren = branchRowsByField[branch.fieldKey] ?? [];
        const byKey = new Map<string, unknown[]>();
        for (const childRow of rawChildren) {
          const compositeKey = encodeJoinKeyTuple(childRow, branch.childFkColumnAliases);
          if (compositeKey === null) continue;
          let list = byKey.get(compositeKey);
          if (list === undefined) {
            list = [];
            byKey.set(compositeKey, list);
          }
          list.push(branch.decodeChildRow(childRow));
        }
        groupedByBranch.set(branch.fieldKey, byKey);
      }

      const decoded = rootRows.map((row) => {
        const out: Record<string, unknown> = {};
        for (const item of rootScalarFields) {
          const raw = row[item.key] ?? null;
          if (item.field.kind === "group") {
            out[item.key] =
              raw === null
                ? null
                : decodeJsonGroup(item.field.fields, JSON.parse(raw), isPresenceGroup(item.field));
          } else if (item.field.kind !== "many" && item.field.kind !== "one") {
            out[item.key] = decodeExprTopLevel(item.field, raw);
          }
        }
        for (const branch of branches) {
          const parentAliases = parentKeyAliasesByBranch.get(branch.fieldKey) ?? [];
          const compositeKey = encodeJoinKeyTuple(row, parentAliases);
          out[branch.fieldKey] =
            compositeKey === null
              ? []
              : (groupedByBranch.get(branch.fieldKey)?.get(compositeKey) ?? []);
        }
        return out;
      });

      if (tree.cardinality === "one") {
        return decoded[0] as unknown as TOutput;
      }
      return decoded as unknown as TOutput;
    },
  };
}
