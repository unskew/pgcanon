/**
 * Core invariant: Pure relation resolution, sound (FK / NOT NULL / scope-verified)
 * `INNER JOIN` vs. `LEFT JOIN` planning, alias-registered join resolution,
 * deterministic branch ordering, and ON-clause formatting shared by both
 * `lateral` and `batched` projection compilers.
 */

import type { AnyScope } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import type { AnyExprNode, ColumnExprNode, OrderBySpec } from "./ast.js";
import { expr, makeTableRefs } from "./expr.js";
import { type AliasRegistry, assertSqlIdentifier } from "./format-sql.js";
import {
  buildSoftArchivePredicate,
  buildTableScopePredicate,
  membershipUserColumn,
  tenantKeyOf,
  tokenEntities,
  tokenKeyColumnFor,
} from "./projection-scope.js";
import type { AnyTableDef, Graph, RelationDef } from "./types/graph-types.js";
import type {
  JoinSpec,
  ManyFieldNode,
  ScopeRuntimeContext,
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";

export interface ResolvedJoin {
  readonly key: string;
  readonly relationName: string;
  readonly relation: RelationDef;
  readonly targetTable: AnyTableDef;
  readonly alias: string;
  readonly fromAlias: string;
  readonly joinType: "INNER" | "LEFT";
  readonly includeArchived: boolean;
  readonly scopePredicate: AnyExprNode | null;
  readonly archivePredicate: AnyExprNode | null;
}

export interface PlannedJoin {
  readonly key: string;
  readonly spec: JoinSpec;
  readonly relation: RelationDef;
  readonly fromTable: AnyTableDef;
  readonly fromJoinKey: string | undefined;
  readonly targetTable: AnyTableDef;
  readonly joinType: "INNER" | "LEFT";
  readonly includeArchived: boolean;
}

export function resolveRelation(
  graph: Graph,
  fromTable: string,
  relationName: string,
  expectedKind?: "one" | "many",
): RelationDef {
  const rel = graph.spec.relations[fromTable]?.[relationName];
  if (rel === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_RELATION",
      `Unknown relation "${relationName}" on table "${fromTable}"`,
    );
  }
  if (expectedKind !== undefined && rel.kind !== expectedKind) {
    throw new PgCanonInvariantError(
      "PGCANON_WRONG_RELATION_KIND",
      `Relation "${fromTable}.${relationName}" has kind "${rel.kind}", expected "${expectedKind}"`,
    );
  }
  return rel;
}

function fkCoversRelation(
  fromTable: AnyTableDef,
  fkColumns: readonly string[],
  fkRefColumns: readonly string[],
  relFrom: readonly string[],
  relTo: readonly string[],
): boolean {
  if (
    fkColumns.length !== fkRefColumns.length ||
    relFrom.length !== relTo.length ||
    relFrom.length === 0
  ) {
    return false;
  }
  // Under PostgreSQL MATCH SIMPLE, a composite FK guarantees the target row exists only when
  // EVERY column of the FK (including extra columns such as `currency`) is NOT NULL.
  for (const c of fkColumns) {
    const def = fromTable.columns[c];
    if (def === undefined || def.isNullable) return false;
  }
  const key = (f: string | undefined, t: string | undefined): string =>
    `${f ?? ""}\u0000${t ?? ""}`;
  const fkPairs = new Set(fkColumns.map((f, i) => key(f, fkRefColumns[i])));
  return relFrom.every((f, i) => fkPairs.has(key(f, relTo[i])));
}

/**
 * Verifies (instead of trusting) a relation's `innerJoinSafe` flag: the relation must be
 * covered by a declared FK whose columns are ALL NOT NULL (preventing MATCH SIMPLE bypass),
 * the target must not be a narrower-RLS companion, and the target's visibility under
 * `scope` must be implied by the source row's visibility (global target, or a
 * tenant-composite FK carrying the tenant key with no narrower token/bridge predicate).
 */
export function isInnerJoinVerified(
  graph: Graph,
  fromTable: AnyTableDef,
  rel: RelationDef,
  targetTable: AnyTableDef,
  scope: AnyScope,
): boolean {
  if (rel.innerJoinSafe !== true || targetTable.companionOf !== undefined) return false;
  for (const c of rel.fromColumns) {
    const def = fromTable.columns[c];
    if (def === undefined || def.isNullable) return false;
  }
  const fkBacked = fromTable.foreignKeys.some(
    (fk) =>
      fk.referencesTable === targetTable.name &&
      fkCoversRelation(fromTable, fk.columns, fk.referencesColumns, rel.fromColumns, rel.toColumns),
  );
  if (!fkBacked) return false;

  switch (targetTable.scope.kind) {
    case "global":
      return true;
    case "tenant": {
      const srcKey = tenantKeyOf(fromTable);
      const dstKey = tenantKeyOf(targetTable);
      if (srcKey === undefined || dstKey === undefined) return false;
      const carriesTenant = rel.fromColumns.some(
        (fc, i) => fc === srcKey && rel.toColumns[i] === dstKey,
      );
      if (!carriesTenant) return false;
      if (scope.kind === "user") return membershipUserColumn(graph, targetTable) === undefined;
      if (scope.kind === "invite") {
        return !tokenEntities(graph, "invite").some((e) => e.table.name === targetTable.name);
      }
      if (scope.kind === "share") {
        const entities = tokenEntities(graph, "share");
        const entity = entities.length === 1 ? entities[0] : undefined;
        if (entity === undefined) return false;
        const srcCol = tokenKeyColumnFor(fromTable, entity);
        const dstCol = tokenKeyColumnFor(targetTable, entity);
        return rel.fromColumns.some((fc, i) => fc === srcCol && rel.toColumns[i] === dstCol);
      }
      return scope.kind === "tenant" || scope.kind === "system";
    }
    default:
      return false;
  }
}

/**
 * Resolves every `one` join's target table and sound join type without registering
 * aliases, so builder-time column refs (nullable / `outerJoined`) and compiled SQL
 * always agree. `inner: true` demands a verified INNER join or throws.
 */
export function planJoins(
  graph: Graph,
  baseTable: AnyTableDef,
  joinsSpec: Readonly<Record<string, JoinSpec>> | undefined,
  scope: AnyScope,
  parentLeftJoined = false,
): readonly PlannedJoin[] {
  if (joinsSpec === undefined) return [];
  const byKey = new Map<string, PlannedJoin>();
  const out: PlannedJoin[] = [];
  for (const [key, spec] of Object.entries(joinsSpec)) {
    const parentJoin = spec.fromJoin !== undefined ? byKey.get(spec.fromJoin) : undefined;
    if (spec.fromJoin !== undefined && parentJoin === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_FROM_JOIN",
        `Join "${key}" references unknown preceding join "${spec.fromJoin}"`,
      );
    }
    const fromTable = parentJoin !== undefined ? parentJoin.targetTable : baseTable;
    const rel = resolveRelation(graph, fromTable.name, spec.relation, "one");
    const targetTable = graph.tables[rel.toTable];
    if (targetTable === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Relation "${fromTable.name}.${spec.relation}" targets unknown table "${rel.toTable}"`,
      );
    }
    if (spec.table !== undefined && spec.table.name !== targetTable.name) {
      throw new PgCanonInvariantError(
        "PGCANON_RELATION_TABLE_MISMATCH",
        `Join "${key}" relation "${fromTable.name}.${spec.relation}" targets "${targetTable.name}", got table "${spec.table.name}"`,
      );
    }
    // `one` preserves historical soft-archived targets by default unless includeArchived: false!
    const includeArchived = spec.includeArchived ?? true;
    const archiveFiltered = !includeArchived && targetTable.lifecycle.kind === "softArchivable";
    const isParentLeft = parentLeftJoined || parentJoin?.joinType === "LEFT";
    // An INNER join that filters the target (archive) or loses verified visibility would
    // silently drop the PARENT row -> only verified, unfiltered joins may be INNER.
    const joinType: "INNER" | "LEFT" =
      !isParentLeft &&
      !archiveFiltered &&
      isInnerJoinVerified(graph, fromTable, rel, targetTable, scope)
        ? "INNER"
        : "LEFT";
    if (spec.inner === true && joinType !== "INNER") {
      throw new PgCanonInvariantError(
        "PGCANON_INNER_JOIN_UNSAFE",
        `Join "${key}" (${fromTable.name}.${spec.relation} -> ${targetTable.name}) declares inner: true but is not provably row-preserving under scope "${scope.kind}" (requires innerJoinSafe + FK-backed NOT NULL tenant-composite columns, no companion/archive filter, no LEFT-joined parent)`,
      );
    }
    const planned: PlannedJoin = {
      key,
      spec,
      relation: rel,
      fromTable,
      fromJoinKey: spec.fromJoin,
      targetTable,
      joinType,
      includeArchived,
    };
    byKey.set(key, planned);
    out.push(planned);
  }
  return out;
}

export function resolveOneJoins(
  graph: Graph,
  baseTable: AnyTableDef,
  baseAlias: string,
  joinsSpec: Readonly<Record<string, JoinSpec>> | undefined,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  aliases: AliasRegistry,
  parentLeftJoined = false,
): {
  readonly joins: readonly ResolvedJoin[];
  readonly joinedRefs: Readonly<Record<string, Record<string, ColumnExprNode>>>;
} {
  const planned = planJoins(graph, baseTable, joinsSpec, scope, parentLeftJoined);
  const resolved: ResolvedJoin[] = [];
  const aliasByKey = new Map<string, string>();
  const joinedRefs: Record<string, Record<string, ColumnExprNode>> = {};

  for (const p of planned) {
    const fromAlias =
      p.fromJoinKey !== undefined ? (aliasByKey.get(p.fromJoinKey) ?? baseAlias) : baseAlias;
    const alias = aliases.register(p.spec.alias, `join:${p.key}`);
    aliasByKey.set(p.key, alias);
    const scopePred = buildTableScopePredicate(graph, p.targetTable, alias, scope, runtimeCtx);
    const archivePred = buildSoftArchivePredicate(p.targetTable, alias, p.includeArchived);
    resolved.push({
      key: p.key,
      relationName: p.spec.relation,
      relation: p.relation,
      targetTable: p.targetTable,
      alias,
      fromAlias,
      joinType: p.joinType,
      includeArchived: p.includeArchived,
      scopePredicate: scopePred,
      archivePredicate: archivePred,
    });
    joinedRefs[p.key] = makeTableRefs(p.targetTable, alias, {
      outerJoined: p.joinType === "LEFT",
    }) as Record<string, ColumnExprNode>;
  }

  return { joins: resolved, joinedRefs };
}

/** Branch ordering shared with `lateral`: declared `orderBy`, else deterministic child PK order when limited. */
export function effectiveBranchOrderBy(
  manyNode: ManyFieldNode<SelectShape>,
  childTable: AnyTableDef,
  childAlias: string,
): readonly OrderBySpec[] {
  if (manyNode.orderBy.length > 0 || manyNode.limit === undefined) return manyNode.orderBy;
  const refs = makeTableRefs(childTable, childAlias) as Readonly<
    Record<string, OrderBySpec["expr"] | undefined>
  >;
  return childTable.primaryKey.map((pk) => {
    const ref = refs[pk];
    if (ref === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Primary key column "${childTable.name}.${pk}" is not declared`,
      );
    }
    return expr.asc(ref);
  });
}

export function formatJoinOnClause(join: ResolvedJoin): string {
  const eqParts = join.relation.fromColumns.map((fromCol, idx) => {
    const toCol = join.relation.toColumns[idx];
    if (toCol === undefined) {
      throw new PgCanonInvariantError("PGCANON_JOIN_ARITY", `Join "${join.key}" column mismatch`);
    }
    assertSqlIdentifier(fromCol, "fromCol");
    assertSqlIdentifier(toCol, "toCol");
    return `${join.alias}.${toCol} = ${join.fromAlias}.${fromCol}`;
  });
  return eqParts.join(" AND ");
}

export function isSelectContainer(
  node: SelectFieldNode,
): node is Exclude<SelectFieldNode, AnyExprNode> {
  return node.kind === "group" || node.kind === "one" || node.kind === "many";
}
