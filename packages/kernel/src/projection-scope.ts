/**
 * Core invariant: Pure scope-visibility weaving, soft-archive filtering, sound
 * (FK/NOT NULL/scope-verified) `INNER JOIN` vs. `LEFT JOIN` resolution, recursive
 * AST scope-predicate injection, and unified lossless codec decoding (with
 * fail-closed non-null assertions) / `.toWire()` / `.fromWire()` shared by both
 * `lateral` and `batched` projection compilers. Token-scope (share / invite /
 * user-bridge) predicates are derived from `Graph` table scopes and foreign keys,
 * never from example-domain table names.
 */

import type { AnyExprNode, ColumnExprNode, ExprNode, OrderBySpec } from "./ast.js";
import { type AnyPgCodec, codecs } from "./codecs.js";
import { assertNever, PgCanonInvariantError } from "./errors.js";
import { expr, makeTableRefs } from "./expr.js";
import {
  type AliasRegistry,
  assertQualifiedFunctionName,
  assertSqlIdentifier,
} from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph, RelationDef } from "./types/graph-types.js";
import type {
  JoinSpec,
  ManyFieldNode,
  ScopeRuntimeContext,
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";

/** Scope kinds admitted by the shared-`world` visibility predicate (aligned with `worldReadPolicies`). */
export const WORLD_READ_SCOPE_KINDS = [
  "guest",
  "actor",
  "user",
  "tenant",
  "worker",
  "system",
] as const;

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

export function resolveRuntimeContext(
  scope: AnyScope,
  runtimeContext?: ScopeRuntimeContext,
): ScopeRuntimeContext {
  switch (scope.kind) {
    case "tenant":
      return {
        tenantId: runtimeContext?.tenantId ?? scope.tenantId,
        userId: runtimeContext?.userId ?? scope.userId,
      };
    case "user":
      return {
        userId: runtimeContext?.userId ?? scope.userId,
      };
    case "invite":
      return {
        tenantId: runtimeContext?.tenantId,
        userId: runtimeContext?.userId ?? scope.userId,
        inviteId: runtimeContext?.inviteId,
      };
    case "share":
      return {
        tenantId: runtimeContext?.tenantId,
        shareProposalId: runtimeContext?.shareProposalId,
      };
    case "worker":
      return {
        actor: runtimeContext?.actor ?? scope.actor,
      };
    case "system":
      return {
        tenantId: runtimeContext?.tenantId ?? scope.tenantId,
        actor: runtimeContext?.actor ?? scope.actor,
      };
    case "guest":
      return {};
    case "actor":
      return {
        actor: runtimeContext?.actor ?? scope.actorId,
        userId: runtimeContext?.userId ?? scope.actorId,
      };
    default:
      return assertNever(scope);
  }
}

// ---------------------------------------------------------------------------
// Graph-derived token-scope topology (zero example-domain table names)
// ---------------------------------------------------------------------------

function tenantKeyOf(table: AnyTableDef): string | undefined {
  return table.scope.kind === "tenant" ? (table.scope.tenantKey ?? "tenant_id") : undefined;
}

function principalTableNames(graph: Graph): ReadonlySet<string> {
  const out = new Set<string>();
  for (const t of Object.values(graph.tables)) {
    if (t.scope.kind === "principal") out.add(t.name);
  }
  return out;
}

/**
 * Membership-bridge column: a single-column FK to a `principal` table that is part
 * of the table's primary key (e.g. a `(tenant_id, user_id)` membership row).
 */
function membershipUserColumn(graph: Graph, table: AnyTableDef): string | undefined {
  if (table.scope.kind !== "tenant" || table.scope.memberUserBridge !== true) return undefined;
  const principals = principalTableNames(graph);
  for (const fk of table.foreignKeys) {
    const only = fk.columns.length === 1 ? fk.columns[0] : undefined;
    if (
      only !== undefined &&
      principals.has(fk.referencesTable) &&
      table.primaryKey.includes(only)
    ) {
      return only;
    }
  }
  return undefined;
}

interface TokenEntity {
  readonly table: AnyTableDef;
  readonly keyColumn: string;
}

const tokenEntityCache = new WeakMap<Graph, Map<string, readonly TokenEntity[]>>();

/**
 * The capability-token entity for a `tokenPolicy`: a tenant table carrying that policy
 * that is not the tenant root (`tenantKey: "id"`), not a membership bridge, has exactly one
 * non-tenant PK column, and does not FK-depend on another candidate of the same policy.
 */
function tokenEntities(graph: Graph, policy: "share" | "invite"): readonly TokenEntity[] {
  let perGraph = tokenEntityCache.get(graph);
  if (perGraph === undefined) {
    perGraph = new Map();
    tokenEntityCache.set(graph, perGraph);
  }
  const cached = perGraph.get(policy);
  if (cached !== undefined) return cached;

  const candidates: TokenEntity[] = [];
  for (const t of Object.values(graph.tables)) {
    if (t.scope.kind !== "tenant" || t.scope.tokenPolicy !== policy) continue;
    const tenantKey = tenantKeyOf(t);
    if (tenantKey === "id") continue;
    if (membershipUserColumn(graph, t) !== undefined) continue;
    const keyCols = t.primaryKey.filter((c) => c !== tenantKey);
    const keyColumn = keyCols.length === 1 ? keyCols[0] : undefined;
    if (keyColumn === undefined) continue;
    candidates.push({ table: t, keyColumn });
  }
  const names = new Set(candidates.map((c) => c.table.name));
  const roots = candidates.filter(
    (c) =>
      !c.table.foreignKeys.some(
        (fk) => fk.referencesTable !== c.table.name && names.has(fk.referencesTable),
      ),
  );
  perGraph.set(policy, roots);
  return roots;
}

/** Column of `table` that carries the token entity key (the entity PK itself, or an FK to it). */
function tokenKeyColumnFor(table: AnyTableDef, entity: TokenEntity): string | undefined {
  if (table.name === entity.table.name) return entity.keyColumn;
  for (const fk of table.foreignKeys) {
    if (fk.referencesTable !== entity.table.name) continue;
    const idx = fk.referencesColumns.indexOf(entity.keyColumn);
    const col = idx >= 0 ? fk.columns[idx] : undefined;
    if (col !== undefined) return col;
  }
  return undefined;
}

function requireSingleShareEntity(graph: Graph, table: AnyTableDef): TokenEntity {
  const entities = tokenEntities(graph, "share");
  const only = entities.length === 1 ? entities[0] : undefined;
  if (only === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_TOKEN_SCOPE_UNDERIVABLE",
      `Share-token scope on "${table.name}" requires exactly one tokenPolicy:"share" entity table in the Graph, found ${entities.length} (${entities.map((e) => e.table.name).join(", ")})`,
    );
  }
  return only;
}

export function assertTableReadableInScope(
  graph: Graph,
  table: AnyTableDef,
  scope: AnyScope,
): void {
  const isWeb = scope.roleTier === "app_web";
  if (table.scope.kind === "sink" && isWeb) {
    throw new PgCanonInvariantError(
      "PGCANON_SINK_READ_FORBIDDEN",
      `Sink table "${table.name}" cannot be read under app_web scope "${scope.kind}"`,
    );
  }
  if (table.scope.kind === "system" && isWeb) {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_READ_FORBIDDEN",
      `System table "${table.name}" cannot be read under app_web scope "${scope.kind}"`,
    );
  }
  if (table.scope.kind === "tenant") {
    if (scope.kind === "user" && !table.scope.memberUserBridge) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" does not declare memberUserBridge and cannot be read under asUser scope`,
      );
    }
    if (scope.kind === "share") {
      if (table.scope.tokenPolicy !== "share") {
        throw new PgCanonInvariantError(
          "PGCANON_SCOPE_TABLE_FORBIDDEN",
          `Tenant table "${table.name}" does not declare share tokenPolicy and cannot be read under asShareToken scope`,
        );
      }
      const entity = requireSingleShareEntity(graph, table);
      if (tokenKeyColumnFor(table, entity) === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_TOKEN_SCOPE_UNDERIVABLE",
          `Share-policy table "${table.name}" has no FK to share entity "${entity.table.name}"; refusing a tenant-wide share predicate`,
        );
      }
    }
    if (scope.kind === "invite" && table.scope.tokenPolicy !== "invite") {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" does not declare invite tokenPolicy and cannot be read under invite scope`,
      );
    }
    if (scope.kind === "worker") {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" requires asSystem(actor).forTenant(tenantId, reason), not unscoped asSystem(actor)`,
      );
    }
    if (scope.kind === "guest" || scope.kind === "actor") {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" cannot be read under "${scope.kind}" scope`,
      );
    }
  }
  if (table.scope.kind === "principal" && (scope.kind === "share" || scope.kind === "guest")) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_TABLE_FORBIDDEN",
      `Principal table "${table.name}" cannot be read under "${scope.kind}" scope`,
    );
  }
}

/**
 * Builds the mandatory compiled visibility predicate for a table alias under `scope`.
 * Parameterizes `tenant_id = $n::uuid` alongside RLS so PG planner MCV stats remain accurate.
 */
export function buildTableScopePredicate(
  graph: Graph,
  table: AnyTableDef,
  alias: string,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
): AnyExprNode | null {
  assertTableReadableInScope(graph, table, scope);
  assertSqlIdentifier(alias, "scopeAlias");
  const refs = makeTableRefs(table, alias) as Record<string, ColumnExprNode>;
  const colRef = (name: string): ColumnExprNode => {
    const ref = refs[name];
    if (ref === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Scope predicate column "${table.name}.${name}" is not declared`,
      );
    }
    return ref;
  };

  switch (table.scope.kind) {
    case "global":
      return null;

    case "world": {
      const kindsSql = WORLD_READ_SCOPE_KINDS.map((k) => `'${k}'`).join(", ");
      return {
        kind: "rawSql",
        fragments: [`(SELECT app.scope_kind()) IN (${kindsSql})`],
        interpolations: [],
        codec: codecs.boolean,
        nullable: false,
      };
    }

    case "system": {
      return expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'worker'`;
    }

    case "sink": {
      if (scope.kind === "system" && runtimeCtx.tenantId !== undefined) {
        const tenantCol = refs["tenant_id"];
        if (tenantCol !== undefined) {
          return expr.eq(tenantCol, expr.param(runtimeCtx.tenantId, codecs.uuid));
        }
      }
      return expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'worker'`;
    }

    case "principal": {
      const userKey = assertSqlIdentifier(table.scope.userKey, "principal.userKey");
      const idCol = colRef(userKey);
      if (scope.kind === "user" || scope.kind === "invite") {
        const uid = runtimeCtx.userId;
        if (uid === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_MISSING_USER_ID",
            "Missing userId in user scope",
          );
        }
        return expr.eq(idCol, expr.param(uid, codecs.uuid));
      }
      if (scope.kind === "tenant" || scope.kind === "system") {
        const helper = assertQualifiedFunctionName(
          table.scope.coMemberHelper ?? "app.is_user_in_current_tenant",
        );
        return {
          kind: "rawSql",
          fragments: [`(${alias}.${userKey} = (SELECT app.current_user_id()) OR ${helper}(`, "))"],
          interpolations: [idCol],
          codec: codecs.boolean,
          nullable: false,
        };
      }
      return expr.eq(idCol, expr.sql(codecs.uuid)`(SELECT app.current_user_id())`);
    }

    case "tenant": {
      const tenantKey = tenantKeyOf(table) ?? "tenant_id";
      const tenantCol = refs[tenantKey];
      if (tenantCol === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_TENANT_KEY",
          `Tenant table "${table.name}" missing tenant key "${tenantKey}"`,
        );
      }

      if (scope.kind === "tenant" || scope.kind === "system") {
        const tid = runtimeCtx.tenantId;
        if (tid === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_MISSING_TENANT_ID",
            `Missing tenantId for scope "${scope.kind}" on table "${table.name}"`,
          );
        }
        return expr.eq(tenantCol, expr.param(tid, codecs.uuid));
      }

      if (scope.kind === "share") {
        // assertTableReadableInScope already proved the share key column is derivable.
        const entity = requireSingleShareEntity(graph, table);
        const keyCol = colRef(tokenKeyColumnFor(table, entity) ?? entity.keyColumn);
        const preds: AnyExprNode[] = [];
        if (runtimeCtx.tenantId !== undefined) {
          preds.push(expr.eq(tenantCol, expr.param(runtimeCtx.tenantId, codecs.uuid)));
        }
        preds.push(
          runtimeCtx.shareProposalId !== undefined
            ? expr.eq(keyCol, expr.param(runtimeCtx.shareProposalId, codecs.uuid))
            : expr.eq(keyCol, expr.sql(codecs.uuid)`(SELECT app.share_proposal_id())`),
        );
        return expr.and(...preds) ?? null;
      }

      if (scope.kind === "user") {
        const memberCol = membershipUserColumn(graph, table);
        if (memberCol !== undefined && runtimeCtx.userId !== undefined) {
          return expr.eq(colRef(memberCol), expr.param(runtimeCtx.userId, codecs.uuid));
        }
        return expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'user'`;
      }

      if (scope.kind === "invite") {
        const entities = tokenEntities(graph, "invite");
        const entity = entities.length === 1 ? entities[0] : undefined;
        if (
          entity !== undefined &&
          entity.table.name === table.name &&
          runtimeCtx.inviteId !== undefined
        ) {
          return expr.eq(colRef(entity.keyColumn), expr.param(runtimeCtx.inviteId, codecs.uuid));
        }
        return expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'invite'`;
      }

      return null;
    }

    default:
      return assertNever(table.scope);
  }
}

export function buildSoftArchivePredicate(
  table: AnyTableDef,
  alias: string,
  includeArchived: boolean,
): AnyExprNode | null {
  if (includeArchived || table.lifecycle.kind !== "softArchivable") {
    return null;
  }
  const refs = makeTableRefs(table, alias) as Record<string, ColumnExprNode>;
  const archCol = refs[table.lifecycle.archivedAtColumn];
  if (archCol === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_ARCHIVE_COL",
      `softArchivable table "${table.name}" missing column "${table.lifecycle.archivedAtColumn}"`,
    );
  }
  return expr.isNull(archCol);
}

/** Recursively injects mandatory scope predicates onto every `exists` & `scalarSubquery` node. */
export function weaveExprScopes(
  node: AnyExprNode,
  graph: Graph,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
): AnyExprNode {
  switch (node.kind) {
    case "col":
    case "param":
    case "literal":
    case "now":
      return node;

    case "binary":
      return {
        ...node,
        left: weaveExprScopes(node.left, graph, scope, runtimeCtx),
        right: weaveExprScopes(node.right, graph, scope, runtimeCtx),
      };

    case "unary":
      return { ...node, operand: weaveExprScopes(node.operand, graph, scope, runtimeCtx) };

    case "logic":
      return {
        ...node,
        operands: node.operands.map((o) => weaveExprScopes(o, graph, scope, runtimeCtx)),
      };

    case "anyArray":
      return { ...node, left: weaveExprScopes(node.left, graph, scope, runtimeCtx) };

    case "tupleCmp":
      return {
        ...node,
        left: node.left.map((e) => weaveExprScopes(e, graph, scope, runtimeCtx)),
        right: node.right.map((e) => weaveExprScopes(e, graph, scope, runtimeCtx)),
      };

    case "collate":
      return { ...node, target: weaveExprScopes(node.target, graph, scope, runtimeCtx) };

    case "coalesce":
      return {
        ...node,
        target: weaveExprScopes(node.target, graph, scope, runtimeCtx),
        fallback: weaveExprScopes(node.fallback, graph, scope, runtimeCtx),
      };

    case "agg":
      return {
        ...node,
        target:
          node.target === null ? null : weaveExprScopes(node.target, graph, scope, runtimeCtx),
      };

    case "inSetFunction":
      return {
        ...node,
        left: weaveExprScopes(node.left, graph, scope, runtimeCtx),
        args: node.args.map((a) => weaveExprScopes(a, graph, scope, runtimeCtx)),
      };

    case "rawSql":
      return {
        ...node,
        interpolations: node.interpolations.map((i) =>
          weaveExprScopes(i, graph, scope, runtimeCtx),
        ),
      };

    case "exists": {
      const tbl = graph.tables[node.tableName];
      if (tbl === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_TABLE",
          `Unknown table "${node.tableName}"`,
        );
      }
      const scopePred = buildTableScopePredicate(graph, tbl, node.tableAlias, scope, runtimeCtx);
      const archPred = buildSoftArchivePredicate(tbl, node.tableAlias, false);
      const combined = expr.and(scopePred, archPred) ?? null;
      return {
        ...node,
        scopePredicate: combined,
        where: weaveExprScopes(node.where, graph, scope, runtimeCtx),
      };
    }

    case "scalarSubquery": {
      const tbl = graph.tables[node.tableName];
      if (tbl === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_TABLE",
          `Unknown table "${node.tableName}"`,
        );
      }
      const scopePred = buildTableScopePredicate(graph, tbl, node.tableAlias, scope, runtimeCtx);
      return {
        ...node,
        scopePredicate: scopePred,
        selectExpr: weaveExprScopes(node.selectExpr, graph, scope, runtimeCtx),
        where: weaveExprScopes(node.where, graph, scope, runtimeCtx),
      };
    }

    default:
      return assertNever(node);
  }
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

// ---------------------------------------------------------------------------
// Decoding with fail-closed nullability assertions
// ---------------------------------------------------------------------------

/** True only when the expression provably never yields SQL NULL (masks & outer joins excluded). */
function isStaticallyNonNull(node: ExprNode): boolean {
  switch (node.kind) {
    case "col":
      return !node.nullable && node.allowedRoles === undefined;
    case "collate":
      return isStaticallyNonNull(node.target);
    case "coalesce":
      return isStaticallyNonNull(node.target) || isStaticallyNonNull(node.fallback);
    case "param":
    case "literal":
      return node.value !== null;
    case "now":
      return true;
    case "agg":
      return node.fn === "count";
    default:
      return false;
  }
}

/** Inside a present presence-group, LEFT-joined refs whose declared column is NOT NULL must be non-null. */
function isOuterJoinBaseNonNull(node: ExprNode): boolean {
  if (node.kind === "col") {
    return (
      node.outerJoined === true && node.columnNullable === false && node.allowedRoles === undefined
    );
  }
  if (node.kind === "collate") return isOuterJoinBaseNonNull(node.target);
  return false;
}

function assertNullAllowed(node: ExprNode, presentGroup: boolean): void {
  if (isStaticallyNonNull(node) || (presentGroup && isOuterJoinBaseNonNull(node))) {
    const where = node.kind === "col" ? ` (${node.tableName}.${node.columnName})` : "";
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_NULL",
      `Projected non-nullable ${node.kind} expression${where} decoded SQL NULL`,
    );
  }
}

export function decodeExprTopLevel(
  node: ExprNode,
  raw: string | null,
  presentGroup = false,
): unknown {
  if (raw === null) {
    assertNullAllowed(node, presentGroup);
    return null;
  }
  return node.codec.decode(raw);
}

export function decodeExprJson(node: ExprNode, raw: unknown, presentGroup = false): unknown {
  if (raw === null || raw === undefined) {
    assertNullAllowed(node, presentGroup);
    return null;
  }
  return node.codec.decodeJson(raw);
}

/** True for a `group(presenceExpr, {...})` whose non-null JSON object marks a present joined row. */
export function isPresenceGroup(field: SelectFieldNode): boolean {
  return field.kind === "group" && field.presenceExpr !== null;
}

export function encodeShapeToWire(shape: SelectShape, value: unknown): unknown {
  if (value === null || value === undefined) return null;
  const record = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const fieldVal = record[key];
    if (field.kind === "many") {
      const items = (fieldVal ?? []) as readonly unknown[];
      out[key] = items.map((item) => encodeShapeToWire(field.fields, item));
    } else if (field.kind === "group" || field.kind === "one") {
      out[key] = fieldVal === null ? null : encodeShapeToWire(field.fields, fieldVal);
    } else {
      const codec = field.codec as AnyPgCodec;
      out[key] = fieldVal === null || fieldVal === undefined ? null : codec.toWire(fieldVal);
    }
  }
  return out;
}

export function decodeShapeFromWire(
  shape: SelectShape,
  wire: unknown,
  presentGroup = false,
): unknown {
  if (wire === null || wire === undefined) return null;
  if (typeof wire !== "object" || Array.isArray(wire)) {
    throw new PgCanonInvariantError(
      "PGCANON_WIRE_OBJECT",
      `Expected wire object matching projection shape, got ${typeof wire}`,
    );
  }
  const record = wire as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape)) {
    const rawVal = record[key];
    if (field.kind === "many") {
      if (!Array.isArray(rawVal)) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_ARRAY",
          `Expected wire array for field "${key}"`,
        );
      }
      out[key] = rawVal.map((item) => decodeShapeFromWire(field.fields, item));
    } else if (field.kind === "group" || field.kind === "one") {
      out[key] =
        rawVal === null || rawVal === undefined
          ? null
          : decodeShapeFromWire(field.fields, rawVal, isPresenceGroup(field));
    } else if (rawVal === null || rawVal === undefined) {
      assertNullAllowed(field, presentGroup);
      out[key] = null;
    } else {
      out[key] = field.codec.fromWire(rawVal);
    }
  }
  return out;
}
