/**
 * Core invariant: Pure scope-visibility weaving, soft-archive filtering, and
 * recursive AST scope-predicate injection shared by both `lateral` and `batched`
 * projection compilers. Token-scope (share / invite / user-bridge) predicates
 * are derived from `Graph` table scopes and foreign keys, never from
 * example-domain table names.
 */

import type { AnyScope } from "@pgcanon/core";
import { codecs, PgCanonInvariantError } from "@pgcanon/core";
import { assertNever } from "@pgcanon/core/internal";
import type { AnyExprNode, ColumnExprNode } from "./ast.js";
import { expr, makeTableRefs } from "./expr.js";
import { assertQualifiedFunctionName, assertSqlIdentifier } from "./format-sql.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";

/** Scope kinds admitted by the shared-`world` visibility predicate (aligned with `worldReadPolicies`). */
export const WORLD_READ_SCOPE_KINDS = [
  "guest",
  "actor",
  "user",
  "tenant",
  "worker",
  "system",
] as const;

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
        shareResourceId: runtimeContext?.shareResourceId,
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

export function tenantKeyOf(table: AnyTableDef): string | undefined {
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
export function membershipUserColumn(graph: Graph, table: AnyTableDef): string | undefined {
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

export interface TokenEntity {
  readonly table: AnyTableDef;
  readonly keyColumn: string;
}

const tokenEntityCache = new WeakMap<Graph, Map<string, readonly TokenEntity[]>>();

/**
 * The capability-token entity for a `tokenPolicy`: a tenant table carrying that policy
 * that is not the tenant root (`tenantKey: "id"`), not a membership bridge, has exactly one
 * non-tenant PK column, and does not FK-depend on another candidate of the same policy.
 */
export function tokenEntities(graph: Graph, policy: "share" | "invite"): readonly TokenEntity[] {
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
export function tokenKeyColumnFor(table: AnyTableDef, entity: TokenEntity): string | undefined {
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
          runtimeCtx.shareResourceId !== undefined
            ? expr.eq(keyCol, expr.param(runtimeCtx.shareResourceId, codecs.uuid))
            : expr.eq(keyCol, expr.sql(codecs.uuid)`(SELECT app.share_resource_id())`),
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

    case "pattern":
      return {
        ...node,
        left: weaveExprScopes(node.left, graph, scope, runtimeCtx),
        pattern: weaveExprScopes(node.pattern, graph, scope, runtimeCtx),
      };

    case "case":
      return {
        ...node,
        branches: node.branches.map((b) => ({
          when: weaveExprScopes(b.when, graph, scope, runtimeCtx),
          value: weaveExprScopes(b.value, graph, scope, runtimeCtx),
        })),
        elseExpr: weaveExprScopes(node.elseExpr, graph, scope, runtimeCtx),
      };

    case "jsonPath":
      return { ...node, target: weaveExprScopes(node.target, graph, scope, runtimeCtx) };

    case "jsonContains":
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
