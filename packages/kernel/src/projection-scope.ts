/**
 * Core invariant: Pure scope-visibility weaving, soft-archive filtering, sound
 * `INNER JOIN` vs. `LEFT JOIN` resolution, recursive AST scope-predicate
 * injection, and unified lossless codec decoding / `.toWire()` / `.fromWire()`
 * shared by both `lateral` and `batched` projection compilers.
 */

import type { AnyExprNode, ColumnExprNode, ExprNode } from "./ast.js";
import { type AnyPgCodec, codecs } from "./codecs.js";
import { assertNever, PgCanonInvariantError } from "./errors.js";
import { expr, makeTableRefs } from "./expr.js";
import { type AliasRegistry, assertSqlIdentifier } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph, RelationDef } from "./types/graph-types.js";
import type {
  JoinSpec,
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

export function assertTableReadableInScope(table: AnyTableDef, scope: AnyScope): void {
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
    if (scope.kind === "share" && table.scope.tokenPolicy !== "share") {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" does not declare share tokenPolicy and cannot be read under asShareToken scope`,
      );
    }
    if (
      scope.kind === "invite" &&
      table.scope.tokenPolicy !== "invite" &&
      table.name !== "tenants"
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_SCOPE_TABLE_FORBIDDEN",
        `Tenant table "${table.name}" cannot be read under invite scope`,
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
  table: AnyTableDef,
  alias: string,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
): AnyExprNode | null {
  assertTableReadableInScope(table, scope);
  const refs = makeTableRefs(table, alias) as Record<string, ColumnExprNode>;

  switch (table.scope.kind) {
    case "global":
      return null;

    case "world": {
      return expr.sql(
        codecs.boolean,
      )`(SELECT app.scope_kind()) IN ('guest', 'actor', 'user', 'tenant', 'worker', 'system')`;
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
      const idCol = refs[table.scope.userKey];
      if (idCol === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_PRINCIPAL_KEY",
          `Principal table "${table.name}" missing key "${table.scope.userKey}"`,
        );
      }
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
        const helper = table.scope.coMemberHelper ?? "app.is_user_in_current_tenant";
        return {
          kind: "rawSql",
          fragments: [
            `(${alias}.${table.scope.userKey} = (SELECT app.current_user_id()) OR ${helper}(`,
            "))",
          ],
          interpolations: [idCol],
          codec: codecs.boolean,
          nullable: false,
        };
      }
      return expr.eq(idCol, expr.sql(codecs.uuid)`(SELECT app.current_user_id())`);
    }

    case "tenant": {
      const tenantKey = table.scope.tenantKey ?? "tenant_id";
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
        const preds: AnyExprNode[] = [];
        if (runtimeCtx.tenantId !== undefined) {
          preds.push(expr.eq(tenantCol, expr.param(runtimeCtx.tenantId, codecs.uuid)));
        }
        const proposalCol = table.name === "proposals" ? refs["id"] : refs["proposal_id"];
        if (proposalCol !== undefined) {
          if (runtimeCtx.shareProposalId !== undefined) {
            preds.push(expr.eq(proposalCol, expr.param(runtimeCtx.shareProposalId, codecs.uuid)));
          } else {
            preds.push(
              expr.eq(proposalCol, expr.sql(codecs.uuid)`(SELECT app.share_proposal_id())`),
            );
          }
        }
        return expr.and(...preds) ?? expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'share'`;
      }

      if (scope.kind === "user") {
        if (
          table.name === "tenant_members" &&
          refs["user_id"] !== undefined &&
          runtimeCtx.userId !== undefined
        ) {
          return expr.eq(refs["user_id"], expr.param(runtimeCtx.userId, codecs.uuid));
        }
        return expr.sql(codecs.boolean)`(SELECT app.scope_kind()) = 'user'`;
      }

      if (scope.kind === "invite") {
        if (
          runtimeCtx.inviteId !== undefined &&
          refs["id"] !== undefined &&
          table.name === "tenant_invitations"
        ) {
          return expr.eq(refs["id"], expr.param(runtimeCtx.inviteId, codecs.uuid));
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
      const scopePred = buildTableScopePredicate(tbl, node.tableAlias, scope, runtimeCtx);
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
      const scopePred = buildTableScopePredicate(tbl, node.tableAlias, scope, runtimeCtx);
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
  if (joinsSpec === undefined) {
    return { joins: [], joinedRefs: {} };
  }

  const resolved: ResolvedJoin[] = [];
  const byKey = new Map<string, ResolvedJoin>();
  const joinedRefs: Record<string, Record<string, ColumnExprNode>> = {};

  for (const [key, spec] of Object.entries(joinsSpec)) {
    const parentJoin = spec.fromJoin !== undefined ? byKey.get(spec.fromJoin) : undefined;
    if (spec.fromJoin !== undefined && parentJoin === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_FROM_JOIN",
        `Join "${key}" references unknown preceding join "${spec.fromJoin}"`,
      );
    }

    const fromTable = parentJoin !== undefined ? parentJoin.targetTable : baseTable;
    const fromAlias = parentJoin !== undefined ? parentJoin.alias : baseAlias;
    const rel = resolveRelation(graph, fromTable.name, spec.relation, "one");
    const targetTable = graph.tables[rel.toTable];
    if (targetTable === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Relation "${fromTable.name}.${spec.relation}" targets unknown table "${rel.toTable}"`,
      );
    }

    const alias = aliases.register(spec.alias, `join:${key}`);
    const isParentLeft = parentLeftJoined || parentJoin?.joinType === "LEFT";
    // 1:1 secret companions (`companionOf`) have narrower RLS than their parent -> always LEFT JOIN!
    const joinType: "INNER" | "LEFT" =
      rel.innerJoinSafe === true && !isParentLeft && targetTable.companionOf === undefined
        ? "INNER"
        : "LEFT";
    // `one` preserves historical soft-archived targets by default unless includeArchived: false!
    const includeArchived = spec.includeArchived ?? true;
    const scopePred = buildTableScopePredicate(targetTable, alias, scope, runtimeCtx);
    const archivePred = buildSoftArchivePredicate(targetTable, alias, includeArchived);

    const item: ResolvedJoin = {
      key,
      relationName: spec.relation,
      relation: rel,
      targetTable,
      alias,
      fromAlias,
      joinType,
      includeArchived,
      scopePredicate: scopePred,
      archivePredicate: archivePred,
    };
    resolved.push(item);
    byKey.set(key, item);
    joinedRefs[key] = makeTableRefs(targetTable, alias) as Record<string, ColumnExprNode>;
  }

  return { joins: resolved, joinedRefs };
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

export function decodeExprTopLevel(node: ExprNode, raw: string | null): unknown {
  if (raw === null) return null;
  return node.codec.decode(raw);
}

export function decodeExprJson(node: ExprNode, raw: unknown): unknown {
  if (raw === null || raw === undefined) return null;
  return node.codec.decodeJson(raw);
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

export function decodeShapeFromWire(shape: SelectShape, wire: unknown): unknown {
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
        rawVal === null || rawVal === undefined ? null : decodeShapeFromWire(field.fields, rawVal);
    } else {
      out[key] = rawVal === null || rawVal === undefined ? null : field.codec.fromWire(rawVal);
    }
  }
  return out;
}
