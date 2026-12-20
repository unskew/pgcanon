/**
 * Core invariant: Pure, I/O-free SQL formatter and fail-closed AST assertion
 * engine. Enforces 63-byte unique identifiers, explicit `$n::type` casts on
 * every parameter, zero `undefined` binds, `sensitive` parameter redaction,
 * 2-layer `visibleTo` column protection + SQL role masks, mandatory scope
 * predicates on scoped tables, text-only `COLLATE "C"`, and automatic
 * `to_json(subselect)` for JSON objects exceeding 50 fields.
 */

import type { AnyExprNode, ColumnExprNode, OrderBySpec } from "./ast.js";
import { assertValidCodec } from "./codecs.js";
import { assertNever, PgCanonInvariantError } from "./errors.js";
import type { AnyScope } from "./scopes.js";
import {
  assertNoRawPlaceholders,
  assertSafeSqlFragment,
  stripSqlLiterals,
} from "./sql-fragment-check.js";
import type { Graph } from "./types/graph-types.js";

const UTF8 = new TextEncoder();
const SAFE_IDENT_RE = /^[a-z_][a-z0-9_]*$/i;
const SAFE_QUALIFIED_FN_RE = /^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$/i;
const MAX_PG_IDENT_BYTES = 63;

/** PostgreSQL functions accept at most 100 arguments -> 50 key/value pairs in json_build_object. */
export const WIDE_JSON_OBJECT_THRESHOLD = 50;

export function assertSqlIdentifier(ident: string, label: string): string {
  if (!SAFE_IDENT_RE.test(ident)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENTIFIER",
      `Invalid SQL identifier for ${label}: ${JSON.stringify(ident)}`,
    );
  }
  const bytes = UTF8.encode(ident).length;
  if (bytes > MAX_PG_IDENT_BYTES) {
    throw new PgCanonInvariantError(
      "PGCANON_ALIAS_TOO_LONG",
      `SQL identifier "${ident}" for ${label} is ${bytes} UTF-8 bytes (PostgreSQL limit is 63 bytes)`,
    );
  }
  return ident;
}

export function assertQualifiedFunctionName(fnName: string): string {
  if (!SAFE_QUALIFIED_FN_RE.test(fnName)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_FUNCTION_NAME",
      `Function name must be schema-qualified identifier: ${JSON.stringify(fnName)}`,
    );
  }
  for (const part of fnName.split(".")) assertSqlIdentifier(part, "functionName");
  return fnName;
}

const SAFE_OP_LABEL_RE = /^[A-Za-z0-9_.:-]+$/;

/**
 * Validates an operation label embedded in `/* pgcanon:op=... *\/` attribution
 * comments so caller-supplied names can never close the comment or smuggle SQL.
 */
export function assertOperationLabel(label: string): string {
  if (!SAFE_OP_LABEL_RE.test(label) || label.length > 200) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_OPERATION_NAME",
      `Operation name must match ${SAFE_OP_LABEL_RE.source} (max 200 chars): ${JSON.stringify(label)}`,
    );
  }
  return label;
}

/** Formats a validated `/* pgcanon:op=<label> *\/` attribution comment. */
export function opComment(label: string): string {
  return `/* pgcanon:op=${assertOperationLabel(label)} */`;
}

const SAFE_PG_TYPE_RE =
  /^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)?(\s*\(\s*\d+(\s*,\s*\d+)?\s*\))?(\[\])*$/i;
const MULTI_WORD_PG_TYPE_RE =
  /^(double precision|character varying|bit varying|timestamp with(out)? time zone|time with(out)? time zone)(\s*\(\s*\d+\s*\))?(\[\])*$/i;

/** Validates a PostgreSQL type name used in `$n::<type>` casts (e.g. `uuid`, `numeric(12,2)`, `text[]`). */
export function assertPgTypeName(pgType: string, label: string): string {
  if (!SAFE_PG_TYPE_RE.test(pgType) && !MULTI_WORD_PG_TYPE_RE.test(pgType)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_PG_TYPE",
      `Invalid PostgreSQL type name for ${label}: ${JSON.stringify(pgType)}`,
    );
  }
  return pgType;
}

export class AliasRegistry {
  private readonly used = new Set<string>();

  register(alias: string, label: string): string {
    assertSqlIdentifier(alias, label);
    if (this.used.has(alias)) {
      throw new PgCanonInvariantError(
        "PGCANON_DUPLICATE_ALIAS",
        `Duplicate SQL alias "${alias}" registered for ${label}`,
      );
    }
    this.used.add(alias);
    return alias;
  }

  get names(): ReadonlySet<string> {
    return this.used;
  }
}

export class ParamCollector {
  private readonly rawParams: unknown[] = [];
  private readonly redacted: unknown[] = [];

  add(value: unknown, pgType: string, sensitive: boolean): string {
    if (value === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Undefined parameter cannot be bound to $${this.rawParams.length + 1}::${pgType}`,
      );
    }
    const safeType = assertPgTypeName(pgType, `$${this.rawParams.length + 1}`);
    this.rawParams.push(value);
    this.redacted.push(sensitive ? "[REDACTED]" : value);
    return `$${this.rawParams.length}::${safeType}`;
  }

  get params(): readonly unknown[] {
    return this.rawParams;
  }

  get redactedParams(): readonly unknown[] {
    return this.redacted;
  }
}

export type ExprPosition = "select" | "predicate";

export interface FormatContext {
  readonly graph: Graph;
  readonly scope: AnyScope;
  readonly params: ParamCollector;
  readonly aliases: AliasRegistry;
  /**
   * Optional per-query structural expression cache populated strictly for projections
   * using `distinctOn` or `groupBy`, so identical parameterized expressions across
   * `DISTINCT ON` / `GROUP BY` / `HAVING` / `ORDER BY` / `SELECT` reuse the exact
   * same `$n::type` placeholder (preventing PG `42P10` / `42803`).
   */
  readonly sharedExprSql?: Map<string, string> | undefined;
}

const NON_SHARED_EXPR_KINDS = new Set<AnyExprNode["kind"]>(["col", "param", "literal", "now"]);

function exprContainsVisibleTo(node: AnyExprNode): boolean {
  switch (node.kind) {
    case "col":
      return node.allowedRoles !== undefined;
    case "param":
    case "literal":
    case "now":
      return false;
    case "binary":
      return exprContainsVisibleTo(node.left) || exprContainsVisibleTo(node.right);
    case "unary":
      return exprContainsVisibleTo(node.operand);
    case "logic":
      return node.operands.some(exprContainsVisibleTo);
    case "anyArray":
      return exprContainsVisibleTo(node.left);
    case "tupleCmp":
      return node.left.some(exprContainsVisibleTo) || node.right.some(exprContainsVisibleTo);
    case "collate":
    case "jsonPath":
    case "jsonContains":
      return exprContainsVisibleTo(node.target);
    case "pattern":
      return exprContainsVisibleTo(node.left) || exprContainsVisibleTo(node.pattern);
    case "case":
      return (
        node.branches.some(
          (b) => exprContainsVisibleTo(b.when) || exprContainsVisibleTo(b.value),
        ) || exprContainsVisibleTo(node.elseExpr)
      );
    case "coalesce":
      return exprContainsVisibleTo(node.target) || exprContainsVisibleTo(node.fallback);
    case "agg":
      return node.target !== null && exprContainsVisibleTo(node.target);
    case "exists":
      return (
        exprContainsVisibleTo(node.where) ||
        (node.scopePredicate !== null && exprContainsVisibleTo(node.scopePredicate))
      );
    case "inSetFunction":
      return exprContainsVisibleTo(node.left) || node.args.some(exprContainsVisibleTo);
    case "scalarSubquery":
      return (
        exprContainsVisibleTo(node.selectExpr) ||
        exprContainsVisibleTo(node.where) ||
        (node.scopePredicate !== null && exprContainsVisibleTo(node.scopePredicate))
      );
    case "rawSql":
      return node.interpolations.some(exprContainsVisibleTo);
    default:
      return assertNever(node);
  }
}

function canonicalExprKeyPart(node: AnyExprNode): unknown {
  switch (node.kind) {
    case "col":
      return ["col", node.tableAlias, node.tableName, node.columnName, node.allowedRoles ?? null];
    case "param":
      return [
        "param",
        node.codec.pgType,
        node.sensitive,
        node.value === null ? null : node.codec.encode(node.value),
      ];
    case "literal":
      return ["literal", node.codec.pgType, node.value];
    case "binary":
      return ["binary", node.op, canonicalExprKeyPart(node.left), canonicalExprKeyPart(node.right)];
    case "unary":
      return ["unary", node.op, canonicalExprKeyPart(node.operand)];
    case "logic":
      return ["logic", node.op, node.operands.map(canonicalExprKeyPart)];
    case "anyArray":
      return [
        "anyArray",
        canonicalExprKeyPart(node.left),
        node.itemCodec.pgType,
        node.sensitive,
        node.values.map((v) => {
          if (v === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_UNDEFINED_PARAM",
              "Undefined element inside expr.anyArray()",
            );
          }
          return node.itemCodec.encode(v);
        }),
      ];
    case "tupleCmp":
      return [
        "tupleCmp",
        node.op,
        node.left.map(canonicalExprKeyPart),
        node.right.map(canonicalExprKeyPart),
      ];
    case "collate":
      return ["collate", node.collation, canonicalExprKeyPart(node.target)];
    case "pattern":
      return [
        "pattern",
        node.op,
        canonicalExprKeyPart(node.left),
        canonicalExprKeyPart(node.pattern),
      ];
    case "case":
      return [
        "case",
        node.codec.pgType,
        node.branches.map((b) => [canonicalExprKeyPart(b.when), canonicalExprKeyPart(b.value)]),
        canonicalExprKeyPart(node.elseExpr),
      ];
    case "jsonPath":
      return ["jsonPath", node.op, canonicalExprKeyPart(node.target), typeof node.key, node.key];
    case "jsonContains":
      return ["jsonContains", canonicalExprKeyPart(node.target), node.sensitive, node.value];
    case "now":
      return ["now"];
    case "coalesce":
      return [
        "coalesce",
        node.codec.pgType,
        canonicalExprKeyPart(node.target),
        canonicalExprKeyPart(node.fallback),
      ];
    case "agg":
      return [
        "agg",
        node.fn,
        node.distinct,
        node.castPgType ?? null,
        node.codec.pgType,
        node.target === null ? null : canonicalExprKeyPart(node.target),
      ];
    case "exists":
      return [
        "exists",
        node.tableName,
        node.tableAlias,
        canonicalExprKeyPart(node.where),
        node.scopePredicate === null ? null : canonicalExprKeyPart(node.scopePredicate),
      ];
    case "inSetFunction":
      return [
        "inSetFunction",
        node.functionName,
        node.returnColumn,
        canonicalExprKeyPart(node.left),
        node.args.map(canonicalExprKeyPart),
      ];
    case "scalarSubquery":
      return [
        "scalarSubquery",
        node.tableName,
        node.tableAlias,
        node.codec.pgType,
        canonicalExprKeyPart(node.selectExpr),
        canonicalExprKeyPart(node.where),
        node.scopePredicate === null ? null : canonicalExprKeyPart(node.scopePredicate),
      ];
    case "rawSql":
      return [
        "rawSql",
        node.codec.pgType,
        node.fragments,
        node.interpolations.map(canonicalExprKeyPart),
      ];
    default:
      return assertNever(node);
  }
}

function canonicalExprKey(node: AnyExprNode, position: ExprPosition): string {
  const base = JSON.stringify(canonicalExprKeyPart(node), (_k, v: unknown) =>
    typeof v === "bigint" ? { __bigint: v.toString() } : v,
  );
  // Role masks only apply in SELECT position, so never reuse unmasked predicate SQL for gated SELECT exprs.
  return exprContainsVisibleTo(node) ? `${base}:${position}` : base;
}

function extractTenantRoles(allowedRoles: readonly string[]): readonly string[] {
  const out: string[] = [];
  for (const role of allowedRoles) {
    if (role.startsWith("tenant:")) {
      out.push(role.slice("tenant:".length));
    }
  }
  return out;
}

function isScopeAuthorizedForColumn(scope: AnyScope, allowedRoles: readonly string[]): boolean {
  if (scope.kind === "tenant") {
    if (scope.requiredRoles === undefined || scope.requiredRoles.length === 0) {
      return false;
    }
    const allowedSet = new Set(allowedRoles);
    return scope.requiredRoles.every((r) => allowedSet.has(`tenant:${r}`));
  }
  if (scope.kind === "system") {
    return allowedRoles.includes("system");
  }
  return false;
}

export function assertVisibleToAccess(
  col: ColumnExprNode,
  scope: AnyScope,
  position: ExprPosition,
): { readonly needsSqlMask: boolean; readonly maskRoles: readonly string[] } {
  if (col.allowedRoles === undefined) {
    return { needsSqlMask: false, maskRoles: [] };
  }

  const tenantRoles = extractTenantRoles(col.allowedRoles);

  if (position === "predicate") {
    if (!isScopeAuthorizedForColumn(scope, col.allowedRoles)) {
      throw new PgCanonInvariantError(
        "PGCANON_VISIBLE_TO_FORBIDDEN",
        `Column ${col.tableName}.${col.columnName} is restricted by visibleTo=[${col.allowedRoles.join(", ")}] and cannot be used in WHERE/ORDER BY/aggregates under scope "${scope.kind}" without matching requireRole(...)`,
      );
    }
    return { needsSqlMask: false, maskRoles: tenantRoles };
  }

  // SELECT position: tenant scope may project masked columns; non-tenant scopes (share/user/invite) are blocked!
  if (scope.kind === "tenant" && tenantRoles.length > 0) {
    return { needsSqlMask: true, maskRoles: tenantRoles };
  }
  if (isScopeAuthorizedForColumn(scope, col.allowedRoles)) {
    return { needsSqlMask: false, maskRoles: [] };
  }
  throw new PgCanonInvariantError(
    "PGCANON_VISIBLE_TO_FORBIDDEN",
    `Column ${col.tableName}.${col.columnName} is restricted by visibleTo=[${col.allowedRoles.join(", ")}] and cannot be projected under scope "${scope.kind}"`,
  );
}

export function formatSqlLiteral(value: string | number | boolean | null, pgType: string): string {
  if (value === null) return `NULL::${assertPgTypeName(pgType, "literal")}`;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new PgCanonInvariantError(
        "PGCANON_NON_FINITE_LITERAL",
        `Non-finite numeric literal rejected: ${value}`,
      );
    }
    return String(value);
  }
  return `'${value.replaceAll("'", "''")}'`;
}

export function quoteDoubleIdent(name: string): string {
  if (UTF8.encode(name).length > MAX_PG_IDENT_BYTES) {
    throw new PgCanonInvariantError(
      "PGCANON_ALIAS_TOO_LONG",
      `JSON/column alias "${name}" exceeds 63-byte PostgreSQL identifier limit`,
    );
  }
  return `"${name.replaceAll('"', '""')}"`;
}

function formatRoleMask(valueSql: string, maskRoles: readonly string[]): string {
  const rolesSql = maskRoles.map((r) => `'${r.replaceAll("'", "''")}'`).join(", ");
  return `CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY[${rolesSql}]::text[]) THEN ${valueSql} ELSE NULL END`;
}

interface GatedColumnEntry {
  readonly tableName: string;
  readonly name: string;
  readonly allowedRoles: readonly string[];
}

const gatedColumnCache = new WeakMap<Graph, readonly GatedColumnEntry[]>();

function getGatedColumns(graph: Graph): readonly GatedColumnEntry[] {
  let gated = gatedColumnCache.get(graph);
  if (gated === undefined) {
    const list: GatedColumnEntry[] = [];
    for (const tbl of Object.values(graph.tables)) {
      for (const [name, def] of Object.entries(tbl.columns)) {
        if (def.allowedRoles !== undefined) {
          list.push({ tableName: tbl.name, name, allowedRoles: def.allowedRoles });
        }
      }
    }
    gated = list;
    gatedColumnCache.set(graph, gated);
  }
  return gated;
}

/** Column names whose `visibleTo` the current scope does NOT satisfy (checked against raw SQL text). */
function unauthorizedGatedColumns(ctx: FormatContext): readonly string[] {
  return getGatedColumns(ctx.graph)
    .filter((g) => !isScopeAuthorizedForColumn(ctx.scope, g.allowedRoles))
    .map((g) => g.name);
}

/** Tables owning at least one `visibleTo` column unauthorized for the current scope. */
function unauthorizedGatedTableNames(ctx: FormatContext): readonly string[] {
  const tables = new Set<string>();
  for (const g of getGatedColumns(ctx.graph)) {
    if (!isScopeAuthorizedForColumn(ctx.scope, g.allowedRoles)) {
      tables.add(g.tableName);
    }
  }
  return [...tables];
}

function previousNonSpaceChar(text: string, idx: number): string | undefined {
  for (let j = idx - 1; j >= 0; j -= 1) {
    const ch = text[j];
    if (ch !== undefined && !/\s/.test(ch)) return ch;
  }
  return undefined;
}

/**
 * Rejects whole-row references (`to_jsonb(alias)`, `row_to_json(alias)`, `to_json(alias)`,
 * `alias.*`, `(alias)::type`, `alias::type`, `CAST(alias AS type)`) inside `expr.sql(...)`
 * whenever the current scope lacks authorization for any `visibleTo`-gated column in scope.
 */
function assertNoWholeRowGatedAlias(
  sql: string,
  ctx: FormatContext,
  interpolations: readonly AnyExprNode[],
): void {
  const gatedTables = unauthorizedGatedTableNames(ctx);
  if (gatedTables.length === 0) return;

  const candidateSet = new Set<string>(gatedTables.map((t) => t.toLowerCase()));
  for (const alias of ctx.aliases.names) {
    if (SAFE_IDENT_RE.test(alias)) candidateSet.add(alias.toLowerCase());
  }
  for (const interp of interpolations) {
    if (interp.kind === "col") {
      candidateSet.add(interp.tableAlias.toLowerCase());
      candidateSet.add(interp.tableName.toLowerCase());
    }
  }
  if (candidateSet.size === 0) return;

  const stripped = stripSqlLiterals(sql);
  const reject = (detail: string): never => {
    throw new PgCanonInvariantError(
      "PGCANON_VISIBLE_TO_FORBIDDEN",
      `Whole-row reference ${detail} in expr.sql(...) is forbidden under scope "${ctx.scope.kind}" because a table in scope has visibleTo-gated columns`,
    );
  };

  for (const m of stripped.matchAll(/\b([a-z_][a-z0-9_]*)\s*\.\s*\*/gi)) {
    if (candidateSet.has((m[1] ?? "").toLowerCase())) reject(`"${m[1]}.*"`);
  }
  for (const m of stripped.matchAll(
    /\b(?:to_jsonb|to_json|row_to_json)\s*\(\s*\(*\s*([a-z_][a-z0-9_]*)\s*(?:\)|::)/gi,
  )) {
    if (candidateSet.has((m[1] ?? "").toLowerCase())) reject(`"${m[1]}"`);
  }
  for (const m of stripped.matchAll(/\(\s*([a-z_][a-z0-9_]*)\s*\)\s*::/gi)) {
    if (candidateSet.has((m[1] ?? "").toLowerCase())) reject(`"(${m[1]})::..."`);
  }
  for (const m of stripped.matchAll(/\b([a-z_][a-z0-9_]*)\s*::/gi)) {
    if (previousNonSpaceChar(stripped, m.index ?? 0) === ".") continue;
    if (candidateSet.has((m[1] ?? "").toLowerCase())) reject(`"${m[1]}::..."`);
  }
  for (const m of stripped.matchAll(/\bcast\s*\(\s*\(*\s*([a-z_][a-z0-9_]*)\s+as\b/gi)) {
    if (candidateSet.has((m[1] ?? "").toLowerCase())) reject(`"CAST(${m[1]} AS ...)"`);
  }
}

export function formatExpr(node: AnyExprNode, ctx: FormatContext, position: ExprPosition): string {
  assertValidCodec(node.codec, `expr(${node.kind})`);

  let sharedKey: string | undefined;
  if (ctx.sharedExprSql !== undefined && !NON_SHARED_EXPR_KINDS.has(node.kind)) {
    const key = canonicalExprKey(node, position);
    const cached = ctx.sharedExprSql.get(key);
    if (cached !== undefined) {
      return cached;
    }
    sharedKey = key;
  }

  const sql = formatExprInner(node, ctx, position);
  if (sharedKey !== undefined && ctx.sharedExprSql !== undefined) {
    ctx.sharedExprSql.set(sharedKey, sql);
  }
  return sql;
}

function formatExprInner(node: AnyExprNode, ctx: FormatContext, position: ExprPosition): string {
  switch (node.kind) {
    case "col": {
      assertSqlIdentifier(node.tableAlias, "tableAlias");
      assertSqlIdentifier(node.columnName, "columnName");
      const access = assertVisibleToAccess(node, ctx.scope, position);
      const ref = `${node.tableAlias}.${node.columnName}`;
      // Mask at the column node itself so wrappers (collateC, coalesce, ...) can never strip it.
      return position === "select" && access.needsSqlMask
        ? formatRoleMask(ref, access.maskRoles)
        : ref;
    }

    case "param": {
      const encoded = node.value === null ? null : node.codec.encode(node.value);
      return ctx.params.add(encoded, node.codec.pgType, node.sensitive);
    }

    case "literal": {
      return formatSqlLiteral(node.value, node.codec.pgType);
    }

    case "binary": {
      const leftSql = formatExpr(node.left, ctx, "predicate");
      const rightSql = formatExpr(node.right, ctx, "predicate");
      return `(${leftSql} ${node.op} ${rightSql})`;
    }

    case "unary": {
      const inner = formatExpr(node.operand, ctx, "predicate");
      if (node.op === "NOT") {
        return `(NOT ${inner})`;
      }
      return `(${inner} ${node.op})`;
    }

    case "logic": {
      if (node.operands.length === 0) {
        return node.op === "AND" ? "true" : "false";
      }
      const parts = node.operands.map((op) => formatExpr(op, ctx, "predicate"));
      return parts.length === 1 && parts[0] !== undefined
        ? parts[0]
        : `(${parts.join(` ${node.op} `)})`;
    }

    case "anyArray": {
      const leftSql = formatExpr(node.left, ctx, "predicate");
      const encoded = node.values.map((v) => {
        if (v === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_UNDEFINED_PARAM",
            "Undefined element inside expr.anyArray()",
          );
        }
        return node.itemCodec.encode(v);
      });
      const paramSql = ctx.params.add(encoded, `${node.itemCodec.pgType}[]`, node.sensitive);
      return `(${leftSql} = ANY(${paramSql}))`;
    }

    case "tupleCmp": {
      const leftSql = node.left.map((e) => formatExpr(e, ctx, "predicate")).join(", ");
      const rightSql = node.right.map((e) => formatExpr(e, ctx, "predicate")).join(", ");
      return `((${leftSql}) ${node.op} (${rightSql}))`;
    }

    case "collate": {
      if (node.target.codec.pgType !== "text") {
        throw new PgCanonInvariantError(
          "PGCANON_COLLATE_NON_TEXT",
          `COLLATE "C" is permitted on text expressions only, got "${node.target.codec.pgType}"`,
        );
      }
      return `${formatExpr(node.target, ctx, position)} COLLATE "C"`;
    }

    case "pattern": {
      if (node.left.codec.pgType !== "text") {
        throw new PgCanonInvariantError(
          "PGCANON_PATTERN_NON_TEXT",
          `${node.op} requires a text left operand, got "${node.left.codec.pgType}"`,
        );
      }
      if (node.pattern.codec.pgType !== "text") {
        throw new PgCanonInvariantError(
          "PGCANON_PATTERN_NON_TEXT",
          `${node.op} requires a text pattern operand, got "${node.pattern.codec.pgType}"`,
        );
      }
      const leftSql = formatExpr(node.left, ctx, "predicate");
      const patternSql = formatExpr(node.pattern, ctx, "predicate");
      return `(${leftSql} ${node.op} ${patternSql})`;
    }

    case "case": {
      if (node.branches.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_EMPTY_CASE",
          "CASE expression requires at least one WHEN/THEN branch",
        );
      }
      // WHEN conditions always run in predicate position so gated columns fail closed;
      // THEN/ELSE propagate caller position so gated columns stay SQL-masked in SELECT.
      const whenParts = node.branches.map((b) => {
        const whenSql = formatExpr(b.when, ctx, "predicate");
        const thenSql = formatExpr(b.value, ctx, position);
        return `WHEN ${whenSql} THEN ${thenSql}`;
      });
      const elseSql = formatExpr(node.elseExpr, ctx, position);
      return `(CASE ${whenParts.join(" ")} ELSE ${elseSql} END)`;
    }

    case "jsonPath": {
      if (node.target.codec.pgType !== "jsonb") {
        throw new PgCanonInvariantError(
          "PGCANON_JSON_NON_JSONB",
          `JSON operator "${node.op}" requires a jsonb target, got "${node.target.codec.pgType}"`,
        );
      }
      const targetSql = formatExpr(node.target, ctx, position);
      const keySql = ctx.params.add(node.key, typeof node.key === "number" ? "int" : "text", false);
      return `(${targetSql} ${node.op} ${keySql})`;
    }

    case "jsonContains": {
      if (node.target.codec.pgType !== "jsonb") {
        throw new PgCanonInvariantError(
          "PGCANON_JSON_NON_JSONB",
          `JSON operator "@>" requires a jsonb target, got "${node.target.codec.pgType}"`,
        );
      }
      const targetSql = formatExpr(node.target, ctx, "predicate");
      const valueSql = ctx.params.add(node.value, "jsonb", node.sensitive);
      return `(${targetSql} @> ${valueSql})`;
    }

    case "now": {
      return "pg_catalog.now()";
    }

    case "coalesce": {
      // Value positions propagate so gated columns stay masked in SELECT and checked in predicates.
      const targetSql = formatExpr(node.target, ctx, position);
      const fallbackSql = formatExpr(node.fallback, ctx, position);
      return `coalesce(${targetSql}, ${fallbackSql})`;
    }

    case "agg": {
      const inner =
        node.target === null
          ? "*"
          : `${node.distinct ? "DISTINCT " : ""}${formatExpr(node.target, ctx, "predicate")}`;
      const call = `pg_catalog.${node.fn}(${inner})`;
      return node.castPgType !== undefined
        ? `(${call})::${assertPgTypeName(node.castPgType, "agg.castPgType")}`
        : call;
    }

    case "exists": {
      const tbl = ctx.graph.tables[node.tableName];
      if (tbl === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_TABLE",
          `Unknown table "${node.tableName}" in expr.exists`,
        );
      }
      assertSqlIdentifier(node.tableAlias, "exists.alias");
      const needsScope =
        tbl.scope.kind === "tenant" ||
        tbl.scope.kind === "principal" ||
        tbl.scope.kind === "system";
      if (needsScope && node.scopePredicate === null) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_SCOPE_PREDICATE",
          `Scoped table "${tbl.name}" inside EXISTS (${node.tableAlias}) is missing a compiled visibility predicate`,
        );
      }
      const userWhere = formatExpr(node.where, ctx, "predicate");
      const combined =
        node.scopePredicate !== null
          ? `${formatExpr(node.scopePredicate, ctx, "predicate")} AND ${userWhere}`
          : userWhere;
      return `EXISTS (SELECT 1 FROM ${tbl.schema}.${tbl.name} ${node.tableAlias} WHERE ${combined})`;
    }

    case "inSetFunction": {
      assertQualifiedFunctionName(node.functionName);
      assertSqlIdentifier(node.returnColumn, "inSetFunction.returnColumn");
      const leftSql = formatExpr(node.left, ctx, "predicate");
      const argsSql = node.args.map((a) => formatExpr(a, ctx, "predicate")).join(", ");
      return `(${leftSql} = ANY(ARRAY(SELECT ${node.returnColumn} FROM ${node.functionName}(${argsSql}))))`;
    }

    case "scalarSubquery": {
      const tbl = ctx.graph.tables[node.tableName];
      if (tbl === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_TABLE",
          `Unknown table "${node.tableName}" in expr.scalarSubquery`,
        );
      }
      assertSqlIdentifier(node.tableAlias, "scalarSubquery.alias");
      const needsScope =
        tbl.scope.kind === "tenant" ||
        tbl.scope.kind === "principal" ||
        tbl.scope.kind === "system";
      if (needsScope && node.scopePredicate === null) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_SCOPE_PREDICATE",
          `Scoped table "${tbl.name}" inside scalar subquery (${node.tableAlias}) is missing a compiled visibility predicate`,
        );
      }
      const selSql = formatExpr(node.selectExpr, ctx, "predicate");
      const userWhere = formatExpr(node.where, ctx, "predicate");
      const combined =
        node.scopePredicate !== null
          ? `${formatExpr(node.scopePredicate, ctx, "predicate")} AND ${userWhere}`
          : userWhere;
      return `(SELECT ${selSql} FROM ${tbl.schema}.${tbl.name} ${node.tableAlias} WHERE ${combined})`;
    }

    case "rawSql": {
      let sql = "";
      for (let i = 0; i < node.fragments.length; i += 1) {
        const fragment = node.fragments[i] ?? "";
        // Author text may never carry unbound positional placeholders; only interpolated
        // expr.param(...) nodes (bound by ParamCollector) produce `$n::type`.
        assertNoRawPlaceholders(fragment, "expr.sql(...)");
        sql += fragment;
        const interp = node.interpolations[i];
        if (interp !== undefined) {
          sql += formatExpr(interp, ctx, "predicate");
        }
      }
      assertNoWholeRowGatedAlias(sql, ctx, node.interpolations);
      assertSafeSqlFragment(sql, {
        allowPlaceholders: true,
        gatedColumns: unauthorizedGatedColumns(ctx),
      });
      return `(${sql.trim()})`;
    }

    default:
      return assertNever(node);
  }
}

/**
 * Formats a projected output expression, applying top-level or JSON codec SQL
 * wrapping AND emitting SQL role masks for `visibleTo`-gated columns.
 */
export function formatProjectedExpr(
  node: AnyExprNode,
  ctx: FormatContext,
  target: "topLevel" | "json",
): string {
  const wrap = (sql: string): string =>
    target === "topLevel" ? node.codec.sqlExpr(sql) : node.codec.sqlJsonExpr(sql);

  if (node.kind === "col") {
    // Root column: mask OUTSIDE the codec wrapper (identical semantics, canonical shape).
    assertSqlIdentifier(node.tableAlias, "tableAlias");
    assertSqlIdentifier(node.columnName, "columnName");
    assertValidCodec(node.codec, "expr(col)");
    const access = assertVisibleToAccess(node, ctx.scope, "select");
    const codecWrapped = wrap(`${node.tableAlias}.${node.columnName}`);
    return access.needsSqlMask ? formatRoleMask(codecWrapped, access.maskRoles) : codecWrapped;
  }
  // Nested gated columns are masked at their own node by formatExpr(..., "select").
  return wrap(formatExpr(node, ctx, "select"));
}

export function formatOrderBy(orderBy: readonly OrderBySpec[], ctx: FormatContext): string {
  return orderBy
    .map((item) => {
      const exprSql = formatExpr(item.expr, ctx, "predicate");
      const nullsSql = item.nulls !== undefined ? ` NULLS ${item.nulls}` : "";
      return `${exprSql} ${item.direction}${nullsSql}`;
    })
    .join(", ");
}

export interface JsonObjectField {
  readonly key: string;
  readonly sql: string;
}

/**
 * Formats a PostgreSQL JSON object expression, automatically switching to
 * `pg_catalog.to_json((SELECT pgcanon_row FROM (SELECT ...) pgcanon_row))`
 * when the field count exceeds 50 (avoiding PG's 100-arg function limit while
 * preserving declared key order).
 */
export function formatJsonObject(fields: readonly JsonObjectField[]): string {
  if (fields.length > WIDE_JSON_OBJECT_THRESHOLD) {
    const selectList = fields.map((f) => `${f.sql} AS ${quoteDoubleIdent(f.key)}`).join(", ");
    return `pg_catalog.to_json((SELECT pgcanon_row FROM (SELECT ${selectList}) pgcanon_row))`;
  }
  const args = fields.map((f) => `'${f.key.replaceAll("'", "''")}', ${f.sql}`).join(", ");
  return `pg_catalog.json_build_object(${args})`;
}
