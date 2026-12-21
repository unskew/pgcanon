/**
 * Core invariant: Pure, zero-`Proxy` expression constructors (`expr.*`), typed
 * `expr.sql(codec, ...)` escape hatch, honest `count`/`sum` aggregates, and
 * sound microsecond-preserving keyset pagination predicates (supporting both
 * row-value index comparisons and mixed-direction / nullable key expansions).
 */

import {
  type AnyPgCodec,
  assertValidCodec,
  codecs,
  PgCanonInvariantError,
  type PgCodec,
  type PgNumeric,
} from "@pgcanon/core";
import type {
  AggregateExprNode,
  AnyArrayExprNode,
  AnyExprNode,
  BinaryExprNode,
  CaseExprNode,
  CoalesceExprNode,
  CollateExprNode,
  ColumnExprNode,
  ExistsExprNode,
  ExprNode,
  InSetFunctionExprNode,
  JsonContainsExprNode,
  JsonPathExprNode,
  LiteralExprNode,
  LogicExprNode,
  NowExprNode,
  OrderBySpec,
  ParamExprNode,
  PatternExprNode,
  RawSqlExprNode,
  ScalarSubqueryExprNode,
  TupleCmpExprNode,
  UnaryExprNode,
} from "./ast.js";
import type { AnyTableDef, ColumnDef } from "./types/graph-types.js";

export type TableColumnRefs<TTable extends AnyTableDef> = {
  readonly [K in keyof TTable["columns"]]: TTable["columns"][K] extends ColumnDef<
    infer TVal,
    infer TNull,
    boolean,
    readonly string[] | undefined,
    boolean
  >
    ? ColumnExprNode<TNull extends true ? TVal | null : TVal, unknown, TNull>
    : never;
};

type ExprNullable<T> = [T] extends [null]
  ? true
  : [T] extends [string | number | bigint | boolean]
    ? false
    : T extends { readonly kind: "col"; readonly nullable: infer TN extends boolean }
      ? TN
      : T extends ParamExprNode<infer TVal, unknown>
        ? null extends TVal
          ? true
          : false
        : T extends { readonly nullable: infer TN extends boolean }
          ? TN
          : T extends null
            ? true
            : false;

type OrBool<A extends boolean, B extends boolean> = [A] extends [true]
  ? true
  : [B] extends [true]
    ? true
    : [A | B] extends [false]
      ? false
      : boolean;

type AnyLogicNullable<TOperands extends readonly (AnyExprNode | undefined | false | null)[]> =
  number extends TOperands["length"]
    ? boolean
    : TOperands extends readonly [
          infer Head,
          ...infer Tail extends readonly (AnyExprNode | undefined | false | null)[],
        ]
      ? Head extends undefined | false | null
        ? AnyLogicNullable<Tail>
        : OrBool<ExprNullable<Head>, AnyLogicNullable<Tail>>
      : false;

/** Builds plain frozen column references for a table alias (zero Proxy). */
export function makeTableRefs<TTable extends AnyTableDef>(
  table: TTable,
  tableAlias: string,
  options?: { readonly outerJoined?: boolean },
): TableColumnRefs<TTable> {
  const outerJoined = options?.outerJoined === true;
  const refs: Record<string, ColumnExprNode> = {};
  for (const [colName, colDef] of Object.entries(table.columns)) {
    refs[colName] = Object.freeze({
      kind: "col",
      tableAlias,
      tableName: table.name,
      columnName: colName,
      codec: colDef.codec,
      nullable: colDef.isNullable || outerJoined,
      allowedRoles: colDef.allowedRoles,
      isSensitive: colDef.isSensitive,
      outerJoined,
      columnNullable: colDef.isNullable,
    });
  }
  return Object.freeze(refs) as unknown as TableColumnRefs<TTable>;
}

// ---------------------------------------------------------------------------
// Structural (shape-only) evaluation for `.toWire()` / `.fromWire()`
// ---------------------------------------------------------------------------

let structuralDepth = 0;

/**
 * Runs `fn` in shape-only mode: parameters bound to `undefined` (unknown
 * runtime params/scope fields) become inert `NULL` placeholders instead of
 * throwing `PGCANON_UNDEFINED_PARAM`. Nodes built here only feed codec-shape
 * extraction and are never formatted into SQL.
 */
export function evaluateStructurally<T>(fn: () => T): T {
  structuralDepth += 1;
  try {
    return fn();
  } finally {
    structuralDepth -= 1;
  }
}

function isStructuralEvaluation(): boolean {
  return structuralDepth > 0;
}

// ---------------------------------------------------------------------------
// Sensitivity propagation (`ColumnDef.sensitive` -> bound parameters)
// ---------------------------------------------------------------------------

function exprIsSensitive(node: AnyExprNode): boolean {
  switch (node.kind) {
    case "col":
      return node.isSensitive === true;
    case "collate":
      return exprIsSensitive(node.target);
    case "coalesce":
      return exprIsSensitive(node.target) || exprIsSensitive(node.fallback);
    case "pattern":
      return exprIsSensitive(node.left) || exprIsSensitive(node.pattern);
    case "case":
      return node.branches.some((b) => exprIsSensitive(b.value)) || exprIsSensitive(node.elseExpr);
    case "jsonPath":
      return exprIsSensitive(node.target);
    case "jsonContains":
      return node.sensitive || exprIsSensitive(node.target);
    case "agg":
      return node.target !== null && exprIsSensitive(node.target);
    default:
      return false;
  }
}

/** Marks every parameter in a value-position expression as sensitive (redacted in traces). */
function markSensitive(node: AnyExprNode): AnyExprNode {
  switch (node.kind) {
    case "param":
      return node.sensitive ? node : { ...node, sensitive: true };
    case "collate":
      return { ...node, target: markSensitive(node.target) };
    case "coalesce":
      return {
        ...node,
        target: markSensitive(node.target),
        fallback: markSensitive(node.fallback),
      };
    case "pattern":
      return {
        ...node,
        left: markSensitive(node.left),
        pattern: markSensitive(node.pattern),
      };
    case "case":
      return {
        ...node,
        branches: node.branches.map((b) => ({ when: b.when, value: markSensitive(b.value) })),
        elseExpr: markSensitive(node.elseExpr),
      };
    case "jsonPath":
      return { ...node, target: markSensitive(node.target) };
    case "jsonContains":
      return { ...node, target: markSensitive(node.target), sensitive: true };
    case "agg":
      return { ...node, target: node.target === null ? null : markSensitive(node.target) };
    default:
      return node;
  }
}

function asParamOrExpr(
  valueOrExpr: AnyExprNode | unknown,
  fallbackCodec: AnyPgCodec,
  sensitive = false,
): AnyExprNode {
  if (
    typeof valueOrExpr === "object" &&
    valueOrExpr !== null &&
    "kind" in valueOrExpr &&
    "codec" in valueOrExpr
  ) {
    return valueOrExpr as AnyExprNode;
  }
  if (valueOrExpr === undefined) {
    if (isStructuralEvaluation()) {
      return { kind: "literal", value: null, codec: fallbackCodec, nullable: true };
    }
    throw new PgCanonInvariantError(
      "PGCANON_UNDEFINED_PARAM",
      "Undefined parameter passed to expression builder; omit optional predicates instead of binding undefined.",
    );
  }
  if (valueOrExpr === null) {
    return { kind: "literal", value: null, codec: fallbackCodec, nullable: true };
  }
  return {
    kind: "param",
    value: valueOrExpr,
    codec: fallbackCodec,
    sensitive,
    nullable: false,
  };
}

function binary(
  op: BinaryExprNode["op"],
  left: AnyExprNode,
  right: AnyExprNode | unknown,
): BinaryExprNode<boolean> {
  const rightNode = asParamOrExpr(right, left.codec);
  const sensitive = exprIsSensitive(left) || exprIsSensitive(rightNode);
  return {
    kind: "binary",
    op,
    left: sensitive ? markSensitive(left) : left,
    right: sensitive ? markSensitive(rightNode) : rightNode,
    codec: codecs.boolean,
    nullable: left.nullable || rightNode.nullable,
  };
}

export interface KeysetKeySpec {
  readonly expr: AnyExprNode;
  readonly value: unknown;
  readonly direction: "ASC" | "DESC";
  readonly nulls?: "FIRST" | "LAST" | undefined;
}

/**
 * Compiles a sound keyset pagination predicate:
 * - Uniform direction & non-null cursor values -> compact PG tuple comparison `(a, b) < ($1, $2)`
 *   for optimal composite B-tree index scan.
 * - Mixed directions or nullable keys -> sound disjunctive expansion `(a > $1) OR (a = $1 AND ...)`.
 */
function buildKeyset(keys: readonly KeysetKeySpec[]): AnyExprNode {
  if (keys.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_KEYSET",
      "expr.keyset(...) requires at least one sort key",
    );
  }

  const firstDir = keys[0]?.direction;
  const allSameDir = keys.every((k) => k.direction === firstDir);
  const hasNullableOrNull = keys.some((k) => k.value === null || k.expr.nullable);

  if (allSameDir && !hasNullableOrNull && firstDir !== undefined) {
    const op: TupleCmpExprNode["op"] = firstDir === "DESC" ? "<" : ">";
    if (keys.length === 1) {
      const only = keys[0];
      if (only === undefined) {
        throw new PgCanonInvariantError("PGCANON_EMPTY_KEYSET", "Empty keyset");
      }
      return binary(op, only.expr, only.value);
    }
    return {
      kind: "tupleCmp",
      op,
      left: keys.map((k) => k.expr),
      right: keys.map((k) => asParamOrExpr(k.value, k.expr.codec, exprIsSensitive(k.expr))),
      codec: codecs.boolean,
      nullable: false,
    };
  }

  // General expansion for mixed ASC/DESC or nullable sort keys.
  const branches: AnyExprNode[] = [];
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (key === undefined) continue;
    const eqPrefix: AnyExprNode[] = [];
    for (let j = 0; j < i; j += 1) {
      const prev = keys[j];
      if (prev === undefined) continue;
      eqPrefix.push(
        prev.value === null ? expr.isNull(prev.expr) : binary("=", prev.expr, prev.value),
      );
    }

    const nullsPos = key.nulls ?? (key.direction === "DESC" ? "FIRST" : "LAST");
    let stepPred: AnyExprNode | undefined;
    if (key.value === null) {
      // If cursor value is NULL and NULLS FIRST, non-null rows come after NULL.
      // If NULLS LAST, nothing comes after NULL on this key.
      if (nullsPos === "FIRST") {
        stepPred = expr.isNotNull(key.expr);
      }
    } else {
      const cmpPred = binary(key.direction === "DESC" ? "<" : ">", key.expr, key.value);
      stepPred =
        key.expr.nullable && nullsPos === "LAST"
          ? expr.or(cmpPred, expr.isNull(key.expr))
          : cmpPred;
    }

    if (stepPred !== undefined) {
      const combined = expr.and(...eqPrefix, stepPred);
      if (combined !== undefined) {
        branches.push(combined);
      }
    }
  }

  if (branches.length === 0) {
    return expr.lit(false, codecs.boolean);
  }
  return branches.length === 1 && branches[0] !== undefined
    ? branches[0]
    : { kind: "logic", op: "OR", operands: branches, codec: codecs.boolean, nullable: false };
}

function countAgg(): AggregateExprNode<bigint, string>;
function countAgg(options: {
  readonly as: "bigint";
  readonly expr?: AnyExprNode;
  readonly distinct?: boolean;
}): AggregateExprNode<bigint, string>;
function countAgg(options: {
  readonly as: "number";
  readonly expr?: AnyExprNode;
  readonly distinct?: boolean;
}): AggregateExprNode<number, number>;
function countAgg(options?: {
  readonly as?: "bigint" | "number";
  readonly expr?: AnyExprNode;
  readonly distinct?: boolean;
}): AggregateExprNode<bigint, string> | AggregateExprNode<number, number> {
  const mode = options?.as ?? "bigint";
  if (mode === "number") {
    return {
      kind: "agg",
      fn: "count",
      target: options?.expr ?? null,
      distinct: options?.distinct === true,
      codec: codecs.countNumber,
      nullable: false,
    };
  }
  return {
    kind: "agg",
    fn: "count",
    target: options?.expr ?? null,
    distinct: options?.distinct === true,
    codec: codecs.bigint,
    nullable: false,
  };
}

function pattern(
  op: "LIKE" | "ILIKE",
  left: AnyExprNode,
  pat: AnyExprNode | string,
): PatternExprNode {
  if (left.codec.pgType !== "text") {
    throw new PgCanonInvariantError(
      "PGCANON_PATTERN_NON_TEXT",
      `expr.${op.toLowerCase()}() requires a text left operand, got pgType "${left.codec.pgType}"`,
    );
  }
  const patternNode = asParamOrExpr(pat, codecs.text);
  if (patternNode.codec.pgType !== "text") {
    throw new PgCanonInvariantError(
      "PGCANON_PATTERN_NON_TEXT",
      `expr.${op.toLowerCase()}() requires a text pattern operand, got pgType "${patternNode.codec.pgType}"`,
    );
  }
  const sensitive = exprIsSensitive(left) || exprIsSensitive(patternNode);
  return {
    kind: "pattern",
    op,
    left: sensitive ? markSensitive(left) : left,
    pattern: sensitive ? markSensitive(patternNode) : patternNode,
    codec: codecs.boolean,
    nullable: left.nullable || patternNode.nullable,
  };
}

function caseExpr<TValue, TWire>(
  branches: readonly {
    readonly when: AnyExprNode;
    readonly value: ExprNode<TValue, unknown> | TValue;
  }[],
  elseExpr: ExprNode<TValue, unknown> | TValue,
  codec: PgCodec<TValue, TWire>,
): CaseExprNode<TValue, TWire>;
function caseExpr<TValue, TWire>(
  branches: readonly {
    readonly when: AnyExprNode;
    readonly value: AnyExprNode | TValue | null;
  }[],
  elseExpr: AnyExprNode | TValue | null,
  codec: PgCodec<TValue, TWire>,
): CaseExprNode<TValue | null, TWire | null>;
function caseExpr<TValue, TWire>(
  branches: readonly {
    readonly when: AnyExprNode;
    readonly value: AnyExprNode | TValue | null;
  }[],
  elseExpr: AnyExprNode | TValue | null,
  codec: PgCodec<TValue, TWire>,
): CaseExprNode<TValue | null, TWire | null> {
  assertValidCodec(codec, "expr.case");
  if (branches.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_CASE",
      "expr.case(...) requires at least one WHEN/THEN branch",
    );
  }
  const branchNodes = branches.map((b) => {
    if (b.when === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CASE_BRANCH",
        "expr.case(...) branch requires a `when` expression",
      );
    }
    return {
      when: b.when,
      value: asParamOrExpr(b.value, codec),
    };
  });
  const elseNode = asParamOrExpr(elseExpr, codec);
  const valueSensitive =
    branchNodes.some((b) => exprIsSensitive(b.value)) || exprIsSensitive(elseNode);
  const nullable = elseNode.nullable || branchNodes.some((b) => b.value.nullable);
  return {
    kind: "case",
    branches: valueSensitive
      ? branchNodes.map((b) => ({ when: b.when, value: markSensitive(b.value) }))
      : branchNodes,
    elseExpr: valueSensitive ? markSensitive(elseNode) : elseNode,
    codec: codec as unknown as PgCodec<TValue | null, TWire | null>,
    nullable,
  };
}

function assertJsonbTarget(target: AnyExprNode, opName: string): void {
  if (target.codec.pgType !== "jsonb") {
    throw new PgCanonInvariantError(
      "PGCANON_JSON_NON_JSONB",
      `${opName} requires a jsonb target expression, got pgType "${target.codec.pgType}"`,
    );
  }
}

function assertJsonKeyOrIndex(keyOrIndex: string | number, opName: string): string | number {
  if (keyOrIndex === undefined) {
    if (isStructuralEvaluation()) {
      return "";
    }
    throw new PgCanonInvariantError(
      "PGCANON_UNDEFINED_PARAM",
      `Undefined key/index passed to ${opName}`,
    );
  }
  if (typeof keyOrIndex === "string") {
    return keyOrIndex;
  }
  if (
    typeof keyOrIndex === "number" &&
    Number.isInteger(keyOrIndex) &&
    keyOrIndex >= -2_147_483_648 &&
    keyOrIndex <= 2_147_483_647
  ) {
    return keyOrIndex;
  }
  throw new PgCanonInvariantError(
    "PGCANON_INVALID_JSON_KEY",
    `${opName} requires a string key or 32-bit integer index, got ${JSON.stringify(keyOrIndex)}`,
  );
}

function jsonPathOp(
  op: "->" | "->>",
  target: AnyExprNode,
  keyOrIndex: string | number,
): JsonPathExprNode<
  // biome-ignore lint/suspicious/noExplicitAny: overloaded return type narrows to jsonb vs text
  any,
  // biome-ignore lint/suspicious/noExplicitAny: overloaded return type narrows to jsonb vs text
  any
> {
  const opName = op === "->" ? "expr.jsonGet" : "expr.jsonText";
  assertJsonbTarget(target, opName);
  const key = assertJsonKeyOrIndex(keyOrIndex, opName);
  return {
    kind: "jsonPath",
    op,
    target,
    key,
    codec: op === "->" ? codecs.jsonb : codecs.text,
    nullable: true,
  };
}

function jsonContainsOp(
  target: AnyExprNode,
  value: unknown,
  options?: { readonly sensitive?: boolean },
): JsonContainsExprNode {
  assertJsonbTarget(target, "expr.jsonContains");
  const sensitive = options?.sensitive === true || exprIsSensitive(target);
  if (value === undefined) {
    if (isStructuralEvaluation()) {
      return {
        kind: "jsonContains",
        target,
        value: "null",
        sensitive,
        codec: codecs.boolean,
        nullable: target.nullable,
      };
    }
    throw new PgCanonInvariantError(
      "PGCANON_UNDEFINED_PARAM",
      "Undefined value passed to expr.jsonContains(); omit optional predicates instead of binding undefined.",
    );
  }
  const serialized = JSON.stringify(value);
  if (serialized === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_JSON_VALUE",
      "Value passed to expr.jsonContains() is not JSON-serializable",
    );
  }
  return {
    kind: "jsonContains",
    target,
    value: serialized,
    sensitive,
    codec: codecs.boolean,
    nullable: target.nullable,
  };
}

function minMaxAgg<TValue, TWire>(
  fn: "min" | "max",
  target: ExprNode<TValue, TWire>,
): AggregateExprNode<TValue | null, TWire | null> {
  assertValidCodec(target.codec, `expr.${fn}`);
  return {
    kind: "agg",
    fn,
    target,
    distinct: false,
    codec: target.codec as PgCodec<TValue | null, TWire | null>,
    nullable: true,
  };
}

function sumAgg(target: AnyExprNode): AggregateExprNode<PgNumeric | null, PgNumeric | null>;
function sumAgg<TVal, TWire>(
  target: AnyExprNode,
  options: { readonly codec: PgCodec<TVal, TWire>; readonly castPgType?: string },
): AggregateExprNode<TVal | null, TWire | null>;
function sumAgg(
  target: AnyExprNode,
  options?: { readonly codec: AnyPgCodec; readonly castPgType?: string },
): AggregateExprNode<
  // biome-ignore lint/suspicious/noExplicitAny: overloaded return type narrows to PgNumeric or TVal
  any,
  // biome-ignore lint/suspicious/noExplicitAny: overloaded return type narrows to PgNumeric or TWire
  any
> {
  const codec =
    options !== undefined ? assertValidCodec(options.codec, "expr.sum") : codecs.sumNumeric;
  return {
    kind: "agg",
    fn: "sum",
    target,
    distinct: false,
    castPgType: options?.castPgType,
    codec,
    nullable: true,
  };
}

function litExpr<TValue extends string | number | boolean, TWire>(
  value: null,
  codec: PgCodec<TValue, TWire>,
): LiteralExprNode<TValue | null, TWire | null, true>;
function litExpr<TValue extends string | number | boolean, TWire>(
  value: TValue,
  codec: PgCodec<TValue, TWire>,
): LiteralExprNode<TValue, TWire, false>;
function litExpr<TValue extends string | number | boolean, TWire>(
  value: TValue | null,
  codec: PgCodec<TValue, TWire>,
): LiteralExprNode<TValue | null, TWire | null, boolean>;
function litExpr<TValue extends string | number | boolean, TWire>(
  value: TValue | null,
  codec: PgCodec<TValue, TWire>,
): LiteralExprNode<TValue | null, TWire | null, boolean> {
  assertValidCodec(codec, "expr.lit");
  return {
    kind: "literal",
    value,
    codec: codec as unknown as PgCodec<TValue | null, TWire | null>,
    nullable: value === null,
  };
}

function andExpr<
  const TOperands extends readonly [
    AnyExprNode,
    ...(readonly (AnyExprNode | undefined | false | null)[]),
  ],
>(...operands: TOperands): LogicExprNode<AnyLogicNullable<TOperands>>;
function andExpr<const TOperands extends readonly (AnyExprNode | undefined | false | null)[]>(
  ...operands: TOperands
): LogicExprNode<AnyLogicNullable<TOperands>> | undefined;
function andExpr(
  ...operands: readonly (AnyExprNode | undefined | false | null)[]
): AnyExprNode | undefined {
  const clean: AnyExprNode[] = [];
  for (const op of operands) {
    if (op === undefined || op === false || op === null) continue;
    if (op.kind === "logic" && op.op === "AND") {
      clean.push(...op.operands);
    } else {
      clean.push(op);
    }
  }
  if (clean.length === 0) return undefined;
  if (clean.length === 1 && clean[0] !== undefined) return clean[0];
  return {
    kind: "logic",
    op: "AND",
    operands: clean,
    codec: codecs.boolean,
    nullable: clean.some((o) => o.nullable),
  } satisfies LogicExprNode<boolean>;
}

function orExpr<const TOperands extends readonly (AnyExprNode | undefined | false | null)[]>(
  ...operands: TOperands
): LogicExprNode<AnyLogicNullable<TOperands>>;
function orExpr(...operands: readonly (AnyExprNode | undefined | false | null)[]): AnyExprNode {
  const clean: AnyExprNode[] = [];
  for (const op of operands) {
    if (op === undefined || op === false || op === null) continue;
    if (op.kind === "logic" && op.op === "OR") {
      clean.push(...op.operands);
    } else {
      clean.push(op);
    }
  }
  if (clean.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_OR",
      "expr.or(...) requires at least one operand",
    );
  }
  if (clean.length === 1 && clean[0] !== undefined) return clean[0];
  return {
    kind: "logic",
    op: "OR",
    operands: clean,
    codec: codecs.boolean,
    nullable: clean.some((o) => o.nullable),
  } satisfies LogicExprNode<boolean>;
}

function scalarSubqueryExpr<TTable extends AnyTableDef, TValue, TWire>(spec: {
  readonly table: TTable;
  readonly alias: string;
  readonly select: (cols: TableColumnRefs<TTable>) => AnyExprNode;
  readonly where: (cols: TableColumnRefs<TTable>) => AnyExprNode | undefined;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: false;
}): ScalarSubqueryExprNode<TValue, TWire, false>;
function scalarSubqueryExpr<TTable extends AnyTableDef, TValue, TWire>(spec: {
  readonly table: TTable;
  readonly alias: string;
  readonly select: (cols: TableColumnRefs<TTable>) => AnyExprNode;
  readonly where: (cols: TableColumnRefs<TTable>) => AnyExprNode | undefined;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: true;
}): ScalarSubqueryExprNode<TValue | null, TWire | null, true>;
function scalarSubqueryExpr<TTable extends AnyTableDef, TValue, TWire>(spec: {
  readonly table: TTable;
  readonly alias: string;
  readonly select: (cols: TableColumnRefs<TTable>) => AnyExprNode;
  readonly where: (cols: TableColumnRefs<TTable>) => AnyExprNode | undefined;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable?: boolean;
}): ScalarSubqueryExprNode<TValue | null, TWire | null, boolean>;
function scalarSubqueryExpr<TTable extends AnyTableDef, TValue, TWire>(spec: {
  readonly table: TTable;
  readonly alias: string;
  readonly select: (cols: TableColumnRefs<TTable>) => AnyExprNode;
  readonly where: (cols: TableColumnRefs<TTable>) => AnyExprNode | undefined;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable?: boolean;
}): ScalarSubqueryExprNode<TValue | null, TWire | null, boolean> {
  assertValidCodec(spec.codec, "expr.scalarSubquery");
  const refs = makeTableRefs(spec.table, spec.alias);
  const selectExpr = spec.select(refs);
  const where = spec.where(refs);
  if (where === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_SUBQUERY_WHERE",
      `expr.scalarSubquery on "${spec.table.name}" requires a WHERE predicate`,
    );
  }
  return {
    kind: "scalarSubquery",
    tableName: spec.table.name,
    tableAlias: spec.alias,
    selectExpr,
    where,
    scopePredicate: null,
    codec: spec.codec as unknown as PgCodec<TValue | null, TWire | null>,
    nullable: spec.nullable ?? true,
  };
}

export const expr = {
  param<TValue, TWire>(
    value: TValue,
    codec: PgCodec<TValue, TWire>,
    options?: { readonly sensitive?: boolean },
  ): ParamExprNode<TValue, TWire> {
    assertValidCodec(codec, "expr.param");
    if (value === undefined) {
      if (isStructuralEvaluation()) {
        return {
          kind: "param",
          value: null as TValue,
          codec,
          sensitive: options?.sensitive === true,
          nullable: true,
        };
      }
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        "Cannot bind undefined to expr.param(); omit optional clauses instead.",
      );
    }
    return {
      kind: "param",
      value,
      codec,
      sensitive: options?.sensitive === true,
      nullable: value === null,
    };
  },

  lit: litExpr,

  eq: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary("=", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,
  neq: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary("<>", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,
  lt: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary("<", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,
  lte: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary("<=", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,
  gt: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary(">", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,
  gte: <TLeft extends AnyExprNode, TRight = unknown>(
    left: TLeft,
    right: TRight,
  ): BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>> =>
    binary(">=", left, right) as BinaryExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TRight>>>,

  like: <TLeft extends AnyExprNode, TPat extends AnyExprNode | string>(
    left: TLeft,
    pat: TPat,
  ): PatternExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TPat>>> =>
    pattern("LIKE", left, pat) as PatternExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TPat>>>,
  ilike: <TLeft extends AnyExprNode, TPat extends AnyExprNode | string>(
    left: TLeft,
    pat: TPat,
  ): PatternExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TPat>>> =>
    pattern("ILIKE", left, pat) as PatternExprNode<OrBool<ExprNullable<TLeft>, ExprNullable<TPat>>>,

  case: caseExpr,

  jsonGet: (target: AnyExprNode, keyOrIndex: string | number): JsonPathExprNode<unknown, unknown> =>
    jsonPathOp("->", target, keyOrIndex),
  jsonText: (
    target: AnyExprNode,
    keyOrIndex: string | number,
  ): JsonPathExprNode<string | null, string | null> =>
    jsonPathOp("->>", target, keyOrIndex) as JsonPathExprNode<string | null, string | null>,
  jsonContains: <TTarget extends AnyExprNode>(
    target: TTarget,
    value: unknown,
    options?: { readonly sensitive?: boolean },
  ): JsonContainsExprNode<ExprNullable<TTarget>> =>
    jsonContainsOp(target, value, options) as JsonContainsExprNode<ExprNullable<TTarget>>,

  isNull: (operand: AnyExprNode): UnaryExprNode<false> => ({
    kind: "unary",
    op: "IS NULL",
    operand,
    codec: codecs.boolean,
    nullable: false,
  }),

  isNotNull: (operand: AnyExprNode): UnaryExprNode<false> => ({
    kind: "unary",
    op: "IS NOT NULL",
    operand,
    codec: codecs.boolean,
    nullable: false,
  }),

  not: <TOperand extends AnyExprNode>(
    operand: TOperand,
  ): UnaryExprNode<ExprNullable<TOperand>> => ({
    kind: "unary",
    op: "NOT",
    operand,
    codec: codecs.boolean,
    nullable: operand.nullable as ExprNullable<TOperand>,
  }),

  and: andExpr,

  or: orExpr,

  anyArray<TVal>(
    left: AnyExprNode,
    values: readonly TVal[],
    options?: { readonly codec?: PgCodec<TVal, unknown>; readonly sensitive?: boolean },
  ): AnyArrayExprNode {
    const itemCodec =
      options?.codec !== undefined ? assertValidCodec(options.codec, "expr.anyArray") : left.codec;
    return {
      kind: "anyArray",
      left,
      values,
      itemCodec,
      sensitive: options?.sensitive === true || exprIsSensitive(left),
      codec: codecs.boolean,
      nullable: false,
    };
  },

  collateC<TTarget extends AnyExprNode>(target: TTarget): CollateExprNode<ExprNullable<TTarget>> {
    if (target.codec.pgType !== "text") {
      throw new PgCanonInvariantError(
        "PGCANON_COLLATE_NON_TEXT",
        `COLLATE "C" is permitted on text columns/expressions only, got pgType "${target.codec.pgType}"`,
      );
    }
    return {
      kind: "collate",
      target,
      collation: "C",
      codec: codecs.text,
      nullable: target.nullable,
    } as CollateExprNode<ExprNullable<TTarget>>;
  },

  now(): NowExprNode {
    return { kind: "now", codec: codecs.timestamptz, nullable: false };
  },

  coalesce<TValue, TWire>(
    target: AnyExprNode,
    fallback: AnyExprNode | TValue,
    codec: PgCodec<TValue, TWire>,
  ): CoalesceExprNode<TValue, TWire> {
    assertValidCodec(codec, "expr.coalesce");
    const sensitive = exprIsSensitive(target);
    const fallbackNode = asParamOrExpr(fallback, codec, sensitive);
    return {
      kind: "coalesce",
      target,
      fallback: sensitive ? markSensitive(fallbackNode) : fallbackNode,
      codec,
      nullable: fallbackNode.nullable && target.nullable,
    };
  },

  count: countAgg,
  sum: sumAgg,
  min: <TValue, TWire>(target: ExprNode<TValue, TWire>) => minMaxAgg("min", target),
  max: <TValue, TWire>(target: ExprNode<TValue, TWire>) => minMaxAgg("max", target),

  exists<TTable extends AnyTableDef>(spec: {
    readonly table: TTable;
    readonly alias: string;
    readonly where: (cols: TableColumnRefs<TTable>) => AnyExprNode | undefined;
  }): ExistsExprNode {
    const refs = makeTableRefs(spec.table, spec.alias);
    const pred = spec.where(refs);
    if (pred === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_EMPTY_EXISTS_WHERE",
        `expr.exists on "${spec.table.name}" requires a non-empty WHERE predicate`,
      );
    }
    return {
      kind: "exists",
      tableName: spec.table.name,
      tableAlias: spec.alias,
      where: pred,
      scopePredicate: null,
      codec: codecs.boolean,
      nullable: false,
    };
  },

  inSetFunction(spec: {
    readonly left: AnyExprNode;
    readonly functionName: string;
    readonly returnColumn: string;
    readonly args: readonly AnyExprNode[];
  }): InSetFunctionExprNode {
    return {
      kind: "inSetFunction",
      left: spec.left,
      functionName: spec.functionName,
      returnColumn: spec.returnColumn,
      args: spec.args,
      codec: codecs.boolean,
      nullable: false,
    };
  },

  scalarSubquery: scalarSubqueryExpr,

  /**
   * Typed SQL escape hatch: an explicit registered `PgCodec` is mandatory (never untyped `sql<T>`).
   */
  sql<TValue, TWire>(
    codec: PgCodec<TValue, TWire>,
    options?: { readonly nullable?: boolean },
  ): (
    strings: TemplateStringsArray,
    ...values: readonly AnyExprNode[]
  ) => RawSqlExprNode<TValue, TWire> {
    assertValidCodec(codec, "expr.sql(codec)");
    return (strings: TemplateStringsArray, ...values: readonly AnyExprNode[]) => ({
      kind: "rawSql",
      fragments: [...strings],
      interpolations: values,
      codec,
      nullable: options?.nullable === true,
    });
  },

  keyset: buildKeyset,

  asc(target: AnyExprNode, nulls?: "FIRST" | "LAST"): OrderBySpec {
    return { expr: target, direction: "ASC", nulls };
  },

  desc(target: AnyExprNode, nulls?: "FIRST" | "LAST"): OrderBySpec {
    return { expr: target, direction: "DESC", nulls };
  },
} as const;
