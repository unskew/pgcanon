/**
 * Core invariant: Compact, pure, zero-`Proxy` typed expression AST nodes shared
 * by the `Projection` and `Transition` compilers. Every expression carries an
 * explicit registered `PgCodec` (never untyped `sql<T>`), and column nodes carry
 * `visibleTo`, `sensitive`, and outer-join nullability metadata so AST
 * assertions, parameter redaction, and decoding fail closed.
 */

import type { AnyPgCodec, PgCodec } from "@pgcanon/core";

export interface ColumnExprNode<
  TValue = unknown,
  TWire = unknown,
  TNull extends boolean = boolean,
> {
  readonly kind: "col";
  readonly tableAlias: string;
  readonly tableName: string;
  readonly columnName: string;
  readonly codec: PgCodec<TValue, TWire>;
  /** Effective nullability (declared nullability OR reached through a LEFT JOIN). */
  readonly nullable: TNull;
  readonly allowedRoles?: readonly string[] | undefined;
  /** Mirrors `ColumnDef.sensitive`: values bound against this column are redacted in traces. */
  readonly isSensitive?: boolean | undefined;
  /** True when the reference comes from a LEFT JOIN, so an absent row yields NULL. */
  readonly outerJoined?: boolean | undefined;
  /** Declared column nullability, independent of outer-join nullability. */
  readonly columnNullable?: boolean | undefined;
}

export interface ParamExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "param";
  readonly value: TValue;
  readonly codec: PgCodec<TValue, TWire>;
  readonly sensitive: boolean;
  readonly nullable: boolean;
}

export interface LiteralExprNode<
  TValue = unknown,
  TWire = unknown,
  TNull extends boolean = boolean,
> {
  readonly kind: "literal";
  readonly value: string | number | boolean | null;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: TNull;
}

export interface BinaryExprNode<TNull extends boolean = false> {
  readonly kind: "binary";
  readonly op: "=" | "<>" | "<" | "<=" | ">" | ">=";
  readonly left: AnyExprNode;
  readonly right: AnyExprNode;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: TNull;
}

export interface UnaryExprNode<TNull extends boolean = false> {
  readonly kind: "unary";
  readonly op: "IS NULL" | "IS NOT NULL" | "NOT";
  readonly operand: AnyExprNode;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: TNull;
}

export interface LogicExprNode<TNull extends boolean = false> {
  readonly kind: "logic";
  readonly op: "AND" | "OR";
  readonly operands: readonly AnyExprNode[];
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: TNull;
}

export interface AnyArrayExprNode {
  readonly kind: "anyArray";
  readonly left: AnyExprNode;
  readonly values: readonly unknown[];
  readonly itemCodec: AnyPgCodec;
  readonly sensitive: boolean;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: false;
}

export interface TupleCmpExprNode {
  readonly kind: "tupleCmp";
  readonly op: "<" | ">" | "<=" | ">=";
  readonly left: readonly AnyExprNode[];
  readonly right: readonly AnyExprNode[];
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: false;
}

export interface CollateExprNode<TNull extends boolean = boolean> {
  readonly kind: "collate";
  readonly target: AnyExprNode;
  readonly collation: "C";
  readonly codec: PgCodec<string, string>;
  readonly nullable: TNull;
}

export interface PatternExprNode<TNull extends boolean = boolean> {
  readonly kind: "pattern";
  readonly op: "LIKE" | "ILIKE";
  readonly left: AnyExprNode;
  readonly pattern: AnyExprNode;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: TNull;
}

export interface CaseBranch {
  readonly when: AnyExprNode;
  readonly value: AnyExprNode;
}

export interface CaseExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "case";
  readonly branches: readonly CaseBranch[];
  readonly elseExpr: AnyExprNode;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: boolean;
}

export interface JsonPathExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "jsonPath";
  readonly op: "->" | "->>";
  readonly target: AnyExprNode;
  readonly key: string | number;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: true;
}

export interface JsonContainsExprNode<TNull extends boolean = boolean> {
  readonly kind: "jsonContains";
  readonly target: AnyExprNode;
  readonly value: string;
  readonly sensitive: boolean;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: TNull;
}

export interface NowExprNode {
  readonly kind: "now";
  readonly codec: PgCodec<string, string>;
  readonly nullable: false;
}

export interface CoalesceExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "coalesce";
  readonly target: AnyExprNode;
  readonly fallback: AnyExprNode;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: boolean;
}

export interface AggregateExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "agg";
  readonly fn: "count" | "sum" | "min" | "max";
  readonly target: AnyExprNode | null;
  readonly distinct: boolean;
  readonly castPgType?: string | undefined;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: boolean;
}

export interface ExistsExprNode {
  readonly kind: "exists";
  readonly tableName: string;
  readonly tableAlias: string;
  readonly where: AnyExprNode;
  readonly scopePredicate: AnyExprNode | null;
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: false;
}

export interface InSetFunctionExprNode {
  readonly kind: "inSetFunction";
  readonly left: AnyExprNode;
  readonly functionName: string;
  readonly returnColumn: string;
  readonly args: readonly AnyExprNode[];
  readonly codec: PgCodec<boolean, boolean>;
  readonly nullable: false;
}

export interface ScalarSubqueryExprNode<
  TValue = unknown,
  TWire = unknown,
  TNull extends boolean = boolean,
> {
  readonly kind: "scalarSubquery";
  readonly tableName: string;
  readonly tableAlias: string;
  readonly selectExpr: AnyExprNode;
  readonly where: AnyExprNode;
  readonly scopePredicate: AnyExprNode | null;
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: TNull;
}

export interface RawSqlExprNode<TValue = unknown, TWire = unknown> {
  readonly kind: "rawSql";
  readonly fragments: readonly string[];
  readonly interpolations: readonly AnyExprNode[];
  readonly codec: PgCodec<TValue, TWire>;
  readonly nullable: boolean;
}

export type ExprNode<TValue = unknown, TWire = unknown> =
  | ColumnExprNode<TValue, TWire>
  | ParamExprNode<TValue, TWire>
  | LiteralExprNode<TValue, TWire>
  | BinaryExprNode<boolean>
  | UnaryExprNode<boolean>
  | LogicExprNode<boolean>
  | AnyArrayExprNode
  | TupleCmpExprNode
  | CollateExprNode
  | PatternExprNode
  | CaseExprNode<TValue, TWire>
  | JsonPathExprNode<TValue, TWire>
  | JsonContainsExprNode
  | NowExprNode
  | CoalesceExprNode<TValue, TWire>
  | AggregateExprNode<TValue, TWire>
  | ExistsExprNode
  | InSetFunctionExprNode
  | ScalarSubqueryExprNode<TValue, TWire>
  | RawSqlExprNode<TValue, TWire>;

export type AnyExprNode =
  | ColumnExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | ParamExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | LiteralExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | BinaryExprNode<boolean>
  | UnaryExprNode<boolean>
  | LogicExprNode<boolean>
  | AnyArrayExprNode
  | TupleCmpExprNode
  | CollateExprNode
  | PatternExprNode
  | CaseExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | JsonPathExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | JsonContainsExprNode
  | NowExprNode
  | CoalesceExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | AggregateExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | ExistsExprNode
  | InSetFunctionExprNode
  | ScalarSubqueryExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >
  | RawSqlExprNode<
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any,
      // biome-ignore lint/suspicious/noExplicitAny: covariant AST node erasure
      any
    >;

export interface OrderBySpec {
  readonly expr: AnyExprNode;
  readonly direction: "ASC" | "DESC";
  readonly nulls?: "FIRST" | "LAST" | undefined;
}
