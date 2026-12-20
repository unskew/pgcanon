/**
 * Core invariant: Quarantined shallow TypeScript types for `Projection`,
 * inferring deeply readonly domain output types and lossless `.toWire()` types
 * directly from `PgCodec`s while statically blocking `visibleTo`-gated columns
 * on unauthorized capability scopes (e.g., `share` tokens in R2).
 */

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
} from "../ast.js";
import type { AnyScope } from "../scopes.js";
import type { AnyTableDef, ColumnDef, Graph, ScopeKind } from "./graph-types.js";
import type { StandardSchemaV1 } from "./standard-schema.js";

export type ProjectionStrategy = "lateral" | "batched";
export type ProjectionCardinality = "one" | "many";

/** Runtime scope metadata populated by the DB entry function (e.g., enter_share_token). */
export interface ScopeRuntimeContext {
  readonly tenantId?: string | undefined;
  readonly userId?: string | undefined;
  readonly shareProposalId?: string | undefined;
  readonly inviteId?: string | undefined;
  readonly actor?: string | undefined;
}

/** Extracts tenant role names from `visibleTo` entries like `"tenant:owner"`. */
type TenantRoleNames<TAllowedRoles extends readonly string[]> =
  TAllowedRoles[number] extends infer R
    ? R extends `tenant:${infer TRole}`
      ? TRole
      : never
    : never;

type ScopeAllowsRoles<
  TScope extends ScopeKind,
  TAllowedRoles extends readonly string[],
  TRequiredRoles extends readonly string[] | undefined,
> = string extends TAllowedRoles[number]
  ? false
  : TScope extends "tenant"
    ? [TenantRoleNames<TAllowedRoles>] extends [never]
      ? false
      : TRequiredRoles extends readonly string[]
        ? string extends TRequiredRoles[number]
          ? false
          : Exclude<TRequiredRoles[number], TenantRoleNames<TAllowedRoles>> extends never
            ? true
            : false
        : true
    : TScope extends "system"
      ? "system" extends TAllowedRoles[number]
        ? true
        : false
      : false;

/**
 * Checks statically whether a column's `visibleTo` admits EVERY scope in `TScopes`
 * (and, when narrowed via `TRequiredRoles`, every required tenant role).
 * Non-tenant/system scopes (`share`, `user`, `invite`, `worker`, `guest`, `actor`)
 * and mixed scopes such as `["tenant", "share"]` fail closed to `false`.
 */
type ColumnAllowedInScopes<
  TAllowedRoles extends readonly string[] | undefined,
  TScopes extends readonly ScopeKind[],
  TRequiredRoles extends readonly string[] | undefined = undefined,
> = TAllowedRoles extends undefined
  ? true
  : false extends (
        TScopes[number] extends infer TScope extends ScopeKind
          ? ScopeAllowsRoles<TScope, Exclude<TAllowedRoles, undefined>, TRequiredRoles>
          : never
      )
    ? false
    : true;

/**
 * Column references exposed to a Projection's `select`/`where`/`orderBy`:
 * columns whose `visibleTo` does not admit every scope in `TScopes` (or explicit
 * `TRequiredRoles` narrowing) collapse to `never`, failing at compile time in
 * TypeScript (in addition to AST runtime guards).
 */
export type ScopedColumnRefs<
  TTable extends AnyTableDef,
  TScopes extends readonly ScopeKind[],
  TRequiredRoles extends readonly string[] | undefined = undefined,
> = {
  readonly [K in keyof TTable["columns"]]: TTable["columns"][K] extends ColumnDef<
    infer TVal,
    infer TNull,
    boolean,
    infer TVisible,
    boolean
  >
    ? ColumnAllowedInScopes<TVisible, TScopes, TRequiredRoles> extends true
      ? ColumnExprNode<
          TNull extends true
            ? TVal | null
            : TVisible extends readonly string[]
              ? TVal | null // SQL role mask may return NULL for unauthorized tenant roles (e.g. viewer)
              : TVal,
          unknown,
          TNull extends true ? true : TVisible extends readonly string[] ? true : false
        >
      : never
    : never;
};

export interface JoinSpec<TTable extends AnyTableDef = AnyTableDef> {
  readonly relation: string;
  readonly table?: TTable | undefined;
  readonly alias: string;
  /** Optional join key on the same branch to chain from (e.g., `exportItem` -> `batch`). */
  readonly fromJoin?: string | undefined;
  /** Override soft-archive behavior on `one` joins (default: `true`, preserving historical targets). */
  readonly includeArchived?: boolean | undefined;
  /**
   * Demand an `INNER JOIN` (non-null joined column types). The compiler verifies the
   * relation is FK-backed, NOT NULL, tenant-composite, not a companion, not archive-filtered,
   * and that the target's visibility is implied by the source's; otherwise it throws
   * `PGCANON_INNER_JOIN_UNSAFE`. Without `inner: true`, joined columns are typed `T | null`.
   */
  readonly inner?: true | undefined;
}

/**
 * Column references reached through a `LEFT JOIN`: each column is typed `T | null`
 * (the joined row may be absent) while carrying the declared row-present value type
 * inline as a phantom so a presence `group(joined.x.id, {...})` can restore declared
 * nullability (backed by a runtime non-null assertion when decoding a present group).
 * Inlined (no unexported alias) so `.d.ts` declaration emit remains portable.
 */
export type OuterJoinedColumnRefs<
  TTable extends AnyTableDef,
  TScopes extends readonly ScopeKind[],
  TRequiredRoles extends readonly string[] | undefined = undefined,
> = {
  readonly [K in keyof TTable["columns"]]: [
    ScopedColumnRefs<TTable, TScopes, TRequiredRoles>[K],
  ] extends [never]
    ? never
    : ScopedColumnRefs<TTable, TScopes, TRequiredRoles>[K] extends ColumnExprNode<
          infer TVal,
          unknown
        >
      ? ColumnExprNode<TVal | null, unknown, true> & {
          readonly __pgcanonOuterJoinBase: { readonly base: TVal };
        }
      : never;
};

export interface GroupFieldNode<
  TFields extends Readonly<Record<string, SelectFieldNode>> = Readonly<
    Record<string, SelectFieldNode>
  >,
  TNullable extends boolean = false,
> {
  readonly kind: "group";
  readonly presenceExpr: AnyExprNode | null;
  readonly nullable: TNullable;
  readonly fields: TFields;
}

export interface OneFieldNode<
  TFields extends Readonly<Record<string, SelectFieldNode>> = Readonly<
    Record<string, SelectFieldNode>
  >,
  TNullable extends boolean = boolean,
> {
  readonly kind: "one";
  readonly relation: string;
  readonly alias: string;
  readonly nullable: TNullable;
  readonly includeArchived?: boolean | undefined;
  readonly joins?: Readonly<Record<string, JoinSpec>> | undefined;
  readonly fields: TFields;
}

export interface ManyFieldNode<
  TFields extends Readonly<Record<string, SelectFieldNode>> = Readonly<
    Record<string, SelectFieldNode>
  >,
> {
  readonly kind: "many";
  readonly relation: string;
  readonly alias: string;
  readonly includeArchived?: boolean | undefined;
  readonly joins?: Readonly<Record<string, JoinSpec>> | undefined;
  readonly where?: AnyExprNode | undefined;
  readonly orderBy: readonly OrderBySpec[];
  readonly limit?: number | undefined;
  readonly fields: TFields;
}

export type SelectFieldNode =
  | AnyExprNode
  | GroupFieldNode<Readonly<Record<string, SelectFieldNode>>, boolean>
  | OneFieldNode<Readonly<Record<string, SelectFieldNode>>, boolean>
  | ManyFieldNode<Readonly<Record<string, SelectFieldNode>>>;

export type SelectShape = Readonly<Record<string, SelectFieldNode>>;

/** Inside a present presence-group, LEFT-joined refs regain their declared nullability. */
type PresentFieldOutput<F> = F extends {
  readonly __pgcanonOuterJoinBase: { readonly base: infer TBase };
}
  ? TBase
  : FieldOutput<F>;

type PresentFieldWire<F> = F extends {
  readonly __pgcanonOuterJoinBase: { readonly base: infer TBase };
}
  ? WireOfValue<TBase>
  : FieldWire<F>;

type ExprOutput<F> =
  F extends ColumnExprNode<infer TVal, unknown>
    ? TVal
    : F extends ParamExprNode<infer TVal, unknown>
      ? TVal
      : F extends LiteralExprNode<infer TVal, unknown>
        ? TVal
        : F extends CaseExprNode<infer TVal, unknown>
          ? TVal
          : F extends JsonPathExprNode<infer TVal, unknown>
            ? TVal
            : F extends CoalesceExprNode<infer TVal, unknown>
              ? TVal
              : F extends AggregateExprNode<infer TVal, unknown>
                ? TVal
                : F extends ScalarSubqueryExprNode<infer TVal, unknown>
                  ? TVal
                  : F extends RawSqlExprNode<infer TVal, unknown>
                    ? TVal
                    : F extends CollateExprNode<infer TNull>
                      ? TNull extends true
                        ? string | null
                        : string
                      : F extends NowExprNode
                        ? string
                        : F extends
                              | BinaryExprNode<infer TNull>
                              | UnaryExprNode<infer TNull>
                              | LogicExprNode<infer TNull>
                          ? TNull extends true
                            ? boolean | null
                            : boolean
                          : F extends
                                | AnyArrayExprNode
                                | TupleCmpExprNode
                                | ExistsExprNode
                                | InSetFunctionExprNode
                            ? F["nullable"] extends true
                              ? boolean | null
                              : boolean
                            : F extends PatternExprNode<infer TNull>
                              ? TNull extends true
                                ? boolean | null
                                : boolean
                              : F extends JsonContainsExprNode<infer TNull>
                                ? TNull extends true
                                  ? boolean | null
                                  : boolean
                                : never;

export type FieldOutput<F> =
  F extends GroupFieldNode<infer TFields, infer TNull>
    ? TNull extends true
      ? { readonly [K in keyof TFields]: PresentFieldOutput<TFields[K]> } | null
      : { readonly [K in keyof TFields]: FieldOutput<TFields[K]> }
    : F extends OneFieldNode<infer TFields, infer TNull>
      ? TNull extends true
        ? { readonly [K in keyof TFields]: FieldOutput<TFields[K]> } | null
        : { readonly [K in keyof TFields]: FieldOutput<TFields[K]> }
      : F extends ManyFieldNode<infer TFields>
        ? readonly { readonly [K in keyof TFields]: FieldOutput<TFields[K]> }[]
        : ExprOutput<F>;

type WireOfValue<V> = [V] extends [bigint]
  ? string
  : [V] extends [bigint | null]
    ? string | null
    : V extends readonly (infer U)[]
      ? readonly WireOfValue<U>[]
      : V;

export type FieldWire<F> =
  F extends GroupFieldNode<infer TFields, infer TNull>
    ? TNull extends true
      ? { readonly [K in keyof TFields]: PresentFieldWire<TFields[K]> } | null
      : { readonly [K in keyof TFields]: FieldWire<TFields[K]> }
    : F extends OneFieldNode<infer TFields, infer TNull>
      ? TNull extends true
        ? { readonly [K in keyof TFields]: FieldWire<TFields[K]> } | null
        : { readonly [K in keyof TFields]: FieldWire<TFields[K]> }
      : F extends ManyFieldNode<infer TFields>
        ? readonly { readonly [K in keyof TFields]: FieldWire<TFields[K]> }[]
        : WireOfValue<ExprOutput<F>>;

export type ProjectionRowOutput<TShape extends SelectShape> = {
  readonly [K in keyof TShape]: FieldOutput<TShape[K]>;
};

export type ProjectionRowWire<TShape extends SelectShape> = {
  readonly [K in keyof TShape]: FieldWire<TShape[K]>;
};

export type ProjectionOutput<
  TShape extends SelectShape,
  TCard extends ProjectionCardinality,
> = TCard extends "many" ? readonly ProjectionRowOutput<TShape>[] : ProjectionRowOutput<TShape>;

export type ProjectionWire<
  TShape extends SelectShape,
  TCard extends ProjectionCardinality,
> = TCard extends "many" ? readonly ProjectionRowWire<TShape>[] : ProjectionRowWire<TShape>;

export interface CompiledSqlQuery {
  readonly label: string;
  readonly sql: string;
  readonly params: readonly unknown[];
  readonly redactedParams: readonly unknown[];
}

export interface CompiledLateralPlan<TValue = unknown> {
  readonly strategy: "lateral";
  readonly operation: string;
  readonly query: CompiledSqlQuery;
  decodeRows(rows: readonly Readonly<Record<string, string | null>>[]): TValue;
}

export interface CompiledBatchedBranchPlan {
  readonly fieldKey: string;
  readonly relationName: string;
  readonly parentJoinKeyIndices: readonly number[];
  readonly childFkColumnAliases: readonly string[];
  buildChildQuery(
    parentRows: readonly Readonly<Record<string, string | null>>[],
  ): CompiledSqlQuery | null;
  decodeChildRow(row: Readonly<Record<string, string | null>>): unknown;
}

export interface CompiledBatchedPlan<TValue = unknown> {
  readonly strategy: "batched";
  readonly operation: string;
  readonly rootQuery: CompiledSqlQuery;
  readonly branches: readonly CompiledBatchedBranchPlan[];
  stitch(
    rootRows: readonly Readonly<Record<string, string | null>>[],
    branchRowsByField: Readonly<Record<string, readonly Readonly<Record<string, string | null>>[]>>,
  ): TValue;
}

export type CompiledProjectionPlan<TValue = unknown> =
  CompiledLateralPlan<TValue> | CompiledBatchedPlan<TValue>;

export interface Projection<
  TParams = unknown,
  TOutput = unknown,
  TWire = unknown,
  TCard extends ProjectionCardinality = ProjectionCardinality,
  TScopes extends readonly ScopeKind[] = readonly ScopeKind[],
> {
  readonly kind: "projection";
  readonly name: string;
  readonly graph: Graph;
  readonly from: string;
  readonly cardinality: TCard;
  readonly defaultStrategy: ProjectionStrategy;
  readonly allowedScopes: TScopes;
  readonly inputSchema?: StandardSchemaV1<unknown, TParams> | undefined;
  compile(
    scope: AnyScope,
    params: TParams,
    options?: {
      readonly strategy?: ProjectionStrategy | undefined;
      readonly runtimeContext?: ScopeRuntimeContext | undefined;
    },
  ): CompiledProjectionPlan<TOutput>;
  toWire(value: TOutput): TWire;
  fromWire(wire: unknown): TOutput;
}

export type AnyProjection = Projection<
  // biome-ignore lint/suspicious/noExplicitAny: covariant projection container for runAll
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant projection container for runAll
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant projection container for runAll
  any,
  ProjectionCardinality,
  readonly ScopeKind[]
>;
