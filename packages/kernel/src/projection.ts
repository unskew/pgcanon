/**
 * Core invariant: Pure, zero-`Proxy` `defineProjection(graph, spec)` builder.
 * Compiles per call into `lateral` or `batched` SQL plans, enforces mandatory
 * scope validation and bounded list limits, statically hides `visibleTo`-gated
 * columns on unauthorized scopes, types LEFT-joined columns as `T | null` (only
 * verified `inner: true` joins stay non-null), and auto-derives lossless
 * `.toWire()` / `.fromWire()` codecs from the declared shape (shape-only
 * evaluation, so `select` may reference runtime params and scope).
 */

import type { AnyExprNode, ColumnExprNode, OrderBySpec } from "./ast.js";
import { compileBatchedProjection } from "./compile-projection-batched.js";
import {
  compileLateralProjection,
  type ResolvedProjectionTree,
} from "./compile-projection-lateral.js";
import { PgCanonInvariantError } from "./errors.js";
import { evaluateStructurally, expr, makeTableRefs } from "./expr.js";
import { AliasRegistry, assertOperationLabel } from "./format-sql.js";
import { decodeShapeFromWire, encodeShapeToWire } from "./projection-decode.js";
import { planJoins, resolveOneJoins, resolveRelation } from "./projection-joins.js";
import { resolveRuntimeContext } from "./projection-scope.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import type { AnyTableDef, Graph, GraphTables, ScopeKind } from "./types/graph-types.js";
import type {
  CompiledProjectionPlan,
  GroupFieldNode,
  JoinSpec,
  ManyFieldNode,
  OneFieldNode,
  OuterJoinedColumnRefs,
  Projection,
  ProjectionCardinality,
  ProjectionOutput,
  ProjectionStrategy,
  ProjectionWire,
  ScopedColumnRefs,
  ScopeRuntimeContext,
  SelectShape,
} from "./types/projection-types.js";
import type { StandardSchemaV1 } from "./types/standard-schema.js";

export type JoinedColsMap<
  TJoins extends Readonly<Record<string, JoinSpec>> | undefined,
  TScopes extends readonly ScopeKind[] = readonly ScopeKind[],
> =
  TJoins extends Readonly<Record<string, JoinSpec>>
    ? {
        readonly [K in keyof TJoins]: TJoins[K] extends {
          readonly table: infer TTable extends AnyTableDef;
        }
          ? TJoins[K] extends { readonly inner: true }
            ? ScopedColumnRefs<TTable, TScopes>
            : OuterJoinedColumnRefs<TTable, TScopes>
          : Readonly<Record<string, ColumnExprNode>>;
      }
    : Readonly<Record<string, Readonly<Record<string, ColumnExprNode>>>>;

export interface GroupBuilderFn {
  <TFields extends SelectShape>(fields: TFields): GroupFieldNode<TFields, false>;
  <TFields extends SelectShape>(
    presenceExpr: AnyExprNode,
    fields: TFields,
  ): GroupFieldNode<TFields, true>;
}

export interface BranchContext<
  TCols,
  TParams,
  TJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
  TScopes extends readonly ScopeKind[] = readonly ScopeKind[],
> {
  readonly cols: TCols;
  readonly joined: JoinedColsMap<TJoins, TScopes>;
  readonly params: TParams;
  readonly scope: AnyScope;
  readonly runtime: ScopeRuntimeContext;
  readonly expr: typeof expr;
}

export interface SelectBranchContext<
  TCols,
  TParams,
  TJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
  TScopes extends readonly ScopeKind[] = readonly ScopeKind[],
> extends BranchContext<TCols, TParams, TJoins, TScopes> {
  readonly group: GroupBuilderFn;
  one<
    TFields extends SelectShape,
    TTarget extends AnyTableDef = AnyTableDef,
    TSubJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
  >(
    relation: string,
    spec: {
      readonly table?: TTarget;
      readonly alias: string;
      readonly joins?: TSubJoins;
      readonly includeArchived?: boolean;
      readonly select: (
        ctx: SelectBranchContext<
          AnyTableDef extends TTarget
            ? Readonly<Record<string, ColumnExprNode>>
            : ScopedColumnRefs<TTarget, TScopes>,
          TParams,
          TSubJoins,
          TScopes
        >,
      ) => TFields;
    },
  ): OneFieldNode<TFields, true>;
  many<
    TFields extends SelectShape,
    TTarget extends AnyTableDef = AnyTableDef,
    TSubJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
  >(
    relation: string,
    spec: {
      readonly table?: TTarget;
      readonly alias: string;
      readonly joins?: TSubJoins;
      readonly includeArchived?: boolean;
      readonly where?: (
        ctx: BranchContext<
          AnyTableDef extends TTarget
            ? Readonly<Record<string, ColumnExprNode>>
            : ScopedColumnRefs<TTarget, TScopes>,
          TParams,
          TSubJoins,
          TScopes
        >,
      ) => AnyExprNode | undefined;
      readonly orderBy?: (
        ctx: BranchContext<
          AnyTableDef extends TTarget
            ? Readonly<Record<string, ColumnExprNode>>
            : ScopedColumnRefs<TTarget, TScopes>,
          TParams,
          TSubJoins,
          TScopes
        >,
      ) => readonly OrderBySpec[];
      readonly limit?: number | ((params: TParams) => number);
      readonly select: (
        ctx: SelectBranchContext<
          AnyTableDef extends TTarget
            ? Readonly<Record<string, ColumnExprNode>>
            : ScopedColumnRefs<TTarget, TScopes>,
          TParams,
          TSubJoins,
          TScopes
        >,
      ) => TFields;
    },
  ): ManyFieldNode<TFields>;
}

export interface DefineProjectionSpec<
  TTables extends GraphTables,
  TTableName extends keyof TTables & string,
  TParams,
  TCard extends ProjectionCardinality,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
  TShape extends SelectShape,
  TJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
> {
  readonly name: string;
  readonly from: TTableName;
  readonly alias?: string;
  readonly cardinality: TCard;
  readonly strategy?: ProjectionStrategy;
  readonly scopes: TScopes;
  readonly inputSchema?: StandardSchemaV1<unknown, TParams>;
  readonly joins?: TJoins;
  readonly includeArchived?: boolean | ((params: TParams) => boolean);
  readonly readPolicy?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => AnyExprNode | undefined;
  readonly distinctOn?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => readonly AnyExprNode[];
  readonly where?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => AnyExprNode | undefined;
  readonly groupBy?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => readonly AnyExprNode[];
  readonly having?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => AnyExprNode | undefined;
  readonly orderBy?: (
    ctx: BranchContext<ScopedColumnRefs<TTables[TTableName], TScopes>, TParams, TJoins, TScopes>,
  ) => readonly OrderBySpec[];
  readonly limit?: number | ((params: TParams) => number);
  readonly select: (
    ctx: SelectBranchContext<
      ScopedColumnRefs<TTables[TTableName], TScopes>,
      TParams,
      TJoins,
      TScopes
    >,
  ) => TShape;
}

function groupBuilder<TFields extends SelectShape>(fields: TFields): GroupFieldNode<TFields, false>;
function groupBuilder<TFields extends SelectShape>(
  presenceExpr: AnyExprNode,
  fields: TFields,
): GroupFieldNode<TFields, true>;
function groupBuilder(
  first: AnyExprNode | SelectShape,
  second?: SelectShape,
): GroupFieldNode<SelectShape, boolean> {
  if (second !== undefined) {
    return {
      kind: "group",
      presenceExpr: first as AnyExprNode,
      nullable: true,
      fields: second,
    };
  }
  return {
    kind: "group",
    presenceExpr: null,
    nullable: false,
    fields: first as SelectShape,
  };
}

/**
 * Builder-time joined column refs, planned with the SAME join-type resolution the SQL
 * compilers use, so LEFT-joined refs carry `nullable` / `outerJoined` metadata.
 */
function plannedJoinRefs(
  graph: Graph,
  table: AnyTableDef,
  joinsSpec: Readonly<Record<string, JoinSpec>> | undefined,
  scope: AnyScope,
  parentLeftJoined: boolean,
): Readonly<Record<string, Readonly<Record<string, ColumnExprNode>>>> {
  const out: Record<string, Record<string, ColumnExprNode>> = {};
  for (const p of planJoins(graph, table, joinsSpec, scope, parentLeftJoined)) {
    out[p.key] = makeTableRefs(p.targetTable, p.spec.alias, {
      outerJoined: p.joinType === "LEFT",
    }) as Record<string, ColumnExprNode>;
  }
  return out;
}

function makeSelectHelpers<TParams>(
  graph: Graph,
  currentTable: AnyTableDef,
  scope: AnyScope,
  params: TParams,
  runtime: ScopeRuntimeContext,
  structureOnly: boolean,
): Pick<SelectBranchContext<unknown, TParams>, "group" | "one" | "many"> {
  return {
    group: groupBuilder,

    one(relation, spec) {
      const rel = resolveRelation(graph, currentTable.name, relation, "one");
      const targetTable = graph.tables[rel.toTable];
      if (targetTable === undefined) {
        throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown table "${rel.toTable}"`);
      }
      if (spec.table !== undefined && spec.table.name !== targetTable.name) {
        throw new PgCanonInvariantError(
          "PGCANON_RELATION_TABLE_MISMATCH",
          `Relation "${currentTable.name}.${relation}" targets "${targetTable.name}", got table "${spec.table.name}"`,
        );
      }
      const cols = makeTableRefs(targetTable, spec.alias) as Record<string, ColumnExprNode>;
      // `one` sub-joins compile as LEFT JOINs inside the correlated subquery.
      const joined = plannedJoinRefs(graph, targetTable, spec.joins, scope, true);
      const subHelpers = makeSelectHelpers(
        graph,
        targetTable,
        scope,
        params,
        runtime,
        structureOnly,
      );
      const fields = spec.select({
        cols: cols as never,
        joined: joined as never,
        params,
        scope,
        runtime,
        expr,
        ...subHelpers,
      });
      return {
        kind: "one",
        relation,
        alias: spec.alias,
        nullable: true,
        includeArchived: spec.includeArchived,
        joins: spec.joins,
        fields,
      };
    },

    many(relation, spec) {
      const rel = resolveRelation(graph, currentTable.name, relation, "many");
      const childTable = graph.tables[rel.toTable];
      if (childTable === undefined) {
        throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown table "${rel.toTable}"`);
      }
      if (spec.table !== undefined && spec.table.name !== childTable.name) {
        throw new PgCanonInvariantError(
          "PGCANON_RELATION_TABLE_MISMATCH",
          `Relation "${currentTable.name}.${relation}" targets "${childTable.name}", got table "${spec.table.name}"`,
        );
      }
      const cols = makeTableRefs(childTable, spec.alias) as Record<string, ColumnExprNode>;
      const joined = plannedJoinRefs(graph, childTable, spec.joins, scope, false);
      const baseCtx = {
        cols: cols as never,
        joined: joined as never,
        params,
        scope,
        runtime,
        expr,
      };
      const subHelpers = makeSelectHelpers(
        graph,
        childTable,
        scope,
        params,
        runtime,
        structureOnly,
      );
      const fields = spec.select({ ...baseCtx, ...subHelpers });
      if (structureOnly) {
        return {
          kind: "many",
          relation,
          alias: spec.alias,
          includeArchived: spec.includeArchived,
          joins: spec.joins,
          where: undefined,
          orderBy: [],
          limit: undefined,
          fields,
        };
      }
      const resolvedLimit = typeof spec.limit === "function" ? spec.limit(params) : spec.limit;
      if (resolvedLimit !== undefined && (!Number.isInteger(resolvedLimit) || resolvedLimit <= 0)) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_LIMIT",
          `Invalid branch limit on "${relation}": expected positive integer, got ${resolvedLimit}`,
        );
      }
      return {
        kind: "many",
        relation,
        alias: spec.alias,
        includeArchived: spec.includeArchived,
        joins: spec.joins,
        where: spec.where?.(baseCtx),
        orderBy: spec.orderBy?.(baseCtx) ?? [],
        limit: resolvedLimit,
        fields,
      };
    },
  };
}

export function defineProjection<
  TTables extends GraphTables,
  TTableName extends keyof TTables & string,
  TParams = Record<string, never>,
  TCard extends ProjectionCardinality = "one",
  const TScopes extends readonly [ScopeKind, ...ScopeKind[]] = readonly [ScopeKind, ...ScopeKind[]],
  TShape extends SelectShape = SelectShape,
  TJoins extends Readonly<Record<string, JoinSpec>> | undefined = undefined,
>(
  graph: Graph<TTables>,
  spec: DefineProjectionSpec<TTables, TTableName, TParams, TCard, TScopes, TShape, TJoins>,
): Projection<
  TParams,
  ProjectionOutput<TShape, TCard>,
  ProjectionWire<TShape, TCard>,
  TCard,
  TScopes
> {
  assertOperationLabel(spec.name);
  const rootTable = graph.tables[spec.from];
  if (rootTable === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_TABLE",
      `Projection "${spec.name}" targets unknown table "${spec.from}"`,
    );
  }
  if (spec.cardinality === "many" && spec.limit === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNBOUNDED_LIST_PROJECTION",
      `List projection "${spec.name}" (cardinality: "many") must declare an explicit bounded \`limit\`.`,
    );
  }

  const rootAliasName = spec.alias ?? spec.from;
  const defaultStrategy: ProjectionStrategy = spec.strategy ?? "lateral";

  // `.toWire()` / `.fromWire()` need only the shape's codecs. Prefer the shape captured by the
  // latest `compile()`; otherwise evaluate `select` in shape-only mode, where unknown runtime
  // params / scope fields bind as inert placeholders instead of throwing (zero Proxy).
  let cachedWireShape: SelectShape | undefined;
  const getWireShape = (): SelectShape => {
    if (cachedWireShape !== undefined) return cachedWireShape;
    const placeholderScope = { kind: spec.scopes[0], roleTier: "app_web" } as unknown as AnyScope;
    const shape = evaluateStructurally(() => {
      const cols = makeTableRefs(rootTable, rootAliasName) as unknown as ScopedColumnRefs<
        TTables[TTableName],
        TScopes
      >;
      const joined = plannedJoinRefs(graph, rootTable, spec.joins, placeholderScope, false);
      const helpers = makeSelectHelpers<TParams>(
        graph,
        rootTable,
        placeholderScope,
        {} as TParams,
        {},
        true,
      );
      try {
        return spec.select({
          cols,
          joined: joined as JoinedColsMap<TJoins, TScopes>,
          params: {} as TParams,
          scope: placeholderScope,
          runtime: {},
          expr,
          ...helpers,
        });
      } catch (error) {
        throw new PgCanonInvariantError(
          "PGCANON_WIRE_SHAPE_UNAVAILABLE",
          `Projection "${spec.name}" select() could not be evaluated shape-only (${error instanceof Error ? error.message : String(error)}); call compile() once before toWire()/fromWire()`,
          { cause: error },
        );
      }
    });
    cachedWireShape = shape;
    return shape;
  };

  type TOut = ProjectionOutput<TShape, TCard>;
  type TWire = ProjectionWire<TShape, TCard>;

  return Object.freeze({
    kind: "projection",
    name: spec.name,
    graph,
    from: spec.from,
    cardinality: spec.cardinality,
    defaultStrategy,
    allowedScopes: spec.scopes,
    inputSchema: spec.inputSchema,

    compile(
      scope: AnyScope,
      params: TParams,
      options?: {
        readonly strategy?: ProjectionStrategy | undefined;
        readonly runtimeContext?: ScopeRuntimeContext | undefined;
      },
    ): CompiledProjectionPlan<TOut> {
      const validScope = assertValidScope(scope);
      if (!spec.scopes.includes(validScope.kind)) {
        throw new PgCanonInvariantError(
          "PGCANON_SCOPE_NOT_ALLOWED",
          `Projection "${spec.name}" allows scopes [${spec.scopes.join(", ")}], received "${validScope.kind}"`,
        );
      }

      const runtimeCtx = resolveRuntimeContext(validScope, options?.runtimeContext);
      const aliases = new AliasRegistry();
      const rootAlias = aliases.register(rootAliasName, `root:${spec.name}`);

      const { joins, joinedRefs } = resolveOneJoins(
        graph,
        rootTable,
        rootAlias,
        spec.joins,
        validScope,
        runtimeCtx,
        aliases,
      );

      const cols = makeTableRefs(rootTable, rootAlias) as unknown as ScopedColumnRefs<
        TTables[TTableName],
        TScopes
      >;
      const baseCtx: BranchContext<
        ScopedColumnRefs<TTables[TTableName], TScopes>,
        TParams,
        TJoins,
        TScopes
      > = {
        cols,
        joined: joinedRefs as JoinedColsMap<TJoins, TScopes>,
        params,
        scope: validScope,
        runtime: runtimeCtx,
        expr,
      };
      const helpers = makeSelectHelpers(graph, rootTable, validScope, params, runtimeCtx, false);

      const shape = spec.select({ ...baseCtx, ...helpers });
      cachedWireShape = shape;
      const resolvedIncludeArchived =
        typeof spec.includeArchived === "function"
          ? spec.includeArchived(params)
          : (spec.includeArchived ?? false);
      const resolvedLimit = typeof spec.limit === "function" ? spec.limit(params) : spec.limit;
      if (spec.cardinality === "many") {
        if (resolvedLimit === undefined || !Number.isInteger(resolvedLimit) || resolvedLimit <= 0) {
          throw new PgCanonInvariantError(
            "PGCANON_UNBOUNDED_LIST_PROJECTION",
            `List projection "${spec.name}" resolved an invalid limit: ${String(resolvedLimit)}`,
          );
        }
      }

      if (spec.having !== undefined && spec.groupBy === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_HAVING_WITHOUT_GROUP_BY",
          `Projection "${spec.name}" declares \`having\` without \`groupBy\``,
        );
      }

      const tree: ResolvedProjectionTree = {
        name: spec.name,
        graph,
        rootTable,
        rootAlias,
        cardinality: spec.cardinality,
        includeArchived: resolvedIncludeArchived,
        joins,
        distinctOn: spec.distinctOn?.(baseCtx),
        where: spec.where?.(baseCtx),
        readPolicy: spec.readPolicy?.(baseCtx),
        groupBy: spec.groupBy?.(baseCtx),
        having: spec.having?.(baseCtx),
        orderBy: spec.orderBy?.(baseCtx) ?? [],
        limit: resolvedLimit,
        shape,
        scope: validScope,
        runtimeCtx,
      };

      const strategy = options?.strategy ?? defaultStrategy;
      if (strategy === "batched") {
        return compileBatchedProjection<TOut>(tree, aliases);
      }
      return compileLateralProjection<TOut>(tree, aliases);
    },

    toWire(value: TOut): TWire {
      const shape = getWireShape();
      if (spec.cardinality === "many") {
        return (value as readonly unknown[]).map((row) =>
          encodeShapeToWire(shape, row),
        ) as unknown as TWire;
      }
      return encodeShapeToWire(shape, value) as unknown as TWire;
    },

    fromWire(wire: unknown): TOut {
      const shape = getWireShape();
      if (spec.cardinality === "many") {
        if (!Array.isArray(wire)) {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_ARRAY",
            `Expected array wire payload for list projection "${spec.name}"`,
          );
        }
        return wire.map((row, idx) => {
          if (row === null || typeof row !== "object" || Array.isArray(row)) {
            throw new PgCanonInvariantError(
              "PGCANON_WIRE_NULL_ROW",
              `Expected non-null wire row object at index ${idx} for list projection "${spec.name}"`,
            );
          }
          return decodeShapeFromWire(shape, row);
        }) as unknown as TOut;
      }
      return decodeShapeFromWire(shape, wire) as unknown as TOut;
    },
  });
}
