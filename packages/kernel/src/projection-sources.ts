/**
 * Core invariant: Pure, zero-I/O `defineViewProjection` (`fromView`) and
 * `defineFunctionProjection` (`fromFunction`) builders enabling bounded
 * `WITH RECURSIVE ... CYCLE` / `security_invoker = true` views and allowlisted
 * `definerRead` functions to compose cleanly with `Projection`'s whitelist
 * `outputShape` codecs, `.toWire()`/`.fromWire()`, `run()`, and `runAll()`.
 */

import type {
  CodecObjectShape,
  OutputShapeSpec,
  OutputValueOf,
  OutputWireOf,
} from "./codec-shape.js";
import { PgCanonInvariantError } from "./errors.js";
import {
  assertPgTypeName,
  assertQualifiedFunctionName,
  assertSqlIdentifier,
  opComment,
  ParamCollector,
  quoteDoubleIdent,
} from "./format-sql.js";
import { type AnyScope, assertValidScope } from "./scopes.js";
import { assertNoRawPlaceholders, assertSafeSqlFragment } from "./sql-fragment-check.js";
import type { Graph, ScopeKind } from "./types/graph-types.js";
import type {
  CompiledLateralPlan,
  Projection,
  ProjectionCardinality,
  ScopeRuntimeContext,
} from "./types/projection-types.js";
import type { StandardSchemaV1 } from "./types/standard-schema.js";

export interface DefineViewProjectionSpec<
  TParams,
  TFields extends OutputShapeSpec,
  TCard extends ProjectionCardinality,
  TScopes extends readonly ScopeKind[],
> {
  readonly name: string;
  /** View name declared in `graph.spec.views`. */
  readonly view: string;
  readonly schema?: string;
  readonly cardinality: TCard;
  readonly scopes: TScopes;
  readonly inputSchema?: StandardSchemaV1<unknown, TParams>;
  readonly output: CodecObjectShape<TFields>;
  readonly columns?: Partial<Readonly<Record<keyof TFields & string, string>>>;
  /** Optional parameterized SQL predicates joined with `AND` (each fragment is structurally validated). */
  readonly where?: (ctx: {
    readonly params: TParams;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly bind: (value: unknown, pgType: string, sensitive?: boolean) => string;
  }) => readonly string[];
  readonly orderBy?: string;
  readonly limit?: number | ((params: TParams) => number);
}

export interface DefineFunctionProjectionSpec<
  TParams,
  TFields extends OutputShapeSpec,
  TCard extends ProjectionCardinality,
  TScopes extends readonly ScopeKind[],
> {
  readonly name: string;
  /** Schema-qualified function name declared in `graph.spec.functions` (e.g. `"app.trace_lineage"`). */
  readonly functionName: string;
  readonly argTypes: readonly string[];
  /** Per-argument sensitivity flags (true redacts the arg in trace `redactedParams`). */
  readonly sensitiveArgs?: readonly boolean[];
  readonly cardinality: TCard;
  readonly scopes: TScopes;
  readonly inputSchema?: StandardSchemaV1<unknown, TParams>;
  readonly output: CodecObjectShape<TFields>;
  readonly columns?: Partial<Readonly<Record<keyof TFields & string, string>>>;
  readonly args: (ctx: {
    readonly params: TParams;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
  }) => readonly unknown[];
  readonly orderBy?: string;
  readonly limit?: number | ((params: TParams) => number);
}

type SourceOutput<
  TFields extends OutputShapeSpec,
  TCard extends ProjectionCardinality,
> = TCard extends "many" ? readonly OutputValueOf<TFields>[] : OutputValueOf<TFields>;

type SourceWire<
  TFields extends OutputShapeSpec,
  TCard extends ProjectionCardinality,
> = TCard extends "many" ? readonly OutputWireOf<TFields>[] : OutputWireOf<TFields>;

function buildSelectList<TFields extends OutputShapeSpec>(
  output: CodecObjectShape<TFields>,
  alias: string,
  colOverrides?: Partial<Readonly<Record<string, string>>>,
): string {
  const parts: string[] = [];
  for (const [key, field] of Object.entries(output.fields)) {
    const codec = "codec" in field ? field.codec : field;
    const rawCol = colOverrides?.[key] ?? key;
    const colIdent = assertSqlIdentifier(rawCol, `sourceCol:${key}`);
    parts.push(`${codec.sqlExpr(`${alias}.${colIdent}`)} AS ${quoteDoubleIdent(key)}`);
  }
  return parts.join(", ");
}

function resolveLimit<TParams>(
  cardinality: ProjectionCardinality,
  limitSpec: number | ((params: TParams) => number) | undefined,
  params: TParams,
  name: string,
): number {
  if (cardinality !== "many") return 1;
  const lim = typeof limitSpec === "function" ? limitSpec(params) : limitSpec;
  if (lim === undefined || !Number.isInteger(lim) || lim < 1) {
    throw new PgCanonInvariantError(
      "PGCANON_UNBOUNDED_LIMIT",
      `Projection "${name}" (cardinality: "many") requires a bounded positive integer limit`,
    );
  }
  return lim;
}

function buildSourceProjectionObject<
  TParams,
  TFields extends OutputShapeSpec,
  TCard extends ProjectionCardinality,
  TScopes extends readonly ScopeKind[],
>(spec: {
  readonly graph: Graph;
  readonly from: string;
  readonly name: string;
  readonly cardinality: TCard;
  readonly scopes: TScopes;
  readonly inputSchema?: StandardSchemaV1<unknown, TParams>;
  readonly output: CodecObjectShape<TFields>;
  readonly buildSql: (
    scope: AnyScope,
    params: TParams,
    runtime: ScopeRuntimeContext,
  ) => {
    readonly sql: string;
    readonly params: readonly unknown[];
    readonly redactedParams: readonly unknown[];
  };
}): Projection<TParams, SourceOutput<TFields, TCard>, SourceWire<TFields, TCard>, TCard, TScopes> {
  const decodeRows = (
    rows: readonly Readonly<Record<string, string | null>>[],
  ): SourceOutput<TFields, TCard> => {
    const decoded = rows.map((r) => spec.output.decodeRow(r));
    if (spec.cardinality === "many") return decoded as SourceOutput<TFields, TCard>;
    return decoded[0] as SourceOutput<TFields, TCard>;
  };

  return Object.freeze({
    kind: "projection" as const,
    name: spec.name,
    graph: spec.graph,
    from: spec.from,
    cardinality: spec.cardinality,
    defaultStrategy: "lateral" as const,
    allowedScopes: spec.scopes,
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    compile(
      scope: AnyScope,
      params: TParams,
      options?: { readonly runtimeContext?: ScopeRuntimeContext },
    ): CompiledLateralPlan<SourceOutput<TFields, TCard>> {
      const validScope = assertValidScope(scope);
      if (!spec.scopes.includes(validScope.kind)) {
        throw new PgCanonInvariantError(
          "PGCANON_SCOPE_NOT_ALLOWED",
          `Projection "${spec.name}" allows scopes [${spec.scopes.join(", ")}], received "${validScope.kind}"`,
        );
      }
      const built = spec.buildSql(validScope, params, options?.runtimeContext ?? {});
      return {
        strategy: "lateral",
        operation: spec.name,
        query: {
          label: spec.name,
          sql: built.sql,
          params: built.params,
          redactedParams: built.redactedParams,
        },
        decodeRows,
      };
    },
    toWire(value: SourceOutput<TFields, TCard>): SourceWire<TFields, TCard> {
      if (spec.cardinality === "many") {
        return (value as readonly OutputValueOf<TFields>[]).map((v) =>
          spec.output.toWire(v),
        ) as SourceWire<TFields, TCard>;
      }
      return spec.output.toWire(value as OutputValueOf<TFields>) as SourceWire<TFields, TCard>;
    },
    fromWire(wire: unknown): SourceOutput<TFields, TCard> {
      if (spec.cardinality === "many") {
        if (!Array.isArray(wire)) {
          throw new PgCanonInvariantError(
            "PGCANON_WIRE_DECODE",
            `Expected array wire payload for "${spec.name}"`,
          );
        }
        return wire.map((w) =>
          spec.output.fromWire(w as Readonly<Record<string, unknown>>),
        ) as SourceOutput<TFields, TCard>;
      }
      return spec.output.fromWire(wire as Readonly<Record<string, unknown>>) as SourceOutput<
        TFields,
        TCard
      >;
    },
  });
}

/**
 * Defines a typed `Projection` backed by a declared `WITH (security_invoker = true)`
 * SQL view (e.g. bounded `WITH RECURSIVE ... CYCLE` views), verified against
 * `graph.spec.views` at definition time.
 */
export function defineViewProjection<
  TParams,
  TFields extends OutputShapeSpec,
  const TCard extends ProjectionCardinality,
  const TScopes extends readonly ScopeKind[],
>(
  graph: Graph,
  spec: DefineViewProjectionSpec<TParams, TFields, TCard, TScopes>,
): Projection<TParams, SourceOutput<TFields, TCard>, SourceWire<TFields, TCard>, TCard, TScopes> {
  const schema = assertSqlIdentifier(spec.schema ?? "public", "view.schema");
  const viewName = assertSqlIdentifier(spec.view, "view.name");
  const declared = graph.spec.views.find((v) => v.schema === schema && v.name === viewName);
  if (declared === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDECLARED_VIEW",
      `View "${schema}.${viewName}" in projection "${spec.name}" is not declared in Graph.views`,
    );
  }
  if (!declared.securityInvoker) {
    throw new PgCanonInvariantError(
      "PGCANON_VIEW_NOT_SECURITY_INVOKER",
      `View "${schema}.${viewName}" must declare securityInvoker: true`,
    );
  }

  return buildSourceProjectionObject({
    graph,
    from: `${schema}.${viewName}`,
    name: spec.name,
    cardinality: spec.cardinality,
    scopes: spec.scopes,
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    output: spec.output,
    buildSql(scope, params, runtime) {
      const collector = new ParamCollector();
      const selectSql = buildSelectList(spec.output, "v", spec.columns);
      const boundPlaceholders: string[] = [];
      const preds =
        spec.where?.({
          params,
          scope,
          runtime,
          bind: (val, pgType, sensitive = false) => {
            const ph = collector.add(val, pgType, sensitive);
            boundPlaceholders.push(ph);
            return ph;
          },
        }) ?? [];
      for (const p of preds) {
        let withoutBound = p;
        for (const ph of [...boundPlaceholders].sort((a, b) => b.length - a.length)) {
          const escaped = ph.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
          withoutBound = withoutBound.replaceAll(
            new RegExp(`${escaped}(?![A-Za-z0-9_\\[])`, "g"),
            " NULL ",
          );
        }
        assertNoRawPlaceholders(withoutBound, "view.where");
        assertSafeSqlFragment(p, { allowPlaceholders: true });
      }
      if (spec.orderBy !== undefined) assertSafeSqlFragment(spec.orderBy);
      const limit = resolveLimit(spec.cardinality, spec.limit, params, spec.name);
      const limitParam = collector.add(limit, "integer", false);

      const lines = [
        opComment(spec.name),
        `SELECT ${selectSql}`,
        `  FROM ${schema}.${viewName} v`,
        ...(preds.length > 0 ? [` WHERE ${preds.map((p) => `(${p})`).join(" AND ")}`] : []),
        ...(spec.orderBy !== undefined ? [` ORDER BY ${spec.orderBy}`] : []),
        ` LIMIT ${limitParam}`,
      ];
      return {
        sql: lines.join("\n"),
        params: collector.params,
        redactedParams: collector.redactedParams,
      };
    },
  });
}

/**
 * Defines a typed `Projection` backed by a declared set-returning SQL/PLpgSQL
 * function in `graph.spec.functions` (e.g. allowlisted `definerRead` or bounded
 * `WITH RECURSIVE ... CYCLE` RPCs), with mandatory whitelist codecs and `$n::type` args.
 */
export function defineFunctionProjection<
  TParams,
  TFields extends OutputShapeSpec,
  const TCard extends ProjectionCardinality,
  const TScopes extends readonly ScopeKind[],
>(
  graph: Graph,
  spec: DefineFunctionProjectionSpec<TParams, TFields, TCard, TScopes>,
): Projection<TParams, SourceOutput<TFields, TCard>, SourceWire<TFields, TCard>, TCard, TScopes> {
  const fnName = assertQualifiedFunctionName(spec.functionName);
  const [schema, name] = fnName.split(".");
  const declared = graph.spec.functions.find((f) => f.schema === schema && f.name === name);
  if (declared === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDECLARED_FUNCTION",
      `Function "${fnName}" in projection "${spec.name}" is not declared in Graph.functions`,
    );
  }
  if (spec.argTypes.length !== declared.argTypes.length) {
    throw new PgCanonInvariantError(
      "PGCANON_FUNCTION_ARITY",
      `Function "${fnName}" declares ${declared.argTypes.length} argTypes, got ${spec.argTypes.length}`,
    );
  }
  const validatedArgTypes = spec.argTypes.map((t, idx) =>
    assertPgTypeName(t, `${fnName}.argTypes[${idx}]`),
  );
  if (spec.sensitiveArgs !== undefined && spec.sensitiveArgs.length !== validatedArgTypes.length) {
    throw new PgCanonInvariantError(
      "PGCANON_FUNCTION_ARITY",
      `Function "${fnName}" sensitiveArgs length (${spec.sensitiveArgs.length}) must match argTypes length (${validatedArgTypes.length})`,
    );
  }

  return buildSourceProjectionObject({
    graph,
    from: fnName,
    name: spec.name,
    cardinality: spec.cardinality,
    scopes: spec.scopes,
    ...(spec.inputSchema !== undefined ? { inputSchema: spec.inputSchema } : {}),
    output: spec.output,
    buildSql(scope, params, runtime) {
      const collector = new ParamCollector();
      const rawArgs = spec.args({ params, scope, runtime });
      if (rawArgs.length !== spec.argTypes.length) {
        throw new PgCanonInvariantError(
          "PGCANON_FUNCTION_ARITY",
          `Function "${fnName}" expected ${spec.argTypes.length} args, got ${rawArgs.length}`,
        );
      }
      const argPlaceholders = rawArgs.map((val, idx) => {
        if (val === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_UNDEFINED_PARAM",
            `Undefined argument at index ${idx} for ${fnName}`,
          );
        }
        return collector.add(
          val,
          validatedArgTypes[idx] ?? "text",
          spec.sensitiveArgs?.[idx] === true,
        );
      });
      if (spec.orderBy !== undefined) assertSafeSqlFragment(spec.orderBy);
      const limit = resolveLimit(spec.cardinality, spec.limit, params, spec.name);
      const limitParam = collector.add(limit, "integer", false);
      const selectSql = buildSelectList(spec.output, "f", spec.columns);

      const lines = [
        opComment(spec.name),
        `SELECT ${selectSql}`,
        `  FROM ${fnName}(${argPlaceholders.join(", ")}) f`,
        ...(spec.orderBy !== undefined ? [` ORDER BY ${spec.orderBy}`] : []),
        ` LIMIT ${limitParam}`,
      ];
      return {
        sql: lines.join("\n"),
        params: collector.params,
        redactedParams: collector.redactedParams,
      };
    },
  });
}
