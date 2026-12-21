/**
 * Core invariant: Pure, zero-`Proxy`, zero-I/O fluent `transition(graph, name)`
 * builder returning frozen immutable descriptors. Infers `TGraph`, `TInput`,
 * `TScopes`, `TConstraint`, `TOutputSpec`, and `TState` without manual generic
 * lists, then delegates terminal `.sql()` / `.locked()` / `.definer()` calls to
 * `sqlTransition` / `lockedTransition` / `definerTransition` so all existing
 * definition-time validations remain intact.
 */

import type {
  AnyScope,
  CodecObjectShape,
  OutputShapeSpec,
  OutputValueOf,
  PgInstant,
} from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import type { EffectBuilders } from "./compile-write.js";
import type { InferStandardOutput, StandardSchemaV1 } from "./standard-schema.js";
import { definerTransition, lockedTransition, sqlTransition } from "./transition.js";
import type { Graph, GraphTables, ScopeKind } from "./types/graph-types.js";
import type { TransitionFailure } from "./types/kernel-result-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type {
  CanEvaluationResult,
  CanReadExecutor,
  CteStageSpec,
  DecideOutcome,
  DerivedCanAnchorSpec,
  EffectNode,
  IdempotencyDescriptor,
  LockSpec,
  Transition,
  TransitionContext,
  TransitionIsolation,
} from "./types/transition-types.js";

type GraphTablesOf<TGraph extends Graph> =
  TGraph extends Graph<infer TTables> ? TTables : GraphTables;

type ResolvedOutput<TOutputSpec> = TOutputSpec extends OutputShapeSpec
  ? OutputValueOf<TOutputSpec>
  : never;

type ResolvedScopes<TScopes> = TScopes extends readonly [ScopeKind, ...ScopeKind[]]
  ? TScopes
  : readonly [ScopeKind, ...ScopeKind[]];

type MissingRequiredMessage<
  TScopes extends readonly [ScopeKind, ...ScopeKind[]] | undefined,
  TOutputSpec extends OutputShapeSpec | undefined,
  TTier extends "sql" | "locked" | "definer",
> = [TScopes] extends [readonly [ScopeKind, ...ScopeKind[]]]
  ? [TOutputSpec] extends [OutputShapeSpec]
    ? never
    : `pgcanon: call .output(outputShape(...)) before .${TTier}()`
  : `pgcanon: call .scopes(...) before .${TTier}()`;

export interface TransitionSqlTerminalSpec<
  TGraph extends Graph,
  TInput,
  TOutputValue,
  TGuard extends string,
  TConstraint extends string,
> {
  readonly locks?: (ctx: TransitionContext<TInput>) => readonly LockSpec[];
  readonly execute: (
    ctx: TransitionContext<TInput> & {
      readonly lockedRows: readonly (readonly Readonly<Record<string, string | null>>[])[];
      readonly preview: boolean;
      readonly effects: EffectBuilders<TGraph>;
      readonly queryCte: (
        label: string,
        stages: readonly CteStageSpec[],
        finalSelectSql: string,
        finalParams?: readonly {
          readonly value: unknown;
          readonly pgType: string;
          readonly sensitive?: boolean;
        }[],
      ) => Promise<readonly Readonly<Record<string, string | null>>[]>;
      readonly runEffect: (
        effect: EffectNode,
      ) => Promise<readonly Readonly<Record<string, string | null>>[]>;
    },
  ) => Promise<
    | { readonly kind: "applied"; readonly value: TOutputValue }
    | { readonly kind: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
  >;
}

export interface TransitionLockedTerminalSpec<
  TGraph extends Graph,
  TInput,
  TState,
  TOutputValue,
  TGuard extends string,
> {
  readonly locks: (ctx: TransitionContext<TInput>) => readonly LockSpec[];
  readonly loadState: (
    ctx: TransitionContext<TInput> & {
      readonly lockedRows: readonly (readonly Readonly<Record<string, string | null>>[])[];
      readonly read: CanReadExecutor;
    },
  ) => Promise<TState | null>;
  readonly decide: (args: {
    readonly state: NoInfer<TState>;
    readonly input: TInput;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly now: PgInstant;
    readonly newId: () => string;
    readonly effects: EffectBuilders<TGraph>;
  }) => DecideOutcome<TOutputValue, TGuard>;
}

export interface TransitionDefinerTerminalSpec<TInput, TOutputValue> {
  readonly functionName: string;
  readonly argTypes: readonly string[];
  readonly args: (ctx: TransitionContext<TInput>) => readonly unknown[];
  readonly selectColumns: readonly { readonly sqlExpr: string; readonly alias: string }[];
  readonly decodeRow?: (
    row: Readonly<Record<string, string | null>>,
    ctx: TransitionContext<TInput>,
  ) => TOutputValue;
}

export interface TransitionBuilder<
  TGraph extends Graph,
  TInput = Record<string, never>,
  TOutputSpec extends OutputShapeSpec | undefined = undefined,
  TGuard extends string = never,
  TConstraint extends string = never,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]] | undefined = undefined,
  THasInputDeps extends boolean = false,
  THasGuardDeps extends boolean = false,
> {
  /** Declares the TypeScript input type with no runtime validator. */
  input<TNextInput>(
    ...args: THasInputDeps extends true
      ? [
          error: "pgcanon: cannot rebind .input() after .idempotency(), .derivedCanAnchors(), or .evaluateCan()",
        ]
      : []
  ): TransitionBuilder<
    TGraph,
    TNextInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;
  /** Attaches a Standard Schema v1 validator and infers `TInput` from its output type. */
  input<TSchema extends StandardSchemaV1<unknown, unknown>>(
    schema: THasInputDeps extends true
      ? "pgcanon: cannot rebind .input() after .idempotency(), .derivedCanAnchors(), or .evaluateCan()"
      : TSchema,
  ): TransitionBuilder<
    TGraph,
    InferStandardOutput<TSchema>,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Declares allowed capability scopes as a literal tuple (no `as const` needed). */
  scopes<const TNextScopes extends readonly [ScopeKind, ...ScopeKind[]]>(
    ...scopes: TNextScopes
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TNextScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Restricts execution to actors holding at least one declared role. */
  requiredRoles(
    ...roles: readonly [string, ...string[]]
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Overrides the transaction isolation level (defaults to `"READ COMMITTED"`). */
  isolation(
    isolation: TransitionIsolation,
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Declares all tables mutated by this transition (checked against `Graph`). */
  touchesTables<const TTable extends keyof GraphTablesOf<TGraph> & string>(
    ...tables: readonly TTable[]
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Maps Graph-declared constraint names to literal domain codes (no `as const` needed). */
  onConstraint<const TMap extends Readonly<Record<string, string>>>(
    map: TMap,
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TMap[keyof TMap] & string,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Declares the domain guard string-literal union returned by `guardFailed`. */
  guards<TNextGuard extends string>(
    ...args: THasGuardDeps extends true
      ? [error: "pgcanon: cannot rebind .guards() after .derivedCanAnchors() or .evaluateCan()"]
      : []
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TNextGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Sets the codec-backed `outputShape(...)` and infers `TOutputSpec` automatically. */
  output<const TNextOutputSpec extends OutputShapeSpec>(
    output: CodecObjectShape<TNextOutputSpec>,
  ): TransitionBuilder<
    TGraph,
    TInput,
    TNextOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  >;

  /** Attaches an applied-only command receipt idempotency descriptor. */
  idempotency(
    fn: (ctx: {
      readonly scope: AnyScope;
      readonly runtime: ScopeRuntimeContext;
      readonly input: TInput;
    }) => IdempotencyDescriptor | undefined,
  ): TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    true,
    THasGuardDeps
  >;

  /** Declares read-side `can()`/`canApply()` checks derived from `counterOnAnchor` invariants. */
  derivedCanAnchors(
    anchors: readonly DerivedCanAnchorSpec<TInput, TGuard>[],
  ): TransitionBuilder<TGraph, TInput, TOutputSpec, TGuard, TConstraint, TScopes, true, true>;

  /** Attaches a read-only `can()`/`canApply()` evaluator (`READ COMMITTED READ ONLY`). */
  evaluateCan(
    fn: (ctx: {
      readonly read: CanReadExecutor;
      readonly scope: AnyScope;
      readonly runtime: ScopeRuntimeContext;
      readonly actorRole?: string | undefined;
      readonly target: Partial<TInput>;
    }) => Promise<CanEvaluationResult<TGuard>>,
  ): TransitionBuilder<TGraph, TInput, TOutputSpec, TGuard, TConstraint, TScopes, true, true>;

  /** Finalizes a Tier 1 `sqlTransition` with graph-typed `effects`. */
  sql(
    spec: [MissingRequiredMessage<TScopes, TOutputSpec, "sql">] extends [never]
      ? TransitionSqlTerminalSpec<TGraph, TInput, ResolvedOutput<TOutputSpec>, TGuard, TConstraint>
      : MissingRequiredMessage<TScopes, TOutputSpec, "sql">,
  ): Transition<TInput, ResolvedOutput<TOutputSpec>, TGuard, TConstraint, ResolvedScopes<TScopes>>;

  /** Finalizes a Tier 2 `lockedTransition`, inferring `TState` from `loadState`. */
  locked<TState>(
    spec: [MissingRequiredMessage<TScopes, TOutputSpec, "locked">] extends [never]
      ? TransitionLockedTerminalSpec<TGraph, TInput, TState, ResolvedOutput<TOutputSpec>, TGuard>
      : MissingRequiredMessage<TScopes, TOutputSpec, "locked">,
  ): Transition<TInput, ResolvedOutput<TOutputSpec>, TGuard, TConstraint, ResolvedScopes<TScopes>>;

  /** Finalizes a Tier 3 `definerTransition` invoking a declared `SECURITY DEFINER` RPC. */
  definer(
    spec: [MissingRequiredMessage<TScopes, TOutputSpec, "definer">] extends [never]
      ? TransitionDefinerTerminalSpec<TInput, ResolvedOutput<TOutputSpec>>
      : MissingRequiredMessage<TScopes, TOutputSpec, "definer">,
  ): Transition<TInput, ResolvedOutput<TOutputSpec>, TGuard, TConstraint, ResolvedScopes<TScopes>>;
}

interface BuilderState {
  readonly scopes?: readonly [ScopeKind, ...ScopeKind[]];
  readonly requiredRoles?: readonly string[];
  readonly isolation?: TransitionIsolation;
  readonly touchesTables: readonly string[];
  readonly inputSchema?: StandardSchemaV1<unknown, unknown>;
  readonly output?: CodecObjectShape<OutputShapeSpec>;
  readonly onConstraint?: Readonly<Record<string, string>>;
  readonly idempotency?: (ctx: {
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly input: unknown;
  }) => IdempotencyDescriptor | undefined;
  readonly derivedCanAnchors?: readonly DerivedCanAnchorSpec<unknown, string>[];
  readonly evaluateCan?: (ctx: {
    readonly read: CanReadExecutor;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly target: Partial<unknown>;
  }) => Promise<CanEvaluationResult<string>>;
}

const BUILDER_OWNED_KEYS = [
  "name",
  "scopes",
  "requiredRoles",
  "isolation",
  "touchesTables",
  "inputSchema",
  "output",
  "onConstraint",
  "idempotency",
  "derivedCanAnchors",
  "evaluateCan",
  "tier",
] as const;

function assertNoBuilderOwnedKeys(
  name: string,
  tier: "sql" | "locked" | "definer",
  spec: unknown,
): Record<string, unknown> {
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_TERMINAL_SPEC",
      `Transition "${name}".${tier}() expects a plain specification object`,
    );
  }
  const rec = spec as Record<string, unknown>;
  for (const key of BUILDER_OWNED_KEYS) {
    if (key in rec) {
      throw new PgCanonInvariantError(
        "PGCANON_UNEXPECTED_TERMINAL_KEY",
        `Transition "${name}".${tier}() does not accept builder-owned key "${key}"; configure it on the builder chain instead`,
      );
    }
  }
  return rec;
}

function buildBaseSpec(name: string, state: BuilderState) {
  if (state.scopes === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_SCOPES",
      `Transition "${name}" must call .scopes(...) before finalizing`,
    );
  }
  if (state.output === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_OUTPUT",
      `Transition "${name}" must call .output(outputShape(...)) before finalizing`,
    );
  }
  return {
    name,
    scopes: state.scopes,
    touchesTables: state.touchesTables,
    output: state.output,
    ...(state.requiredRoles !== undefined ? { requiredRoles: state.requiredRoles } : {}),
    ...(state.isolation !== undefined ? { isolation: state.isolation } : {}),
    ...(state.inputSchema !== undefined ? { inputSchema: state.inputSchema } : {}),
    ...(state.onConstraint !== undefined ? { onConstraint: state.onConstraint } : {}),
    ...(state.idempotency !== undefined ? { idempotency: state.idempotency } : {}),
    ...(state.derivedCanAnchors !== undefined
      ? { derivedCanAnchors: state.derivedCanAnchors }
      : {}),
    ...(state.evaluateCan !== undefined ? { evaluateCan: state.evaluateCan } : {}),
  };
}

function makeBuilder<
  TGraph extends Graph,
  TInput,
  TOutputSpec extends OutputShapeSpec | undefined,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]] | undefined,
  THasInputDeps extends boolean,
  THasGuardDeps extends boolean,
>(
  graph: TGraph,
  name: string,
  state: BuilderState,
): TransitionBuilder<
  TGraph,
  TInput,
  TOutputSpec,
  TGuard,
  TConstraint,
  TScopes,
  THasInputDeps,
  THasGuardDeps
> {
  const frozenState = Object.freeze(state);

  const builder: TransitionBuilder<
    TGraph,
    TInput,
    TOutputSpec,
    TGuard,
    TConstraint,
    TScopes,
    THasInputDeps,
    THasGuardDeps
  > = {
    input(schema?: StandardSchemaV1<unknown, unknown> | string) {
      if (
        frozenState.idempotency !== undefined ||
        frozenState.derivedCanAnchors !== undefined ||
        frozenState.evaluateCan !== undefined
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_BUILDER_REBIND",
          `Transition "${name}" cannot rebind .input() after .idempotency(), .derivedCanAnchors(), or .evaluateCan()`,
        );
      }
      const { inputSchema: _prev, ...rest } = frozenState;
      return makeBuilder(
        graph,
        name,
        schema !== undefined && typeof schema !== "string"
          ? { ...rest, inputSchema: schema }
          : rest,
      ) as never;
    },

    scopes(...nextScopes) {
      return makeBuilder(graph, name, {
        ...frozenState,
        scopes: Object.freeze([...nextScopes]) as unknown as readonly [ScopeKind, ...ScopeKind[]],
      }) as never;
    },

    requiredRoles(...roles) {
      return makeBuilder(graph, name, {
        ...frozenState,
        requiredRoles: Object.freeze([...roles]),
      });
    },

    isolation(level) {
      return makeBuilder(graph, name, {
        ...frozenState,
        isolation: level,
      });
    },

    touchesTables(...tables) {
      return makeBuilder(graph, name, {
        ...frozenState,
        touchesTables: Object.freeze([...tables]),
      });
    },

    onConstraint(map) {
      return makeBuilder(graph, name, {
        ...frozenState,
        onConstraint: Object.freeze({ ...map }),
      }) as never;
    },

    guards() {
      if (frozenState.derivedCanAnchors !== undefined || frozenState.evaluateCan !== undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_BUILDER_REBIND",
          `Transition "${name}" cannot rebind .guards() after .derivedCanAnchors() or .evaluateCan()`,
        );
      }
      return builder as never;
    },

    output(nextOutput) {
      return makeBuilder(graph, name, {
        ...frozenState,
        output: nextOutput as unknown as CodecObjectShape<OutputShapeSpec>,
      }) as never;
    },

    idempotency(fn) {
      return makeBuilder(graph, name, {
        ...frozenState,
        idempotency: fn as NonNullable<BuilderState["idempotency"]>,
      }) as never;
    },

    derivedCanAnchors(anchors) {
      return makeBuilder(graph, name, {
        ...frozenState,
        derivedCanAnchors: Object.freeze([...anchors]) as readonly DerivedCanAnchorSpec<
          unknown,
          string
        >[],
      }) as never;
    },

    evaluateCan(fn) {
      return makeBuilder(graph, name, {
        ...frozenState,
        evaluateCan: fn as NonNullable<BuilderState["evaluateCan"]>,
      }) as never;
    },

    sql(spec) {
      const base = buildBaseSpec(name, frozenState);
      const raw = assertNoBuilderOwnedKeys(name, "sql", spec);
      return sqlTransition(graph, {
        ...base,
        ...(raw["locks"] !== undefined ? { locks: raw["locks"] } : {}),
        execute: raw["execute"],
      } as never) as never;
    },

    locked(spec) {
      const base = buildBaseSpec(name, frozenState);
      const raw = assertNoBuilderOwnedKeys(name, "locked", spec);
      return lockedTransition(graph, {
        ...base,
        locks: raw["locks"],
        loadState: raw["loadState"],
        decide: raw["decide"],
      } as never) as never;
    },

    definer(spec) {
      const base = buildBaseSpec(name, frozenState);
      const raw = assertNoBuilderOwnedKeys(name, "definer", spec);
      return definerTransition(graph, {
        ...base,
        functionName: raw["functionName"],
        argTypes: raw["argTypes"],
        args: raw["args"],
        selectColumns: raw["selectColumns"],
        ...(raw["decodeRow"] !== undefined ? { decodeRow: raw["decodeRow"] } : {}),
      } as never) as never;
    },
  };

  return Object.freeze(builder);
}

/**
 * Starts an immutable, zero-`Proxy` fluent `Transition` definition bound to
 * `graph` so `TGraph`, `TInput`, `TScopes`, `TConstraint`, `TOutputSpec`, and
 * `TState` are inferred cleanly without manual multi-parameter generic lists.
 */
export function transition<TGraph extends Graph>(
  graph: TGraph,
  name: string,
): TransitionBuilder<TGraph> {
  return makeBuilder<
    TGraph,
    Record<string, never>,
    undefined,
    never,
    never,
    undefined,
    false,
    false
  >(graph, name, { touchesTables: Object.freeze([]) });
}
