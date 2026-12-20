/**
 * Core invariant: Quarantined TypeScript types for `Transition` (`sqlTransition`,
 * `lockedTransition`, `definerTransition`, `atomic`), declarative lock plans
 * (`scopeLock`, `advisoryLock`, `lockPeers`), pure write AST effects, verified
 * `onConstraint` registries, and deterministic test hooks.
 */

import type { AnyExprNode } from "../ast.js";
import type { CodecObjectShape, OutputShapeSpec, OutputValueOf } from "../codec-shape.js";
import type { EffectBuilders } from "../compile-write.js";
import type { AnyScope } from "../scopes.js";
import type {
  PgInstant,
  PreviewResult,
  RoundTripMetrics,
  TransitionFailure,
  TransitionResult,
  ValidationIssue,
} from "../types.js";
import type { Graph, ScopeKind } from "./graph-types.js";
import type {
  Projection,
  ProjectionCardinality,
  ProjectionStrategy,
  ScopeRuntimeContext,
} from "./projection-types.js";
import type { StandardSchemaV1 } from "./standard-schema.js";

export type LockStrength =
  "FOR NO KEY UPDATE" | "FOR UPDATE" | "FOR SHARE" | "FOR NO KEY UPDATE SKIP LOCKED";

export type TransitionIsolation = "READ COMMITTED" | "SERIALIZABLE";

export interface ScopeLockSpec {
  readonly kind: "scopeLock";
  readonly table: string;
  readonly where: Readonly<Record<string, unknown>>;
  readonly strength?: "FOR NO KEY UPDATE" | "FOR UPDATE" | "FOR SHARE";
  /** When true (default), asserts exactly 1 row was locked (`PGCANON_ANCHOR_LOCK_CARDINALITY`). */
  readonly assertExactlyOne?: boolean;
  /** Optional columns to return from the locked row (avoids a second SELECT when reading anchor state). */
  readonly selectColumns?: readonly string[];
}

export interface AdvisoryLockSpec {
  readonly kind: "advisoryLock";
  readonly key: string;
  readonly shared?: boolean;
}

export interface LockPeersSpec {
  readonly kind: "lockPeers";
  readonly table: string;
  /** Column name -> array of key values (single column) OR array of PK tuples (natural composite PK). */
  readonly keys: readonly Readonly<Record<string, unknown>>[];
  readonly strength: "FOR NO KEY UPDATE" | "FOR UPDATE" | "FOR SHARE";
  readonly selectColumns?: readonly string[];
}

export type LockSpec = ScopeLockSpec | AdvisoryLockSpec | LockPeersSpec;

export interface InsertEffectNode {
  readonly kind: "insert";
  readonly table: string;
  readonly values: Readonly<Record<string, unknown>>;
  /** Optional columns to return (FORBIDDEN on `sink` tables!). */
  readonly returning?: readonly string[];
  readonly returningOldNew?: false;
}

export interface InsertManyEffectNode {
  readonly kind: "insertMany";
  readonly table: string;
  readonly columns: readonly string[];
  readonly rows: readonly Readonly<Record<string, unknown>>[];
  /** Optional columns to return (FORBIDDEN on `sink` tables!). */
  readonly returning?: readonly string[];
}

export interface UpdateEffectNode {
  readonly kind: "update";
  readonly table: string;
  /** Runtime `undefined` properties are omitted (never bound as NULL); explicit `null` sets SQL NULL. */
  readonly set: Readonly<Record<string, unknown>>;
  /** Raw SQL expressions for computed/server-clock columns like `updated_at = pg_catalog.now()`, `version = version + 1`. */
  readonly setExprs?: Readonly<Record<string, AnyExprNode>>;
  readonly where: Readonly<Record<string, unknown>>;
  /** Optional OCC version check (`WHERE version = $expected`). */
  readonly expectedVersion?: { readonly column: string; readonly value: number };
  readonly returning?: readonly string[];
  /** PG 18 `RETURNING OLD.<col> AS old_<col>, NEW.<col> AS new_<col>`. */
  readonly returningOldNew?: readonly string[];
}

export interface DeleteEffectNode {
  readonly kind: "delete";
  readonly table: string;
  readonly where: Readonly<Record<string, unknown>>;
  readonly returning?: readonly string[];
  readonly returningOld?: readonly string[];
}

export interface ReconcileChildRow {
  readonly id: string | null;
  readonly values: Readonly<Record<string, unknown>>;
}

export interface ReconcileChildrenEffectNode {
  readonly kind: "reconcileChildren";
  readonly table: string;
  /** Scope/parent columns pinning target rows (e.g. `{ proposal_id }`, tenant_id auto-woven). */
  readonly parentKey: Readonly<Record<string, unknown>>;
  readonly idColumn: string;
  readonly columns: readonly string[];
  readonly rows: readonly ReconcileChildRow[];
  /** Empirical PG 18.7 default is `three-step`; `merge` emits PG 18 scoped `MERGE ... WHEN NOT MATCHED BY SOURCE`. */
  readonly mode?: "three-step" | "merge";
  /** Optional DEFERRABLE INITIALLY IMMEDIATE constraint to defer across swap reconciliation. */
  readonly deferConstraint?: string;
}

export type EffectNode =
  | InsertEffectNode
  | InsertManyEffectNode
  | UpdateEffectNode
  | DeleteEffectNode
  | ReconcileChildrenEffectNode;

/** Structured CTE stage for `sqlTransition` (checked by AST assertions for sibling RAW & sink RETURNING). */
export interface CteStageSpec {
  readonly name: string;
  readonly writesTable?: string;
  readonly readsTables: readonly string[];
  readonly locksTable?: string;
  readonly hasReturning?: boolean;
  readonly sql: string;
  readonly params?: readonly {
    readonly value: unknown;
    readonly pgType: string;
    readonly sensitive?: boolean;
  }[];
}

export interface IdempotencyDescriptor {
  readonly key: string;
  readonly scope?: "principal" | "shared";
  readonly canonicalInput: unknown;
  readonly outcomeSchemaVersion?: number;
}

export interface TransitionTestHookContext {
  getBackendPid(): Promise<number>;
}

export interface TransitionTestHooks {
  readonly afterEntry?: (ctx: TransitionTestHookContext) => Promise<void>;
  readonly afterAnchorLock?: (ctx: TransitionTestHookContext) => Promise<void>;
  readonly beforeCommit?: (ctx: TransitionTestHookContext) => Promise<void>;
}

export interface SqlTraceEvent {
  readonly operation: string;
  readonly label: string;
  readonly sql: string;
  readonly redactedParams: readonly unknown[];
  readonly phase?: "envelope" | "body" | undefined;
}

export interface TransitionRunOptions {
  /** Maximum automatic retries on `40001` / `40P01` (default 2; pass 0 for concurrency tests). */
  readonly maxRetries?: number;
  readonly lockTimeoutMs?: number;
  /** When true, reads `pg_current_wal_lsn()::text` on commit and returns `commitLsn`. */
  readonly includeCommitLsn?: boolean;
  /** When set (`string` or `true` -> `pgcanon:<op>`), issues transaction-local `SET LOCAL application_name`. */
  readonly applicationName?: string | boolean;
  /** Optional hook receiving redacted SQL query traces (`sensitive: true` values replaced with `[REDACTED]`). */
  readonly onTrace?: (event: SqlTraceEvent) => void;
  readonly testHooks?: TransitionTestHooks;
}

export type TransitionRunResult<
  TValue,
  TGuard extends string,
  TConstraint extends string = never,
> = TransitionResult<TValue, TGuard, TConstraint> & {
  readonly metrics: RoundTripMetrics;
};

export type PreviewRunResult<
  TValue,
  TGuard extends string,
  TConstraint extends string = never,
> = PreviewResult<TValue, TGuard, TConstraint> & {
  readonly metrics: RoundTripMetrics;
};

export type DecideOutcome<TValue, TGuard extends string> =
  | {
      readonly kind: "apply";
      readonly effects: readonly EffectNode[];
      readonly buildValue: (args: {
        readonly effectRows: readonly (readonly Readonly<Record<string, string | null>>[])[];
        readonly now: PgInstant;
      }) => TValue;
    }
  | { readonly kind: "notFound" }
  | { readonly kind: "forbidden"; readonly policy?: string }
  | { readonly kind: "staleVersion"; readonly expected: number; readonly current: number }
  | { readonly kind: "invalidInput"; readonly issues: readonly ValidationIssue[] }
  | { readonly kind: "guardFailed"; readonly guard: TGuard; readonly detail?: string };

export interface TransitionContext<TInput> {
  readonly scope: AnyScope;
  readonly runtime: ScopeRuntimeContext;
  readonly input: TInput;
  readonly actorRole?: string | undefined;
  readonly now: PgInstant;
}

export type CanEvaluationResult<TGuard extends string> =
  | { readonly allowed: true; readonly detail?: Readonly<Record<string, unknown>> }
  | {
      readonly allowed: false;
      readonly reason:
        | { readonly kind: "NotFound" }
        | { readonly kind: "Forbidden"; readonly policy?: string }
        | { readonly kind: "GuardFailed"; readonly guard: TGuard; readonly detail?: string };
      readonly detail?: Readonly<Record<string, unknown>>;
    };

export interface CanReadExecutor {
  query<TRow = Readonly<Record<string, string | null>>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<readonly TRow[]>;
  readProjection<TParams, TOutput, TWire, TCard extends ProjectionCardinality>(
    projection: Projection<TParams, TOutput, TWire, TCard>,
    params: TParams,
    options?: { readonly strategy?: ProjectionStrategy | undefined },
  ): Promise<TCard extends "one" ? TOutput | null : TOutput>;
}

/**
 * Derives a read-side `can()`/`canApply()` check directly from a declared
 * `Graph` `counterOnAnchor.readPredicateSql` invariant without duplicating the
 * predicate SQL inside `evaluateCan`.
 */
export interface DerivedCanAnchorSpec<TInput = unknown, TGuard extends string = string> {
  /** Name of a declared `counterOnAnchor` invariant in `transition.graph.spec.invariants`. */
  readonly invariantName: string;
  /**
   * Filter identifying the anchor row (`tenant_id` / `tenantKey` is auto-woven
   * under tenant/system scope). Return `null` to skip this check for a partial
   * `target` or non-applicable input.
   */
  readonly where: (ctx: {
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly target: Partial<TInput>;
  }) => Readonly<Record<string, unknown>> | null;
  /**
   * Optional parameter bindings for `$name` placeholders inside
   * `readPredicateSql`. Return `null` to skip this check when a required target
   * parameter was omitted.
   */
  readonly params?: (ctx: {
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly target: Partial<TInput>;
  }) => Readonly<Record<string, unknown>> | null;
  /** Guard code returned when the anchor exists and `readPredicateSql` is false or null. */
  readonly guard: TGuard;
  /** Optional human-readable detail attached to `GuardFailed`. */
  readonly detail?: string;
}

export interface BaseTransitionSpec<
  TInput,
  TOutputSpec extends OutputShapeSpec,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
> {
  readonly name: string;
  readonly scopes: TScopes;
  readonly requiredRoles?: readonly string[];
  readonly isolation?: TransitionIsolation;
  /** Tables modified by this transition (checked for counter/footprint anchors & appendOnly bans). */
  readonly touchesTables: readonly string[];
  readonly inputSchema?: StandardSchemaV1<unknown, TInput>;
  readonly output: CodecObjectShape<TOutputSpec>;
  /** Verified map of constraint names -> typed TConstraint codes (validated against Graph at definition time). */
  readonly onConstraint?: Readonly<Record<string, TConstraint>>;
  readonly idempotency?: (ctx: {
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly input: TInput;
  }) => IdempotencyDescriptor | undefined;
  /**
   * Optional derived read-side `can()`/`canApply()` checks evaluated directly from
   * declared `Graph` `counterOnAnchor.readPredicateSql` invariants before `evaluateCan`.
   */
  readonly derivedCanAnchors?: readonly DerivedCanAnchorSpec<TInput, TGuard>[];
  /** Optional read-only `can` / `canApply` evaluator (`READ COMMITTED READ ONLY`, zero locks). */
  readonly evaluateCan?: (ctx: {
    readonly read: CanReadExecutor;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly target: Partial<TInput>;
  }) => Promise<CanEvaluationResult<TGuard>>;
}

export interface SqlTransitionSpec<
  TInput,
  TOutputSpec extends OutputShapeSpec,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
  TGraph extends Graph = Graph,
> extends BaseTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes> {
  readonly tier: "sql";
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
    | { readonly kind: "applied"; readonly value: OutputValueOf<TOutputSpec> }
    | { readonly kind: "rejected"; readonly reason: TransitionFailure<TGuard, TConstraint> }
  >;
}

export interface LockedTransitionSpec<
  TInput,
  TState,
  TOutputSpec extends OutputShapeSpec,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
  TGraph extends Graph = Graph,
> extends BaseTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes> {
  readonly tier: "locked";
  readonly locks: (ctx: TransitionContext<TInput>) => readonly LockSpec[];
  readonly loadState: (
    ctx: TransitionContext<TInput> & {
      readonly lockedRows: readonly (readonly Readonly<Record<string, string | null>>[])[];
      readonly read: CanReadExecutor;
    },
  ) => Promise<TState | null>;
  /** Strictly synchronous, deterministic decision function (pure, <1ms, zero I/O). */
  readonly decide: (args: {
    readonly state: TState;
    readonly input: TInput;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly now: PgInstant;
    readonly newId: () => string;
    readonly effects?: EffectBuilders<TGraph> | undefined;
  }) => DecideOutcome<OutputValueOf<TOutputSpec>, TGuard>;
}

/**
 * Author-facing input spec for `lockedTransition`: exposes non-optional typed
 * `effects: EffectBuilders<TGraph>` while the stored `LockedTransitionSpec`
 * accepts optional `effects` so zero-DB `dryRunDecide` stays compatible.
 */
export type LockedTransitionInputSpec<
  TInput,
  TState,
  TOutputSpec extends OutputShapeSpec,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
  TGraph extends Graph = Graph,
> = Omit<
  LockedTransitionSpec<TInput, TState, TOutputSpec, TGuard, TConstraint, TScopes, TGraph>,
  "tier" | "decide"
> & {
  readonly decide: (args: {
    readonly state: TState;
    readonly input: TInput;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string | undefined;
    readonly now: PgInstant;
    readonly newId: () => string;
    readonly effects: EffectBuilders<TGraph>;
  }) => DecideOutcome<OutputValueOf<TOutputSpec>, TGuard>;
};

export interface DefinerTransitionSpec<
  TInput,
  TOutputSpec extends OutputShapeSpec,
  TGuard extends string,
  TConstraint extends string,
  TScopes extends readonly [ScopeKind, ...ScopeKind[]],
> extends BaseTransitionSpec<TInput, TOutputSpec, TGuard, TConstraint, TScopes> {
  readonly tier: "definer";
  readonly functionName: string;
  readonly argTypes: readonly string[];
  readonly args: (ctx: TransitionContext<TInput>) => readonly unknown[];
  readonly selectColumns: readonly { readonly sqlExpr: string; readonly alias: string }[];
  readonly decodeRow?: (
    row: Readonly<Record<string, string | null>>,
    ctx: TransitionContext<TInput>,
  ) => OutputValueOf<TOutputSpec>;
}

export type Transition<
  TInput = unknown,
  TValue = unknown,
  TGuard extends string = never,
  TConstraint extends string = never,
  TScopes extends readonly ScopeKind[] = readonly ScopeKind[],
> = {
  readonly kind: "transition";
  readonly tier: "sql" | "locked" | "definer";
  readonly name: string;
  readonly graph: Graph;
  readonly scopes: TScopes;
  readonly requiredRoles?: readonly string[];
  readonly isolation: TransitionIsolation;
  readonly touchesTables: readonly string[];
  readonly inputSchema?: StandardSchemaV1<unknown, TInput>;
  readonly output: CodecObjectShape<OutputShapeSpec>;
  readonly onConstraint: Readonly<Record<string, TConstraint>>;
  readonly spec:
    | SqlTransitionSpec<TInput, OutputShapeSpec, TGuard, TConstraint, [ScopeKind, ...ScopeKind[]]>
    | LockedTransitionSpec<
        TInput,
        // biome-ignore lint/suspicious/noExplicitAny: erased state type on transition container
        any,
        OutputShapeSpec,
        TGuard,
        TConstraint,
        [ScopeKind, ...ScopeKind[]]
      >
    | DefinerTransitionSpec<
        TInput,
        OutputShapeSpec,
        TGuard,
        TConstraint,
        [ScopeKind, ...ScopeKind[]]
      >;
  /** Phantom type tag preserving TValue cleanly for inference. */
  readonly _valueType?: TValue;
};

export type AnyTransition = Transition<
  // biome-ignore lint/suspicious/noExplicitAny: covariant container for atomic([...])
  any,
  // biome-ignore lint/suspicious/noExplicitAny: covariant container for atomic([...])
  any,
  string,
  string,
  readonly ScopeKind[]
>;
