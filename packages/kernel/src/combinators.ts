/**
 * Core invariant: Pure, zero-I/O combinators for filters, RLS policies,
 * decision guards, bulk `unnest` batching, and sub-millisecond pure `decide()`
 * dry-run execution (`dryRunDecide`) for unit tests and optimistic UI previews.
 */

import type { AnyExprNode, ColumnExprNode, ExprNode } from "./ast.js";
import { PgCanonInvariantError } from "./errors.js";
import { mintUuidV7 } from "./exec-receipts.js";
import { expr } from "./expr.js";
import { assertQualifiedFunctionName, assertSqlIdentifier } from "./format-sql.js";
import { WORLD_READ_SCOPE_KINDS } from "./projection-scope.js";
import type { AnyScope } from "./scopes.js";
import type { PolicyCommand, PolicyDef, RoleName } from "./types/graph-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type { DecideOutcome, InsertManyEffectNode, Transition } from "./types/transition-types.js";
import type { PgInstant, ValidationIssue } from "./types.js";

// ---------------------------------------------------------------------------
// 1. Filter Combinators
// ---------------------------------------------------------------------------

/** Combines defined boolean predicates with `AND`; returns `undefined` if none are defined. */
export function combineFilters(
  ...predicates: readonly (ExprNode<boolean> | undefined | null | false)[]
): ExprNode<boolean> | undefined {
  const active = predicates.filter(
    (p): p is ExprNode<boolean> => p !== undefined && p !== null && p !== false,
  );
  if (active.length === 0) return undefined;
  if (active.length === 1) return active[0];
  return expr.and(...active);
}

/** Combines defined boolean predicates with `OR`; returns `undefined` if none are defined. */
export function anyFilter(
  ...predicates: readonly (ExprNode<boolean> | undefined | null | false)[]
): ExprNode<boolean> | undefined {
  const active = predicates.filter(
    (p): p is ExprNode<boolean> => p !== undefined && p !== null && p !== false,
  );
  if (active.length === 0) return undefined;
  if (active.length === 1) return active[0];
  return expr.or(...active);
}

/** Negates a boolean predicate cleanly. */
export function notFilter(predicate: ExprNode<boolean>): ExprNode<boolean> {
  return expr.not(predicate);
}

/** Conditionally builds a filter only when `value` is defined and non-null. */
export function whenFilter<T>(
  value: T | undefined | null,
  build: (present: T) => ExprNode<boolean>,
): ExprNode<boolean> | undefined {
  return value === undefined || value === null ? undefined : build(value);
}

/** Reusable soft-archive predicate (`<col> IS NULL`). */
export function notArchived(colRef: ColumnExprNode<unknown>): ExprNode<boolean> {
  return expr.isNull(colRef as AnyExprNode);
}

/** Reusable tenant equality predicate (`<col> = $tenantId::uuid`). */
export function inTenant(colRef: ColumnExprNode<string>, tenantId: string): ExprNode<boolean> {
  return expr.eq(colRef, expr.param(tenantId, colRef.codec));
}

// ---------------------------------------------------------------------------
// 2. RLS Policy Combinators (Permissive Paths + AS RESTRICTIVE Ceilings)
// ---------------------------------------------------------------------------

const SCOPE_KIND_RE = /^[a-z_]+$/;

function scopeKindLiteral(kind: string): string {
  if (!SCOPE_KIND_RE.test(kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_KIND",
      `Scope kind must match ${SCOPE_KIND_RE.source}: ${JSON.stringify(kind)}`,
    );
  }
  return `'${kind}'`;
}

/**
 * Builds a standard `AS RESTRICTIVE` tenant scope ceiling policy for `Graph.policies(...)`.
 * The `system` scope kind is admitted ONLY together with the audited-entry proof
 * (`app.system_entry_proven()` by default), so forging `app.scope_kind = 'system'`
 * without an audit row never opens the ceiling.
 */
export function tenantRestrictivePolicy(
  table: string,
  options?: {
    readonly name?: string;
    readonly roles?: readonly RoleName[];
    readonly tenantColumn?: string;
    readonly allowedScopeKinds?: readonly string[];
    /** Schema-qualified boolean proof function required for `system` (default `app.system_entry_proven`). */
    readonly systemProofFunction?: string;
  },
): PolicyDef {
  assertSqlIdentifier(table, "policy.table");
  const col = assertSqlIdentifier(options?.tenantColumn ?? "tenant_id", "policy.tenantColumn");
  const name = assertSqlIdentifier(options?.name ?? `${table}_restrictive_scope`, "policy.name");
  const proofFn = assertQualifiedFunctionName(
    options?.systemProofFunction ?? "app.system_entry_proven",
  );
  const kinds = options?.allowedScopeKinds ?? ["tenant", "system"];
  const plain = kinds.filter((k) => k !== "system").map(scopeKindLiteral);
  const branches: string[] = [];
  if (plain.length > 0) branches.push(`(SELECT app.scope_kind()) IN (${plain.join(", ")})`);
  if (kinds.includes("system")) {
    branches.push(`((SELECT app.scope_kind()) = 'system' AND (SELECT ${proofFn}()))`);
  }
  if (branches.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_SCOPE_CEILING",
      `tenantRestrictivePolicy("${table}") requires at least one allowed scope kind`,
    );
  }
  const scopeSql = branches.length === 1 ? (branches[0] ?? "") : `(${branches.join(" OR ")})`;
  return {
    table,
    name,
    permissive: false,
    command: "ALL",
    roles: options?.roles ?? ["app_web", "app_worker"],
    using: `${scopeSql} AND ${col} = (SELECT app.current_tenant_id())`,
  };
}

/** Builds a named permissive access-path policy for `Graph.policies(...)`. */
export function tenantPermissivePolicy(
  table: string,
  name: string,
  roles: readonly RoleName[],
  command: PolicyCommand,
  usingExpr: string,
  withCheckExpr?: string,
): PolicyDef {
  return {
    table,
    name,
    permissive: true,
    command,
    roles,
    using: usingExpr,
    ...(withCheckExpr !== undefined ? { withCheck: withCheckExpr } : {}),
  };
}

/**
 * Builds a shared-world readable policy pair (permissive SELECT + restrictive ceiling).
 * The ceiling admits exactly the scope kinds the Projection compiler's `world`
 * visibility predicate admits (`WORLD_READ_SCOPE_KINDS`), so SQL and AST agree.
 */
export function worldReadPolicies(
  table: string,
  options?: {
    readonly predicate?: string;
    readonly roles?: readonly RoleName[];
  },
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const roles = options?.roles ?? ["app_web"];
  const predicate = options?.predicate ?? "true";
  const kindsSql = WORLD_READ_SCOPE_KINDS.map(scopeKindLiteral).join(", ");
  return [
    {
      table,
      name: `${table}_restrictive_world_scope`,
      permissive: false,
      command: "SELECT",
      roles,
      using: `(SELECT app.scope_kind()) IN (${kindsSql})`,
    },
    {
      table,
      name: `${table}_permissive_world_read`,
      permissive: true,
      command: "SELECT",
      roles,
      using: predicate,
    },
  ];
}

// ---------------------------------------------------------------------------
// 3. Guard & Validation Combinators
// ---------------------------------------------------------------------------

export interface GuardCheck<TGuard extends string> {
  readonly guard: TGuard;
  readonly whenFailed: boolean;
  readonly detail?: string;
}

/** Evaluates an ordered list of declarative guard checks, returning the first failure or `null`. */
export function guardChain<TGuard extends string>(
  ...checks: readonly (GuardCheck<TGuard> | undefined | false)[]
): { readonly kind: "guardFailed"; readonly guard: TGuard; readonly detail?: string } | null {
  for (const check of checks) {
    if (check !== undefined && check !== false && check.whenFailed) {
      return {
        kind: "guardFailed",
        guard: check.guard,
        ...(check.detail !== undefined ? { detail: check.detail } : {}),
      };
    }
  }
  return null;
}

/** Pure input helper validating a non-empty trimmed string. */
export function requireNonEmpty(
  value: unknown,
  path: readonly (string | number)[],
  message: string,
): ValidationIssue | null {
  return typeof value === "string" && value.trim() !== "" ? null : { path, message };
}

/** Pure input helper validating a strictly positive bigint. */
export function requirePositiveBigInt(
  value: unknown,
  path: readonly (string | number)[],
  message: string,
): ValidationIssue | null {
  return typeof value === "bigint" && value > 0n ? null : { path, message };
}

// ---------------------------------------------------------------------------
// 4. Bulk Write Helpers
// ---------------------------------------------------------------------------

/** Slices large bulk payloads into bounded chunks so `unnest` arrays stay memory-bounded. */
export function chunkRows<TRow>(
  rows: readonly TRow[],
  maxBatchSize: number,
): readonly (readonly TRow[])[] {
  if (!Number.isInteger(maxBatchSize) || maxBatchSize < 1) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_BATCH_SIZE",
      `chunkRows maxBatchSize must be integer >= 1, got ${maxBatchSize}`,
    );
  }
  const out: (readonly TRow[])[] = [];
  for (let i = 0; i < rows.length; i += maxBatchSize) {
    out.push(rows.slice(i, i + maxBatchSize));
  }
  return out;
}

/** Builds a bounded array of `insertMany` (`unnest`) effects for bulk transitions. */
export function buildBulkInsertEffects(
  table: string,
  columns: readonly string[],
  rows: readonly Readonly<Record<string, unknown>>[],
  options?: { readonly maxBatchSize?: number; readonly returning?: readonly string[] },
): readonly InsertManyEffectNode[] {
  const maxBatchSize = options?.maxBatchSize ?? 1_000;
  return chunkRows(rows, maxBatchSize).map((batch) => ({
    kind: "insertMany",
    table,
    columns,
    rows: batch,
    ...(options?.returning !== undefined ? { returning: options.returning } : {}),
  }));
}

// ---------------------------------------------------------------------------
// 5. Pure <1ms `decide()` Dry-Run Helper (Zero DB / Zero I/O)
// ---------------------------------------------------------------------------

/**
 * Runs a `lockedTransition`'s pure `decide()` function synchronously in <1ms
 * with zero database I/O — ideal for unit tests and deterministic UI dry-runs.
 * Enforces the runtime synchronous invariant (`PGCANON_ASYNC_DECIDE`).
 */
export function dryRunDecide<
  TInput,
  TState,
  TValue,
  TGuard extends string,
  TConstraint extends string,
>(
  transition: Transition<TInput, TValue, TGuard, TConstraint>,
  args: {
    readonly state: TState;
    readonly input: TInput;
    readonly scope: AnyScope;
    readonly runtime: ScopeRuntimeContext;
    readonly actorRole?: string;
    readonly now?: PgInstant;
    readonly newId?: () => string;
  },
): DecideOutcome<TValue, TGuard> {
  if (transition.spec.tier !== "locked") {
    throw new PgCanonInvariantError(
      "PGCANON_DRY_RUN_TIER",
      `dryRunDecide requires a lockedTransition, got "${transition.name}" (tier "${transition.spec.tier}")`,
    );
  }
  const now = args.now ?? ("2026-01-01T00:00:00.000000Z" as PgInstant);
  const newId = args.newId ?? (() => mintUuidV7());

  const decision = transition.spec.decide({
    state: args.state,
    input: args.input,
    scope: args.scope,
    runtime: args.runtime,
    actorRole: args.actorRole,
    now,
    newId,
  });

  if (
    typeof decision === "object" &&
    decision !== null &&
    "then" in decision &&
    typeof (decision as { readonly then?: unknown }).then === "function"
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_ASYNC_DECIDE",
      `lockedTransition "${transition.name}" decide() must be strictly synchronous (returned a Promise)`,
    );
  }

  return decision as DecideOutcome<TValue, TGuard>;
}
