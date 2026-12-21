/**
 * Core invariant: Pure, zero-I/O combinators for filters, RLS policies,
 * decision guards, bulk `unnest` batching, and sub-millisecond pure `decide()`
 * dry-run execution (`dryRunDecide`) for unit tests and optimistic UI previews.
 */

import type { AnyScope, PgInstant } from "@pgcanon/core";
import { PgCanonInvariantError } from "@pgcanon/core";
import { mintUuidV7 } from "@pgcanon/tx/internal";
import type { AnyExprNode, ColumnExprNode, ExprNode } from "./ast.js";
import { expr } from "./expr.js";
import { assertQualifiedFunctionName, assertSqlIdentifier } from "./format-sql.js";
import { WORLD_READ_SCOPE_KINDS } from "./projection-scope.js";
import type { PolicyCommand, PolicyDef, RoleName } from "./types/graph-types.js";
import type { ValidationIssue } from "./types/kernel-result-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type { DecideOutcome, InsertManyEffectNode, Transition } from "./types/transition-types.js";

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
export function notArchived(
  colRef: ColumnExprNode<
    // biome-ignore lint/suspicious/noExplicitAny: accepts column expressions of any nullable codec type
    any,
    // biome-ignore lint/suspicious/noExplicitAny: accepts column expressions of any nullable codec type
    any,
    boolean
  >,
): ExprNode<boolean> {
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

const DEFAULT_WEB_PROVEN = "(SELECT app.web_scope_proven())";
const DEFAULT_SYSTEM_PROVEN = "(SELECT app.system_entry_proven())";
const DEFAULT_WRITER_CLAUSE = "(SELECT app.actor_role()) IN ('owner', 'member')";

export interface ScopeCeilingArm {
  readonly kind: string;
  readonly predicate: string;
}

export type ExtraTablePolicy = Omit<PolicyDef, "table">;

function formatCaseCeiling(arms: readonly ScopeCeilingArm[], prefix?: string): string {
  const body = [
    "CASE (SELECT app.scope_kind())",
    ...arms.map((a) => `      WHEN ${scopeKindLiteral(a.kind)} THEN ${a.predicate}`),
    "      ELSE false",
    "    END",
  ].join("\n");
  return prefix !== undefined ? `${prefix} AND ${body}` : body;
}

function withPredicate(base: string, extra?: string): string {
  return extra !== undefined && extra.length > 0 ? `${base} AND ${extra}` : base;
}

function appendRetentionAndPurge(
  list: PolicyDef[],
  table: string,
  opts: {
    readonly retentionAgeExpr?: string;
    readonly purge?: boolean;
    readonly purgeColumn?: string;
  },
): void {
  if (opts.retentionAgeExpr !== undefined) {
    list.push(
      {
        name: `${table}_retention_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["retention_owner"],
        using: opts.retentionAgeExpr,
      },
      {
        name: `${table}_retention_delete`,
        table,
        permissive: true,
        command: "DELETE",
        roles: ["retention_owner"],
        using: opts.retentionAgeExpr,
      },
    );
  }
  if (opts.purge === true) {
    const purgeEq = `${assertSqlIdentifier(opts.purgeColumn ?? "tenant_id", "policy.purgeColumn")} = (SELECT app.current_tenant_id())`;
    list.push(
      {
        name: `${table}_purge_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["purge_owner"],
        using: purgeEq,
      },
      {
        name: `${table}_purge_delete`,
        table,
        permissive: true,
        command: "DELETE",
        roles: ["purge_owner"],
        using: purgeEq,
      },
    );
  }
}

export interface StandardTenantPoliciesOptions {
  readonly tenantColumn?: string;
  readonly writerClause?: string | null;
  readonly webInsert?: boolean;
  readonly webUpdate?: boolean;
  readonly webDelete?: boolean;
  readonly webInsertExtraCheck?: string;
  readonly webScopePredicate?: string;
  readonly workerInsert?: boolean;
  readonly workerLock?: boolean;
  readonly workerInsertExtraCheck?: string;
  readonly workerScopePredicate?: string;
  readonly workerCeilingStyle?: "and" | "case";
  readonly invariantSelect?: boolean;
  readonly invariantInsert?: boolean;
  readonly invariantUpdate?: boolean;
  readonly invariantLock?: boolean;
  readonly auditSelect?: boolean;
  readonly retentionAgeExpr?: string;
  readonly purge?: boolean;
  readonly extraWebPaths?: readonly ExtraTablePolicy[];
  readonly extraWebCeilingArms?: readonly ScopeCeilingArm[];
  readonly extraWebCheckArms?: readonly ScopeCeilingArm[];
  readonly systemProofFunction?: string;
  readonly webProofFunction?: string;
}

/**
 * Synthesizes permissive CRUD/worker/owner policies plus `AS RESTRICTIVE`
 * `web_scope_proven()` and `system_entry_proven()` ceilings for a `tenant`-scoped table.
 */
export function standardTenantPolicies(
  table: string,
  opts: StandardTenantPoliciesOptions = {},
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const col = assertSqlIdentifier(opts.tenantColumn ?? "tenant_id", "policy.tenantColumn");
  const webProof = `(SELECT ${assertQualifiedFunctionName(opts.webProofFunction ?? "app.web_scope_proven")}())`;
  const sysProof = `(SELECT ${assertQualifiedFunctionName(opts.systemProofFunction ?? "app.system_entry_proven")}())`;
  const colEq = `${col} = (SELECT app.current_tenant_id())`;
  const tenantEq = `(SELECT app.scope_kind()) = 'tenant' AND ${colEq}`;
  const systemEq = `(SELECT app.scope_kind()) = 'system' AND ${colEq} AND ${sysProof}`;
  const writerClause = opts.writerClause === undefined ? DEFAULT_WRITER_CLAUSE : opts.writerClause;
  const webWriteBase = writerClause === null ? tenantEq : `${tenantEq} AND ${writerClause}`;
  const webScoped = withPredicate(tenantEq, opts.webScopePredicate);
  const workerScoped = withPredicate(systemEq, opts.workerScopePredicate);
  const purge = opts.purge ?? true;

  const list: PolicyDef[] = [
    {
      name: `${table}_web_tenant_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: webScoped,
    },
  ];
  if (opts.webInsert) {
    list.push({
      name: `${table}_web_tenant_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck: withPredicate(
        withPredicate(webWriteBase, opts.webScopePredicate),
        opts.webInsertExtraCheck,
      ),
    });
  }
  if (opts.webUpdate) {
    list.push({
      name: `${table}_web_tenant_update`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["app_web"],
      using: webWriteBase,
      withCheck: colEq,
    });
  }
  if (opts.webDelete) {
    list.push({
      name: `${table}_web_tenant_delete`,
      table,
      permissive: true,
      command: "DELETE",
      roles: ["app_web"],
      using: webWriteBase,
    });
  }
  for (const extra of opts.extraWebPaths ?? []) {
    list.push({ ...extra, table });
  }
  list.push({
    name: `${table}_worker_system_select`,
    table,
    permissive: true,
    command: "SELECT",
    roles: ["app_worker"],
    using: workerScoped,
  });
  if (opts.workerInsert) {
    list.push({
      name: `${table}_worker_system_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_worker"],
      withCheck: withPredicate(workerScoped, opts.workerInsertExtraCheck),
    });
  }
  if (opts.invariantSelect) {
    list.push({
      name: `${table}_invariant_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["invariant_owner"],
      using: "true",
    });
  }
  if (opts.invariantInsert) {
    list.push({
      name: `${table}_invariant_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["invariant_owner"],
      withCheck: "true",
    });
  }
  if (opts.invariantUpdate) {
    list.push({
      name: `${table}_invariant_update`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["invariant_owner"],
      using: "true",
      withCheck: "true",
    });
  }
  if (opts.invariantLock) {
    list.push({
      name: `${table}_invariant_lock`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["invariant_owner"],
      using: "true",
      withCheck: "false",
    });
  }
  if (opts.auditSelect) {
    list.push({
      name: `${table}_audit_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["audit_writer"],
      using: "true",
    });
  }
  appendRetentionAndPurge(list, table, {
    ...(opts.retentionAgeExpr !== undefined ? { retentionAgeExpr: opts.retentionAgeExpr } : {}),
    purge,
    purgeColumn: col,
  });

  const webArms = opts.extraWebCeilingArms ?? [];
  const webCheckArms = opts.extraWebCheckArms ?? [];
  const webCeilingUsing =
    webArms.length > 0
      ? formatCaseCeiling([{ kind: "tenant", predicate: colEq }, ...webArms], webProof)
      : `${webProof} AND ${webScoped}`;
  const webCeilingWithCheck =
    webArms.length > 0 || webCheckArms.length > 0
      ? formatCaseCeiling([{ kind: "tenant", predicate: colEq }, ...webCheckArms], webProof)
      : `${webProof} AND ${webScoped}`;
  const workerCeilingUsing =
    opts.workerCeilingStyle === "case"
      ? formatCaseCeiling([{ kind: "system", predicate: `${colEq} AND ${sysProof}` }])
      : workerScoped;

  list.push(
    {
      name: `${table}_web_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using: webCeilingUsing,
      withCheck: webCeilingWithCheck,
    },
    {
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: workerCeilingUsing,
      withCheck: opts.workerInsert ? workerScoped : "false",
    },
  );
  if (opts.workerLock) {
    list.push({
      name: `${table}_worker_system_lock`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["app_worker"],
      using: systemEq,
      withCheck: "false",
    });
  }
  return list;
}

export interface StandardPrincipalPoliciesOptions {
  readonly userKey?: string;
  readonly coMemberHelper?: string;
  readonly webScopeArms?: readonly ScopeCeilingArm[];
  readonly invariantSelect?: boolean;
  readonly systemProofFunction?: string;
  readonly webProofFunction?: string;
}

/**
 * Synthesizes permissive self/co-member/system policies plus `AS RESTRICTIVE`
 * `web_scope_proven()` and `system_entry_proven()` ceilings for a `principal`-scoped table.
 */
export function standardPrincipalPolicies(
  table: string,
  opts: StandardPrincipalPoliciesOptions = {},
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const key = assertSqlIdentifier(opts.userKey ?? "id", "policy.userKey");
  const webProof = `(SELECT ${assertQualifiedFunctionName(opts.webProofFunction ?? "app.web_scope_proven")}())`;
  const sysProof = `(SELECT ${assertQualifiedFunctionName(opts.systemProofFunction ?? "app.system_entry_proven")}())`;
  const selfEq = `${key} = (SELECT app.current_user_id())`;
  const coMemberFn =
    opts.coMemberHelper !== undefined
      ? assertQualifiedFunctionName(opts.coMemberHelper)
      : undefined;
  const coMemberPred = coMemberFn !== undefined ? `${coMemberFn}(${key})` : undefined;

  const list: PolicyDef[] = [
    {
      name: `${table}_web_self_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: selfEq,
    },
  ];
  if (coMemberPred !== undefined) {
    list.push(
      {
        name: `${table}_web_comember_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        using: `(SELECT app.scope_kind()) = 'tenant' AND ${coMemberPred}`,
      },
      {
        name: `${table}_worker_system_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["app_worker"],
        using: `(SELECT app.scope_kind()) = 'system' AND ${sysProof} AND ${coMemberPred}`,
      },
    );
  }
  if (opts.invariantSelect ?? true) {
    list.push({
      name: `${table}_invariant_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["invariant_owner"],
      using: "true",
    });
  }
  const webArms: readonly ScopeCeilingArm[] = opts.webScopeArms ?? [
    { kind: "user", predicate: selfEq },
    { kind: "invite", predicate: selfEq },
    ...(coMemberPred !== undefined
      ? [{ kind: "tenant", predicate: `${selfEq} OR ${coMemberPred}` }]
      : []),
  ];
  list.push({
    name: `${table}_web_scope_ceiling`,
    table,
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: formatCaseCeiling(webArms, webProof),
    withCheck: "false",
  });
  if (coMemberPred !== undefined) {
    list.push({
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: formatCaseCeiling([{ kind: "system", predicate: `${sysProof} AND ${coMemberPred}` }]),
      withCheck: "false",
    });
  }
  return list;
}

export interface StandardSystemPoliciesOptions {
  readonly tenantColumn?: string;
  readonly workerScopeKinds?: readonly string[];
  readonly workerInsert?: boolean;
  readonly workerCeilingStyle?: "in" | "case";
  readonly auditWrite?: boolean;
  readonly retentionAgeExpr?: string;
  readonly purge?: boolean;
  readonly systemProofFunction?: string;
}

/**
 * Synthesizes policies for `system` / audit tables: `app_web` is locked out by a
 * `false`/`false` restrictive ceiling while `app_worker` requires either explicit
 * scope kinds or an audited `system_entry_proven()` ceiling.
 */
export function standardSystemPolicies(
  table: string,
  opts: StandardSystemPoliciesOptions = {},
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const sysProof = `(SELECT ${assertQualifiedFunctionName(opts.systemProofFunction ?? "app.system_entry_proven")}())`;
  const hasTenant = opts.tenantColumn !== undefined;
  const col = hasTenant ? assertSqlIdentifier(opts.tenantColumn, "policy.tenantColumn") : undefined;
  const systemEq =
    col !== undefined
      ? `(SELECT app.scope_kind()) = 'system' AND ${col} = (SELECT app.current_tenant_id()) AND ${sysProof}`
      : `(SELECT app.scope_kind()) = 'system' AND ${sysProof}`;
  const kindsSql =
    opts.workerScopeKinds !== undefined
      ? `(SELECT app.scope_kind()) IN (${opts.workerScopeKinds.map(scopeKindLiteral).join(", ")})`
      : undefined;
  const workerPred = kindsSql ?? systemEq;

  const list: PolicyDef[] = [
    {
      name: `${table}_worker_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: workerPred,
    },
  ];
  if (opts.workerInsert) {
    list.push({
      name: `${table}_worker_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_worker"],
      withCheck: workerPred,
    });
  }
  if (opts.auditWrite) {
    list.push(
      {
        name: `${table}_audit_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["audit_writer"],
        using: "true",
      },
      {
        name: `${table}_audit_insert`,
        table,
        permissive: true,
        command: "INSERT",
        roles: ["audit_writer"],
        withCheck: "true",
      },
    );
  }
  appendRetentionAndPurge(list, table, {
    ...(opts.retentionAgeExpr !== undefined ? { retentionAgeExpr: opts.retentionAgeExpr } : {}),
    purge: opts.purge ?? false,
    ...(col !== undefined ? { purgeColumn: col } : {}),
  });
  const workerCeilingUsing =
    opts.workerCeilingStyle === "case"
      ? formatCaseCeiling([
          {
            kind: "system",
            predicate:
              col !== undefined
                ? `${col} = (SELECT app.current_tenant_id()) AND ${sysProof}`
                : sysProof,
          },
        ])
      : workerPred;
  list.push(
    {
      name: `${table}_web_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using: "false",
      withCheck: "false",
    },
    {
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: workerCeilingUsing,
      withCheck: opts.workerInsert ? workerPred : "false",
    },
  );
  return list;
}

export interface StandardSinkPoliciesOptions {
  readonly tenantColumn?: string;
  readonly webScopeKinds?: readonly string[];
  readonly workerUpdate?: boolean;
  readonly workerSystemInsert?: boolean;
  readonly retentionAgeExpr?: string;
  readonly purge?: boolean;
  readonly systemProofFunction?: string;
  readonly webProofFunction?: string;
}

/**
 * Synthesizes policies for write-only `sink` / outbox tables: `app_web` gets
 * INSERT-only (restricted by `web_scope_proven()`, `USING (false)` ceiling),
 * while `app_worker` gets worker + audited `system` queue processing access.
 */
export function standardSinkPolicies(
  table: string,
  opts: StandardSinkPoliciesOptions = {},
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const col = assertSqlIdentifier(opts.tenantColumn ?? "tenant_id", "policy.tenantColumn");
  const webProof = `(SELECT ${assertQualifiedFunctionName(opts.webProofFunction ?? "app.web_scope_proven")}())`;
  const sysProof = `(SELECT ${assertQualifiedFunctionName(opts.systemProofFunction ?? "app.system_entry_proven")}())`;
  const webKinds = opts.webScopeKinds ?? ["tenant", "invite"];
  const webInsertCheck = `(SELECT app.scope_kind()) IN (${webKinds.map(scopeKindLiteral).join(", ")}) AND ${col} = (SELECT app.current_tenant_id())`;
  const systemEq = `(SELECT app.scope_kind()) = 'system' AND ${col} = (SELECT app.current_tenant_id()) AND ${sysProof}`;
  const workerOrSystem = `(SELECT app.scope_kind()) = 'worker' OR (${systemEq})`;
  const workerCeiling = formatCaseCeiling([
    { kind: "worker", predicate: "true" },
    { kind: "system", predicate: `${col} = (SELECT app.current_tenant_id()) AND ${sysProof}` },
  ]);

  const list: PolicyDef[] = [
    {
      name: `${table}_web_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck: webInsertCheck,
    },
    {
      name: `${table}_worker_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: workerOrSystem,
    },
  ];
  if (opts.workerUpdate) {
    list.push({
      name: `${table}_worker_update`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["app_worker"],
      using: workerOrSystem,
      withCheck: workerOrSystem,
    });
  }
  if (opts.workerSystemInsert) {
    list.push({
      name: `${table}_worker_system_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_worker"],
      withCheck: systemEq,
    });
  }
  appendRetentionAndPurge(list, table, {
    ...(opts.retentionAgeExpr !== undefined ? { retentionAgeExpr: opts.retentionAgeExpr } : {}),
    purge: opts.purge ?? true,
    purgeColumn: col,
  });
  list.push(
    {
      name: `${table}_web_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_web"],
      using: "false",
      withCheck: `${webProof} AND ${webInsertCheck}`,
    },
    {
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: workerCeiling,
      withCheck: workerCeiling,
    },
  );
  return list;
}

export interface StandardWorldPoliciesOptions {
  readonly readPredicate?: string;
  readonly webScopeKinds?: readonly string[];
  readonly webWriteCheck?: string;
  readonly webInsert?: boolean;
  readonly webUpdate?: boolean;
  readonly webDelete?: boolean;
  readonly workerSelect?: boolean;
  readonly workerInsert?: boolean;
  readonly workerUpdate?: boolean;
  readonly invariantWrite?: boolean;
  readonly systemProofFunction?: string;
  readonly webProofFunction?: string;
}

/**
 * Synthesizes permissive paths + `AS RESTRICTIVE` `web_scope_proven()` /
 * `system_entry_proven()` ceilings for shared-`world` tables (supporting public
 * reads, actor-only companion secrets, `definerOnly` tables, and worker queues).
 */
export function standardWorldPolicies(
  table: string,
  opts: StandardWorldPoliciesOptions = {},
): readonly PolicyDef[] {
  assertSqlIdentifier(table, "policy.table");
  const webProof =
    opts.webProofFunction !== undefined
      ? `(SELECT ${assertQualifiedFunctionName(opts.webProofFunction)}())`
      : DEFAULT_WEB_PROVEN;
  const sysProof =
    opts.systemProofFunction !== undefined
      ? `(SELECT ${assertQualifiedFunctionName(opts.systemProofFunction)}())`
      : DEFAULT_SYSTEM_PROVEN;
  const webKinds = opts.webScopeKinds ?? ["guest", "actor", "user", "tenant"];
  const webKindsSql = `(SELECT app.scope_kind()) IN (${webKinds.map(scopeKindLiteral).join(", ")})`;
  const readPred = opts.readPredicate ?? "true";
  const webCeilingUsing =
    readPred === "true"
      ? `${webProof} AND ${webKindsSql}`
      : `${webProof} AND ${webKindsSql} AND (${readPred})`;
  const webWriteCheck = opts.webWriteCheck ?? "false";

  const list: PolicyDef[] = [
    {
      name: `${table}_web_world_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_web"],
      using: readPred,
    },
  ];
  if (opts.webInsert) {
    list.push({
      name: `${table}_web_world_insert`,
      table,
      permissive: true,
      command: "INSERT",
      roles: ["app_web"],
      withCheck: webWriteCheck,
    });
  }
  if (opts.webUpdate) {
    list.push({
      name: `${table}_web_world_update`,
      table,
      permissive: true,
      command: "UPDATE",
      roles: ["app_web"],
      using: webWriteCheck,
      withCheck: webWriteCheck,
    });
  }
  if (opts.webDelete) {
    list.push({
      name: `${table}_web_world_delete`,
      table,
      permissive: true,
      command: "DELETE",
      roles: ["app_web"],
      using: webWriteCheck,
    });
  }
  if (opts.invariantWrite) {
    list.push(
      {
        name: `${table}_invariant_select`,
        table,
        permissive: true,
        command: "SELECT",
        roles: ["invariant_owner"],
        using: "true",
      },
      {
        name: `${table}_invariant_insert`,
        table,
        permissive: true,
        command: "INSERT",
        roles: ["invariant_owner"],
        withCheck: "true",
      },
      {
        name: `${table}_invariant_update`,
        table,
        permissive: true,
        command: "UPDATE",
        roles: ["invariant_owner"],
        using: "true",
        withCheck: "true",
      },
    );
  }
  list.push({
    name: `${table}_web_scope_ceiling`,
    table,
    permissive: false,
    command: "ALL",
    roles: ["app_web"],
    using: webCeilingUsing,
    withCheck:
      webWriteCheck === "false" ? "false" : `${webProof} AND ${webKindsSql} AND (${webWriteCheck})`,
  });
  if (opts.workerSelect ?? true) {
    const workerCeiling = formatCaseCeiling([
      { kind: "worker", predicate: "true" },
      { kind: "system", predicate: sysProof },
    ]);
    list.push({
      name: `${table}_worker_world_select`,
      table,
      permissive: true,
      command: "SELECT",
      roles: ["app_worker"],
      using: workerCeiling,
    });
    if (opts.workerInsert) {
      list.push({
        name: `${table}_worker_world_insert`,
        table,
        permissive: true,
        command: "INSERT",
        roles: ["app_worker"],
        withCheck: workerCeiling,
      });
    }
    if (opts.workerUpdate) {
      list.push({
        name: `${table}_worker_world_update`,
        table,
        permissive: true,
        command: "UPDATE",
        roles: ["app_worker"],
        using: workerCeiling,
        withCheck: workerCeiling,
      });
    }
    list.push({
      name: `${table}_worker_scope_ceiling`,
      table,
      permissive: false,
      command: "ALL",
      roles: ["app_worker"],
      using: workerCeiling,
      withCheck: opts.workerInsert || opts.workerUpdate ? workerCeiling : "false",
    });
  }
  return list;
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
