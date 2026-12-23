/**
 * Core invariant: Pure, zero-I/O single-database PostgreSQL security and
 * integrity audit engine operating strictly on an introspected
 * `CatalogSnapshot`. Judges access by every role the application's logins can
 * act as, and suggests SQL that runs as printed and clears the finding it is
 * printed for. Zero I/O or `pg` imports.
 */

import type { VerifyCategory, VerifyDiagnostic, VerifySeverity } from "@pgcanon/core";
import {
  indexDropRemediation,
  normalizeTableSet,
  qTable,
  tupleKey,
} from "./catalog-diff-helpers.js";
import {
  type CatalogColumnInfo,
  type CatalogFunctionInfo,
  type CatalogPolicyInfo,
  type CatalogRoleMembershipInfo,
  type CatalogSnapshot,
  type CatalogViewInfo,
  finishDiagnostics,
  isSecurityInvokerView,
  qualifiedName,
  quoteIdent,
  quoteTypeNames,
} from "./catalog-types.js";
import {
  expandRuntimeRoles,
  revokeMembershipSql,
  rolesReachableFrom,
  usableMemberships,
} from "./role-reach.js";
import { parsePinnedSearchPath, searchesTempLast } from "./search-path.js";

export type AuditPreset = "generic" | "supabase";
export type AuditFailOn = "error" | "warning";

export interface AuditCatalogOptions {
  /** Audit rule preset: `"generic"` (default) or `"supabase"` (PostgREST / Supabase schema & role semantics). */
  readonly preset?: AuditPreset | undefined;
  /** Threshold at or above which `report.ok` becomes `false` (default: `"error"`). */
  readonly failOn?: AuditFailOn | undefined;
  /** Additional user schemas to skip during audit. */
  readonly ignoreSchemas?: readonly string[] | undefined;
  /** Tables, views and materialized views to skip, as `schema.name`; a bare `name` means `public.name`. */
  readonly ignoreTables?: readonly string[] | undefined;
  /**
   * Names of columns a role must not set on its own rows (balances, plans, roles, admin flags).
   * Replaces `DEFAULT_SENSITIVE_COLUMN_PATTERNS`; spread that list to extend it.
   */
  readonly sensitiveColumnPatterns?: readonly RegExp[] | undefined;
}

export interface AuditSummary {
  readonly tablesAudited: number;
  readonly viewsAudited: number;
  readonly matviewsAudited: number;
  readonly functionsAudited: number;
}

export interface AuditReport {
  readonly ok: boolean;
  readonly preset: AuditPreset;
  readonly failOn: AuditFailOn;
  readonly serverVersionNum: number;
  readonly database: string | undefined;
  readonly auditedSchemas: readonly string[];
  /** The application roles whose access was judged, with every role they can act as. */
  readonly inspectedRoles: readonly string[];
  readonly summary: AuditSummary;
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
}

/** Platform-managed schemas excluded by default under `--preset supabase`. */
const SUPABASE_MANAGED_SCHEMAS: readonly string[] = [
  "_analytics",
  "_realtime",
  "auth",
  "cron",
  "extensions",
  "graphql",
  "graphql_public",
  "net",
  "pgbouncer",
  "pgmq",
  "pgsodium",
  "pgsodium_masks",
  "realtime",
  "repack",
  "storage",
  "supabase_functions",
  "supabase_migrations",
  "vault",
];

/** Administration roles of managed PostgreSQL hosts, which are not an application's own. */
export const MANAGED_INFRA_ROLES: ReadonlySet<string> = new Set([
  "alloydbadmin",
  "authenticator",
  "azure_pg_admin",
  "cloudsqladmin",
  "cloudsqlsuperuser",
  "dashboard_user",
  "doadmin",
  "neon_superuser",
  "pgbouncer",
  "postgres",
  "railway",
  "rds_superuser",
  "rdsadmin",
  "service_role",
  "supabase_admin",
  "supabase_auth_admin",
  "supabase_etl_admin",
  "supabase_functions_admin",
  "supabase_read_only_user",
  "supabase_realtime_admin",
  "supabase_replication_admin",
  "supabase_storage_admin",
]);

/** The roles PostgREST runs requests as: never LOGIN, always the application's. */
export const SUPABASE_API_ROLES: ReadonlySet<string> = new Set(["anon", "authenticated"]);

/**
 * Names of columns that hold money, plans, or authorization, matched whole and in any case.
 * An UPDATE grant on one lets a role that may edit its own row raise its own balance or rights.
 */
export const DEFAULT_SENSITIVE_COLUMN_PATTERNS: readonly RegExp[] = [
  /^(?:credits?|credit_balance|balance|balance_cents|wallet_balance)$/i,
  /^(?:plan|plan_id|plan_tier|tier|subscription_tier|subscription_status|billing_status)$/i,
  /^(?:role|roles|user_role|account_role|permissions?|entitlements?|scopes?)$/i,
  /^(?:is_admin|is_superuser|is_staff|is_owner|is_pro|is_paid|admin)$/i,
  /^(?:stripe_customer_id|stripe_subscription_id|quota|usage_limit)$/i,
];

/** Predefined roles that give their members data access no table's own grants show. */
const PREDEFINED_DATA_ROLES: ReadonlySet<string> = new Set([
  "pg_read_all_data",
  "pg_write_all_data",
]);

/**
 * The owner-only secret tables that `emitBootstrapSql` creates, with their owners. They
 * enable RLS with no policies and no FORCE on purpose: only their owner's `SECURITY DEFINER`
 * functions read them, and RLS denies every other role a second time.
 */
const PGCANON_SECRET_TABLES: ReadonlyMap<string, string> = new Map([
  ["app._scope_secret", "invariant_owner"],
  ["app._system_audit_secret", "audit_writer"],
]);

type RowCommand = "SELECT" | "INSERT" | "UPDATE" | "DELETE";
const ROW_COMMANDS: readonly RowCommand[] = ["SELECT", "INSERT", "UPDATE", "DELETE"];

/** A table or partition, in the one shape every table rule reads. */
interface AuditRelation {
  readonly schema: string;
  readonly name: string;
  readonly qname: string;
  readonly quoted: string;
  readonly owner: string | undefined;
  readonly rlsEnabled: boolean;
  readonly rlsForced: boolean;
  readonly publicGrants: "table" | "column" | undefined;
  /** Every non-owner grantee in the ACLs, or `undefined` when the snapshot does not record them. */
  readonly grantees: readonly string[] | undefined;
  readonly unlogged: boolean;
  readonly partitioned: boolean;
  readonly foreign: boolean;
  /** `tupleKey` of the partitioned table this is a partition of. */
  readonly parent: string | undefined;
  /** For a partition, the runtime roles that can use it without going through its parent. */
  readonly directUsers: readonly string[];
}

interface AuditContext {
  readonly snapshot: CatalogSnapshot;
  readonly preset: AuditPreset;
  readonly sensitivePatterns: readonly RegExp[];
  readonly isAudited: (schema: string, relation?: string) => boolean;
  /** Application roles and every role they can act as. */
  readonly inspected: readonly string[];
  /** Superusers and BYPASSRLS roles: policies and most grants never apply to them. */
  readonly aboveRls: ReadonlySet<string>;
  /** Superusers and CREATEROLE roles. */
  readonly administrators: ReadonlySet<string>;
  /** Roles without a login that no login but an administrator can act as. */
  readonly dormant: ReadonlySet<string>;
  readonly memberships: readonly CatalogRoleMembershipInfo[];
  /** The role and those whose privileges it has without `SET ROLE`. */
  readonly privilegesOf: (role: string) => ReadonlySet<string>;
  readonly canUseSchema: (role: string, schema: string) => boolean;
  /** Every table and partition in the snapshot, audited or not, by `tupleKey(schema, name)`. */
  readonly relations: ReadonlyMap<string, AuditRelation>;
  readonly policies: ReadonlyMap<string, readonly CatalogPolicyInfo[]>;
  readonly columns: ReadonlyMap<string, readonly CatalogColumnInfo[]>;
  readonly secretTables: ReadonlySet<AuditRelation>;
  readonly report: (
    severity: VerifySeverity,
    code: string,
    object: string,
    message: string,
    remediationSql: string,
    category?: VerifyCategory,
  ) => void;
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

function auditRelations(snapshot: CatalogSnapshot): ReadonlyMap<string, AuditRelation> {
  const out = new Map<string, AuditRelation>();
  for (const t of [...snapshot.tables, ...snapshot.partitions]) {
    out.set(tupleKey(t.schema, t.name), {
      schema: t.schema,
      name: t.name,
      qname: qualifiedName(t.schema, t.name),
      quoted: qTable(t.schema, t.name),
      owner: t.owner,
      rlsEnabled: t.rlsEnabled,
      rlsForced: t.rlsForced,
      publicGrants: t.hasPublicGrants
        ? "table"
        : t.hasPublicColumnGrants === true
          ? "column"
          : undefined,
      grantees: t.nonOwnerGrantees,
      unlogged: t.persistence === "u",
      partitioned: t.isPartitioned === true,
      foreign: "isForeign" in t && t.isForeign === true,
      parent: "parentName" in t ? tupleKey(t.parentSchema, t.parentName) : undefined,
      directUsers: "directAppGrants" in t ? t.directAppGrants : [],
    });
  }
  return out;
}

function byTable<T extends { readonly schema: string; readonly table: string }>(
  items: readonly T[],
): ReadonlyMap<string, readonly T[]> {
  const out = new Map<string, T[]>();
  for (const item of items) {
    const key = tupleKey(item.schema, item.table);
    const list = out.get(key);
    if (list === undefined) out.set(key, [item]);
    else list.push(item);
  }
  return out;
}

/** Schema, name, columns and the presence of its owner role identify a bootstrap secret table. */
function isPgcanonSecretTable(
  snapshot: CatalogSnapshot,
  rel: AuditRelation,
  cols: readonly CatalogColumnInfo[],
): boolean {
  const owner = PGCANON_SECRET_TABLES.get(rel.qname);
  if (owner === undefined || !snapshot.roles.some((r) => r.name === owner)) return false;
  const columns = cols
    .map((c) => `${c.name}:${c.pgType}:${c.notNull}:${c.hasDefault}:${c.generated}`)
    .sort();
  return (
    columns.length === 2 &&
    columns[0] === "id:smallint:true:false:false" &&
    columns[1] === "secret:bytea:true:false:false"
  );
}

function buildContext(
  snapshot: CatalogSnapshot,
  options: AuditCatalogOptions | undefined,
  diagnostics: VerifyDiagnostic[],
): AuditContext {
  const preset = options?.preset ?? "generic";
  const ignoredSchemas = new Set([
    ...(preset === "supabase" ? SUPABASE_MANAGED_SCHEMAS : []),
    ...(options?.ignoreSchemas ?? []),
  ]);
  const ignoredTables = normalizeTableSet(options?.ignoreTables, "public");
  const auditedSchemas = new Set(snapshot.schemas.filter((s) => !ignoredSchemas.has(s)));

  const administrators = new Set(
    snapshot.roles.filter((r) => r.superuser || r.createRole).map((r) => r.name),
  );
  const memberships = usableMemberships(
    snapshot.trackedMemberships ?? snapshot.runtimeMemberships,
    administrators,
  );
  const inherited = memberships.filter((m) => m.inheritOption !== false);
  const inspected = expandRuntimeRoles(snapshot.runtimeRoles, memberships, administrators);
  const logins = snapshot.roles.filter((r) => r.login && !administrators.has(r.name));
  const usable = rolesReachableFrom([...inspected, ...logins.map((r) => r.name)], memberships);
  const privilegeCache = new Map<string, ReadonlySet<string>>();
  const usage = new Map((snapshot.schemaDetails ?? []).map((s) => [s.name, s]));

  const relations = auditRelations(snapshot);
  const columns = byTable(snapshot.columns);

  return {
    snapshot,
    preset,
    sensitivePatterns: options?.sensitiveColumnPatterns ?? DEFAULT_SENSITIVE_COLUMN_PATTERNS,
    isAudited: (schema, relation) =>
      auditedSchemas.has(schema) &&
      (relation === undefined || !ignoredTables.has(qualifiedName(schema, relation))),
    inspected,
    aboveRls: new Set(snapshot.roles.filter((r) => r.superuser || r.bypassRls).map((r) => r.name)),
    administrators,
    dormant: new Set(
      snapshot.roles.filter((r) => !r.login && !usable.has(r.name)).map((r) => r.name),
    ),
    memberships,
    privilegesOf: (role) => {
      const cached = privilegeCache.get(role);
      if (cached !== undefined) return cached;
      const reached = rolesReachableFrom([role], inherited);
      privilegeCache.set(role, reached);
      return reached;
    },
    canUseSchema: (role, schema) => {
      const info = usage.get(schema);
      return info === undefined || info.hasPublicUsage || info.usageByRole[role] !== false;
    },
    relations,
    policies: byTable(snapshot.policies),
    columns,
    secretTables: new Set(
      [...relations]
        .filter(([key, rel]) => isPgcanonSecretTable(snapshot, rel, columns.get(key) ?? []))
        .map(([, rel]) => rel),
    ),
    report: (severity, code, object, message, remediationSql, category = "security") => {
      diagnostics.push({ severity, category, code, object, message, remediationSql });
    },
  };
}

// ---------------------------------------------------------------------------
// Access: who can use a relation, and which REVOKE takes that away
// ---------------------------------------------------------------------------

/** Of `roles`, those a relation's own rules and grants must hold back. */
function heldBack(
  ctx: AuditContext,
  schema: string,
  owner: string | undefined,
  roles: Iterable<string>,
): readonly string[] {
  return [...new Set(roles)]
    .filter((r) => r !== owner && !ctx.aboveRls.has(r) && ctx.canUseSchema(r, schema))
    .sort();
}

function rolesWithFlag(flags: Readonly<Record<string, boolean>> | undefined): readonly string[] {
  return Object.keys(flags ?? {}).filter((role) => flags?.[role] === true);
}

function holdsTablePrivilege(
  ctx: AuditContext,
  rel: AuditRelation,
  role: string,
  privilege: string | undefined,
): boolean {
  const { tablePrivs, anyColumnPrivs } = ctx.snapshot.privileges;
  return [tablePrivs[rel.qname]?.[role], anyColumnPrivs[rel.qname]?.[role]].some((flags) =>
    privilege === undefined
      ? Object.values(flags ?? {}).some(Boolean)
      : flags?.[privilege] === true,
  );
}

/**
 * The roles that can use a table directly: inspected roles by their effective privileges, and
 * any other grantee except those no login can act as, such as the owners of SECURITY DEFINER
 * functions. Before the application's logins exist, those count too.
 */
function tableUsers(ctx: AuditContext, rel: AuditRelation): readonly string[] {
  const inspected = ctx.inspected.filter(
    (role) => holdsTablePrivilege(ctx, rel, role, undefined) || rel.directUsers.includes(role),
  );
  const others = (rel.grantees ?? []).filter(
    (g) =>
      g !== "PUBLIC" &&
      !MANAGED_INFRA_ROLES.has(g) &&
      !ctx.inspected.includes(g) &&
      !(ctx.inspected.length > 0 && ctx.dormant.has(g)),
  );
  return heldBack(ctx, rel.schema, rel.owner, [...inspected, ...others]);
}

/** Whether any audited role can reach what `PUBLIC` holds in a schema. */
function publicReaches(ctx: AuditContext, schema: string): boolean {
  return ctx.inspected.length === 0 || ctx.inspected.some((r) => ctx.canUseSchema(r, schema));
}

/**
 * The statements that take `privileges` on `target` away from `roles`, naming the roles that
 * hold the grant: a role that has access through a group or through `PUBLIC` has nothing of its
 * own to revoke, and one that has it through a predefined role loses that membership instead.
 */
function revokeSql(
  ctx: AuditContext,
  privileges: string,
  target: string,
  grantees: readonly string[] | undefined,
  roles: readonly string[],
  fromPublic: boolean,
): string {
  const holders = new Set<string>(fromPublic ? ["PUBLIC"] : []);
  const unexplained: string[] = [];
  for (const role of roles) {
    const granted =
      grantees === undefined
        ? [role]
        : grantees.filter((g) => g === "PUBLIC" || ctx.privilegesOf(role).has(g));
    if (granted.length === 0) unexplained.push(role);
    for (const g of granted) holders.add(g);
  }
  const predefined = ctx.memberships.filter(
    (m) =>
      PREDEFINED_DATA_ROLES.has(m.granted) &&
      unexplained.some((r) => r === m.granted || ctx.privilegesOf(r).has(m.member)),
  );
  if (holders.size === 0 && predefined.length === 0) {
    for (const role of roles) holders.add(role);
  }
  const statements = predefined.map(revokeMembershipSql);
  if (holders.size > 0) {
    const from = [...holders].sort().map((g) => (g === "PUBLIC" ? "PUBLIC" : quoteIdent(g)));
    statements.unshift(`REVOKE ${privileges} ON ${target} FROM ${from.join(", ")};`);
  }
  return statements.join(" ");
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

function normalizeExpr(raw: string): string {
  let s = raw.trim().replace(/\s+/g, " ").toLowerCase();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < s.length - 1; i += 1) {
      const ch = s[i];
      if (ch === "(") depth += 1;
      else if (ch === ")") depth -= 1;
      if (depth === 0) {
        wrapsWhole = false;
        break;
      }
    }
    if (!wrapsWhole) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

const TAUTOLOGIES: ReadonlySet<string> = new Set([
  "true",
  "'t'::boolean",
  "true::boolean",
  "not false",
  "1 = 1",
  "1=1",
  "true = true",
]);

/** Whether a deparsed policy predicate lets every row through. */
export function isTautologyPredicate(expr: string | null): boolean {
  return expr !== null && TAUTOLOGIES.has(normalizeExpr(expr));
}

/** The predicates a policy applies to one command: to the rows it reads, then to those it writes. */
function policyPredicates(
  pol: CatalogPolicyInfo,
  command: RowCommand,
): { readonly rows?: string | null; readonly newRows?: string | null } | undefined {
  if (pol.command !== "ALL" && pol.command !== command) return undefined;
  return {
    ...(command !== "INSERT" ? { rows: pol.qual } : {}),
    ...(command === "INSERT" || command === "UPDATE" ? { newRows: pol.withCheck ?? pol.qual } : {}),
  };
}

function policyApplies(ctx: AuditContext, pol: CatalogPolicyInfo, role: string): boolean {
  return (
    pol.roles.includes("public") || pol.roles.some((target) => ctx.privilegesOf(role).has(target))
  );
}

/** Whether RLS lets `role` run `command` on some row; a table without RLS always does. */
function policiesAllow(
  ctx: AuditContext,
  rel: AuditRelation,
  role: string,
  command: RowCommand,
): boolean {
  return (
    !rel.rlsEnabled ||
    (ctx.policies.get(tupleKey(rel.schema, rel.name)) ?? []).some(
      (pol) =>
        pol.permissive &&
        policyPredicates(pol, command) !== undefined &&
        policyApplies(ctx, pol, role),
    )
  );
}

/**
 * The commands a permissive policy leaves unlimited for some of `roles`: its predicate lets
 * every row through, and no restrictive policy limits the same rows for that role.
 */
function unlimitedCommands(
  ctx: AuditContext,
  pol: CatalogPolicyInfo,
  restrictive: readonly CatalogPolicyInfo[],
  roles: readonly string[],
): readonly RowCommand[] {
  return ROW_COMMANDS.filter((command) => {
    const own = policyPredicates(pol, command);
    return (["rows", "newRows"] as const).some((clause) => {
      if (!isTautologyPredicate(own?.[clause] ?? null)) return false;
      return !roles.every((role) =>
        restrictive.some((limit) => {
          const predicate = policyPredicates(limit, command)?.[clause] ?? null;
          return (
            predicate !== null &&
            !isTautologyPredicate(predicate) &&
            (role === "PUBLIC" ? limit.roles.includes("public") : policyApplies(ctx, limit, role))
          );
        }),
      );
    });
  });
}

function checkPolicies(ctx: AuditContext, rel: AuditRelation, users: readonly string[]): void {
  const policies = ctx.policies.get(tupleKey(rel.schema, rel.name)) ?? [];
  const restrictive = policies.filter((pol) => !pol.permissive);
  for (const pol of policies) {
    if (!pol.permissive) continue;
    const forEveryone = pol.roles.includes("public");
    const targets = forEveryone
      ? ["PUBLIC"]
      : pol.roles.filter(
          (role) =>
            !ctx.aboveRls.has(role) &&
            !MANAGED_INFRA_ROLES.has(role) &&
            (ctx.inspected.includes(role) ||
              (ctx.preset === "supabase" && SUPABASE_API_ROLES.has(role))),
        );
    if (targets.length === 0) continue;
    const judged = forEveryone && users.length > 0 ? users : targets;
    const unlimited = unlimitedCommands(ctx, pol, restrictive, judged);
    if (unlimited.length === 0) continue;

    const readsOnly = unlimited.every((command) => command === "SELECT");
    const clauses = [
      ...(isTautologyPredicate(pol.qual) ? [`USING (${pol.qual})`] : []),
      ...(isTautologyPredicate(pol.withCheck) ? [`WITH CHECK (${pol.withCheck})`] : []),
    ];
    ctx.report(
      readsOnly ? "warning" : "error",
      readsOnly ? "AUDIT_PERMISSIVE_TRUE_SELECT_POLICY" : "AUDIT_PERMISSIVE_TRUE_POLICY",
      `${rel.qname}.${pol.name}`,
      `Permissive ${pol.command} policy "${pol.name}" on "${rel.qname}" does not limit ${unlimited.join(", ")} for ${targets.join(", ")}: ${clauses.join(" ")}.`,
      `DROP POLICY ${quoteIdent(pol.name)} ON ${rel.quoted}; -- then recreate it with a tenant or owner predicate`,
    );
  }
}

// ---------------------------------------------------------------------------
// Tables and partitions
// ---------------------------------------------------------------------------

/** Whether the table, or a partitioned table above it, has RLS. */
function hasRlsAbove(ctx: AuditContext, rel: AuditRelation): boolean {
  for (let at: AuditRelation | undefined = rel; at !== undefined; ) {
    if (at.rlsEnabled) return true;
    at = at.parent === undefined ? undefined : ctx.relations.get(at.parent);
  }
  return false;
}

function checkRls(ctx: AuditContext, rel: AuditRelation, users: readonly string[]): void {
  const exposedTo = [...(rel.publicGrants !== undefined ? ["PUBLIC"] : []), ...users];
  const enable = `ALTER TABLE ${rel.quoted} ENABLE ROW LEVEL SECURITY;`;

  if (rel.parent !== undefined) {
    if (rel.rlsEnabled) return;
    const parent = ctx.relations.get(rel.parent);
    const around =
      parent !== undefined && hasRlsAbove(ctx, parent)
        ? `, around the policies of "${parent.qname}"`
        : "";
    const revoke = revokeSql(
      ctx,
      "ALL",
      `TABLE ${rel.quoted}`,
      rel.grantees,
      users,
      rel.publicGrants !== undefined,
    );
    ctx.report(
      "error",
      "AUDIT_PARTITION_DIRECT_EXPOSURE",
      rel.qname,
      `Partition "${rel.qname}" has no row-level security and can be used directly by ${exposedTo.join(", ")}${around}.`,
      // A foreign table cannot have RLS; revoking the direct grants is the whole fix.
      rel.foreign ? revoke : `${revoke} ${enable}`,
    );
    return;
  }

  if (!rel.rlsEnabled) {
    const reach =
      exposedTo.length > 0
        ? ` (accessible to: ${exposedTo.join(", ")})`
        : ctx.preset === "supabase"
          ? " (exposed via PostgREST when schema is published)"
          : " (no inspected role can use it yet)";
    ctx.report(
      ctx.preset === "supabase" || exposedTo.length > 0 ? "error" : "warning",
      "AUDIT_RLS_DISABLED",
      rel.qname,
      `Table "${rel.qname}" does not have Row Level Security enabled${reach}.`,
      enable,
    );
    return;
  }

  if (!rel.rlsForced) {
    const actors = ctx.inspected.filter(
      (role) =>
        !ctx.aboveRls.has(role) &&
        rel.owner !== undefined &&
        rolesReachableFrom([role], ctx.memberships).has(rel.owner),
    );
    ctx.report(
      "warning",
      "AUDIT_RLS_NOT_FORCED",
      rel.qname,
      `Table "${rel.qname}" enables RLS without FORCE ROW LEVEL SECURITY, so its owner "${rel.owner}" bypasses its policies${actors.length > 0 ? ` (${actors.join(", ")} can act as the owner)` : ""}.`,
      `ALTER TABLE ${rel.quoted} FORCE ROW LEVEL SECURITY;`,
    );
  }
  if ((ctx.policies.get(tupleKey(rel.schema, rel.name)) ?? []).length === 0) {
    ctx.report(
      "warning",
      "AUDIT_RLS_NO_POLICIES",
      rel.qname,
      `Table "${rel.qname}" has RLS enabled but no policies, so every role except its owner and BYPASSRLS roles is denied; this may be intended.`,
      `-- Intended if only the owner and BYPASSRLS roles may use ${rel.quoted}. Otherwise add policies that grant exactly the access each role needs.`,
    );
  }
}

function checkAnonWrites(ctx: AuditContext, rel: AuditRelation): void {
  const held = ["INSERT", "UPDATE", "DELETE", "TRUNCATE"].filter((privilege) =>
    holdsTablePrivilege(ctx, rel, "anon", privilege),
  );
  if (held.length === 0) return;
  const reachable =
    ctx.canUseSchema("anon", rel.schema) &&
    ROW_COMMANDS.some((cmd) => held.includes(cmd) && policiesAllow(ctx, rel, "anon", cmd));
  const why = reachable
    ? ""
    : !ctx.canUseSchema("anon", rel.schema)
      ? `; it cannot use schema "${rel.schema}" today, and these grants would apply the day it can`
      : held.includes("TRUNCATE")
        ? "; RLS denies it rows, but TRUNCATE ignores RLS"
        : "; only RLS denies it rows";
  ctx.report(
    reachable ? "error" : "warning",
    "AUDIT_ANON_WRITE_GRANT",
    rel.qname,
    `Unauthenticated role "anon" holds ${held.join(", ")} privileges on table "${rel.qname}"${why}.`,
    revokeSql(ctx, held.join(", "), `TABLE ${rel.quoted}`, rel.grantees, ["anon"], false),
  );
}

function checkSensitiveColumns(ctx: AuditContext, rel: AuditRelation): void {
  const { tablePrivs, columnPrivs } = ctx.snapshot.privileges;
  const writers = heldBack(ctx, rel.schema, rel.owner, ctx.inspected).filter(
    (role) => !MANAGED_INFRA_ROLES.has(role) && policiesAllow(ctx, rel, role, "UPDATE"),
  );
  if (writers.length === 0) return;
  for (const col of ctx.columns.get(tupleKey(rel.schema, rel.name)) ?? []) {
    if (col.generated) continue;
    if (!ctx.sensitivePatterns.some((re) => col.name.search(re) !== -1)) continue;
    const wholeTable = writers.filter((r) => tablePrivs[rel.qname]?.[r]?.["UPDATE"] === true);
    const roles = writers.filter(
      (r) =>
        wholeTable.includes(r) || columnPrivs[rel.qname]?.[r]?.UPDATE.includes(col.name) === true,
    );
    if (roles.length === 0) continue;
    const revoke = revokeSql(
      ctx,
      wholeTable.length > 0 ? "UPDATE" : `UPDATE (${quoteIdent(col.name)})`,
      `TABLE ${rel.quoted}`,
      rel.grantees,
      roles,
      false,
    );
    ctx.report(
      ctx.preset === "supabase" ? "error" : "warning",
      "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN",
      `${rel.qname}.${col.name}`,
      `${roles.join(", ")} can UPDATE "${rel.qname}.${col.name}", whose name suggests a balance, plan, or right${rel.rlsEnabled ? ": a policy lets them update rows, and a policy cannot protect single columns" : ", and the table has no RLS"}.`,
      wholeTable.length > 0
        ? `${revoke} -- then GRANT UPDATE (column, ...) on only the columns these roles may change`
        : revoke,
    );
  }
}

/** Reports what breaks the custody of a bootstrap secret table, each with the SQL that restores it. */
function checkPgcanonSecretTable(ctx: AuditContext, rel: AuditRelation): void {
  const owner = PGCANON_SECRET_TABLES.get(rel.qname) ?? "";
  const report = (severity: VerifySeverity, problem: string, sql: string): void =>
    ctx.report(
      severity,
      "AUDIT_PGCANON_SECRET_TABLE",
      rel.qname,
      `pgcanon's secret table "${rel.qname}" ${problem}.`,
      sql,
    );
  if (rel.owner !== owner) {
    report(
      "error",
      `is owned by "${rel.owner}", not "${owner}"`,
      `ALTER TABLE ${rel.quoted} OWNER TO ${quoteIdent(owner)};`,
    );
  }
  if (!rel.rlsEnabled) {
    report(
      "error",
      "has row-level security disabled",
      `ALTER TABLE ${rel.quoted} ENABLE ROW LEVEL SECURITY;`,
    );
  }
  if (rel.rlsForced) {
    report(
      "error",
      "forces row-level security on its owner, so the scope functions cannot read it",
      `ALTER TABLE ${rel.quoted} NO FORCE ROW LEVEL SECURITY;`,
    );
  }
  const grantees = new Set([
    ...(rel.publicGrants !== undefined ? ["PUBLIC"] : []),
    ...(rel.grantees ?? []).filter((g) => g !== owner),
  ]);
  if (grantees.size > 0) {
    const names = [...grantees].sort();
    report(
      "error",
      `has grants to ${names.join(", ")}`,
      `REVOKE ALL ON TABLE ${rel.quoted} FROM ${names.map((g) => (g === "PUBLIC" ? g : quoteIdent(g))).join(", ")};`,
    );
  }
  for (const pol of ctx.policies.get(tupleKey(rel.schema, rel.name)) ?? []) {
    report(
      "error",
      `has a policy "${pol.name}", which can show the secret to other roles`,
      `DROP POLICY ${quoteIdent(pol.name)} ON ${rel.quoted};`,
    );
  }
  for (const trg of ctx.snapshot.triggers) {
    if (trg.schema !== rel.schema || trg.table !== rel.name) continue;
    report(
      "error",
      `has a trigger "${trg.name}", which can copy the secret out when it rotates`,
      `DROP TRIGGER ${quoteIdent(trg.name)} ON ${rel.quoted};`,
    );
  }
  for (const m of ctx.memberships) {
    if (m.granted !== owner) continue;
    if (ctx.snapshot.roles.some((r) => r.name === m.member && r.superuser)) continue;
    const byApplication = ctx.inspected.includes(m.member) && !ctx.administrators.has(m.member);
    report(
      byApplication ? "error" : "warning",
      `can be read by "${m.member}", a member of its owner "${owner}"`,
      revokeMembershipSql(m),
    );
  }
}

function checkRelation(ctx: AuditContext, rel: AuditRelation): void {
  // A partitioned table has no storage of its own; its partitions are judged one by one.
  if (rel.unlogged && !rel.partitioned) {
    ctx.report(
      "warning",
      "AUDIT_UNLOGGED_TABLE",
      rel.qname,
      `Table "${rel.qname}" is UNLOGGED (automatically truncated after an unclean shutdown and excluded from replication).`,
      `ALTER TABLE ${rel.quoted} SET LOGGED;`,
      "integrity",
    );
  }
  if (ctx.secretTables.has(rel)) {
    checkPgcanonSecretTable(ctx, rel);
    return;
  }
  const users = tableUsers(ctx, rel);
  // A partition nobody can name directly is read through its parent, under the parent's policies.
  if (rel.parent !== undefined && users.length === 0 && rel.publicGrants === undefined) return;

  checkRls(ctx, rel, users);
  if (rel.publicGrants !== undefined && (rel.parent === undefined || rel.rlsEnabled)) {
    const reachable = publicReaches(ctx, rel.schema);
    ctx.report(
      reachable ? "error" : "warning",
      "AUDIT_PUBLIC_TABLE_GRANT",
      rel.qname,
      `Table "${rel.qname}" has direct ${rel.publicGrants} privilege grants to PUBLIC${reachable ? "" : `; no inspected role can use schema "${rel.schema}" today`}.`,
      `REVOKE ALL ON TABLE ${rel.quoted} FROM PUBLIC;`,
    );
  }
  checkAnonWrites(ctx, rel);
  checkPolicies(ctx, rel, users);
  checkSensitiveColumns(ctx, rel);
}

// ---------------------------------------------------------------------------
// Views and materialized views
// ---------------------------------------------------------------------------

/** Whether a view that reads `rel` as `owner` skips the row-level security on it. */
function ownerReadsAroundRls(ctx: AuditContext, owner: string, rel: AuditRelation): boolean {
  if (!hasRlsAbove(ctx, rel)) return false;
  // Only policies on the relation that is named apply, and never to an owner without FORCE.
  if (!rel.rlsEnabled || ctx.aboveRls.has(owner)) return true;
  if (!ctx.snapshot.roles.some((r) => r.name === owner)) return true;
  return !rel.rlsForced && rel.owner !== undefined && ctx.privilegesOf(owner).has(rel.owner);
}

/**
 * The views through which reading `start` reads tables as a view's owner, each with those
 * tables. A `security_invoker` view inside another view reads as that view's owner.
 */
function tablesReadAsOwner(
  ctx: AuditContext,
  views: ReadonlyMap<string, CatalogViewInfo>,
  start: CatalogViewInfo,
): ReadonlyMap<CatalogViewInfo, ReadonlySet<string>> {
  const found = new Map<CatalogViewInfo, Set<string>>();
  const seen = new Set<string>();
  const visit = (view: CatalogViewInfo, outer: CatalogViewInfo | undefined): void => {
    const acting = isSecurityInvokerView(view.reloptions) ? outer : view;
    const step = tupleKey(view.schema, view.name, acting?.schema ?? "", acting?.name ?? "");
    if (seen.has(step)) return;
    seen.add(step);
    // A snapshot that does not record what a view reads cannot clear it.
    if (acting !== undefined && view.reads === undefined) found.set(acting, new Set());
    for (const read of view.reads ?? []) {
      const key = tupleKey(read.schema, read.name);
      const nested = views.get(key);
      if (nested !== undefined) visit(nested, acting);
      const rel = ctx.relations.get(key);
      if (acting === undefined || rel === undefined) continue;
      // PostgREST serves views whatever their grants say today, and most Supabase tables are
      // meant to have RLS, so that preset asks for security_invoker on every view of a table.
      if (ctx.preset !== "supabase" && !ownerReadsAroundRls(ctx, acting.owner, rel)) continue;
      const tables = found.get(acting) ?? new Set<string>();
      tables.add(rel.qname);
      found.set(acting, tables);
    }
  };
  visit(start, undefined);
  return found;
}

function checkViews(ctx: AuditContext): number {
  const views = new Map(ctx.snapshot.views.map((v) => [tupleKey(v.schema, v.name), v]));
  const findings = new Map<
    CatalogViewInfo,
    { readonly readers: Set<string>; readonly tables: Set<string> }
  >();
  let audited = 0;
  for (const view of ctx.snapshot.views) {
    if (!ctx.isAudited(view.schema, view.name)) continue;
    audited += 1;
    const readers = [
      ...(view.hasPublicGrants === true ? ["PUBLIC"] : []),
      ...heldBack(ctx, view.schema, view.owner, [
        ...rolesWithFlag(view.selectByRole),
        ...rolesWithFlag(view.writeByRole),
      ]),
    ];
    if (readers.length === 0 && ctx.preset !== "supabase") continue;
    for (const [culprit, tables] of tablesReadAsOwner(ctx, views, view)) {
      const finding = findings.get(culprit) ?? { readers: new Set(), tables: new Set() };
      for (const r of readers) finding.readers.add(r);
      for (const t of tables) finding.tables.add(t);
      findings.set(culprit, finding);
    }
  }
  for (const [view, { readers, tables }] of findings) {
    const qname = qualifiedName(view.schema, view.name);
    const what = tables.size > 0 ? [...tables].sort().join(", ") : "its tables";
    ctx.report(
      "error",
      "AUDIT_VIEW_SECURITY_DEFINER",
      qname,
      `View "${qname}" reads ${what} as its owner "${view.owner}" (security_invoker is not enabled), not under the reader's own row-level security${readers.size > 0 ? `, for ${[...readers].sort().join(", ")}` : ""}.`,
      `ALTER VIEW ${qTable(view.schema, view.name)} SET (security_invoker = true);`,
    );
  }
  return audited;
}

function checkMatviews(ctx: AuditContext): number {
  const withRls = new Set(
    [...ctx.relations.values()].filter((rel) => hasRlsAbove(ctx, rel)).map((rel) => rel.qname),
  );
  let audited = 0;
  for (const mv of ctx.snapshot.matviews) {
    if (!ctx.isAudited(mv.schema, mv.name)) continue;
    audited += 1;
    const readers = heldBack(ctx, mv.schema, mv.owner, rolesWithFlag(mv.selectByRole));
    const isPublic = mv.hasPublicGrants === true;
    if (!isPublic && readers.length === 0) continue;
    const sources = mv.referencedTables.filter((t) => withRls.has(t));
    if (sources.length === 0 && ctx.preset !== "supabase") continue;
    const qname = qualifiedName(mv.schema, mv.name);
    ctx.report(
      "error",
      "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
      qname,
      `Materialized view "${qname}" is readable by ${[...(isPublic ? ["PUBLIC"] : []), ...readers].join(", ")} and cannot enforce RLS${sources.length > 0 ? ` (copies rows of: ${sources.join(", ")})` : ""}.`,
      revokeSql(
        ctx,
        "SELECT",
        `TABLE ${qTable(mv.schema, mv.name)}`,
        mv.nonOwnerGrantees,
        readers,
        isPublic,
      ),
    );
  }
  return audited;
}

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

function quotedSignature(fn: CatalogFunctionInfo): string {
  return `${qTable(fn.schema, fn.name)}(${quoteTypeNames(fn.identityArgs)})`;
}

function checkFunctions(ctx: AuditContext): number {
  const temp = ctx.snapshot.databaseTempPrivs;
  const tempUsers =
    temp?.publicHasTemp === true
      ? ["any role"]
      : ctx.inspected.filter(
          (r) => temp?.byRole[r] === true && !ctx.administrators.has(r) && !ctx.aboveRls.has(r),
        );
  let audited = 0;
  for (const fn of ctx.snapshot.functions) {
    if (!ctx.isAudited(fn.schema)) continue;
    audited += 1;
    if (!fn.securityDefiner) continue;
    const signature = `${qualifiedName(fn.schema, fn.name)}(${fn.identityArgs})`;
    const quoted = quotedSignature(fn);

    const pinned = parsePinnedSearchPath(fn.proconfig);
    const ownSchemas = (pinned ?? []).filter((s) => s !== "pg_catalog" && s !== "pg_temp");
    const setPath = (schemas: readonly string[]): string =>
      `ALTER ROUTINE ${quoted} SET search_path = ${[...schemas, "pg_temp"].map(quoteIdent).join(", ")};`;
    if (pinned === undefined) {
      ctx.report(
        "error",
        "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH",
        signature,
        `SECURITY DEFINER function "${signature}" (owner "${fn.owner}") does not pin search_path, so its caller decides which objects unqualified names in it mean.`,
        `${setPath(["pg_catalog", fn.schema])} -- add any other schema its body uses, before pg_temp`,
      );
    } else if (ownSchemas.length > 0 && tempUsers.length > 0 && !searchesTempLast(pinned)) {
      ctx.report(
        "error",
        "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH",
        signature,
        `SECURITY DEFINER function "${signature}" (owner "${fn.owner}") pins search_path without pg_temp at the end, so PostgreSQL searches temporary objects first, and ${tempUsers.join(", ")} can create a temporary table that replaces one it reads.`,
        setPath(pinned.filter((s) => s !== "pg_temp")),
      );
    }

    const byAnon = fn.executeByRole["anon"] === true;
    if (fn.publicExecute || byAnon) {
      const callers = [...(fn.publicExecute ? ["PUBLIC"] : []), ...(byAnon ? ["anon"] : [])];
      const serious = ctx.preset === "supabase" || (byAnon && ctx.canUseSchema("anon", fn.schema));
      const revoke = revokeSql(
        ctx,
        "EXECUTE",
        `ROUTINE ${quoted}`,
        fn.nonOwnerExecuteGrantees,
        byAnon ? ["anon"] : [],
        fn.publicExecute,
      );
      ctx.report(
        serious ? "error" : "warning",
        "AUDIT_SECURITY_DEFINER_PUBLIC_EXECUTE",
        signature,
        `SECURITY DEFINER function "${signature}" grants EXECUTE to ${callers.join(", ")}.`,
        `${revoke} -- then GRANT EXECUTE to each role that calls it`,
      );
    }
  }
  return audited;
}

// ---------------------------------------------------------------------------
// Database, schemas and roles
// ---------------------------------------------------------------------------

function checkDatabase(ctx: AuditContext): void {
  const { snapshot } = ctx;
  const database = snapshot.currentDatabase ?? "current_database";
  if (snapshot.runtimeRoles.length === 0) {
    ctx.report(
      "warning",
      "AUDIT_NO_RUNTIME_ROLES",
      database,
      "No application role was inspected: every login is a superuser or a hosting platform's own role, or was left out. Superusers ignore grants and policies, so findings about who can use what are incomplete.",
      "-- Create a LOGIN role without SUPERUSER or BYPASSRLS for the application, or name the role it uses with --runtime-roles.",
    );
  }
  for (const schema of snapshot.schemaDetails ?? []) {
    if (!schema.hasPublicCreate || !ctx.isAudited(schema.name)) continue;
    ctx.report(
      "error",
      "AUDIT_PUBLIC_SCHEMA_CREATE",
      schema.name,
      `Schema "${schema.name}" grants CREATE to PUBLIC, enabling object-shadowing attacks.`,
      `REVOKE CREATE ON SCHEMA ${quoteIdent(schema.name)} FROM PUBLIC;`,
    );
  }
  if (snapshot.databaseTempPrivs?.publicHasTemp === true) {
    const shadowable = snapshot.functions.filter((fn) => {
      const pinned = parsePinnedSearchPath(fn.proconfig);
      return (
        fn.securityDefiner &&
        ctx.isAudited(fn.schema) &&
        pinned !== undefined &&
        !searchesTempLast(pinned)
      );
    }).length;
    ctx.report(
      "warning",
      "AUDIT_DATABASE_PUBLIC_TEMP",
      database,
      `Database "${database}" grants TEMPORARY to PUBLIC, so any role can create temporary objects${shadowable > 0 ? `, and ${shadowable} SECURITY DEFINER function${shadowable === 1 ? " pins" : "s pin"} a search_path that does not put pg_temp last` : ""}.`,
      `REVOKE TEMPORARY ON DATABASE ${quoteIdent(database)} FROM PUBLIC;`,
    );
  }
}

/**
 * The bootstrap's `migrator` is LOGIN BYPASSRLS on purpose. It is recognised where both of its
 * secret tables are present, and only while it has no further right.
 */
function isBootstrapMigrator(ctx: AuditContext, role: CatalogSnapshot["roles"][number]): boolean {
  return (
    role.name === "migrator" &&
    ctx.secretTables.size === PGCANON_SECRET_TABLES.size &&
    ctx.memberships.every((m) => m.member !== "migrator") &&
    !role.createRole &&
    !role.createDb &&
    !role.replication
  );
}

function checkBypassRls(ctx: AuditContext): void {
  for (const role of ctx.snapshot.roles) {
    if (role.superuser || MANAGED_INFRA_ROLES.has(role.name)) continue;
    if (!role.login && !SUPABASE_API_ROLES.has(role.name)) continue;
    if (role.bypassRls) {
      if (isBootstrapMigrator(ctx, role)) continue;
      ctx.report(
        "warning",
        "AUDIT_NON_SUPERUSER_BYPASSRLS",
        role.name,
        `Role "${role.name}" holds BYPASSRLS, silently bypassing every Row Level Security policy in the database.`,
        `ALTER ROLE ${quoteIdent(role.name)} NOBYPASSRLS;`,
      );
      continue;
    }
    // BYPASSRLS and SUPERUSER are never inherited, but SET ROLE to their holder takes them on.
    const leading = ctx.memberships.filter(
      (m) =>
        m.member === role.name &&
        [...rolesReachableFrom([m.granted], ctx.memberships)].some((r) => ctx.aboveRls.has(r)),
    );
    if (leading.length === 0) continue;
    const targets = [...rolesReachableFrom([role.name], ctx.memberships)]
      .filter((r) => ctx.aboveRls.has(r))
      .sort();
    ctx.report(
      "warning",
      "AUDIT_ROLE_CAN_BYPASS_RLS",
      role.name,
      `Role "${role.name}" can act as ${targets.join(", ")}, which bypass${targets.length === 1 ? "es" : ""} every Row Level Security policy in the database. Do not give the application this login.`,
      leading.map(revokeMembershipSql).join(" "),
    );
  }
}

// ---------------------------------------------------------------------------
// Indexes, constraints and rules
// ---------------------------------------------------------------------------

function checkIndexes(ctx: AuditContext): void {
  const matviews = new Set(ctx.snapshot.matviews.map((m) => tupleKey(m.schema, m.name)));
  for (const idx of ctx.snapshot.indexes) {
    if (idx.valid || !ctx.isAudited(idx.schema, idx.table)) continue;
    const table = tupleKey(idx.schema, idx.table);
    const rel = ctx.relations.get(table);
    if (rel === undefined && !matviews.has(table)) continue;
    const partitioned = rel?.partitioned === true;
    const name = qualifiedName(idx.schema, idx.name);
    const on = qualifiedName(idx.schema, idx.table);
    ctx.report(
      "error",
      "AUDIT_INVALID_INDEX",
      name,
      partitioned
        ? `Index "${name}" on partitioned table "${on}" is INVALID: not every partition has a valid index attached to it, so queries cannot use it.`
        : `Index "${name}" on "${on}" is INVALID (indisvalid = false; likely failed CREATE INDEX CONCURRENTLY).`,
      idx.isPartitionInherited === true && !partitioned
        ? `REINDEX INDEX CONCURRENTLY ${qTable(idx.schema, idx.name)};`
        : indexDropRemediation(
            idx,
            partitioned,
            partitioned
              ? " -- or keep it: create the index on each partition, then ALTER INDEX ... ATTACH PARTITION"
              : "",
          ),
      "integrity",
    );
  }
}

function checkConstraints(ctx: AuditContext): void {
  for (const con of ctx.snapshot.constraints) {
    if (con.validated && con.enforced) continue;
    const rel = ctx.relations.get(tupleKey(con.schema, con.table));
    if (rel === undefined || !ctx.isAudited(con.schema, con.table)) continue;
    // An inherited constraint is reported, and can be changed, only where it is declared.
    if (con.isLocal === false) continue;
    const name = quoteIdent(con.name);
    const enforced = con.definition.replace(/ NOT ENFORCED$/, "");
    const sql = con.enforced
      ? `VALIDATE CONSTRAINT ${name}`
      : con.type === "f"
        ? `ALTER CONSTRAINT ${name} ENFORCED`
        : `DROP CONSTRAINT ${name}, ADD CONSTRAINT ${name} ${enforced}`;
    ctx.report(
      "warning",
      "AUDIT_NOT_VALID_CONSTRAINT",
      `${rel.qname}.${con.name}`,
      `Constraint "${con.name}" on "${rel.qname}" is ${con.enforced ? "NOT VALID, so existing rows may break it" : "NOT ENFORCED, so any row may break it"} (${con.definition}).`,
      `ALTER TABLE ${rel.quoted} ${sql};`,
      "integrity",
    );
  }
}

function checkRules(ctx: AuditContext): void {
  const views = new Set(ctx.snapshot.views.map((v) => tupleKey(v.schema, v.name)));
  for (const rule of ctx.snapshot.rules ?? []) {
    const key = tupleKey(rule.schema, rule.table);
    if (!ctx.isAudited(rule.schema, rule.table)) continue;
    if (!ctx.relations.has(key) && !views.has(key)) continue;
    const on = qualifiedName(rule.schema, rule.table);
    ctx.report(
      "warning",
      "AUDIT_TABLE_REWRITE_RULE",
      `${on}.${rule.name}`,
      `Rewrite rule "${rule.name}" on "${on}" executes with relation-owner permissions and can silently alter or bypass DML checks.`,
      `DROP RULE ${quoteIdent(rule.name)} ON ${qTable(rule.schema, rule.table)};`,
    );
  }
}

/**
 * Pure single-database PostgreSQL security and integrity audit over an
 * already-introspected `CatalogSnapshot`.
 */
export function auditCatalogSnapshot(
  snapshot: CatalogSnapshot,
  options?: AuditCatalogOptions,
): AuditReport {
  const failOn: AuditFailOn = options?.failOn ?? "error";
  const found: VerifyDiagnostic[] = [];
  const ctx = buildContext(snapshot, options, found);

  checkDatabase(ctx);
  for (const rel of ctx.relations.values()) {
    const parent = rel.parent === undefined ? undefined : ctx.relations.get(rel.parent);
    const audited =
      ctx.isAudited(rel.schema, rel.name) ||
      // A partition kept in an unaudited schema still holds an audited table's rows.
      (parent !== undefined &&
        !ctx.isAudited(rel.schema) &&
        ctx.isAudited(parent.schema, parent.name));
    if (audited) checkRelation(ctx, rel);
  }
  const viewsAudited = checkViews(ctx);
  const matviewsAudited = checkMatviews(ctx);
  const functionsAudited = checkFunctions(ctx);
  checkIndexes(ctx);
  checkConstraints(ctx);
  checkRules(ctx);
  checkBypassRls(ctx);

  const diagnostics = finishDiagnostics(found);
  const errors = diagnostics.filter((d) => d.severity === "error");
  return {
    ok: failOn === "warning" ? diagnostics.length === 0 : errors.length === 0,
    preset: ctx.preset,
    failOn,
    serverVersionNum: snapshot.serverVersionNum,
    database: snapshot.currentDatabase,
    auditedSchemas: snapshot.schemas.filter((s) => ctx.isAudited(s)).sort(),
    inspectedRoles: ctx.inspected,
    summary: {
      tablesAudited: snapshot.tables.filter((t) => ctx.isAudited(t.schema, t.name)).length,
      viewsAudited,
      matviewsAudited,
      functionsAudited,
    },
    diagnostics,
    errors,
    warnings: diagnostics.filter((d) => d.severity === "warning"),
  };
}
