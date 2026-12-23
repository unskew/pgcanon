/**
 * Core invariant: Pure, zero-I/O single-database PostgreSQL security and
 * integrity audit engine operating strictly on an introspected
 * `CatalogSnapshot`. Evaluates deterministic RLS, privilege-escalation,
 * view/matview bypass, SECURITY DEFINER, and catalog integrity rules for both
 * `generic` and `supabase` presets, plus OASIS SARIF 2.1.0 formatting.
 * Zero I/O or `pg` imports.
 */

import type { VerifyDiagnostic } from "@pgcanon/core";
import {
  type CatalogFunctionInfo,
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  qualifiedName,
  quoteIdent,
  sortVerifyDiagnostics,
} from "./catalog-types.js";

export type AuditPreset = "generic" | "supabase";
export type AuditFailOn = "error" | "warning";

export interface AuditCatalogOptions {
  /** Audit rule preset: `"generic"` (default) or `"supabase"` (PostgREST / Supabase schema & role semantics). */
  readonly preset?: AuditPreset | undefined;
  /** Threshold at or above which `report.ok` becomes `false` (default: `"error"`). */
  readonly failOn?: AuditFailOn | undefined;
  /** Additional user schemas to skip during audit. */
  readonly ignoreSchemas?: readonly string[] | undefined;
  /** Schema-qualified (`schema.table`) or unqualified (`table`, matches any audited schema) tables to skip. */
  readonly ignoreTables?: readonly string[] | undefined;
  /** Override sensitive column name patterns checked for self-update privilege escalation. */
  readonly sensitiveColumnPatterns?: readonly RegExp[] | undefined;
}

export interface AuditSummary {
  readonly schemasAudited: number;
  readonly tablesAudited: number;
  readonly viewsAudited: number;
  readonly matviewsAudited: number;
  readonly functionsAudited: number;
  readonly rolesInspected: number;
  readonly errorCount: number;
  readonly warningCount: number;
}

export interface AuditReport {
  readonly ok: boolean;
  readonly preset: AuditPreset;
  readonly failOn: AuditFailOn;
  readonly serverVersionNum: number;
  readonly database: string | undefined;
  readonly auditedSchemas: readonly string[];
  readonly inspectedRoles: readonly string[];
  readonly summary: AuditSummary;
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
}

/** Platform-managed schemas excluded by default under `--preset supabase`. */
export const SUPABASE_MANAGED_SCHEMAS: readonly string[] = [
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

/** Well-known managed-Postgres and Supabase infrastructure roles excluded from custom-role BYPASSRLS warnings. */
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

/** Default sensitive billing, authorization, and entitlement column patterns. */
export const DEFAULT_SENSITIVE_COLUMN_PATTERNS: readonly RegExp[] = [
  /^(?:credits?|credit_balance|balance|balance_cents|wallet_balance)$/i,
  /^(?:plan|plan_id|plan_tier|tier|subscription_tier|subscription_status|billing_status)$/i,
  /^(?:role|roles|user_role|account_role|permissions?|entitlements?|scopes?)$/i,
  /^(?:is_admin|is_superuser|is_staff|is_owner|is_pro|is_paid|admin)$/i,
  /^(?:stripe_customer_id|stripe_subscription_id|customer_id|quota|usage_limit)$/i,
];

const PRIVILEGED_POLICY_ROLES = new Set<string>([
  "postgres",
  "service_role",
  "supabase_admin",
  "supabase_auth_admin",
  "supabase_storage_admin",
]);

function normalizeExpr(raw: string | null): string {
  if (raw === null) return "";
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

/** Returns true when a deparsed PostgreSQL policy predicate is an unconditional tautology. */
/**
 * The owner-only secret tables that `emitBootstrapSql` creates, with their owners. They
 * enable RLS with no policies and no FORCE on purpose: only their owner's `SECURITY DEFINER`
 * functions read them, and RLS denies every other role a second time. They are recognised
 * only in that exact shape (schema, name, owner, columns, RLS, policies, grants), so a
 * changed or copied table is audited like any other.
 */
const PGCANON_SECRET_TABLES: ReadonlyMap<string, string> = new Map([
  ["app._scope_secret", "invariant_owner"],
  ["app._system_audit_secret", "audit_writer"],
]);

function isPgcanonSecretTable(
  snapshot: CatalogSnapshot,
  table: CatalogTableInfo,
  policyCount: number,
): boolean {
  const qname = qualifiedName(table.schema, table.name);
  const owner = PGCANON_SECRET_TABLES.get(qname);
  if (owner === undefined || table.owner !== owner) return false;
  if (!table.rlsEnabled || table.rlsForced || policyCount !== 0) return false;
  if (table.isPartitioned || (table.inherits?.length ?? 0) > 0) return false;
  if (table.persistence !== undefined && table.persistence !== "p") return false;
  if (table.hasPublicGrants || table.hasPublicColumnGrants !== false) return false;
  if (table.nonOwnerGrantees === undefined || table.nonOwnerGrantees.length > 0) return false;
  const superusers = new Set(snapshot.roles.filter((r) => r.superuser).map((r) => r.name));
  // A tracked role that can become the owner (any membership: INHERIT, SET or ADMIN) reads
  // the secret as the owner; a trigger can copy the secret out when it rotates.
  if (snapshot.trackedMemberships === undefined) return false;
  if (snapshot.trackedMemberships.some((m) => m.granted === owner)) return false;
  if (snapshot.triggers.some((t) => t.schema === table.schema && t.table === table.name)) {
    return false;
  }
  for (const privs of [
    snapshot.privileges.tablePrivs[qname],
    snapshot.privileges.anyColumnPrivs[qname],
  ]) {
    for (const [role, flags] of Object.entries(privs ?? {})) {
      // A superuser can read every table whatever its grants; the ACL itself is checked above.
      if (role === owner || superusers.has(role)) continue;
      if (Object.values(flags).some(Boolean)) return false;
    }
  }
  const columns = snapshot.columns
    .filter((c) => c.schema === table.schema && c.table === table.name)
    .map((c) => `${c.name}:${c.pgType}:${c.notNull}:${c.hasDefault}:${c.generated}`)
    .sort();
  return (
    columns.length === 2 &&
    columns[0] === "id:smallint:true:false:false" &&
    columns[1] === "secret:bytea:true:false:false"
  );
}

export function isTautologyPredicate(expr: string | null): boolean {
  const norm = normalizeExpr(expr);
  if (norm === "") return false;
  return (
    norm === "true" ||
    norm === "'t'::boolean" ||
    norm === "true::boolean" ||
    norm === "not false" ||
    norm === "1 = 1" ||
    norm === "1=1" ||
    norm === "true = true"
  );
}

function hasSecurityInvoker(reloptions: readonly string[]): boolean {
  for (const raw of reloptions) {
    const normalized = raw.toLowerCase().replace(/\s+/g, "");
    if (
      normalized === "security_invoker=true" ||
      normalized === "security_invoker=on" ||
      normalized === "security_invoker=1"
    ) {
      return true;
    }
  }
  return false;
}

function hasPinnedSearchPath(proconfig: readonly string[]): boolean {
  return proconfig.some((entry) => /^search_path\s*=/i.test(entry.trim()));
}

function quoteQualified(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

function formatFunctionSignature(fn: CatalogFunctionInfo): string {
  return `${qualifiedName(fn.schema, fn.name)}(${fn.identityArgs})`;
}

function formatQuotedFunctionSignature(fn: CatalogFunctionInfo): string {
  return `${quoteQualified(fn.schema, fn.name)}(${fn.identityArgs})`;
}

function isSensitiveColumn(name: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((re) => re.test(name));
}

function policyTargetsRole(policy: CatalogPolicyInfo, role: string): boolean {
  return policy.roles.includes("public") || policy.roles.includes(role);
}

function exposedPolicyTargets(
  policy: CatalogPolicyInfo,
  preset: AuditPreset,
  runtimeRoleSet: ReadonlySet<string>,
): readonly string[] {
  if (policy.roles.includes("public")) {
    return ["PUBLIC"];
  }
  const matched: string[] = [];
  for (const role of policy.roles) {
    if (PRIVILEGED_POLICY_ROLES.has(role)) continue;
    if (
      runtimeRoleSet.has(role) ||
      (preset === "supabase" && (role === "anon" || role === "authenticated"))
    ) {
      matched.push(role);
    }
  }
  return matched;
}

function isTableIgnored(
  schema: string,
  table: string,
  ignoredExact: ReadonlySet<string>,
  ignoredBare: ReadonlySet<string>,
): boolean {
  return ignoredExact.has(qualifiedName(schema, table)) || ignoredBare.has(table);
}

function activeRuntimeGranteesForTable(
  snapshot: CatalogSnapshot,
  qname: string,
  table: CatalogTableInfo,
): readonly string[] {
  const grantees = new Set<string>();
  const tablePrivs = snapshot.privileges.tablePrivs[qname];
  if (tablePrivs !== undefined) {
    for (const [role, flags] of Object.entries(tablePrivs)) {
      if (Object.values(flags).some(Boolean)) {
        grantees.add(role);
      }
    }
  }
  const anyColPrivs = snapshot.privileges.anyColumnPrivs[qname];
  if (anyColPrivs !== undefined) {
    for (const [role, flags] of Object.entries(anyColPrivs)) {
      if (Object.values(flags).some(Boolean)) {
        grantees.add(role);
      }
    }
  }
  if (table.nonOwnerGrantees !== undefined) {
    for (const g of table.nonOwnerGrantees) {
      if (g !== "PUBLIC" && !MANAGED_INFRA_ROLES.has(g)) {
        grantees.add(g);
      }
    }
  }
  return [...grantees].sort();
}

/**
 * Pure single-database PostgreSQL security and integrity audit over an
 * already-introspected `CatalogSnapshot`.
 */
export function auditCatalogSnapshot(
  snapshot: CatalogSnapshot,
  options?: AuditCatalogOptions,
): AuditReport {
  const preset: AuditPreset = options?.preset ?? "generic";
  const failOn: AuditFailOn = options?.failOn ?? "error";
  const sensitivePatterns = options?.sensitiveColumnPatterns ?? DEFAULT_SENSITIVE_COLUMN_PATTERNS;

  const ignoredSchemas = new Set<string>([
    ...(preset === "supabase" ? SUPABASE_MANAGED_SCHEMAS : []),
    ...(options?.ignoreSchemas ?? []),
  ]);

  const ignoredExactTables = new Set<string>();
  const ignoredBareTables = new Set<string>();
  for (const raw of options?.ignoreTables ?? []) {
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    if (trimmed.includes(".")) {
      ignoredExactTables.add(trimmed);
    } else {
      ignoredBareTables.add(trimmed);
    }
  }

  const auditedSchemas = snapshot.schemas.filter((s) => !ignoredSchemas.has(s)).sort();
  const auditedSchemaSet = new Set<string>(auditedSchemas);
  const runtimeRoleSet = new Set<string>(snapshot.runtimeRoles);

  const diagnostics: VerifyDiagnostic[] = [];

  // 1. Schema-level PUBLIC CREATE exposure
  for (const schema of snapshot.schemaDetails ?? []) {
    if (!auditedSchemaSet.has(schema.name)) continue;
    if (schema.hasPublicCreate) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "AUDIT_PUBLIC_SCHEMA_CREATE",
        object: schema.name,
        message: `Schema "${schema.name}" grants CREATE to PUBLIC, enabling object-shadowing attacks.`,
        remediationSql: `REVOKE CREATE ON SCHEMA ${quoteIdent(schema.name)} FROM PUBLIC;`,
      });
    }
  }

  // 2. Database-level PUBLIC TEMPORARY privilege
  if (snapshot.databaseTempPrivs?.publicHasTemp === true) {
    const dbName = snapshot.currentDatabase ?? "current_database";
    diagnostics.push({
      severity: "warning",
      category: "security",
      code: "AUDIT_DATABASE_PUBLIC_TEMP",
      object: dbName,
      message: `Database "${dbName}" grants TEMPORARY to PUBLIC, allowing untrusted roles to create pg_temp objects.`,
      remediationSql: `REVOKE TEMPORARY ON DATABASE ${quoteIdent(dbName)} FROM PUBLIC;`,
    });
  }

  // Pre-index policies & columns by schema.table
  const policiesByTable = new Map<string, CatalogPolicyInfo[]>();
  for (const pol of snapshot.policies) {
    const key = qualifiedName(pol.schema, pol.table);
    const list = policiesByTable.get(key) ?? [];
    list.push(pol);
    policiesByTable.set(key, list);
  }

  const columnsByTable = new Map<string, string[]>();
  for (const col of snapshot.columns) {
    const key = qualifiedName(col.schema, col.table);
    const list = columnsByTable.get(key) ?? [];
    list.push(col.name);
    columnsByTable.set(key, list);
  }

  let pgcanonBootstrapTables = 0;
  const rlsEnabledTables = new Set<string>();
  const auditedTables: CatalogTableInfo[] = [];

  for (const table of snapshot.tables) {
    if (!auditedSchemaSet.has(table.schema)) continue;
    if (isTableIgnored(table.schema, table.name, ignoredExactTables, ignoredBareTables)) continue;
    auditedTables.push(table);
    const qname = qualifiedName(table.schema, table.name);
    const quoted = quoteQualified(table.schema, table.name);
    if (table.rlsEnabled) {
      rlsEnabledTables.add(qname);
    }

    const runtimeGrantees = activeRuntimeGranteesForTable(snapshot, qname, table);
    const publicExposed = table.hasPublicGrants || table.hasPublicColumnGrants === true;
    const isExposed = publicExposed || runtimeGrantees.length > 0;

    // 3. RLS disabled
    if (!table.rlsEnabled) {
      const severity =
        preset === "supabase" || isExposed ? ("error" as const) : ("warning" as const);
      const exposureList = [...(publicExposed ? ["PUBLIC"] : []), ...runtimeGrantees];
      const exposureDesc =
        exposureList.length > 0
          ? ` (accessible to: ${exposureList.join(", ")})`
          : preset === "supabase"
            ? " (exposed via PostgREST when schema is published)"
            : " (no non-owner grants detected yet)";
      diagnostics.push({
        severity,
        category: "security",
        code: "AUDIT_RLS_DISABLED",
        object: qname,
        message: `Table "${qname}" does not have Row Level Security enabled${exposureDesc}.`,
        remediationSql: `ALTER TABLE ${quoted} ENABLE ROW LEVEL SECURITY;`,
      });
    } else if (isPgcanonSecretTable(snapshot, table, (policiesByTable.get(qname) ?? []).length)) {
      // pgcanon's own owner-only secret table, exactly as bootstrapped: intended.
      pgcanonBootstrapTables += 1;
    } else {
      // 4. RLS enabled without FORCE
      if (!table.rlsForced) {
        diagnostics.push({
          severity: "warning",
          category: "security",
          code: "AUDIT_RLS_NOT_FORCED",
          object: qname,
          message: `Table "${qname}" enables RLS without FORCE ROW LEVEL SECURITY (table owner "${table.owner}" bypasses policies).`,
          remediationSql: `ALTER TABLE ${quoted} FORCE ROW LEVEL SECURITY;`,
        });
      }

      // 5. RLS enabled with zero policies
      const tablePolicies = policiesByTable.get(qname) ?? [];
      if (tablePolicies.length === 0) {
        diagnostics.push({
          severity: "warning",
          category: "security",
          code: "AUDIT_RLS_NO_POLICIES",
          object: qname,
          message: `Table "${qname}" has RLS enabled but no policies, so every role except its owner and BYPASSRLS roles is denied; this may be intended.`,
          remediationSql: `-- Intended if only the owner and BYPASSRLS roles may use ${quoted}. Otherwise add policies that grant exactly the access each role needs.`,
        });
      }
    }

    // 6. Direct PUBLIC table or column grants
    if (publicExposed) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "AUDIT_PUBLIC_TABLE_GRANT",
        object: qname,
        message: `Table "${qname}" has direct ${table.hasPublicGrants ? "table" : "column"} privilege grants to PUBLIC.`,
        remediationSql: `REVOKE ALL ON TABLE ${quoted} FROM PUBLIC;`,
      });
    }

    // 7. Anon write grants (Supabase / PostgREST or any cluster with an `anon` role)
    const anonTablePrivs = snapshot.privileges.tablePrivs[qname]?.["anon"];
    const anonColPrivs = snapshot.privileges.anyColumnPrivs[qname]?.["anon"];
    const anonWritePrivs: string[] = [];
    if (anonTablePrivs?.["INSERT"] || anonColPrivs?.["INSERT"]) anonWritePrivs.push("INSERT");
    if (anonTablePrivs?.["UPDATE"] || anonColPrivs?.["UPDATE"]) anonWritePrivs.push("UPDATE");
    if (anonTablePrivs?.["DELETE"]) anonWritePrivs.push("DELETE");
    if (anonTablePrivs?.["TRUNCATE"]) anonWritePrivs.push("TRUNCATE");
    if (anonWritePrivs.length > 0) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "AUDIT_ANON_WRITE_GRANT",
        object: qname,
        message: `Unauthenticated role "anon" holds ${anonWritePrivs.join(", ")} privileges on table "${qname}".`,
        remediationSql: `REVOKE ${anonWritePrivs.join(", ")} ON TABLE ${quoted} FROM anon;`,
      });
    }

    // 8. Permissive tautology policies (`USING (true)` / `WITH CHECK (true)`)
    const tablePolicies = policiesByTable.get(qname) ?? [];
    for (const pol of tablePolicies) {
      if (!pol.permissive) continue;
      const targets = exposedPolicyTargets(pol, preset, runtimeRoleSet);
      if (targets.length === 0) continue;

      const qualTrue = isTautologyPredicate(pol.qual);
      const checkTrue = isTautologyPredicate(pol.withCheck);
      if (!qualTrue && !checkTrue) continue;

      const clauseDesc =
        qualTrue && checkTrue
          ? "USING (true) and WITH CHECK (true)"
          : qualTrue
            ? `USING (${pol.qual})`
            : `WITH CHECK (${pol.withCheck})`;
      const isSelectOnly = pol.command === "SELECT" && !checkTrue;
      diagnostics.push({
        severity: isSelectOnly ? "warning" : "error",
        category: "security",
        code: isSelectOnly ? "AUDIT_PERMISSIVE_TRUE_SELECT_POLICY" : "AUDIT_PERMISSIVE_TRUE_POLICY",
        object: `${qname}.${pol.name}`,
        message: `Permissive ${pol.command} policy "${pol.name}" on "${qname}" uses tautology ${clauseDesc} for ${targets.join(", ")}.`,
        remediationSql: `DROP POLICY ${quoteIdent(pol.name)} ON ${quoted}; -- Recreate with explicit tenant/owner predicate`,
      });
    }

    // 9. Self-updatable sensitive billing/privilege columns
    const cols = columnsByTable.get(qname) ?? [];
    const sensitiveCols = cols.filter((c) => isSensitiveColumn(c, sensitivePatterns));
    if (sensitiveCols.length > 0) {
      const candidateRoles = new Set<string>(snapshot.runtimeRoles);
      if (preset === "supabase") {
        candidateRoles.add("anon");
        candidateRoles.add("authenticated");
      }
      for (const role of [...candidateRoles].sort()) {
        if (MANAGED_INFRA_ROLES.has(role)) continue;
        const tPrivs = snapshot.privileges.tablePrivs[qname]?.[role];
        const colUpdateSet = new Set<string>(
          snapshot.privileges.columnPrivs[qname]?.[role]?.UPDATE ?? [],
        );
        const updatableSensitive = sensitiveCols.filter(
          (colName) => tPrivs?.["UPDATE"] === true || colUpdateSet.has(colName),
        );
        if (updatableSensitive.length === 0) continue;

        const hasUpdateAccess =
          !table.rlsEnabled ||
          tablePolicies.some(
            (pol) =>
              pol.permissive &&
              (pol.command === "UPDATE" || pol.command === "ALL") &&
              policyTargetsRole(pol, role),
          );
        if (!hasUpdateAccess) continue;

        for (const colName of updatableSensitive) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN",
            object: `${qname}.${colName}`,
            message: `Role "${role}" can UPDATE sensitive column "${qname}.${colName}"${table.rlsEnabled ? " under an active permissive UPDATE/ALL RLS policy (mass-assignment / self-privilege-escalation risk)" : " with RLS disabled"}.`,
            remediationSql: `REVOKE UPDATE ON TABLE ${quoted} FROM ${quoteIdent(role)}; -- Grant column-scoped UPDATE only on non-sensitive columns, or guard ${quoteIdent(colName)} in a BEFORE UPDATE trigger`,
          });
        }
      }
    }

    // 10. Unlogged table durability risk
    if (table.persistence === "u") {
      diagnostics.push({
        severity: "warning",
        category: "integrity",
        code: "AUDIT_UNLOGGED_TABLE",
        object: qname,
        message: `Table "${qname}" is UNLOGGED (automatically truncated after an unclean shutdown and excluded from replication).`,
        remediationSql: `ALTER TABLE ${quoted} SET LOGGED;`,
      });
    }
  }

  // 11. Child partition direct exposure bypassing parent RLS
  for (const part of snapshot.partitions) {
    if (!auditedSchemaSet.has(part.schema) && !auditedSchemaSet.has(part.parentSchema)) continue;
    if (isTableIgnored(part.schema, part.name, ignoredExactTables, ignoredBareTables)) continue;
    if (part.isForeign) continue;
    const partExposed =
      part.hasPublicGrants === true ||
      part.hasPublicColumnGrants === true ||
      part.directAppGrants.length > 0;
    if (!part.rlsEnabled && partExposed) {
      const qname = qualifiedName(part.schema, part.name);
      const quoted = quoteQualified(part.schema, part.name);
      const grantees = [
        ...(part.hasPublicGrants || part.hasPublicColumnGrants ? ["PUBLIC"] : []),
        ...part.directAppGrants,
      ];
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "AUDIT_PARTITION_DIRECT_EXPOSURE",
        object: qname,
        message: `Child partition "${qname}" of "${qualifiedName(part.parentSchema, part.parentName)}" lacks RLS while granting direct access to ${grantees.join(", ")}, bypassing parent RLS.`,
        remediationSql: `REVOKE ALL ON TABLE ${quoted} FROM PUBLIC${part.directAppGrants.length > 0 ? `, ${part.directAppGrants.map(quoteIdent).join(", ")}` : ""}; ALTER TABLE ${quoted} ENABLE ROW LEVEL SECURITY;`,
      });
    }
  }

  // 12. Views without security_invoker = true (runs with view owner privileges, bypassing underlying RLS)
  let viewsAudited = 0;
  for (const view of snapshot.views) {
    if (!auditedSchemaSet.has(view.schema)) continue;
    if (isTableIgnored(view.schema, view.name, ignoredExactTables, ignoredBareTables)) continue;
    viewsAudited += 1;
    if (hasSecurityInvoker(view.reloptions)) continue;

    const readableRoles = Object.entries(view.selectByRole ?? {})
      .filter(([, allowed]) => allowed)
      .map(([role]) => role);
    const writableRoles = Object.entries(view.writeByRole ?? {})
      .filter(([, allowed]) => allowed)
      .map(([role]) => role);
    const allRoles = [...new Set([...readableRoles, ...writableRoles])].sort();
    const isExposed = view.hasPublicGrants === true || allRoles.length > 0;
    if (!isExposed && preset !== "supabase") continue;

    const qname = qualifiedName(view.schema, view.name);
    const quoted = quoteQualified(view.schema, view.name);
    const exposedDesc = [...(view.hasPublicGrants === true ? ["PUBLIC"] : []), ...allRoles];
    diagnostics.push({
      severity: "error",
      category: "security",
      code: "AUDIT_VIEW_SECURITY_DEFINER",
      object: qname,
      message: `View "${qname}" runs as owner "${view.owner}" (security_invoker is not enabled), bypassing RLS on underlying tables${exposedDesc.length > 0 ? ` for ${exposedDesc.join(", ")}` : ""}.`,
      remediationSql: `ALTER VIEW ${quoted} SET (security_invoker = true);`,
    });
  }

  // 13. Materialized views exposing RLS-protected tables (or exposed in Supabase API schema)
  let matviewsAudited = 0;
  for (const mv of snapshot.matviews) {
    if (!auditedSchemaSet.has(mv.schema)) continue;
    if (isTableIgnored(mv.schema, mv.name, ignoredExactTables, ignoredBareTables)) continue;
    matviewsAudited += 1;

    const readableRoles = Object.entries(mv.selectByRole ?? {})
      .filter(([, allowed]) => allowed)
      .map(([role]) => role)
      .sort();
    const isExposed = mv.hasPublicGrants === true || readableRoles.length > 0;
    if (!isExposed) continue;

    const rlsRefs = mv.referencedTables.filter((t) => rlsEnabledTables.has(t));
    if (rlsRefs.length === 0 && preset !== "supabase") continue;

    const qname = qualifiedName(mv.schema, mv.name);
    const quoted = quoteQualified(mv.schema, mv.name);
    const grantees = [...(mv.hasPublicGrants === true ? ["PUBLIC"] : []), ...readableRoles];
    diagnostics.push({
      severity: "error",
      category: "security",
      code: "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
      object: qname,
      message: `Materialized view "${qname}" is readable by ${grantees.join(", ")} and cannot enforce RLS${rlsRefs.length > 0 ? ` (references RLS table(s): ${rlsRefs.join(", ")})` : ""}.`,
      remediationSql: `REVOKE SELECT ON MATERIALIZED VIEW ${quoted} FROM ${grantees.map((g) => (g === "PUBLIC" ? "PUBLIC" : quoteIdent(g))).join(", ")};`,
    });
  }

  // 14. SECURITY DEFINER functions (mutable search_path & PUBLIC/anon EXECUTE)
  let functionsAudited = 0;
  for (const fn of snapshot.functions) {
    if (!auditedSchemaSet.has(fn.schema)) continue;
    functionsAudited += 1;
    if (!fn.securityDefiner) continue;

    const sig = formatFunctionSignature(fn);
    const quotedSig = formatQuotedFunctionSignature(fn);

    if (!hasPinnedSearchPath(fn.proconfig)) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH",
        object: sig,
        message: `SECURITY DEFINER function "${sig}" (owner "${fn.owner}") does not pin search_path, allowing privilege-escalation shadowing.`,
        remediationSql: `ALTER FUNCTION ${quotedSig} SET search_path = pg_catalog;`,
      });
    }

    const anonExecute = fn.executeByRole["anon"] === true;
    if (fn.publicExecute || anonExecute) {
      const grantees = [...(fn.publicExecute ? ["PUBLIC"] : []), ...(anonExecute ? ["anon"] : [])];
      diagnostics.push({
        severity: preset === "supabase" || anonExecute ? "error" : "warning",
        category: "security",
        code: "AUDIT_SECURITY_DEFINER_PUBLIC_EXECUTE",
        object: sig,
        message: `SECURITY DEFINER function "${sig}" grants EXECUTE to ${grantees.join(", ")}.`,
        remediationSql: `REVOKE EXECUTE ON FUNCTION ${quotedSig} FROM ${grantees.map((g) => (g === "PUBLIC" ? "PUBLIC" : quoteIdent(g))).join(", ")};`,
      });
    }
  }

  // 15. Invalid indexes (e.g. failed CREATE INDEX CONCURRENTLY)
  for (const idx of snapshot.indexes) {
    if (!auditedSchemaSet.has(idx.schema)) continue;
    if (isTableIgnored(idx.schema, idx.table, ignoredExactTables, ignoredBareTables)) continue;
    if (!idx.valid) {
      const obj = qualifiedName(idx.schema, idx.name);
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "AUDIT_INVALID_INDEX",
        object: obj,
        message: `Index "${obj}" on "${qualifiedName(idx.schema, idx.table)}" is INVALID (indisvalid = false; likely failed CREATE INDEX CONCURRENTLY).`,
        remediationSql: `DROP INDEX CONCURRENTLY ${quoteQualified(idx.schema, idx.name)};`,
      });
    }
  }

  // 16. NOT VALID or NOT ENFORCED constraints
  for (const con of snapshot.constraints) {
    if (!auditedSchemaSet.has(con.schema)) continue;
    if (isTableIgnored(con.schema, con.table, ignoredExactTables, ignoredBareTables)) continue;
    if (!con.validated || !con.enforced) {
      const qtable = qualifiedName(con.schema, con.table);
      const quoted = quoteQualified(con.schema, con.table);
      const reason = !con.enforced ? "NOT ENFORCED" : "NOT VALID";
      diagnostics.push({
        severity: "warning",
        category: "integrity",
        code: "AUDIT_NOT_VALID_CONSTRAINT",
        object: `${qtable}.${con.name}`,
        message: `Constraint "${con.name}" on "${qtable}" is ${reason} (${con.definition}).`,
        remediationSql: `ALTER TABLE ${quoted} VALIDATE CONSTRAINT ${quoteIdent(con.name)};`,
      });
    }
  }

  // 17. Non-_RETURN rewrite rules on audited relations
  for (const rule of snapshot.rules ?? []) {
    if (!auditedSchemaSet.has(rule.schema)) continue;
    if (isTableIgnored(rule.schema, rule.table, ignoredExactTables, ignoredBareTables)) continue;
    const qtable = qualifiedName(rule.schema, rule.table);
    diagnostics.push({
      severity: "warning",
      category: "security",
      code: "AUDIT_TABLE_REWRITE_RULE",
      object: `${qtable}.${rule.name}`,
      message: `Rewrite rule "${rule.name}" on "${qtable}" executes with relation-owner permissions and can silently alter or bypass DML checks.`,
      remediationSql: `DROP RULE ${quoteIdent(rule.name)} ON ${quoteQualified(rule.schema, rule.table)};`,
    });
  }

  // 18. Non-superuser LOGIN roles with BYPASSRLS
  for (const role of snapshot.roles) {
    if (role.superuser || !role.login || !role.bypassRls) continue;
    if (MANAGED_INFRA_ROLES.has(role.name)) continue;
    // The bootstrap's `migrator` (LOGIN BYPASSRLS, no role memberships, nothing more) where
    // both of its secret tables are present exactly as bootstrapped. Any further right is
    // still reported.
    if (
      role.name === "migrator" &&
      pgcanonBootstrapTables === PGCANON_SECRET_TABLES.size &&
      (snapshot.trackedMemberships ?? []).every((m) => m.member !== "migrator") &&
      !role.createRole &&
      !role.createDb &&
      !role.replication
    ) {
      continue;
    }
    diagnostics.push({
      severity: "warning",
      category: "security",
      code: "AUDIT_NON_SUPERUSER_BYPASSRLS",
      object: role.name,
      message: `LOGIN role "${role.name}" holds BYPASSRLS, silently bypassing every Row Level Security policy in the database.`,
      remediationSql: `ALTER ROLE ${quoteIdent(role.name)} NOBYPASSRLS;`,
    });
  }

  const sorted = sortVerifyDiagnostics(diagnostics);
  const errors = sorted.filter((d) => d.severity === "error");
  const warnings = sorted.filter((d) => d.severity === "warning");
  const ok = failOn === "warning" ? sorted.length === 0 : errors.length === 0;

  return {
    ok,
    preset,
    failOn,
    serverVersionNum: snapshot.serverVersionNum,
    database: snapshot.currentDatabase,
    auditedSchemas,
    inspectedRoles: [...snapshot.runtimeRoles].sort(),
    summary: {
      schemasAudited: auditedSchemas.length,
      tablesAudited: auditedTables.length,
      viewsAudited,
      matviewsAudited,
      functionsAudited,
      rolesInspected: snapshot.roles.length,
      errorCount: errors.length,
      warningCount: warnings.length,
    },
    diagnostics: sorted,
    errors,
    warnings,
  };
}

/**
 * Formats an `AuditReport` as an OASIS SARIF 2.1.0 document suitable for
 * GitHub Code Scanning and CI security gates.
 */
export function formatAuditSarif(
  report: AuditReport,
  toolVersion = "0.1.0",
): Record<string, unknown> {
  const ruleMap = new Map<
    string,
    { readonly code: string; readonly category: string; readonly severity: string }
  >();
  for (const d of report.diagnostics) {
    if (!ruleMap.has(d.code)) {
      ruleMap.set(d.code, { code: d.code, category: d.category, severity: d.severity });
    }
  }

  const rules = [...ruleMap.values()]
    .sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : 0))
    .map((r) => ({
      id: r.code,
      name: r.code,
      shortDescription: { text: `PostgreSQL ${r.category} check ${r.code}` },
      defaultConfiguration: {
        level: r.severity === "error" ? "error" : "warning",
      },
      properties: {
        tags: ["postgresql", r.category, report.preset],
      },
    }));

  const results = report.diagnostics.map((d) => ({
    ruleId: d.code,
    level: d.severity === "error" ? "error" : "warning",
    message: {
      text: `${d.message}\nRemediation SQL: ${d.remediationSql}`,
    },
    locations: [
      {
        logicalLocations: [
          {
            name: d.object,
            fullyQualifiedName: d.object,
            kind: "member",
          },
        ],
      },
    ],
    properties: {
      category: d.category,
      object: d.object,
      remediationSql: d.remediationSql,
      preset: report.preset,
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "pgcanon",
            version: toolVersion,
            informationUri: "https://github.com/unskew/pgcanon",
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              preset: report.preset,
              failOn: report.failOn,
              database: report.database ?? null,
              serverVersionNum: report.serverVersionNum,
              summary: report.summary,
            },
          },
        ],
        results,
      },
    ],
  };
}
