/**
 * Core invariant: Pure, zero-I/O single-database PostgreSQL security and
 * integrity audit engine operating strictly on an introspected
 * `CatalogSnapshot`. Judges access by every role the application's logins can
 * act as, and suggests SQL that runs as printed and clears the finding it is
 * printed for. Zero I/O or `pg` imports.
 */

import {
  PgCanonInvariantError,
  type VerifyCategory,
  type VerifyDiagnostic,
  type VerifySeverity,
} from "@pgcanon/core";
import {
  type AcceptedAuditFinding,
  type AuditAcceptance,
  applyAcceptances,
  parseAcceptances,
} from "./audit-accept.js";
import {
  indexDropRemediation,
  normalizeTableSet,
  qTable,
  tupleKey,
} from "./catalog-diff-helpers.js";
import { collectDescendantRelations } from "./catalog-relations.js";
import {
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogFunctionInfo,
  type CatalogGrantInfo,
  type CatalogMatviewInfo,
  type CatalogPolicyInfo,
  type CatalogRoleMembershipInfo,
  type CatalogSnapshot,
  type CatalogViewInfo,
  displayText,
  finishDiagnostics,
  isSecurityInvokerView,
  qualifiedName,
  quoteIdent,
  quoteTypeNames,
} from "./catalog-types.js";
import {
  inheritedMemberships,
  type RoleReach,
  revokeMembershipSql,
  roleReach,
  rolesReachableFrom,
  usableMemberships,
} from "./role-reach.js";
import { parsePinnedSearchPath, searchesTempLast } from "./search-path.js";

export type AuditPreset = "generic" | "supabase";
export type AuditFailOn = "error" | "warning";

export interface AuditCatalogOptions {
  /** Audit rule preset: `"generic"` (default) or `"supabase"` (PostgREST / Supabase schema & role semantics). */
  readonly preset?: AuditPreset | undefined;
  /**
   * The roles the application connects as, each judged together with every role it can act as.
   * Default: every tracked LOGIN role that is neither a superuser nor a hosting platform's own,
   * plus `anon` and `authenticated`; for `auditCatalogSnapshot`, the snapshot's `runtimeRoles`,
   * which must include any role named here.
   */
  readonly runtimeRoles?: readonly string[] | undefined;
  /** Threshold at or above which `report.ok` becomes `false` (default: `"error"`). */
  readonly failOn?: AuditFailOn | undefined;
  /** Additional user schemas to skip during audit. */
  readonly ignoreSchemas?: readonly string[] | undefined;
  /**
   * Tables, views and materialized views to skip, as `schema.name`; a bare `name` means
   * `public.name`. Quote a name that contains a dot (`app."v1.orders"`); without quotes, every
   * table it could mean is skipped.
   */
  readonly ignoreTables?: readonly string[] | undefined;
  /**
   * Findings that are known and accepted, each with a reason. They move from
   * `report.diagnostics` to `report.accepted`; every other finding on the object still counts.
   */
  readonly accept?: readonly AuditAcceptance[] | undefined;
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
  /** Every finding that counts, without the accepted ones. */
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
  /** Findings that `accept` covers, with their reasons. */
  readonly accepted: readonly AcceptedAuditFinding[];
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
  "azuresu",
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
  /^(?:stripe_cust(?:omer)?_id|stripe_subscription_id|quota|usage_limit)$/i,
];

/** Predefined roles that give their members data access no table's own grants show. */
const PREDEFINED_DATA_ROLES: ReadonlyMap<string, readonly string[]> = new Map([
  ["pg_read_all_data", ["SELECT"]],
  ["pg_write_all_data", ["INSERT", "UPDATE", "DELETE"]],
]);

/** Every table privilege on PG 15 and 16, in the order suggested SQL lists them. */
const TABLE_PRIVILEGES: readonly string[] = [
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
  "TRUNCATE",
  "REFERENCES",
  "TRIGGER",
];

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
  readonly grants: readonly CatalogGrantInfo[] | undefined;
  readonly unlogged: boolean;
  readonly partitioned: boolean;
  readonly foreign: boolean;
  /** `tupleKey` of the partitioned table this is a partition of. */
  readonly parent: string | undefined;
  /**
   * For a partition, the runtime roles that can use it without going through its parent; the
   * snapshot has no privilege flags for a foreign one.
   */
  readonly directUsers: readonly string[];
}

interface AuditContext {
  readonly snapshot: CatalogSnapshot;
  readonly preset: AuditPreset;
  readonly sensitivePatterns: readonly RegExp[];
  readonly isAudited: (schema: string, relation?: string) => boolean;
  /** Application roles and every role whose privileges they can use. */
  readonly inspected: readonly string[];
  /** Those of `inspected` that a session can be. The others only pass privileges on to these. */
  readonly actors: readonly string[];
  /** Roles the caller named as the application's own, whatever they look like. */
  readonly named: ReadonlySet<string>;
  /** Superusers and BYPASSRLS roles: policies and most grants never apply to them. */
  readonly aboveRls: ReadonlySet<string>;
  /** Superusers and CREATEROLE roles. */
  readonly administrators: ReadonlySet<string>;
  /** Whether a role has no login, and no login but an administrator can act as it. */
  readonly isDormant: (role: string) => boolean;
  readonly memberships: readonly CatalogRoleMembershipInfo[];
  /** The role and those whose privileges it has without `SET ROLE`. */
  readonly privilegesOf: (role: string) => ReadonlySet<string>;
  readonly reachOf: (role: string) => RoleReach;
  readonly canUseSchema: (role: string, schema: string) => boolean;
  /** Every table and partition in the snapshot, audited or not, by `tupleKey(schema, name)`. */
  readonly relations: ReadonlyMap<string, AuditRelation>;
  readonly matviews: ReadonlyMap<string, CatalogMatviewInfo>;
  /** Qualified names of the tables that have RLS, themselves or through a table above them. */
  readonly withRls: ReadonlySet<string>;
  readonly policies: ReadonlyMap<string, readonly CatalogPolicyInfo[]>;
  readonly columns: ReadonlyMap<string, readonly CatalogColumnInfo[]>;
  readonly foreignKeys: ReadonlyMap<string, readonly CatalogConstraintInfo[]>;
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
      grants: t.grants,
      unlogged: t.persistence === "u",
      partitioned: t.isPartitioned === true,
      foreign: "isForeign" in t && t.isForeign === true,
      parent: "parentName" in t ? tupleKey(t.parentSchema, t.parentName) : undefined,
      directUsers: "directAppGrants" in t ? t.directAppGrants : [],
    });
  }
  for (const f of snapshot.foreignTables ?? []) {
    out.set(tupleKey(f.schema, f.name), {
      schema: f.schema,
      name: f.name,
      qname: qualifiedName(f.schema, f.name),
      quoted: qTable(f.schema, f.name),
      owner: f.owner,
      rlsEnabled: false,
      rlsForced: false,
      publicGrants: f.hasPublicGrants ? "table" : f.hasPublicColumnGrants ? "column" : undefined,
      grantees: f.nonOwnerGrantees,
      grants: f.grants,
      unlogged: false,
      partitioned: false,
      foreign: true,
      parent: undefined,
      directUsers: [],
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
  runtime: readonly string[],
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
  const inherited = inheritedMemberships(memberships);
  const named = new Set(options?.runtimeRoles ?? []);
  const unread = [...named].filter((role) => !snapshot.runtimeRoles.includes(role));
  if (unread.length > 0) {
    throw new PgCanonInvariantError(
      "PGCANON_AUDIT_UNKNOWN_ROLE",
      `Role(s) ${unread.map((r) => JSON.stringify(r)).join(", ")} were not read as runtime roles of this snapshot; an audit of them would pass`,
    );
  }
  // An administrator can reach every role it created, by design, so what it reaches says
  // nothing about the application (see `expandRuntimeRoles`).
  const initialReach = roleReach(
    runtime.filter((role) => !administrators.has(role)),
    memberships,
    administrators,
  );
  const inspected = [...new Set([...runtime, ...initialReach.uses])].sort();
  const { becomes } = initialReach;
  const logins = snapshot.roles.filter((r) => r.login && !administrators.has(r.name));
  const noLogin = new Set(snapshot.roles.filter((r) => !r.login).map((r) => r.name));
  const usable = roleReach(
    [...inspected, ...logins.map((r) => r.name)],
    memberships,
    administrators,
  ).uses;
  const privilegeCache = new Map<string, ReadonlySet<string>>();
  const reachCache = new Map<string, RoleReach>();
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
    actors: inspected.filter((role) => runtime.includes(role) || becomes.has(role)),
    named,
    aboveRls: new Set(snapshot.roles.filter((r) => r.superuser || r.bypassRls).map((r) => r.name)),
    administrators,
    // PostgreSQL's own roles never have a login, and are read only where a role reaches them.
    isDormant: (role) => !usable.has(role) && (role.startsWith("pg_") || noLogin.has(role)),
    memberships,
    privilegesOf: (role) => {
      const cached = privilegeCache.get(role);
      if (cached !== undefined) return cached;
      const reached = rolesReachableFrom([role], inherited);
      privilegeCache.set(role, reached);
      return reached;
    },
    reachOf: (role) => {
      const cached = reachCache.get(role);
      if (cached !== undefined) return cached;
      const reach = roleReach([role], memberships, administrators);
      reachCache.set(role, reach);
      return reach;
    },
    canUseSchema: (role, schema) => {
      const info = usage.get(schema);
      if (info === undefined || info.hasPublicUsage) return true;
      return (info.usageByTrackedRole ?? info.usageByRole)[role] !== false;
    },
    relations,
    matviews: new Map(snapshot.matviews.map((mv) => [tupleKey(mv.schema, mv.name), mv])),
    withRls: new Set(
      [...relations.values()].filter((rel) => hasRlsAbove(relations, rel)).map((rel) => rel.qname),
    ),
    policies: byTable(snapshot.policies),
    columns,
    foreignKeys: byTable(snapshot.constraints.filter((con) => con.type === "f")),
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

function keysWithFlag(flags: Readonly<Record<string, boolean>> | undefined): readonly string[] {
  return Object.keys(flags ?? {}).filter((key) => flags?.[key] === true);
}

/**
 * The privileges a role has on a table, on all of it or on some column. `MAINTAIN` (PG 17+)
 * is left out: it runs `VACUUM` and the like, and shows or changes no row.
 */
function tablePrivileges(ctx: AuditContext, rel: AuditRelation, role: string): readonly string[] {
  const { tablePrivs, anyColumnPrivs } = ctx.snapshot.privileges;
  const held = new Set([
    ...keysWithFlag(tablePrivs[rel.qname]?.[role]),
    ...keysWithFlag(anyColumnPrivs[rel.qname]?.[role]),
  ]);
  held.delete("MAINTAIN");
  return [...held];
}

/**
 * The roles that can use a table directly: audited roles by their effective privileges, and
 * any other grantee except those no login can act as, such as the owners of SECURITY DEFINER
 * functions. Before the application's logins exist, those count too.
 */
function tableUsers(ctx: AuditContext, rel: AuditRelation): readonly string[] {
  const read = ctx.snapshot.privileges.tablePrivs[rel.qname] !== undefined;
  const actors = ctx.actors.filter((role) =>
    read ? tablePrivileges(ctx, rel, role).length > 0 : rel.directUsers.includes(role),
  );
  const others = (rel.grantees ?? []).filter(
    (g) =>
      g !== "PUBLIC" &&
      !MANAGED_INFRA_ROLES.has(g) &&
      !ctx.inspected.includes(g) &&
      !(ctx.inspected.length > 0 && ctx.isDormant(g)),
  );
  return heldBack(ctx, rel.schema, rel.owner, [...actors, ...others]);
}

function actorsWithFlag(
  ctx: AuditContext,
  flags: Readonly<Record<string, boolean>> | undefined,
): readonly string[] {
  return keysWithFlag(flags).filter((role) => ctx.actors.includes(role));
}

/** `["PUBLIC"]` when it holds a grant that some audited role needs and can use. */
function publicUser(
  ctx: AuditContext,
  schema: string,
  owner: string | undefined,
  hasPublicGrants: boolean,
): readonly string[] {
  const usable = ctx.actors.length === 0 || heldBack(ctx, schema, owner, ctx.actors).length > 0;
  return hasPublicGrants && usable ? ["PUBLIC"] : [];
}

/** Whether `PUBLIC` holds one of `privileges`; without recorded grants, whether it holds any. */
function publicHolds(
  target: {
    readonly hasPublicGrants?: boolean | undefined;
    readonly grants?: readonly CatalogGrantInfo[] | undefined;
  },
  privileges: readonly string[],
): boolean {
  if (target.hasPublicGrants !== true) return false;
  return (
    target.grants?.some((g) => g.grantee === "PUBLIC" && privileges.includes(g.privilege)) !== false
  );
}

/** Whether `PUBLIC` holds more on a table than `MAINTAIN`; see `tablePrivileges`. */
function publicUsesRows(rel: AuditRelation): boolean {
  return publicHolds(
    { hasPublicGrants: rel.publicGrants !== undefined, grants: rel.grants },
    TABLE_PRIVILEGES,
  );
}

/** Something whose ACL a suggestion changes: `sql` is how `REVOKE ... ON` names it. */
interface GrantTarget {
  readonly sql: string;
  readonly owner: string | undefined;
  readonly grants: readonly CatalogGrantInfo[] | undefined;
}

function tableTarget(rel: AuditRelation): GrantTarget {
  return { sql: `TABLE ${rel.quoted}`, owner: rel.owner, grants: rel.grants };
}

function roleSql(role: string): string {
  return role === "PUBLIC" ? "PUBLIC" : quoteIdent(role);
}

/**
 * How many grants lie between a grantor and the owner, whose own grants have none: the longest
 * acyclic chain of `grantee <- grantor` edges, where a role already on the chain counts as 0.
 * Parallel grants between the same pair (several privileges or columns) are one edge, and a
 * depth is cached only when its search met no role on the active chain, because only then is it
 * independent of the chain that led to it; that keeps the search O(V + E) per target.
 */
function grantDepths(target: GrantTarget): (grantor: string) => number {
  const grantorsByGrantee = new Map<string, Set<string>>();
  for (const g of target.grants ?? []) {
    const grantors = grantorsByGrantee.get(g.grantee);
    if (grantors === undefined) grantorsByGrantee.set(g.grantee, new Set([g.grantor]));
    else grantors.add(g.grantor);
  }
  const memo = new Map<string, number>();
  const active = new Set<string>();
  const visit = (role: string): { readonly depth: number; readonly hitCycle: boolean } => {
    if (role === target.owner) return { depth: 0, hitCycle: false };
    if (active.has(role)) return { depth: 0, hitCycle: true };
    const cached = memo.get(role);
    if (cached !== undefined) return { depth: cached, hitCycle: false };
    active.add(role);
    let above = 0;
    let hitCycle = false;
    for (const grantor of grantorsByGrantee.get(role) ?? []) {
      const next = visit(grantor);
      if (next.depth > above) above = next.depth;
      if (next.hitCycle) hitCycle = true;
    }
    active.delete(role);
    const depth = 1 + above;
    if (!hitCycle) memo.set(role, depth);
    return { depth, hitCycle };
  };
  return (grantor) => visit(grantor).depth;
}

/**
 * The statements that remove exactly `grants` from `target`. PostgreSQL lets a role revoke only
 * what it granted itself, so each grantor gets a statement of its own, those furthest from the
 * owner first; `CASCADE` takes along what a grantee passed on, which would block the `REVOKE`.
 * With `column`, a grant on that column is removed alone.
 */
function revokeGrantsSql(
  target: GrantTarget,
  grants: readonly CatalogGrantInfo[],
  column?: string,
): readonly string[] {
  const byGrantor = new Map<string, Map<string, Set<string>>>();
  for (const g of grants) {
    const what =
      column !== undefined && g.column !== undefined
        ? `${g.privilege} (${quoteIdent(column)})`
        : g.privilege;
    const byGrantee = byGrantor.get(g.grantor) ?? new Map<string, Set<string>>();
    byGrantor.set(g.grantor, byGrantee);
    byGrantee.set(g.grantee, (byGrantee.get(g.grantee) ?? new Set()).add(what));
  }
  const rank = (what: string): number => {
    const at = TABLE_PRIVILEGES.indexOf(what);
    return at === -1 ? TABLE_PRIVILEGES.length : at;
  };
  const depthOf = grantDepths(target);
  const passedOnBy = new Set((target.grants ?? []).map((g) => g.grantor));
  const grantors = [...byGrantor]
    .map(([grantor, byGrantee]) => ({ grantor, byGrantee, depth: depthOf(grantor) }))
    .sort((a, b) => b.depth - a.depth || (a.grantor < b.grantor ? -1 : 1));
  return grantors.map(({ grantor, byGrantee }) => {
    const granteesByPrivileges = new Map<string, string[]>();
    for (const [grantee, held] of [...byGrantee].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const privileges = TABLE_PRIVILEGES.every((p) => held.has(p))
        ? "ALL"
        : [...held].sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1)).join(", ");
      const list = granteesByPrivileges.get(privileges) ?? [];
      granteesByPrivileges.set(privileges, [...list, grantee]);
    }
    const statements = [...granteesByPrivileges].map(([privileges, grantees]) => {
      const passedOn = grantees.some((grantee) => passedOnBy.has(grantee));
      return `REVOKE ${privileges} ON ${target.sql} FROM ${grantees.map(roleSql).join(", ")}${passedOn ? " CASCADE" : ""};`;
    });
    return target.owner === undefined || grantor === target.owner
      ? statements.join(" ")
      : `SET ROLE ${quoteIdent(grantor)}; ${statements.join(" ")} RESET ROLE;`;
  });
}

/**
 * The statements that take the listed privileges on `target` away from each role (or
 * `PUBLIC`), by every way it has them: its own grants, those of a group or of `PUBLIC`, and
 * membership in the owner or in a predefined role. A role with none of these, such as the
 * database's owner acting as `pg_database_owner`, is named in a comment.
 */
function revokeSql(
  ctx: AuditContext,
  target: GrantTarget,
  unwanted: ReadonlyMap<string, readonly string[]>,
  column?: string,
): string {
  const grants = new Set<CatalogGrantInfo>();
  const memberships = new Set<CatalogRoleMembershipInfo>();
  const unexplained: string[] = [];
  for (const [role, privileges] of unwanted) {
    const holds = role === "PUBLIC" ? new Set<string>() : ctx.privilegesOf(role);
    for (const privilege of privileges) {
      const matching = (target.grants ?? []).filter(
        (g) =>
          g.privilege === privilege &&
          (g.grantee === "PUBLIC" || holds.has(g.grantee)) &&
          (column === undefined || g.column === undefined || g.column === column),
      );
      const through = ctx.memberships.filter((m) => {
        const givesIt = PREDEFINED_DATA_ROLES.get(m.granted)?.includes(privilege) === true;
        // A predefined role that is used with SET ROLE is itself one of `unwanted`.
        if (givesIt && m.granted === role) return ctx.inspected.includes(m.member);
        return (
          (givesIt || m.granted === target.owner) &&
          m.inheritOption !== false &&
          holds.has(m.member)
        );
      });
      for (const g of matching) grants.add(g);
      for (const m of through) memberships.add(m);
      if (matching.length > 0 || through.length > 0) continue;
      if (target.grants === undefined) {
        grants.add({ grantee: role, grantor: target.owner ?? "", privilege });
      } else if (!unexplained.includes(role)) {
        unexplained.push(role);
      }
    }
  }
  return [
    ...[...memberships].map(revokeMembershipSql),
    ...revokeGrantsSql(target, [...grants], column),
    ...(unexplained.length > 0
      ? [
          `-- No grant gives ${unexplained.map((r) => displayText(r)).join(", ")} this access (the database's owner has it as pg_database_owner); use another role for the application.`,
        ]
      : []),
  ].join(" ");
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

const CONTRADICTIONS: ReadonlySet<string> = new Set([
  "false",
  "'f'::boolean",
  "false::boolean",
  "not true",
]);

/** Whether a deparsed policy predicate is a literal constant that denies every row. */
function isFalsePredicate(expr: string | null): boolean {
  return expr !== null && CONTRADICTIONS.has(normalizeExpr(expr));
}

/**
 * Whether RLS lets `role` run `command` on some row: a table without RLS always does;
 * otherwise, for each clause `command` checks (`USING` and/or `WITH CHECK`), at least one
 * applicable permissive policy must not be literally `false` (permissive policies are OR'd
 * independently per clause), and no applicable restrictive policy may be literally `false`
 * on any enforced clause (restrictive policies are AND'd).
 */
function policiesAllow(
  ctx: AuditContext,
  rel: AuditRelation,
  role: string,
  command: RowCommand,
): boolean {
  if (!rel.rlsEnabled) return true;
  const clauses: readonly ("rows" | "newRows")[] =
    command === "INSERT" ? ["newRows"] : command === "UPDATE" ? ["rows", "newRows"] : ["rows"];
  const applicable = (ctx.policies.get(tupleKey(rel.schema, rel.name)) ?? []).filter(
    (pol) => policyPredicates(pol, command) !== undefined && policyApplies(ctx, pol, role),
  );
  const allows = clauses.every((clause) =>
    applicable.some((pol) => {
      if (!pol.permissive) return false;
      return !isFalsePredicate(policyPredicates(pol, command)?.[clause] ?? null);
    }),
  );
  if (!allows) return false;
  return !applicable.some((pol) => {
    if (pol.permissive) return false;
    const preds = policyPredicates(pol, command);
    return clauses.some((clause) => isFalsePredicate(preds?.[clause] ?? null));
  });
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

/** Reports unexpected `WITH GRANT OPTION` held by `PUBLIC` or inspected runtime roles. */
function checkGrantOptions(
  ctx: AuditContext,
  target: GrantTarget,
  kindLabel: string,
  objectName: string,
): void {
  const flagged = (target.grants ?? []).filter(
    (g) =>
      g.isGrantable === true &&
      g.grantee !== target.owner &&
      (g.grantee === "PUBLIC" ||
        (ctx.inspected.includes(g.grantee) &&
          !ctx.aboveRls.has(g.grantee) &&
          !ctx.administrators.has(g.grantee) &&
          !MANAGED_INFRA_ROLES.has(g.grantee))),
  );
  if (flagged.length === 0) return;
  const groups = new Map<
    string,
    {
      readonly grantee: string;
      readonly grantor: string;
      readonly column: string | undefined;
      readonly privileges: Set<string>;
    }
  >();
  for (const g of flagged) {
    const key = tupleKey(g.grantee, g.grantor, g.column ?? "");
    let entry = groups.get(key);
    if (entry === undefined) {
      entry = { grantee: g.grantee, grantor: g.grantor, column: g.column, privileges: new Set() };
      groups.set(key, entry);
    }
    entry.privileges.add(g.privilege);
  }
  for (const group of groups.values()) {
    const privs = [...group.privileges].sort();
    const privSql = privs
      .map((p) => (group.column !== undefined ? `${p} (${quoteIdent(group.column)})` : p))
      .join(", ");
    const passedOn = (target.grants ?? []).some(
      (g) =>
        g.grantor === group.grantee &&
        group.privileges.has(g.privilege) &&
        (group.column === undefined || g.column === group.column),
    );
    const revokeStmt = `REVOKE GRANT OPTION FOR ${privSql} ON ${target.sql} FROM ${roleSql(group.grantee)}${passedOn ? " CASCADE" : ""};`;
    const remediationSql =
      target.owner === undefined || group.grantor === target.owner
        ? revokeStmt
        : `SET ROLE ${quoteIdent(group.grantor)}; ${revokeStmt} RESET ROLE;`;
    const targetName = group.column !== undefined ? `${objectName}.${group.column}` : objectName;
    ctx.report(
      "error",
      "AUDIT_GRANT_OPTION",
      targetName,
      `${kindLabel} "${targetName}" grants ${privs.join(", ")} WITH GRANT OPTION to "${group.grantee}" (granted by "${group.grantor}"), allowing it to delegate privileges to other roles.`,
      remediationSql,
    );
  }
}

/** Whether the table, or a partitioned table above it, has RLS. */
function hasRlsAbove(relations: ReadonlyMap<string, AuditRelation>, rel: AuditRelation): boolean {
  const seen = new Set<string>();
  for (let at: AuditRelation | undefined = rel; at !== undefined; ) {
    const key = tupleKey(at.schema, at.name);
    if (seen.has(key)) return false;
    seen.add(key);
    if (at.rlsEnabled) return true;
    at = at.parent === undefined ? undefined : relations.get(at.parent);
  }
  return false;
}

/** Takes everything on a table away from `roles`. */
function revokeAll(ctx: AuditContext, rel: AuditRelation, roles: readonly string[]): string {
  return revokeSql(
    ctx,
    tableTarget(rel),
    new Map(
      roles.map((role) => {
        // A role the snapshot did not read is known only by its grants.
        const granted = (rel.grants ?? []).filter((g) => g.grantee === role);
        const held = [...tablePrivileges(ctx, rel, role), ...granted.map((g) => g.privilege)];
        return [role, held.length > 0 ? held : TABLE_PRIVILEGES];
      }),
    ),
  );
}

function checkRls(ctx: AuditContext, rel: AuditRelation, users: readonly string[]): void {
  const exposedTo = [...publicUser(ctx, rel.schema, rel.owner, publicUsesRows(rel)), ...users];
  const enable = `ALTER TABLE ${rel.quoted} ENABLE ROW LEVEL SECURITY;`;

  if (rel.parent !== undefined) {
    if (rel.rlsEnabled || exposedTo.length === 0) return;
    const parent = ctx.relations.get(rel.parent);
    const around =
      parent !== undefined && ctx.withRls.has(parent.qname)
        ? `, around the policies of "${parent.qname}"`
        : "";
    const revoke = revokeAll(ctx, rel, exposedTo);
    ctx.report(
      "error",
      "AUDIT_PARTITION_DIRECT_EXPOSURE",
      rel.qname,
      `Partition "${rel.qname}" has no row-level security and can be used directly by ${exposedTo.join(", ")}${around}.`,
      // A foreign table cannot have RLS; revoking the direct grants is the whole fix.
      rel.foreign ? revoke : `${enable} ${revoke}`,
    );
    return;
  }

  if (rel.foreign) {
    if (exposedTo.length === 0) return;
    ctx.report(
      "error",
      "AUDIT_FOREIGN_TABLE_EXPOSURE",
      rel.qname,
      `Foreign table "${rel.qname}" can be used by ${exposedTo.join(", ")}, and PostgreSQL has no row-level security for foreign tables.`,
      revokeAll(ctx, rel, exposedTo),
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
      ctx.policies.has(tupleKey(rel.schema, rel.name))
        ? enable
        : `${enable} -- the table has no policies, so this hides every row from all roles but its owner and BYPASSRLS roles; create the policies first`,
    );
    return;
  }

  if (!rel.rlsForced) {
    const actors = ctx.inspected.filter(
      (role) =>
        !ctx.aboveRls.has(role) && rel.owner !== undefined && ctx.reachOf(role).uses.has(rel.owner),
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
  const all = tablePrivileges(ctx, rel, "anon");
  const held = ["INSERT", "UPDATE", "DELETE", "TRUNCATE"].filter((p) => all.includes(p));
  if (held.length === 0) return;
  const reachable =
    ctx.canUseSchema("anon", rel.schema) &&
    ROW_COMMANDS.some((cmd) => held.includes(cmd) && policiesAllow(ctx, rel, "anon", cmd));
  const why = reachable
    ? ""
    : !ctx.canUseSchema("anon", rel.schema)
      ? `; it cannot use schema "${rel.schema}" today, and these grants would apply the day it can`
      : held.includes("TRUNCATE")
        ? rel.rlsEnabled
          ? "; RLS denies it rows, but TRUNCATE ignores RLS"
          : "; TRUNCATE empties the whole table"
        : "; only RLS denies it rows";
  ctx.report(
    reachable ? "error" : "warning",
    "AUDIT_ANON_WRITE_GRANT",
    rel.qname,
    `Unauthenticated role "anon" holds ${held.join(", ")} privileges on table "${rel.qname}"${why}.`,
    revokeSql(ctx, tableTarget(rel), new Map([["anon", held]])),
  );
}

function checkSensitiveColumns(ctx: AuditContext, rel: AuditRelation): void {
  const { tablePrivs, columnPrivs } = ctx.snapshot.privileges;
  const writers = heldBack(ctx, rel.schema, rel.owner, ctx.actors).filter(
    (role) =>
      (ctx.named.has(role) || !MANAGED_INFRA_ROLES.has(role)) &&
      policiesAllow(ctx, rel, role, "UPDATE"),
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
      tableTarget(rel),
      new Map(roles.map((role) => [role, ["UPDATE"]])),
      col.name,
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

/** Removes every grant that names one of `grantees`, whatever else gives them access. */
function revokeOwnGrants(rel: AuditRelation, grantees: readonly string[]): string {
  const grants =
    rel.grants?.filter((g) => grantees.includes(g.grantee)) ??
    grantees.flatMap((grantee) =>
      TABLE_PRIVILEGES.map((privilege) => ({ grantee, grantor: rel.owner ?? "", privilege })),
    );
  return revokeGrantsSql(tableTarget(rel), grants).join(" ");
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
  const names = [
    ...new Set([
      ...(rel.publicGrants !== undefined ? ["PUBLIC"] : []),
      ...(rel.grantees ?? []).filter((g) => g !== owner),
    ]),
  ].sort();
  if (names.length > 0) {
    report("error", `has grants to ${names.join(", ")}`, revokeOwnGrants(rel, names));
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

/**
 * The unlogged tables that `rel` references, directly or not, the furthest first: a logged
 * table may not reference an unlogged one, so they have to become logged before it.
 */
function unloggedReferences(ctx: AuditContext, rel: AuditRelation): readonly AuditRelation[] {
  const out = new Set<AuditRelation>();
  const seen = new Set([rel]);
  const visit = (from: AuditRelation): void => {
    for (const con of ctx.foreignKeys.get(tupleKey(from.schema, from.name)) ?? []) {
      const to = ctx.relations.get(tupleKey(con.refSchema ?? "", con.refTable ?? ""));
      if (to === undefined || !to.unlogged || seen.has(to)) continue;
      seen.add(to);
      visit(to);
      out.add(to);
    }
  };
  visit(rel);
  return [...out];
}

function checkRelation(ctx: AuditContext, rel: AuditRelation): void {
  // A partitioned table has no storage of its own; its partitions are judged one by one.
  if (rel.unlogged && !rel.partitioned) {
    ctx.report(
      "warning",
      "AUDIT_UNLOGGED_TABLE",
      rel.qname,
      `Table "${rel.qname}" is UNLOGGED (automatically truncated after an unclean shutdown and excluded from replication).`,
      [...unloggedReferences(ctx, rel), rel]
        .map((table) => `ALTER TABLE ${table.quoted} SET LOGGED;`)
        .join(" "),
      "integrity",
    );
  }
  if (ctx.secretTables.has(rel)) {
    checkPgcanonSecretTable(ctx, rel);
    return;
  }
  checkGrantOptions(
    ctx,
    tableTarget(rel),
    rel.foreign ? "Foreign table" : rel.parent !== undefined ? "Partition" : "Table",
    rel.qname,
  );
  const users = tableUsers(ctx, rel);
  // A partition nobody can name directly is read through its parent, under the parent's policies.
  if (rel.parent !== undefined && users.length === 0 && rel.publicGrants === undefined) return;

  checkRls(ctx, rel, users);
  const hasPublicRowAccess = publicUsesRows(rel);
  const reachable = publicUser(ctx, rel.schema, rel.owner, hasPublicRowAccess).length > 0;
  // The exposure of a partition without RLS already names PUBLIC where it can use the schema.
  const direct = rel.parent !== undefined && !rel.rlsEnabled && reachable;
  if (rel.publicGrants !== undefined && !direct) {
    ctx.report(
      reachable ? "error" : "warning",
      "AUDIT_PUBLIC_TABLE_GRANT",
      rel.qname,
      `Table "${rel.qname}" has direct ${rel.publicGrants} privilege grants to PUBLIC${reachable ? "" : hasPublicRowAccess ? "; no inspected role can use or needs them today" : "; it grants only MAINTAIN, not row access"}.`,
      revokeOwnGrants(rel, ["PUBLIC"]),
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
  if (!ctx.withRls.has(rel.qname)) return false;
  // Only policies on the relation that is named apply, and never to an owner without FORCE.
  if (!rel.rlsEnabled || ctx.aboveRls.has(owner)) return true;
  if (!ctx.snapshot.roles.some((r) => r.name === owner)) return true;
  return !rel.rlsForced && rel.owner !== undefined && ctx.privilegesOf(owner).has(rel.owner);
}

/**
 * The views through which reading `start` reads tables as a view's owner, each with those
 * tables. A `security_invoker` view, even inside another view, reads as the current user, who
 * must then have been granted what it reads. A materialized view hands on the rows it copied,
 * whose policies nobody checks any more.
 */
function tablesReadAsOwner(
  ctx: AuditContext,
  views: ReadonlyMap<string, CatalogViewInfo>,
  start: CatalogViewInfo,
): ReadonlyMap<CatalogViewInfo, ReadonlySet<string>> {
  const found = new Map<CatalogViewInfo, Set<string>>();
  const seen = new Set<string>();
  const visit = (view: CatalogViewInfo): void => {
    const step = tupleKey(view.schema, view.name);
    if (seen.has(step)) return;
    seen.add(step);
    if (isSecurityInvokerView(view.reloptions)) return;
    const tables = new Set<string>();
    for (const read of view.reads ?? []) {
      const key = tupleKey(read.schema, read.name);
      const nested = views.get(key);
      if (nested !== undefined) visit(nested);
      const copy = ctx.matviews.get(key);
      if (copy !== undefined) {
        for (const table of copiedRlsTables(ctx, copy)) tables.add(table);
      }
      const rel = ctx.relations.get(key);
      // PostgREST serves views whatever their grants say today, and most Supabase tables are
      // meant to have RLS, so that preset asks for security_invoker on every view of a table.
      if (
        rel !== undefined &&
        (ctx.preset === "supabase" || ownerReadsAroundRls(ctx, view.owner, rel))
      ) {
        tables.add(rel.qname);
      }
    }
    // A snapshot that does not record what a view reads cannot clear it.
    if (tables.size > 0 || view.reads === undefined) found.set(view, tables);
  };
  visit(start);
  return found;
}

/** The tables with RLS whose rows a materialized view holds a copy of. */
function copiedRlsTables(ctx: AuditContext, mv: CatalogMatviewInfo): readonly string[] {
  return mv.referencedTables.filter((table) => ctx.withRls.has(table));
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
    checkGrantOptions(
      ctx,
      { sql: `TABLE ${qTable(view.schema, view.name)}`, owner: view.owner, grants: view.grants },
      "View",
      qualifiedName(view.schema, view.name),
    );
    const readers = [
      ...publicUser(ctx, view.schema, view.owner, publicHolds(view, ROW_COMMANDS)),
      ...heldBack(ctx, view.schema, view.owner, [
        ...actorsWithFlag(ctx, view.selectByRole),
        ...actorsWithFlag(ctx, view.writeByRole),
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
  let audited = 0;
  for (const mv of ctx.snapshot.matviews) {
    if (!ctx.isAudited(mv.schema, mv.name)) continue;
    audited += 1;
    checkGrantOptions(
      ctx,
      { sql: `TABLE ${qTable(mv.schema, mv.name)}`, owner: mv.owner, grants: mv.grants },
      "Materialized view",
      qualifiedName(mv.schema, mv.name),
    );
    const readers = [
      ...publicUser(ctx, mv.schema, mv.owner, publicHolds(mv, ["SELECT"])),
      ...heldBack(ctx, mv.schema, mv.owner, actorsWithFlag(ctx, mv.selectByRole)),
    ];
    if (readers.length === 0) continue;
    const sources = copiedRlsTables(ctx, mv);
    if (sources.length === 0 && ctx.preset !== "supabase") continue;
    const qname = qualifiedName(mv.schema, mv.name);
    ctx.report(
      "error",
      "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
      qname,
      `Materialized view "${qname}" is readable by ${readers.join(", ")} and cannot enforce RLS${sources.length > 0 ? ` (copies rows of: ${sources.join(", ")})` : ""}.`,
      revokeSql(
        ctx,
        { sql: `TABLE ${qTable(mv.schema, mv.name)}`, owner: mv.owner, grants: mv.grants },
        new Map(readers.map((role) => [role, ["SELECT"]])),
      ),
    );
  }
  return audited;
}

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

function quotedSignature(fn: CatalogFunctionInfo): string {
  return `${qTable(fn.schema, fn.name)}(${quoteTypeNames(fn.procedureArgs ?? fn.identityArgs)})`;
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
    const signature = `${qualifiedName(fn.schema, fn.name)}(${fn.identityArgs})`;
    const quoted = quotedSignature(fn);
    checkGrantOptions(
      ctx,
      { sql: `ROUTINE ${quoted}`, owner: fn.owner, grants: fn.executeGrants },
      fn.kind === "p" ? "Procedure" : "Function",
      signature,
    );
    if (!fn.securityDefiner) continue;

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
      // The ACL of a routine nobody has changed yet is empty, and PUBLIC may use the routine.
      const byDefault = fn.publicExecute && fn.executeGrants?.length === 0;
      const grants = byDefault
        ? [{ grantee: "PUBLIC", grantor: fn.owner, privilege: "EXECUTE" }]
        : fn.executeGrants;
      const callers = [...(fn.publicExecute ? ["PUBLIC"] : []), ...(byAnon ? ["anon"] : [])];
      const serious = ctx.preset === "supabase" || (byAnon && ctx.canUseSchema("anon", fn.schema));
      const revoke = revokeSql(
        ctx,
        { sql: `ROUTINE ${quoted}`, owner: fn.owner, grants },
        new Map(callers.map((role) => [role, ["EXECUTE"]])),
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
    if (!ctx.isAudited(schema.name)) continue;
    checkGrantOptions(
      ctx,
      { sql: `SCHEMA ${quoteIdent(schema.name)}`, owner: schema.owner, grants: schema.grants },
      "Schema",
      schema.name,
    );
    if (!schema.hasPublicCreate) continue;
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
    if (ctx.named.has(role.name) && ctx.aboveRls.has(role.name)) {
      ctx.report(
        "error",
        "AUDIT_RUNTIME_ROLE_BYPASSES_RLS",
        role.name,
        `Role "${role.name}", named as one the application connects as, ${role.superuser ? "is a superuser: no grant or policy limits it" : "holds BYPASSRLS: no policy limits it"}, so this audit cannot say what the application may do.`,
        "-- Connect the application as a LOGIN role without SUPERUSER or BYPASSRLS, and audit that role.",
      );
      continue;
    }
    if (role.superuser) continue;
    if (!ctx.named.has(role.name)) {
      if (MANAGED_INFRA_ROLES.has(role.name)) continue;
      if (!role.login && !SUPABASE_API_ROLES.has(role.name)) continue;
    }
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
    const targets = [...ctx.reachOf(role.name).becomes].filter((r) => ctx.aboveRls.has(r)).sort();
    if (targets.length === 0) continue;
    const others = ctx.memberships.filter((m) => m.member !== role.name);
    const leading = ctx.memberships.filter((m) => {
      if (m.member !== role.name) return false;
      const { becomes } = roleReach([role.name], [...others, m], ctx.administrators);
      return [...becomes].some((r) => ctx.aboveRls.has(r));
    });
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
  return auditAsRoles(snapshot, options?.runtimeRoles ?? snapshot.runtimeRoles, options);
}

/**
 * `auditCatalogSnapshot` for the roles `runtime` that the application connects as, where the
 * snapshot's own `runtimeRoles` also hold the roles that these can use.
 */
export function auditAsRoles(
  snapshot: CatalogSnapshot,
  runtime: readonly string[],
  options: AuditCatalogOptions | undefined,
): AuditReport {
  const failOn: AuditFailOn = options?.failOn ?? "error";
  const acceptances = parseAcceptances(options?.accept ?? []);
  const found: VerifyDiagnostic[] = [];
  const ctx = buildContext(snapshot, options, runtime, found);

  checkDatabase(ctx);
  const auditedRoots = [...ctx.relations.values()]
    .filter((rel) => ctx.isAudited(rel.schema, rel.name))
    .map((rel) => tupleKey(rel.schema, rel.name));
  // Any sub-partitioned descendant of an audited table still holds that table's rows,
  // even when intermediate and leaf partitions live in ignored schemas. A partition that
  // `ignoreTables` names stays ignored.
  const auditedWithDescendants = collectDescendantRelations(auditedRoots, snapshot.partitions, {
    keyOf: (schema, name) => tupleKey(schema, name),
  });
  for (const rel of ctx.relations.values()) {
    const ignoredByName = ctx.isAudited(rel.schema) && !ctx.isAudited(rel.schema, rel.name);
    if (!ignoredByName && auditedWithDescendants.has(tupleKey(rel.schema, rel.name))) {
      checkRelation(ctx, rel);
    }
  }
  const viewsAudited = checkViews(ctx);
  const matviewsAudited = checkMatviews(ctx);
  const functionsAudited = checkFunctions(ctx);
  checkIndexes(ctx);
  checkConstraints(ctx);
  checkRules(ctx);
  checkBypassRls(ctx);

  const { open, accepted } = applyAcceptances(finishDiagnostics(found), acceptances);
  const diagnostics = finishDiagnostics(open);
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
      tablesAudited: [...snapshot.tables, ...(snapshot.foreignTables ?? [])].filter((t) =>
        ctx.isAudited(t.schema, t.name),
      ).length,
      viewsAudited,
      matviewsAudited,
      functionsAudited,
    },
    diagnostics,
    errors,
    warnings: diagnostics.filter((d) => d.severity === "warning"),
    accepted,
  };
}
