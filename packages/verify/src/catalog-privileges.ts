/**
 * Core invariant: Pure, zero-I/O PostgreSQL 15+ role flags, memberships,
 * settings, default ACLs, parameter ACLs, and table/view/column privilege
 * matrix comparison for catalog diffing.
 */

import type { VerifyDiagnostic, VerifyMode } from "@pgcanon/core";
import { formatPgGucSetValue, quotePgGucName } from "@pgcanon/core/internal";
import { canonicalAcl, qTable, sqlStringLiteral, tupleKey } from "./catalog-diff-helpers.js";
import {
  type CatalogGrantInfo,
  type CatalogRoleInfo,
  type CatalogRoleMembershipInfo,
  type CatalogSnapshot,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";

const TABLE_PRIVS = [
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
  "TRUNCATE",
  "REFERENCES",
  "TRIGGER",
  "MAINTAIN",
] as const;

const VIEW_WRITE_PRIVS = new Set<string>(["INSERT", "UPDATE", "DELETE"]);

const COLUMN_PRIVS = ["SELECT", "INSERT", "UPDATE", "REFERENCES"] as const;

const CASE_INSENSITIVE_PG_SETTINGS = new Set([
  "timezone",
  "datestyle",
  "intervalstyle",
  "bytea_output",
  "standard_conforming_strings",
  "default_transaction_isolation",
  "default_transaction_read_only",
  "log_min_messages",
  "client_min_messages",
  "lock_timeout",
  "statement_timeout",
  "transaction_timeout",
  "idle_in_transaction_session_timeout",
]);

function normalizeRoleSettings(settings: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(settings)) {
    const lk = k.toLowerCase();
    out[lk] = CASE_INSENSITIVE_PG_SETTINGS.has(lk) ? v.toLowerCase() : v;
  }
  return out;
}

export function compareRolesAndAcls(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreSchemas: ReadonlySet<string>,
  checkRoleSettings: boolean,
  allowedRoleMembers: ReadonlySet<string>,
  out: VerifyDiagnostic[],
): void {
  const liveRoles = new Map<string, CatalogRoleInfo>(live.roles.map((r) => [r.name, r]));
  const refRoles = new Map<string, CatalogRoleInfo>(ref.roles.map((r) => [r.name, r]));

  for (const [name, r] of refRoles) {
    const l = liveRoles.get(name);
    const qr = quoteIdent(name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE",
        object: `role:${name}`,
        message: `Role "${name}" exists in reference catalog but is missing in live database`,
        remediationSql: `CREATE ROLE ${qr} ${r.login ? "LOGIN" : "NOLOGIN"} ${r.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
      });
      continue;
    }
    const flagsDrifted =
      l.login !== r.login ||
      l.bypassRls !== r.bypassRls ||
      l.superuser !== r.superuser ||
      l.createRole !== r.createRole ||
      l.createDb !== r.createDb ||
      l.replication !== r.replication;
    if (flagsDrifted) {
      out.push({
        severity: "error",
        category: "security",
        code: "ROLE_FLAGS_DRIFT",
        object: `role:${name}`,
        message: `Role "${name}" flags drifted (live login=${l.login}/bypassrls=${l.bypassRls}/super=${l.superuser}/createrole=${l.createRole}/createdb=${l.createDb}/repl=${l.replication}, reference login=${r.login}/bypassrls=${r.bypassRls}/super=${r.superuser}/createrole=${r.createRole}/createdb=${r.createDb}/repl=${r.replication})`,
        remediationSql: `ALTER ROLE ${qr} WITH ${r.login ? "LOGIN" : "NOLOGIN"} ${r.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"} ${r.superuser ? "SUPERUSER" : "NOSUPERUSER"} ${r.createRole ? "CREATEROLE" : "NOCREATEROLE"} ${r.createDb ? "CREATEDB" : "NOCREATEDB"} ${r.replication ? "REPLICATION" : "NOREPLICATION"};`,
      });
    }
    if (checkRoleSettings) {
      const hasFullProvenance =
        l.globalSettings !== undefined &&
        l.databaseSettings !== undefined &&
        r.globalSettings !== undefined &&
        r.databaseSettings !== undefined;
      if (hasFullProvenance) {
        const lGlobal = normalizeRoleSettings(l.globalSettings);
        const rGlobal = normalizeRoleSettings(r.globalSettings);
        for (const k of [...new Set([...Object.keys(lGlobal), ...Object.keys(rGlobal)])].sort()) {
          if (lGlobal[k] !== rGlobal[k]) {
            const qk = quotePgGucName(k);
            const refVal = rGlobal[k];
            out.push({
              severity: "error",
              category: "security",
              code: "ROLE_SETTINGS_DRIFT",
              object: `role:${name}.${k}`,
              message: `Role "${name}" global setting "${k}" drifted (live=${JSON.stringify(lGlobal[k] ?? null)}, reference=${JSON.stringify(refVal ?? null)})`,
              remediationSql:
                refVal !== undefined
                  ? `ALTER ROLE ${qr} SET ${qk} = ${formatPgGucSetValue(k, refVal)};`
                  : `ALTER ROLE ${qr} RESET ${qk};`,
            });
          }
        }
        const lDb = normalizeRoleSettings(l.databaseSettings);
        const rDb = normalizeRoleSettings(r.databaseSettings);
        for (const k of [...new Set([...Object.keys(lDb), ...Object.keys(rDb)])].sort()) {
          if (lDb[k] !== rDb[k]) {
            const qk = quotePgGucName(k);
            const refVal = rDb[k];
            const scopeNote =
              live.currentDatabase !== undefined
                ? ` (per-database setting on "${live.currentDatabase}")`
                : " (per-database role setting)";
            const remediationSql =
              live.currentDatabase !== undefined
                ? refVal !== undefined
                  ? `ALTER ROLE ${qr} IN DATABASE ${quoteIdent(live.currentDatabase)} SET ${qk} = ${formatPgGucSetValue(k, refVal)};`
                  : `ALTER ROLE ${qr} IN DATABASE ${quoteIdent(live.currentDatabase)} RESET ${qk};`
                : refVal !== undefined
                  ? `-- Update per-database setting ${qk} for role ${qr}: ALTER ROLE ${qr} IN DATABASE <db> SET ${qk} = ${formatPgGucSetValue(k, refVal)};`
                  : `-- Reset per-database setting ${qk} for role ${qr}: ALTER ROLE ${qr} IN DATABASE <db> RESET ${qk};`;
            out.push({
              severity: "error",
              category: "security",
              code: "ROLE_SETTINGS_DRIFT",
              object: `role:${name}.${k}`,
              message: `Role "${name}" per-database setting "${k}" drifted (live=${JSON.stringify(lDb[k] ?? null)}, reference=${JSON.stringify(refVal ?? null)})${scopeNote}`,
              remediationSql,
            });
          }
        }
      } else {
        const ls = normalizeRoleSettings(l.settings);
        const rs = normalizeRoleSettings(r.settings);
        const lGlobal =
          l.globalSettings !== undefined ? normalizeRoleSettings(l.globalSettings) : undefined;
        const lDb =
          l.databaseSettings !== undefined ? normalizeRoleSettings(l.databaseSettings) : undefined;
        const rDb =
          r.databaseSettings !== undefined ? normalizeRoleSettings(r.databaseSettings) : undefined;
        const hasPartialProvenance = lGlobal !== undefined || lDb !== undefined;
        const keys = new Set([...Object.keys(ls), ...Object.keys(rs)]);
        for (const k of [...keys].sort()) {
          if (ls[k] !== rs[k]) {
            const qk = quotePgGucName(k);
            const refVal = rs[k];
            let remediationSql: string;
            let scopeNote = "";
            if (hasPartialProvenance) {
              const hasLiveDbOverride = lDb?.[k] !== undefined;
              const hasRefDbOverride = rDb?.[k] !== undefined;
              if (hasLiveDbOverride || hasRefDbOverride) {
                scopeNote =
                  live.currentDatabase !== undefined
                    ? ` (per-database setting on "${live.currentDatabase}")`
                    : " (per-database role setting)";
                if (live.currentDatabase !== undefined) {
                  const qDb = quoteIdent(live.currentDatabase);
                  if (hasRefDbOverride && refVal !== undefined) {
                    remediationSql = `ALTER ROLE ${qr} IN DATABASE ${qDb} SET ${qk} = ${formatPgGucSetValue(k, refVal)};`;
                  } else if (hasLiveDbOverride && lGlobal?.[k] === refVal) {
                    remediationSql = `ALTER ROLE ${qr} IN DATABASE ${qDb} RESET ${qk};`;
                  } else {
                    const globalFix =
                      refVal !== undefined
                        ? `ALTER ROLE ${qr} SET ${qk} = ${formatPgGucSetValue(k, refVal)};`
                        : `ALTER ROLE ${qr} RESET ${qk};`;
                    remediationSql = hasLiveDbOverride
                      ? `ALTER ROLE ${qr} IN DATABASE ${qDb} RESET ${qk}; ${globalFix}`
                      : globalFix;
                  }
                } else {
                  remediationSql = `-- Update or reset the per-database setting ${qk} for role ${qr} (ALTER ROLE ${qr} IN DATABASE <db> RESET ${qk})`;
                }
              } else {
                remediationSql =
                  refVal !== undefined
                    ? `ALTER ROLE ${qr} SET ${qk} = ${formatPgGucSetValue(k, refVal)};`
                    : `ALTER ROLE ${qr} RESET ${qk};`;
              }
            } else {
              remediationSql = `-- Align effective setting ${qk} for role ${qr} (check both ALTER ROLE ${qr} SET and ALTER ROLE ${qr} IN DATABASE <db> SET; expected ${refVal !== undefined ? formatPgGucSetValue(k, refVal) : "unset"})`;
            }
            out.push({
              severity: "error",
              category: "security",
              code: "ROLE_SETTINGS_DRIFT",
              object: `role:${name}.${k}`,
              message: `Role "${name}" setting "${k}" drifted (live=${JSON.stringify(ls[k] ?? null)}, reference=${JSON.stringify(refVal ?? null)})${scopeNote}`,
              remediationSql,
            });
          }
        }
      }
    }
  }

  for (const name of liveRoles.keys()) {
    if (!refRoles.has(name)) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_ROLE",
        object: `role:${name}`,
        message: `Tracked role "${name}" exists in live database but not in reference catalog`,
        remediationSql: `-- Review and remove unexpected role ${quoteIdent(name)} or declare it in migrations`,
      });
    }
  }

  if (live.databaseSettings !== undefined || ref.databaseSettings !== undefined) {
    const ldb = normalizeRoleSettings(live.databaseSettings ?? {});
    const rdb = normalizeRoleSettings(ref.databaseSettings ?? {});
    const keys = new Set([...Object.keys(ldb), ...Object.keys(rdb)]);
    for (const k of [...keys].sort()) {
      if (ldb[k] !== rdb[k]) {
        out.push({
          severity: "error",
          category: "security",
          code: "DATABASE_SETTING_DRIFT",
          object: `database:${k}`,
          message: `Database setting "${k}" drifted (live=${JSON.stringify(ldb[k] ?? null)}, reference=${JSON.stringify(rdb[k] ?? null)})`,
          remediationSql:
            rdb[k] !== undefined
              ? `-- Run against target DB: ALTER DATABASE "<database_name>" SET ${quotePgGucName(k)} = ${formatPgGucSetValue(k, rdb[k])};`
              : `-- Run against target DB: ALTER DATABASE "<database_name>" RESET ${quotePgGucName(k)};`,
        });
      }
    }
  }

  if (live.databaseTempPrivs !== undefined && ref.databaseTempPrivs !== undefined) {
    if (!ref.databaseTempPrivs.publicHasTemp && live.databaseTempPrivs.publicHasTemp) {
      out.push({
        severity: "error",
        category: "security",
        code: "DATABASE_PUBLIC_TEMP_GRANT",
        object: "database:temp:public",
        message:
          "Database grants TEMPORARY privilege to PUBLIC (reference has revoked it; pg_temp tables can shadow real tables across pooled connections)",
        remediationSql:
          "DO $$ BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', pg_catalog.current_database()); END $$;",
      });
    }
    const tempRoles = new Set([
      ...Object.keys(live.databaseTempPrivs.byRole),
      ...Object.keys(ref.databaseTempPrivs.byRole),
    ]);
    for (const role of [...tempRoles].sort()) {
      const liveHas = live.databaseTempPrivs.byRole[role] === true;
      const refHas = ref.databaseTempPrivs.byRole[role] === true;
      if (liveHas && !refHas) {
        out.push({
          severity: "error",
          category: "security",
          code: "DATABASE_TEMP_PRIVILEGE_ESCALATION",
          object: `database:temp:${role}`,
          message: `Runtime role "${role}" holds TEMPORARY privilege on database not present in reference catalog`,
          remediationSql: `DO $$ BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM %I', pg_catalog.current_database(), ${sqlStringLiteral(role)}); END $$;`,
        });
      } else if (
        !liveHas &&
        refHas &&
        !ref.databaseTempPrivs.publicHasTemp &&
        liveRoles.has(role)
      ) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_DATABASE_TEMP_PRIVILEGE",
          object: `database:temp:${role}`,
          message: `Role "${role}" is missing explicit reference TEMPORARY privilege on database`,
          remediationSql: `DO $$ BEGIN EXECUTE pg_catalog.format('GRANT TEMPORARY ON DATABASE %I TO %I', pg_catalog.current_database(), ${sqlStringLiteral(role)}); END $$;`,
        });
      }
    }
  }

  const runtimeRoleSet = new Set([...live.runtimeRoles, ...ref.runtimeRoles]);
  const trackedRoleSet = new Set([
    ...liveRoles.keys(),
    ...refRoles.keys(),
    ...runtimeRoleSet,
    "migrator",
    "app_web",
    "app_worker",
    "invariant_owner",
    "audit_writer",
    "retention_owner",
    "purge_owner",
    "search_owner",
  ]);
  const effectiveAllowedMembers = new Set(
    [...allowedRoleMembers].filter((role) => !trackedRoleSet.has(role)),
  );
  const liveMemberList = live.trackedMemberships ?? live.runtimeMemberships;
  const refMemberList = ref.trackedMemberships ?? ref.runtimeMemberships;
  const liveMembers = new Map<string, CatalogRoleMembershipInfo>(
    liveMemberList.map((m) => [tupleKey(m.member, m.granted), m]),
  );
  const refMembers = new Map<string, CatalogRoleMembershipInfo>(
    refMemberList.map((m) => [tupleKey(m.member, m.granted), m]),
  );
  for (const [mKey, m] of liveMembers) {
    const displayKey = `${m.member}->${m.granted}`;
    const r = refMembers.get(mKey);
    if (r === undefined) {
      // Managed-host provisioning/admin roles (explicitly allowlisted via allowedRoleMembers)
      // may hold membership in tracked owner roles; runtime roles and tracked kernel roles
      // are never exempted, and non-allowlisted roles granted membership in an allowlisted
      // admin role (even ADMIN-only without INHERIT/SET) are never exempted.
      if (
        effectiveAllowedMembers.has(m.member) &&
        (trackedRoleSet.has(m.granted) || effectiveAllowedMembers.has(m.granted))
      ) {
        continue;
      }
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_ROLE_MEMBERSHIP",
        object: `role:${displayKey}`,
        message: `Role "${m.member}" holds unexpected membership in "${m.granted}"`,
        remediationSql: `REVOKE ${quoteIdent(m.granted)} FROM ${quoteIdent(m.member)};`,
      });
      continue;
    }
    const adminDrifted =
      m.adminOption !== undefined && r.adminOption !== undefined && m.adminOption !== r.adminOption;
    const inheritDrifted =
      m.inheritOption !== undefined &&
      r.inheritOption !== undefined &&
      m.inheritOption !== r.inheritOption;
    const setDrifted =
      m.setOption !== undefined && r.setOption !== undefined && m.setOption !== r.setOption;
    if (adminDrifted || inheritDrifted || setDrifted) {
      out.push({
        severity: "error",
        category: "security",
        code: "ROLE_MEMBERSHIP_OPTION_DRIFT",
        object: `role:${displayKey}`,
        message: `Role membership ${displayKey} options drifted (live admin=${m.adminOption}/inherit=${m.inheritOption}/set=${m.setOption}, reference admin=${r.adminOption}/inherit=${r.inheritOption}/set=${r.setOption})`,
        remediationSql: `-- Align GRANT ${quoteIdent(r.granted)} TO ${quoteIdent(r.member)} WITH ADMIN/INHERIT/SET options`,
      });
    }
  }
  for (const [mKey, m] of refMembers) {
    if (!liveMembers.has(mKey)) {
      const displayKey = `${m.member}->${m.granted}`;
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE_MEMBERSHIP",
        object: `role:${displayKey}`,
        message: `Role "${m.member}" is missing reference membership in "${m.granted}"`,
        remediationSql: `GRANT ${quoteIdent(m.granted)} TO ${quoteIdent(m.member)};`,
      });
    }
  }

  const defAclTupleKey = (d: (typeof live.defaultAcls)[number]): string =>
    tupleKey(d.role, d.schema ?? "", d.objType, d.schema == null ? "global" : "schema");
  const defAclDisplay = (d: (typeof live.defaultAcls)[number]): string =>
    `${d.role}:${d.schema ?? "*"}:${d.objType}`;
  const liveDefAcls = new Map(
    live.defaultAcls
      .filter((d) => d.schema == null || !ignoreSchemas.has(d.schema))
      .map((d) => [defAclTupleKey(d), d]),
  );
  const refDefAcls = new Map(
    ref.defaultAcls
      .filter((d) => d.schema == null || !ignoreSchemas.has(d.schema))
      .map((d) => [defAclTupleKey(d), d]),
  );
  for (const [dKey, r] of refDefAcls) {
    const displayKey = defAclDisplay(r);
    const l = liveDefAcls.get(dKey);
    if (
      l === undefined ||
      l.grantsPublicExecute !== r.grantsPublicExecute ||
      canonicalAcl(l.acl) !== canonicalAcl(r.acl)
    ) {
      const inSchema =
        r.schema !== undefined && r.schema !== null ? `IN SCHEMA ${quoteIdent(r.schema)} ` : "";
      out.push({
        severity: "error",
        category: "security",
        code: "DEFAULT_ACL_DRIFT",
        object: `default_acl:${displayKey}`,
        message: `Default ACL ${displayKey} drifted (live=${l === undefined ? "<missing>" : `${l.acl} pubExec=${l.grantsPublicExecute}`}, reference=${r.acl} pubExec=${r.grantsPublicExecute})`,
        remediationSql:
          r.objType === "f" && !r.grantsPublicExecute
            ? `ALTER DEFAULT PRIVILEGES FOR ROLE ${quoteIdent(r.role)} ${inSchema}REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;`
            : `-- Align pg_default_acl entry ${displayKey} with reference migrations`,
      });
    }
  }
  for (const [dKey, l] of liveDefAcls) {
    if (!refDefAcls.has(dKey)) {
      const displayKey = defAclDisplay(l);
      out.push({
        severity: "error",
        category: "security",
        code: "DEFAULT_ACL_DRIFT",
        object: `default_acl:${displayKey}`,
        message: `Extra default ACL ${displayKey} (${l.acl}, pubExec=${l.grantsPublicExecute}) exists in live database`,
        remediationSql: `-- Remove unexpected pg_default_acl entry ${displayKey}`,
      });
    }
  }

  const liveParamAcls = new Map(live.parameterAcls.map((p) => [p.name, p]));
  const refParamAcls = new Map(ref.parameterAcls.map((p) => [p.name, p]));
  for (const [name, r] of refParamAcls) {
    const l = liveParamAcls.get(name);
    if (l === undefined || canonicalAcl(l.acl) !== canonicalAcl(r.acl)) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARAMETER_ACL_DRIFT",
        object: `parameter:${name}`,
        message: `Parameter ACL on "${name}" drifted (live=${JSON.stringify(l?.acl ?? "<missing>")}, reference=${JSON.stringify(r.acl)})`,
        remediationSql: `-- Align pg_parameter_acl entry for "${name}" with reference migrations`,
      });
    }
  }
  for (const [name, l] of liveParamAcls) {
    if (!refParamAcls.has(name)) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARAMETER_ACL_DRIFT",
        object: `parameter:${name}`,
        message: `Unexpected parameter ACL grant on "${name}": ${JSON.stringify(l.acl)}`,
        remediationSql: `REVOKE ALL ON PARAMETER ${quoteIdent(name)} FROM PUBLIC;`,
      });
    }
  }
}

export interface ExplicitAclComparisonInput {
  readonly kind: "schema" | "table" | "partition" | "view" | "matview" | "function";
  /** Display key e.g. `public.users`, `app`, `public.fn(integer)`. */
  readonly displayKey: string;
  /** Target SQL after `ON`, e.g. `TABLE "public"."users"`, `SCHEMA "app"`, `ROUTINE "public"."fn"(integer)`. */
  readonly sqlTarget: string;
  readonly liveAcl: readonly CatalogGrantInfo[] | undefined;
  readonly refAcl: readonly CatalogGrantInfo[] | undefined;
  readonly liveOwner: string | undefined;
  readonly refOwner: string | undefined;
  readonly ignoreOwners: boolean;
  readonly mode: VerifyMode;
  readonly trackedRoles: ReadonlySet<string>;
  /** When true, ignore untracked grantees (caller explicitly restricted diff to `trackedRoles`). */
  readonly restrictToTrackedRoles?: boolean | undefined;
  readonly compareAllGrantees?: boolean | undefined;
  /** Group keys `tupleKey(grantee, privilege, column ?? "")` already reported as missing/escalated. */
  readonly alreadyReportedGroups?: ReadonlySet<string> | undefined;
  /** Grantees already fully reported (e.g. UNTRACKED_TABLE_GRANT / MISSING_UNTRACKED_TABLE_GRANT). */
  readonly alreadyReportedGrantees?: ReadonlySet<string> | undefined;
  /** Reference column names on tables/partitions so compatible mode skips grants on extra columns. */
  readonly refCols?: ReadonlySet<string> | undefined;
  readonly out: VerifyDiagnostic[];
}

function formatAclGrantee(grantee: string): string {
  return grantee === "PUBLIC" ? "PUBLIC" : quoteIdent(grantee);
}

function formatAclPriv(entry: CatalogGrantInfo): string {
  return entry.column !== undefined
    ? `${entry.privilege} (${quoteIdent(entry.column)})`
    : entry.privilege;
}

function formatAclGrantorWrap(stmt: string, grantor: string, owner: string | undefined): string {
  if (owner === undefined || grantor === owner) return stmt;
  return `SET ROLE ${quoteIdent(grantor)}; ${stmt} RESET ROLE;`;
}

function formatAclTuple(entry: CatalogGrantInfo): string {
  const priv = entry.column !== undefined ? `${entry.privilege}(${entry.column})` : entry.privilege;
  return `${entry.grantee} ${priv} grantor=${entry.grantor} grantOption=${entry.isGrantable === true}`;
}

function aclObjectId(
  kind: ExplicitAclComparisonInput["kind"],
  displayKey: string,
  entry: CatalogGrantInfo,
): string {
  if (entry.column !== undefined) {
    return `column:${displayKey}.${entry.column}:${entry.grantee}`;
  }
  return `${kind}:${displayKey}:${entry.grantee}`;
}

/**
 * Compares explicit `aclexplode` provenance tuples `(grantee, grantor, privilege,
 * isGrantable, column?)`. In `exact` mode, flags any missing/extra explicit grant
 * (including direct grants masked by group inheritance, grantor changes, owner
 * ACL mutations, and `WITH GRANT OPTION` drift). In `compatible` mode, flags
 * `WITH GRANT OPTION` escalations on grants present in both catalogs.
 */
export function compareExplicitAcls(input: ExplicitAclComparisonInput): void {
  const {
    kind,
    displayKey,
    sqlTarget,
    liveAcl,
    refAcl,
    liveOwner,
    refOwner,
    ignoreOwners,
    mode,
    trackedRoles,
    restrictToTrackedRoles,
    compareAllGrantees,
    alreadyReportedGroups,
    alreadyReportedGrantees,
    refCols,
    out,
  } = input;
  if (liveAcl === undefined || refAcl === undefined) return;

  const ownerSent = tupleKey("o", "");
  const normRole = (name: string, owner: string | undefined): string =>
    ignoreOwners && owner !== undefined && name === owner ? ownerSent : tupleKey("r", name);

  // Include untracked non-owner grantees present on both sides (so exact/compatible
  // ACL diffs catch grant-option/extra-priv/grantor drift on shared untracked roles
  // while leaving one-sided onlyLive/onlyReference roles to EXTRA_ROLE/MISSING_ROLE).
  const sharedUntrackedGrantees = new Set<string>();
  if (restrictToTrackedRoles !== true) {
    const liveGrantees = new Set(liveAcl.map((g) => g.grantee));
    for (const g of refAcl) {
      if (liveGrantees.has(g.grantee)) {
        sharedUntrackedGrantees.add(g.grantee);
      }
    }
  }

  const shouldInclude = (g: CatalogGrantInfo, owner: string | undefined): boolean => {
    if (compareAllGrantees === true) return true;
    if (g.grantee === "PUBLIC") return true;
    if (owner !== undefined && g.grantee === owner) return true;
    if (ignoreOwners && (g.grantee === liveOwner || g.grantee === refOwner)) return true;
    if (trackedRoles.has(g.grantee)) return true;
    return sharedUntrackedGrantees.has(g.grantee);
  };

  const groupEntries = (
    acl: readonly CatalogGrantInfo[],
    owner: string | undefined,
  ): Map<string, Map<string, CatalogGrantInfo>> => {
    const byGroup = new Map<string, Map<string, CatalogGrantInfo>>();
    for (const g of acl) {
      if (!shouldInclude(g, owner)) continue;
      if (alreadyReportedGrantees?.has(g.grantee) === true) continue;
      const gKey = tupleKey(normRole(g.grantee, owner), g.privilege, g.column ?? "");
      const tKey = tupleKey(
        normRole(g.grantee, owner),
        normRole(g.grantor, owner),
        g.privilege,
        g.isGrantable === true ? "1" : "0",
        g.column ?? "",
      );
      let entries = byGroup.get(gKey);
      if (entries === undefined) {
        entries = new Map();
        byGroup.set(gKey, entries);
      }
      entries.set(tKey, g);
    }
    return byGroup;
  };

  const liveByGroup = groupEntries(liveAcl, liveOwner);
  const refByGroup = groupEntries(refAcl, refOwner);
  const allGroups = new Set([...liveByGroup.keys(), ...refByGroup.keys()]);

  for (const gKey of [...allGroups].sort()) {
    const liveMap = liveByGroup.get(gKey);
    const refMap = refByGroup.get(gKey);
    const sample = liveMap?.values().next().value ?? refMap?.values().next().value;
    if (sample === undefined) continue;
    const rawGroupKey = tupleKey(sample.grantee, sample.privilege, sample.column ?? "");

    if (liveMap !== undefined && refMap !== undefined) {
      const liveNorm = new Map<string, CatalogGrantInfo>();
      const refNorm = new Map<string, CatalogGrantInfo>();
      const liveGrantors = new Map<
        string,
        { readonly entry: CatalogGrantInfo; readonly grantable: boolean }
      >();
      const refGrantors = new Map<
        string,
        { readonly entry: CatalogGrantInfo; readonly grantable: boolean }
      >();
      for (const [tk, e] of liveMap) {
        liveNorm.set(tk, e);
        const gk = normRole(e.grantor, liveOwner);
        const prev = liveGrantors.get(gk);
        if (prev === undefined || e.isGrantable === true) {
          liveGrantors.set(gk, {
            entry: e,
            grantable: e.isGrantable === true || prev?.grantable === true,
          });
        }
      }
      for (const [tk, e] of refMap) {
        refNorm.set(tk, e);
        const gk = normRole(e.grantor, refOwner);
        const prev = refGrantors.get(gk);
        if (prev === undefined || e.isGrantable === true) {
          refGrantors.set(gk, {
            entry: e,
            grantable: e.isGrantable === true || prev?.grantable === true,
          });
        }
      }

      if (mode === "compatible") {
        // In compatible mode, only flag WITH GRANT OPTION escalations on existing grants.
        if (
          sample.column !== undefined &&
          refCols !== undefined &&
          refCols.size > 0 &&
          !refCols.has(sample.column)
        ) {
          continue;
        }
        const refHasGrantOption = [...refGrantors.values()].some((v) => v.grantable);
        if (!refHasGrantOption) {
          for (const v of liveGrantors.values()) {
            if (!v.grantable) continue;
            const e = v.entry;
            const privSql = formatAclPriv(e);
            out.push({
              severity: "error",
              category: "security",
              code: "GRANT_OPTION_DRIFT",
              object: aclObjectId(kind, displayKey, e),
              message: `Grant option escalated on ${kind} ${displayKey}: ${formatAclTuple(e)} (reference does not grant WITH GRANT OPTION)`,
              remediationSql: formatAclGrantorWrap(
                `REVOKE GRANT OPTION FOR ${privSql} ON ${sqlTarget} FROM ${formatAclGrantee(e.grantee)};`,
                e.grantor,
                liveOwner,
              ),
            });
          }
        }
        continue;
      }

      // Exact mode: check every (grantor, isGrantable) tuple in both directions.
      const matchedGrantors = new Set([...liveGrantors.keys()].filter((gk) => refGrantors.has(gk)));
      for (const gk of [...matchedGrantors].sort()) {
        const lv = liveGrantors.get(gk);
        const rv = refGrantors.get(gk);
        if (lv === undefined || rv === undefined || lv.grantable === rv.grantable) continue;
        const privSql = formatAclPriv(lv.entry);
        const escalated = lv.grantable && !rv.grantable;
        out.push({
          severity: "error",
          category: "security",
          code: "GRANT_OPTION_DRIFT",
          object: aclObjectId(kind, displayKey, lv.entry),
          message: `${escalated ? "Unexpected" : "Missing"} WITH GRANT OPTION on ${kind} ${displayKey} (live=${formatAclTuple(lv.entry)}, reference=${formatAclTuple(rv.entry)})`,
          remediationSql: escalated
            ? formatAclGrantorWrap(
                `REVOKE GRANT OPTION FOR ${privSql} ON ${sqlTarget} FROM ${formatAclGrantee(lv.entry.grantee)};`,
                lv.entry.grantor,
                liveOwner,
              )
            : formatAclGrantorWrap(
                `GRANT ${privSql} ON ${sqlTarget} TO ${formatAclGrantee(rv.entry.grantee)} WITH GRANT OPTION;`,
                rv.entry.grantor,
                refOwner,
              ),
        });
      }

      for (const tk of [...liveNorm.keys()].sort()) {
        if (refNorm.has(tk)) continue;
        const e = liveNorm.get(tk);
        if (e === undefined) continue;
        if (matchedGrantors.has(normRole(e.grantor, liveOwner))) continue;
        const privSql = formatAclPriv(e);
        out.push({
          severity: "error",
          category: "security",
          code: "ACL_PROVENANCE_DRIFT",
          object: aclObjectId(kind, displayKey, e),
          message: `Extra explicit ACL entry on ${kind} ${displayKey} not present in reference catalog: ${formatAclTuple(e)}`,
          remediationSql: formatAclGrantorWrap(
            `REVOKE ${privSql} ON ${sqlTarget} FROM ${formatAclGrantee(e.grantee)};`,
            e.grantor,
            liveOwner,
          ),
        });
      }
      for (const tk of [...refNorm.keys()].sort()) {
        if (liveNorm.has(tk)) continue;
        const e = refNorm.get(tk);
        if (e === undefined) continue;
        if (matchedGrantors.has(normRole(e.grantor, refOwner))) continue;
        const privSql = formatAclPriv(e);
        out.push({
          severity: "error",
          category: "integrity",
          code: "ACL_PROVENANCE_DRIFT",
          object: aclObjectId(kind, displayKey, e),
          message: `Missing explicit ACL entry on ${kind} ${displayKey} present in reference catalog: ${formatAclTuple(e)}`,
          remediationSql: formatAclGrantorWrap(
            `GRANT ${privSql} ON ${sqlTarget} TO ${formatAclGrantee(e.grantee)}${e.isGrantable === true ? " WITH GRANT OPTION" : ""};`,
            e.grantor,
            refOwner,
          ),
        });
      }
      continue;
    }

    if (mode !== "exact") {
      if (liveMap !== undefined && alreadyReportedGroups?.has(rawGroupKey) !== true) {
        // Still catch WITH GRANT OPTION escalations on grants masked by group
        // inheritance or table-level grants (while skipping extra columns).
        if (
          sample.column !== undefined &&
          refCols !== undefined &&
          refCols.size > 0 &&
          !refCols.has(sample.column)
        ) {
          continue;
        }
        for (const tk of [...liveMap.keys()].sort()) {
          const e = liveMap.get(tk);
          if (e === undefined || e.isGrantable !== true) continue;
          const privSql = formatAclPriv(e);
          out.push({
            severity: "error",
            category: "security",
            code: "GRANT_OPTION_DRIFT",
            object: aclObjectId(kind, displayKey, e),
            message: `Grant option escalated on ${kind} ${displayKey}: ${formatAclTuple(e)} (reference does not grant WITH GRANT OPTION)`,
            remediationSql: formatAclGrantorWrap(
              `REVOKE GRANT OPTION FOR ${privSql} ON ${sqlTarget} FROM ${formatAclGrantee(e.grantee)};`,
              e.grantor,
              liveOwner,
            ),
          });
        }
      }
      continue;
    }
    if (alreadyReportedGroups?.has(rawGroupKey) === true) continue;

    if (liveMap !== undefined) {
      for (const tk of [...liveMap.keys()].sort()) {
        const e = liveMap.get(tk);
        if (e === undefined) continue;
        const privSql = formatAclPriv(e);
        out.push({
          severity: "error",
          category: "security",
          code: "ACL_PROVENANCE_DRIFT",
          object: aclObjectId(kind, displayKey, e),
          message: `Extra explicit ACL entry on ${kind} ${displayKey} not present in reference catalog: ${formatAclTuple(e)}`,
          remediationSql: formatAclGrantorWrap(
            `REVOKE ${privSql} ON ${sqlTarget} FROM ${formatAclGrantee(e.grantee)};`,
            e.grantor,
            liveOwner,
          ),
        });
      }
    } else if (refMap !== undefined) {
      for (const tk of [...refMap.keys()].sort()) {
        const e = refMap.get(tk);
        if (e === undefined) continue;
        const privSql = formatAclPriv(e);
        out.push({
          severity: "error",
          category: "integrity",
          code: "ACL_PROVENANCE_DRIFT",
          object: aclObjectId(kind, displayKey, e),
          message: `Missing explicit ACL entry on ${kind} ${displayKey} present in reference catalog: ${formatAclTuple(e)}`,
          remediationSql: formatAclGrantorWrap(
            `GRANT ${privSql} ON ${sqlTarget} TO ${formatAclGrantee(e.grantee)}${e.isGrantable === true ? " WITH GRANT OPTION" : ""};`,
            e.grantor,
            refOwner,
          ),
        });
      }
    }
  }
}

export interface PrivilegeRelationTarget {
  readonly kind: "table" | "partition" | "view" | "matview";
  readonly tupleKey: string;
  readonly schema: string;
  readonly name: string;
  readonly refOwner?: string | undefined;
  readonly liveOwner?: string | undefined;
  readonly refExplicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly liveExplicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly compareAllGrantees?: boolean | undefined;
  readonly alreadyReportedGroups?: ReadonlySet<string> | undefined;
  readonly alreadyReportedGrantees?: ReadonlySet<string> | undefined;
}

export interface PrivilegeSchemaTarget {
  readonly name: string;
  readonly liveOwner: string;
  readonly refOwner: string;
  readonly liveExplicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly refExplicitAcl?: readonly CatalogGrantInfo[] | undefined;
  readonly alreadyReportedGroups: Set<string>;
}

export function comparePrivileges(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  targets: readonly PrivilegeRelationTarget[],
  schemaTargets: readonly PrivilegeSchemaTarget[],
  ignoreSchemas: ReadonlySet<string>,
  ignoreOwners: boolean,
  restrictToTrackedRoles: boolean,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const liveRoleNames = new Set(live.roles.map((r) => r.name));
  const trackedRoleSet = new Set([
    ...live.roles.map((r) => r.name),
    ...ref.roles.map((r) => r.name),
    ...live.runtimeRoles,
    ...ref.runtimeRoles,
  ]);
  const schemaTargetByName = new Map(schemaTargets.map((s) => [s.name, s]));
  const refColsByTable = new Map<string, Set<string>>();
  for (const c of ref.columns) {
    const tk = tupleKey(c.schema, c.table);
    let set = refColsByTable.get(tk);
    if (set === undefined) {
      set = new Set();
      refColsByTable.set(tk, set);
    }
    set.add(c.name);
  }
  const liveColsByTable = new Map<string, Set<string>>();
  for (const c of live.columns) {
    const tk = tupleKey(c.schema, c.table);
    let set = liveColsByTable.get(tk);
    if (set === undefined) {
      set = new Set();
      liveColsByTable.set(tk, set);
    }
    set.add(c.name);
  }

  const ownsSchema = new Set(
    [...(ref.schemaDetails ?? []), ...(live.schemaDetails ?? [])].map((d) =>
      tupleKey(d.name, d.owner),
    ),
  );
  const schemaRoles = new Set([
    ...Object.keys(ref.privileges.schemaCreate),
    ...Object.keys(live.privileges.schemaCreate),
  ]);
  for (const role of [...schemaRoles].sort()) {
    const refSchemas = ref.privileges.schemaCreate[role] ?? {};
    const liveSchemas = live.privileges.schemaCreate[role] ?? {};
    const schemas = new Set([...Object.keys(refSchemas), ...Object.keys(liveSchemas)]);
    const qr = quoteIdent(role);
    for (const schema of [...schemas].sort()) {
      if (ignoreSchemas.has(schema) || ownsSchema.has(tupleKey(schema, role))) continue;
      const liveHas = liveSchemas[schema] === true;
      const refHas = refSchemas[schema] === true;
      const qs = quoteIdent(schema);
      if (liveHas && !refHas) {
        schemaTargetByName.get(schema)?.alreadyReportedGroups.add(tupleKey(role, "CREATE", ""));
        out.push({
          severity: "error",
          category: "security",
          code: "SCHEMA_CREATE_ESCALATION",
          object: `schema:${schema}:${role}`,
          message: `Role "${role}" holds CREATE on schema "${schema}" not present in reference catalog`,
          remediationSql: `REVOKE CREATE ON SCHEMA ${qs} FROM ${qr};`,
        });
      } else if (!liveHas && refHas && liveRoleNames.has(role)) {
        schemaTargetByName.get(schema)?.alreadyReportedGroups.add(tupleKey(role, "CREATE", ""));
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_SCHEMA_CREATE",
          object: `schema:${schema}:${role}`,
          message: `Role "${role}" is missing reference CREATE privilege on schema "${schema}"`,
          remediationSql: `GRANT CREATE ON SCHEMA ${qs} TO ${qr};`,
        });
      }
    }
  }
  for (const st of [...schemaTargets].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )) {
    compareExplicitAcls({
      kind: "schema",
      displayKey: st.name,
      sqlTarget: `SCHEMA ${quoteIdent(st.name)}`,
      liveAcl: st.liveExplicitAcl,
      refAcl: st.refExplicitAcl,
      liveOwner: st.liveOwner,
      refOwner: st.refOwner,
      ignoreOwners,
      mode,
      trackedRoles: trackedRoleSet,
      restrictToTrackedRoles,
      alreadyReportedGroups: st.alreadyReportedGroups,
      out,
    });
  }

  const sortedTargets = [...targets].sort((a, b) =>
    a.tupleKey < b.tupleKey ? -1 : a.tupleKey > b.tupleKey ? 1 : 0,
  );
  for (const target of sortedTargets) {
    const tk = qualifiedName(target.schema, target.name);
    const qt = qTable(target.schema, target.name);
    const refByRole = ref.privileges.tablePrivs[tk] ?? {};
    const liveByRole = live.privileges.tablePrivs[tk] ?? {};
    const liveColByRole = live.privileges.columnPrivs[tk] ?? {};
    const refColByRole = ref.privileges.columnPrivs[tk] ?? {};
    const refOwner = target.refOwner;
    const liveOwner = target.liveOwner;
    const refCols = refColsByTable.get(target.tupleKey) ?? new Set<string>();
    const liveCols = liveColsByTable.get(target.tupleKey) ?? new Set<string>();
    const hasKnownCols =
      (target.kind === "table" || target.kind === "partition") &&
      (refCols.size > 0 || liveCols.size > 0);
    const objPrefix = target.kind;
    const sqlTarget = target.kind === "view" || target.kind === "matview" ? qt : `TABLE ${qt}`;
    const reportedGroups = new Set<string>(target.alreadyReportedGroups ?? []);

    const roles = new Set([
      ...Object.keys(refByRole),
      ...Object.keys(liveByRole),
      ...Object.keys(refColByRole),
      ...Object.keys(liveColByRole),
    ]);
    for (const role of [...roles].sort()) {
      if (
        refOwner !== undefined &&
        liveOwner !== undefined &&
        role === refOwner &&
        role === liveOwner
      ) {
        continue;
      }
      const liveFlags = liveByRole[role] ?? {};
      const refFlags = refByRole[role] ?? {};
      const qr = quoteIdent(role);

      for (const priv of TABLE_PRIVS) {
        const liveHas = liveFlags[priv] === true;
        const refHas = refFlags[priv] === true;
        if (liveHas && !refHas) {
          reportedGroups.add(tupleKey(role, priv, ""));
          const code =
            target.kind === "view"
              ? VIEW_WRITE_PRIVS.has(priv)
                ? "VIEW_WRITE_PRIVILEGE_DRIFT"
                : "VIEW_PRIVILEGE_DRIFT"
              : target.kind === "matview"
                ? "MATVIEW_PRIVILEGE_DRIFT"
                : target.kind === "partition"
                  ? "PARTITION_DIRECT_GRANT_ESCALATION"
                  : "TABLE_PRIVILEGE_ESCALATION";
          out.push({
            severity: "error",
            category: "security",
            code,
            object: `${objPrefix}:${tk}:${role}`,
            message: `Role "${role}" holds escalated ${priv} privilege on ${target.kind} ${tk} not present in reference catalog`,
            remediationSql: `REVOKE ${priv} ON ${sqlTarget} FROM ${qr};`,
          });
        } else if (!liveHas && refHas && liveRoleNames.has(role)) {
          reportedGroups.add(tupleKey(role, priv, ""));
          const code =
            target.kind === "view"
              ? VIEW_WRITE_PRIVS.has(priv)
                ? "VIEW_WRITE_PRIVILEGE_DRIFT"
                : "VIEW_PRIVILEGE_DRIFT"
              : target.kind === "matview"
                ? "MATVIEW_PRIVILEGE_DRIFT"
                : target.kind === "partition"
                  ? "MISSING_PARTITION_PRIVILEGE"
                  : "MISSING_TABLE_PRIVILEGE";
          out.push({
            severity: "error",
            category:
              target.kind === "view" || target.kind === "matview" ? "security" : "integrity",
            code,
            object: `${objPrefix}:${tk}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${target.kind} ${tk}`,
            remediationSql: `GRANT ${priv} ON ${sqlTarget} TO ${qr};`,
          });
        }
      }

      const liveColSets = liveColByRole[role];
      const refColSets = refColByRole[role];
      for (const priv of COLUMN_PRIVS) {
        const wholeTableLive = liveFlags[priv] === true;
        const wholeTableRef = refFlags[priv] === true;
        if (wholeTableLive !== wholeTableRef) continue;

        const liveSet = new Set(liveColSets?.[priv] ?? []);
        const refSet = new Set(refColSets?.[priv] ?? []);
        const escalated = [...liveSet].filter((col) => {
          if (refSet.has(col)) return false;
          if (
            mode === "compatible" &&
            wholeTableLive &&
            wholeTableRef &&
            hasKnownCols &&
            !refCols.has(col)
          ) {
            return false;
          }
          return true;
        });
        const missing = liveRoleNames.has(role)
          ? [...refSet].filter((col) => !liveSet.has(col) && (!hasKnownCols || liveCols.has(col)))
          : [];

        if (escalated.length > 0) {
          for (const col of escalated) reportedGroups.add(tupleKey(role, priv, col));
          const code =
            target.kind === "view"
              ? VIEW_WRITE_PRIVS.has(priv)
                ? "VIEW_WRITE_PRIVILEGE_DRIFT"
                : "VIEW_PRIVILEGE_DRIFT"
              : target.kind === "matview"
                ? "MATVIEW_PRIVILEGE_DRIFT"
                : "COLUMN_PRIVILEGE_ESCALATION";
          out.push({
            severity: "error",
            category: "security",
            code,
            object: `column:${tk}.${escalated.join(",")}:${role}`,
            message: `Role "${role}" holds escalated ${priv} privilege on ${target.kind} ${tk} column(s) [${escalated.join(", ")}]`,
            remediationSql: `REVOKE ${priv} (${escalated.map(quoteIdent).join(", ")}) ON ${sqlTarget} FROM ${qr};`,
          });
        }
        if (missing.length > 0) {
          for (const col of missing) reportedGroups.add(tupleKey(role, priv, col));
          const code =
            target.kind === "view"
              ? VIEW_WRITE_PRIVS.has(priv)
                ? "VIEW_WRITE_PRIVILEGE_DRIFT"
                : "VIEW_PRIVILEGE_DRIFT"
              : target.kind === "matview"
                ? "MATVIEW_PRIVILEGE_DRIFT"
                : "MISSING_COLUMN_PRIVILEGE";
          out.push({
            severity: "error",
            category:
              target.kind === "view" || target.kind === "matview" ? "security" : "integrity",
            code,
            object: `column:${tk}.${missing.join(",")}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${target.kind} ${tk} column(s) [${missing.join(", ")}]`,
            remediationSql: `GRANT ${priv} (${missing.map(quoteIdent).join(", ")}) ON ${sqlTarget} TO ${qr};`,
          });
        }
      }
    }

    compareExplicitAcls({
      kind: target.kind,
      displayKey: tk,
      sqlTarget,
      liveAcl: target.liveExplicitAcl,
      refAcl: target.refExplicitAcl,
      liveOwner,
      refOwner,
      ignoreOwners,
      mode,
      trackedRoles: trackedRoleSet,
      restrictToTrackedRoles,
      compareAllGrantees: target.compareAllGrantees,
      alreadyReportedGroups: reportedGroups,
      alreadyReportedGrantees: target.alreadyReportedGrantees,
      refCols: hasKnownCols ? refCols : undefined,
      out,
    });
  }
}
