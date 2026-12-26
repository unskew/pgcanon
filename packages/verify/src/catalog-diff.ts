/**
 * Core invariant: Pure, zero-I/O catalog snapshot diff engine comparing a live
 * PostgreSQL 15+ `CatalogSnapshot` against a reference `CatalogSnapshot` (built
 * from ordered SQL migrations or a golden database). Zero `pg`, `catalog-introspect`,
 * or filesystem imports; every diagnostic is deterministic, sorted, and carries
 * properly quoted actionable remediation SQL.
 */

import type { VerifyDiagnostic, VerifyMode, VerifySeverity } from "@pgcanon/core";
import { assertSamePgMajor, sha256Hex } from "@pgcanon/core/internal";
import {
  formatReplicaIdentityLabel,
  formatReplicaIdentitySql,
  indexDropRemediation,
  isExpressionIndex,
  isPartialIndex,
  normalizeTableSet,
  parsePgQualifiedIdent,
  qTable,
  sameStringArray,
  sameStringSet,
  sqlStringLiteral,
  triggerEnableClause,
  tupleKey,
} from "./catalog-diff-helpers.js";
import {
  compareExtraPartitionsOfMatchedRoots,
  compareInheritanceChildren,
  comparePartitions,
} from "./catalog-partitions.js";
import {
  compareExplicitAcls,
  comparePrivileges,
  compareRolesAndAcls,
  type PrivilegeRelationTarget,
  type PrivilegeSchemaTarget,
} from "./catalog-privileges.js";
import { collectDescendantRelations } from "./catalog-relations.js";
import {
  checkTableAdditiveTupleWidth,
  formatColumnCompression,
  formatColumnStorage,
  formatIdentitySequenceSummary,
  hasSafeExtraColumnStorage,
  hasSafeExtraIdentitySequence,
  isBoundedExtraIndex,
  isColumnStorageAtLeastAsPermissive,
  isProvablyNonNullDefaultExpr,
  isProvablyNullDefaultExpr,
  MAX_PG_TUPLE_COLUMNS,
  resolveMaxPgHeapTupleBytes,
  sameIdentitySequence,
  UNBOUNDED_PG_BUILTIN_NAMES,
} from "./catalog-tuple-width.js";
import {
  assertVerifyMode,
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogConstraintTriggerInfo,
  type CatalogEnumInfo,
  type CatalogExtensionInfo,
  type CatalogFunctionInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPolicyInfo,
  type CatalogSchemaInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  finishDiagnostics,
  isSecurityInvokerView,
  qualifiedName,
  quoteIdent,
  quoteTypeNames,
} from "./catalog-types.js";

export interface CatalogDiffOptions {
  readonly mode?: VerifyMode | undefined;
  readonly defaultSchema?: string | undefined;
  readonly ignoreSchemas?: readonly string[] | undefined;
  readonly ignoreTables?: readonly string[] | undefined;
  /** Tables exempt from `ignoreSchemas` / `ignoreTables` (always merged with bootstrap secret tables). */
  readonly protectedTables?: readonly string[] | undefined;
  /**
   * Non-runtime admin/provisioning roles permitted to hold extra memberships in
   * tracked roles on the live cluster (e.g. managed-host admin role `mgadmin`).
   * Runtime roles (`live.runtimeRoles`) are never exempted.
   */
  readonly allowedRoleMembers?: readonly string[] | undefined;
  readonly ignoreOwners?: boolean | undefined;
  /**
   * When true, `compareExplicitAcls` inspects only `PUBLIC`, object owners, and
   * tracked roles (leaving untracked shared grantees untouched). Set automatically
   * by `verifyAgainstReference` when the caller explicitly passes `trackedRoles`.
   */
  readonly restrictToTrackedRoles?: boolean | undefined;
  readonly checkFunctionBodies?: boolean | undefined;
  readonly checkComments?: boolean | undefined;
  readonly checkRoleSettings?: boolean | undefined;
}

export interface CatalogDiffReport {
  readonly ok: boolean;
  readonly mode: VerifyMode;
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
}

function qFnSig(fn: CatalogFunctionInfo): string {
  return `${qTable(fn.schema, fn.name)}(${quoteTypeNames(fn.identityArgs)})`;
}

function fnWord(fn: CatalogFunctionInfo): "FUNCTION" | "PROCEDURE" {
  return fn.kind === "p" ? "PROCEDURE" : "FUNCTION";
}

function buildDiffReport(mode: VerifyMode, diagnostics: VerifyDiagnostic[]): CatalogDiffReport {
  const sorted = finishDiagnostics(diagnostics);
  const errors = sorted.filter((d) => d.severity === "error");
  const warnings = sorted.filter((d) => d.severity === "warning");
  return {
    ok: errors.length === 0,
    mode,
    diagnostics: sorted,
    errors,
    warnings,
  };
}

function fnKey(fn: CatalogFunctionInfo): string {
  return `${qualifiedName(fn.schema, fn.name)}(${fn.identityArgs})`;
}

function compareSchemas(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreSchemas: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): PrivilegeSchemaTarget[] {
  const schemaTargets: PrivilegeSchemaTarget[] = [];
  const liveNames = new Set(live.schemas.filter((s) => !ignoreSchemas.has(s)));
  const refNames = new Set(ref.schemas.filter((s) => !ignoreSchemas.has(s)));
  const liveDetails = new Map<string, CatalogSchemaInfo>(
    (live.schemaDetails ?? []).map((s) => [s.name, s]),
  );
  const refDetails = new Map<string, CatalogSchemaInfo>(
    (ref.schemaDetails ?? []).map((s) => [s.name, s]),
  );

  for (const name of refNames) {
    const qs = quoteIdent(name);
    if (!liveNames.has(name)) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_SCHEMA",
        object: `schema:${name}`,
        message: `Schema "${name}" exists in reference catalog but is missing in live database`,
        remediationSql: `CREATE SCHEMA ${qs};`,
      });
      continue;
    }
    const ld = liveDetails.get(name);
    const rd = refDetails.get(name);
    if (ld === undefined || rd === undefined) continue;
    const alreadyReportedGroups = new Set<string>();

    if (!ignoreOwners && ld.owner !== rd.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "SCHEMA_OWNER_DRIFT",
        object: `schema:${name}`,
        message: `Schema "${name}" owner drifted (live="${ld.owner}", reference="${rd.owner}")`,
        remediationSql: `ALTER SCHEMA ${qs} OWNER TO ${quoteIdent(rd.owner)};`,
      });
    }
    if (ld.hasPublicUsage !== rd.hasPublicUsage || ld.hasPublicCreate !== rd.hasPublicCreate) {
      const revokes: string[] = [];
      if (ld.hasPublicUsage && !rd.hasPublicUsage) revokes.push("USAGE");
      if (ld.hasPublicCreate && !rd.hasPublicCreate) revokes.push("CREATE");
      const grants: string[] = [];
      if (!ld.hasPublicUsage && rd.hasPublicUsage) grants.push("USAGE");
      if (!ld.hasPublicCreate && rd.hasPublicCreate) grants.push("CREATE");
      for (const p of [...revokes, ...grants]) {
        alreadyReportedGroups.add(tupleKey("PUBLIC", p, ""));
      }
      const stmts: string[] = [];
      if (revokes.length > 0)
        stmts.push(`REVOKE ${revokes.join(", ")} ON SCHEMA ${qs} FROM PUBLIC;`);
      if (grants.length > 0) stmts.push(`GRANT ${grants.join(", ")} ON SCHEMA ${qs} TO PUBLIC;`);
      out.push({
        severity: "error",
        category: "security",
        code: "SCHEMA_PUBLIC_GRANT_DRIFT",
        object: `schema:${name}:public`,
        message: `Schema "${name}" PUBLIC grants drifted (live usage=${ld.hasPublicUsage}/create=${ld.hasPublicCreate}, reference usage=${rd.hasPublicUsage}/create=${rd.hasPublicCreate})`,
        remediationSql: stmts.join(" "),
      });
    }
    const liveUsage = ld.usageByTrackedRole ?? ld.usageByRole;
    const refUsage = rd.usageByTrackedRole ?? rd.usageByRole;
    const roles = new Set([...Object.keys(liveUsage), ...Object.keys(refUsage)]);
    for (const role of [...roles].sort()) {
      if (ignoreOwners && (role === ld.owner || role === rd.owner)) continue;
      const liveHas = liveUsage[role] === true;
      const refHas = refUsage[role] === true;
      if (liveHas !== refHas) {
        alreadyReportedGroups.add(tupleKey(role, "USAGE", ""));
        out.push({
          severity: "error",
          category: "security",
          code: "SCHEMA_USAGE_DRIFT",
          object: `schema:${name}:${role}`,
          message: `Schema "${name}" USAGE for role "${role}" drifted (live=${liveHas}, reference=${refHas})`,
          remediationSql: refHas
            ? `GRANT USAGE ON SCHEMA ${qs} TO ${quoteIdent(role)};`
            : `REVOKE USAGE ON SCHEMA ${qs} FROM ${quoteIdent(role)};`,
        });
      }
    }
    schemaTargets.push({
      name,
      liveOwner: ld.owner,
      refOwner: rd.owner,
      liveExplicitAcl: ld.explicitAcl,
      refExplicitAcl: rd.explicitAcl,
      alreadyReportedGroups,
    });
  }

  for (const name of liveNames) {
    if (!refNames.has(name)) {
      const ld = liveDetails.get(name);
      const securityBearing =
        ld !== undefined &&
        (ld.hasPublicCreate ||
          ld.hasPublicUsage ||
          Object.values(ld.usageByRole).some(Boolean) ||
          Object.entries(ld.usageByTrackedRole ?? {}).some(
            ([role, has]) => role !== ld.owner && has,
          ));
      const qs = quoteIdent(name);
      out.push({
        severity: securityBearing ? "error" : extraSeverity,
        category: "security",
        code: "EXTRA_SCHEMA",
        object: `schema:${name}`,
        message: securityBearing
          ? `Extra schema "${name}" exists in live database with PUBLIC or runtime-role grants`
          : `Extra schema "${name}" exists in live database but not in reference catalog`,
        remediationSql: securityBearing
          ? `REVOKE ALL ON SCHEMA ${qs} FROM PUBLIC;`
          : `-- Confirm whether schema ${qs} belongs in migrations or drop it`,
      });
    }
  }
  return schemaTargets;
}

function compareTables(
  liveSnap: CatalogSnapshot,
  refSnap: CatalogSnapshot,
  liveTables: ReadonlyMap<string, CatalogTableInfo>,
  refTables: ReadonlyMap<string, CatalogTableInfo>,
  extraSeverity: VerifySeverity,
  checkComments: boolean,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): {
  readonly matched: string[];
  readonly reportedGroups: Map<string, Set<string>>;
  readonly reportedGrantees: Map<string, Set<string>>;
} {
  const matched: string[] = [];
  const reportedGroups = new Map<string, Set<string>>();
  const reportedGrantees = new Map<string, Set<string>>();
  const addGroup = (tKey: string, gKey: string): void => {
    let set = reportedGroups.get(tKey);
    if (set === undefined) {
      set = new Set();
      reportedGroups.set(tKey, set);
    }
    set.add(gKey);
  };
  const addGrantee = (tKey: string, grantee: string): void => {
    let set = reportedGrantees.get(tKey);
    if (set === undefined) {
      set = new Set();
      reportedGrantees.set(tKey, set);
    }
    set.add(grantee);
  };
  const trackedRoleSet = new Set([
    ...liveSnap.roles.map((r) => r.name),
    ...refSnap.roles.map((r) => r.name),
  ]);

  for (const [tKey, ref] of refTables) {
    const live = liveTables.get(tKey);
    const displayKey = qualifiedName(ref.schema, ref.name);
    const qt = qTable(ref.schema, ref.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Apply the migration creating table ${qt}`,
      });
      continue;
    }
    matched.push(tKey);

    if (!ignoreOwners && live.owner !== ref.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "TABLE_OWNER_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} owner drifted (live="${live.owner}", reference="${ref.owner}")`,
        remediationSql: `ALTER TABLE ${qt} OWNER TO ${quoteIdent(ref.owner)};`,
      });
    }
    if (ref.rlsEnabled && !live.rlsEnabled) {
      out.push({
        severity: "error",
        category: "security",
        code: "RLS_DISABLED",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} has ROW LEVEL SECURITY disabled (reference has RLS enabled)`,
        remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY;`,
      });
    } else if (!ref.rlsEnabled && live.rlsEnabled) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "UNEXPECTED_RLS_ENABLED",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} has ROW LEVEL SECURITY enabled (reference has rlsEnabled=false; unexpected RLS causes default-deny query failures)`,
        remediationSql: `ALTER TABLE ${qt} DISABLE ROW LEVEL SECURITY;`,
      });
    }
    if (ref.rlsForced && !live.rlsForced) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FORCE_RLS",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} is missing FORCE ROW LEVEL SECURITY (reference has rlsForced=true)`,
        remediationSql: `ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
      });
    } else if (!ref.rlsForced && live.rlsForced) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "UNEXPECTED_FORCE_RLS",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} has FORCE ROW LEVEL SECURITY enabled (reference has rlsForced=false)`,
        remediationSql: `ALTER TABLE ${qt} NO FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (!ref.hasPublicGrants && live.hasPublicGrants) {
      for (const g of live.explicitAcl ?? []) {
        if (g.grantee === "PUBLIC" && g.column === undefined) {
          addGroup(tKey, tupleKey("PUBLIC", g.privilege, ""));
        }
      }
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${displayKey}:public`,
        message: `Table ${displayKey} grants direct privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (ref.hasPublicColumnGrants !== true && live.hasPublicColumnGrants === true) {
      for (const g of live.explicitAcl ?? []) {
        if (g.grantee === "PUBLIC" && g.column !== undefined) {
          addGroup(tKey, tupleKey("PUBLIC", g.privilege, g.column));
        }
      }
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `table:${displayKey}:public`,
        message: `Table ${displayKey} grants direct column-level privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
    if (live.nonOwnerGrantees !== undefined && ref.nonOwnerGrantees !== undefined) {
      const isProtectedSecret = PROTECTED_CATALOG_TABLES.has(displayKey);
      const refGranteeSet = new Set(ref.nonOwnerGrantees);
      const liveGranteeSet = new Set(live.nonOwnerGrantees);
      for (const grantee of live.nonOwnerGrantees) {
        if (grantee === "PUBLIC") continue;
        if (!isProtectedSecret && trackedRoleSet.has(grantee)) continue;
        if (!refGranteeSet.has(grantee)) {
          addGrantee(tKey, grantee);
          out.push({
            severity: "error",
            category: "security",
            code: "UNTRACKED_TABLE_GRANT",
            object: `table:${displayKey}:${grantee}`,
            message: `Table ${displayKey} grants direct privileges to non-owner role "${grantee}" not present in reference catalog`,
            remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${quoteIdent(grantee)};`,
          });
        }
      }
      for (const grantee of ref.nonOwnerGrantees) {
        if (grantee === "PUBLIC") continue;
        if (!isProtectedSecret && trackedRoleSet.has(grantee)) continue;
        if (!liveGranteeSet.has(grantee)) {
          addGrantee(tKey, grantee);
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_UNTRACKED_TABLE_GRANT",
            object: `table:${displayKey}:${grantee}`,
            message: `Table ${displayKey} is missing reference privilege grant for role "${grantee}"`,
            remediationSql: `-- Restore reference grants on ${qt} for ${quoteIdent(grantee)}`,
          });
        }
      }
    }
    if (
      live.persistence !== undefined &&
      ref.persistence !== undefined &&
      live.persistence !== ref.persistence
    ) {
      const targetVerb = ref.persistence === "u" ? "UNLOGGED" : "LOGGED";
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_PERSISTENCE_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} persistence drifted (live=${live.persistence === "u" ? "UNLOGGED" : "LOGGED"}, reference=${targetVerb})`,
        remediationSql: `ALTER TABLE ${qt} SET ${targetVerb};`,
      });
    }
    if (
      live.replicaIdentity !== undefined &&
      ref.replicaIdentity !== undefined &&
      live.replicaIdentity !== ref.replicaIdentity
    ) {
      // PostgreSQL ignores `relreplident` on partitioned roots (`relkind = 'p'`) at
      // runtime and applies each leaf partition's own setting; keep exact mode strict
      // while treating partitioned-root drift as a warning in compatible mode.
      const isPartitionedRoot = live.isPartitioned && ref.isPartitioned;
      out.push({
        severity: isPartitionedRoot ? extraSeverity : "error",
        category: "integrity",
        code: "REPLICA_IDENTITY_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} REPLICA IDENTITY drifted (live=${formatReplicaIdentityLabel(live.replicaIdentity)}, reference=${formatReplicaIdentityLabel(ref.replicaIdentity)})`,
        remediationSql: `ALTER TABLE ${qt} REPLICA IDENTITY ${formatReplicaIdentitySql(ref.replicaIdentity)};`,
      });
    }
    if (live.isPartitioned !== ref.isPartitioned) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_PARTITION_MISMATCH",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} partitioning mismatch (live=${live.isPartitioned}, reference=${ref.isPartitioned})`,
        remediationSql: `-- Align partitioning of ${qt} with the reference migration`,
      });
    } else if (
      live.isPartitioned &&
      ref.isPartitioned &&
      live.partitionKey !== undefined &&
      ref.partitionKey !== undefined &&
      live.partitionKey !== ref.partitionKey
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_PARTITION_KEY_DRIFT",
        object: `table:${displayKey}`,
        message: `Partitioned table ${displayKey} partition key drifted (live=${JSON.stringify(live.partitionKey)}, reference=${JSON.stringify(ref.partitionKey)})`,
        remediationSql: `-- Align PARTITION BY clause of ${qt} with the reference migration`,
      });
    }
    if (
      live.inherits !== undefined &&
      ref.inherits !== undefined &&
      !sameStringArray(live.inherits, ref.inherits)
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_INHERITANCE_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} inheritance parents drifted (live=[${live.inherits.join(", ")}], reference=[${ref.inherits.join(", ")}])`,
        remediationSql: `-- Align INHERITS parents of ${qt} with reference migrations`,
      });
    }
    if (checkComments && live.comment !== ref.comment) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "TABLE_COMMENT_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} comment drifted (live=${JSON.stringify(live.comment)}, reference=${JSON.stringify(ref.comment)})`,
        remediationSql:
          ref.comment === null
            ? `COMMENT ON TABLE ${qt} IS NULL;`
            : `COMMENT ON TABLE ${qt} IS ${sqlStringLiteral(ref.comment)};`,
      });
    }
    if (
      live.reloptions !== undefined &&
      ref.reloptions !== undefined &&
      !sameStringSet(live.reloptions, ref.reloptions)
    ) {
      const refOptKeys = new Set(ref.reloptions.map((o) => o.split("=")[0] ?? o).filter(Boolean));
      const extraLiveKeys = live.reloptions
        .map((o) => o.split("=")[0] ?? o)
        .filter((k) => k.length > 0 && !refOptKeys.has(k));
      const remParts: string[] = [];
      if (ref.reloptions.length > 0) {
        remParts.push(`ALTER TABLE ${qt} SET (${ref.reloptions.join(", ")});`);
      }
      if (extraLiveKeys.length > 0) {
        remParts.push(`ALTER TABLE ${qt} RESET (${extraLiveKeys.join(", ")});`);
      }
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "TABLE_OPTIONS_DRIFT",
        object: `table:${displayKey}`,
        message: `Table ${displayKey} reloptions drifted (live=[${live.reloptions.join(", ")}], reference=[${ref.reloptions.join(", ")}])`,
        remediationSql:
          remParts.length > 0
            ? remParts.join(" ")
            : `-- Align table ${qt} storage options with reference migrations`,
      });
    }
  }

  for (const [tKey, tbl] of liveTables) {
    if (!refTables.has(tKey)) {
      const displayKey = qualifiedName(tbl.schema, tbl.name);
      const tablePrivByRole = liveSnap.privileges.tablePrivs[displayKey] ?? {};
      const anyColPrivByRole = liveSnap.privileges.anyColumnPrivs[displayKey] ?? {};
      const runtimeGrantRoles = liveSnap.runtimeRoles.filter((role) => {
        if (role === tbl.owner) return false;
        const tFlags = tablePrivByRole[role];
        const cFlags = anyColPrivByRole[role];
        return (
          (tFlags !== undefined && Object.values(tFlags).some(Boolean)) ||
          (cFlags !== undefined && Object.values(cFlags).some(Boolean))
        );
      });
      const extraNonOwnerGrantees = (tbl.nonOwnerGrantees ?? []).filter(
        (g) => g !== "PUBLIC" && g !== tbl.owner && !runtimeGrantRoles.includes(g),
      );
      const allGrantRoles = [...runtimeGrantRoles, ...extraNonOwnerGrantees];
      const unprotected =
        !tbl.rlsEnabled ||
        !tbl.rlsForced ||
        tbl.hasPublicGrants ||
        tbl.hasPublicColumnGrants === true ||
        allGrantRoles.length > 0;
      const qt = qTable(tbl.schema, tbl.name);
      out.push({
        severity: unprotected ? "error" : extraSeverity,
        category: "security",
        code: unprotected ? "EXTRA_UNPROTECTED_TABLE" : "EXTRA_TABLE",
        object: `table:${displayKey}`,
        message: unprotected
          ? `Extra unprotected table ${displayKey} exists in live database (rlsEnabled=${tbl.rlsEnabled}, rlsForced=${tbl.rlsForced}, hasPublicGrants=${tbl.hasPublicGrants}, hasPublicColumnGrants=${tbl.hasPublicColumnGrants === true}, nonOwnerGrants=[${allGrantRoles.join(", ")}])`
          : `Extra table ${displayKey} exists in live database but not in reference catalog`,
        remediationSql: unprotected
          ? `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${qt} FROM PUBLIC${allGrantRoles.length > 0 ? `, ${allGrantRoles.map(quoteIdent).join(", ")}` : ""};`
          : `-- Confirm whether ${qt} belongs in migrations or lock it down / drop it`,
      });
    }
  }

  return { matched, reportedGroups, reportedGrantees };
}

function compareColumns(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  mode: VerifyMode,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): ReadonlySet<string> {
  const liveMap = new Map<string, (typeof live.columns)[number]>();
  const liveOrderByTable = new Map<string, { readonly display: string; readonly cols: string[] }>();
  for (const c of live.columns) {
    const tk = tupleKey(c.schema, c.table);
    if (matchedTables.has(tk)) {
      liveMap.set(tupleKey(c.schema, c.table, c.name), c);
      let entry = liveOrderByTable.get(tk);
      if (entry === undefined) {
        entry = { display: qualifiedName(c.schema, c.table), cols: [] };
        liveOrderByTable.set(tk, entry);
      }
      entry.cols.push(c.name);
    }
  }
  const refMap = new Map<string, (typeof ref.columns)[number]>();
  const refOrderByTable = new Map<string, { readonly display: string; readonly cols: string[] }>();
  for (const c of ref.columns) {
    const tk = tupleKey(c.schema, c.table);
    if (matchedTables.has(tk)) {
      refMap.set(tupleKey(c.schema, c.table, c.name), c);
      let entry = refOrderByTable.get(tk);
      if (entry === undefined) {
        entry = { display: qualifiedName(c.schema, c.table), cols: [] };
        refOrderByTable.set(tk, entry);
      }
      entry.cols.push(c.name);
    }
  }

  for (const [cKey, r] of refMap) {
    const l = liveMap.get(cKey);
    const tkDisplay = qualifiedName(r.schema, r.table);
    const colDisplay = `${tkDisplay}.${r.name}`;
    const qt = qTable(r.schema, r.table);
    const qc = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_COLUMN",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} (${r.pgType}) exists in reference catalog but is missing in live database`,
        remediationSql: `-- Add missing column ${qc} (${r.pgType}) to ${qt}`,
      });
      continue;
    }
    if (l.pgType !== r.pgType) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_TYPE_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} type drifted (live="${l.pgType}", reference="${r.pgType}")`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} TYPE ${r.pgType};`,
      });
    }
    if (l.notNull !== r.notNull) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_NOT_NULL_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} NOT NULL drifted (live=${l.notNull}, reference=${r.notNull})`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} ${r.notNull ? "SET" : "DROP"} NOT NULL;`,
      });
    }
    if (l.defaultExpr !== undefined && r.defaultExpr !== undefined) {
      if (l.defaultExpr !== r.defaultExpr) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "COLUMN_DEFAULT_DRIFT",
          object: `column:${colDisplay}`,
          message: `Column ${colDisplay} DEFAULT expression drifted (live=${JSON.stringify(l.defaultExpr)}, reference=${JSON.stringify(r.defaultExpr)})`,
          remediationSql:
            r.defaultExpr !== null
              ? `-- Restore DEFAULT (${r.defaultExpr}) on ${qt}.${qc} from reference migrations`
              : `ALTER TABLE ${qt} ALTER COLUMN ${qc} DROP DEFAULT;`,
        });
      }
    } else if (l.hasDefault !== r.hasDefault) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_DEFAULT_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} DEFAULT presence drifted (live=${l.hasDefault}, reference=${r.hasDefault})`,
        remediationSql: r.hasDefault
          ? `-- Restore DEFAULT on ${qt}.${qc} from reference migrations`
          : `ALTER TABLE ${qt} ALTER COLUMN ${qc} DROP DEFAULT;`,
      });
    }
    if (l.generatedKind !== undefined && r.generatedKind !== undefined) {
      if (l.generatedKind !== r.generatedKind) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "COLUMN_GENERATED_DRIFT",
          object: `column:${colDisplay}`,
          message: `Column ${colDisplay} generated kind drifted (live=${JSON.stringify(l.generatedKind)}, reference=${JSON.stringify(r.generatedKind)})`,
          remediationSql: `-- Align generated expression for ${qt}.${qc} with reference migrations`,
        });
      }
    } else if (l.generated !== r.generated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_GENERATED_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} generated flag drifted (live=${l.generated}, reference=${r.generated})`,
        remediationSql: `-- Align generated expression for ${colDisplay} with reference migrations`,
      });
    }
    if (l.identity !== undefined && r.identity !== undefined && l.identity !== r.identity) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_IDENTITY_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} identity kind drifted (live=${JSON.stringify(l.identity)}, reference=${JSON.stringify(r.identity)})`,
        remediationSql: `-- Align IDENTITY property for ${qt}.${qc} with reference migrations`,
      });
    } else if (!sameIdentitySequence(l.identitySequence, r.identitySequence)) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_IDENTITY_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} identity sequence configuration drifted (live=[${formatIdentitySequenceSummary(l.identitySequence)}], reference=[${formatIdentitySequenceSummary(r.identitySequence)}])`,
        remediationSql: `-- Align identity sequence options (START/INCREMENT/MINVALUE/MAXVALUE/CACHE/CYCLE) on ${qt}.${qc} with reference migrations`,
      });
    }
    if (
      l.collation !== undefined &&
      r.collation !== undefined &&
      (l.collation ?? null) !== (r.collation ?? null)
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_COLLATION_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} collation drifted (live=${JSON.stringify(l.collation)}, reference=${JSON.stringify(r.collation)})`,
        remediationSql: `-- Align collation on ${qt}.${qc} with reference migrations`,
      });
    }
    if (l.storage !== undefined && r.storage !== undefined && l.storage !== r.storage) {
      const relaxedOnly = isColumnStorageAtLeastAsPermissive(l.storage, r.storage);
      out.push({
        severity: relaxedOnly ? extraSeverity : "error",
        category: "integrity",
        code: "COLUMN_STORAGE_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} TOAST storage drifted (live=${formatColumnStorage(l.storage)}, reference=${formatColumnStorage(r.storage)})`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} SET STORAGE ${formatColumnStorage(r.storage)};`,
      });
    }
    if (
      l.compression !== undefined &&
      r.compression !== undefined &&
      l.compression !== r.compression
    ) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "COLUMN_COMPRESSION_DRIFT",
        object: `column:${colDisplay}`,
        message: `Column ${colDisplay} TOAST compression drifted (live=${formatColumnCompression(l.compression)}, reference=${formatColumnCompression(r.compression)})`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} SET COMPRESSION ${formatColumnCompression(r.compression)};`,
      });
    }
  }

  const safeExtraColumns = new Set<string>();
  for (const [cKey, col] of liveMap) {
    if (!refMap.has(cKey)) {
      const colDisplay = `${qualifiedName(col.schema, col.table)}.${col.name}`;
      // PostgreSQL evaluates generated expressions (stored on every write, virtual on
      // reads/constraints) and arbitrary DEFAULT expressions on INSERTs that omit the
      // column — even when the column is nullable (e.g. `100 / quantity`). Fail closed
      // on ANY extra generated column, any NOT NULL extra column lacking an IDENTITY or
      // provably non-null literal/built-in DEFAULT, and any nullable extra column whose
      // DEFAULT is an unverified expression.
      const isGenerated = col.generated || col.generatedKind === "s" || col.generatedKind === "v";
      const isIdentity = col.identity === "a" || col.identity === "d";
      const hasSafeIdentity = isIdentity && hasSafeExtraIdentitySequence(col);
      const hasProvablyNonNullDefault =
        col.hasDefault && !isGenerated && isProvablyNonNullDefaultExpr(col.defaultExpr, col.pgType);
      const hasProvablySafeNullableDefault =
        col.hasDefault &&
        !isGenerated &&
        (hasProvablyNonNullDefault || isProvablyNullDefaultExpr(col.defaultExpr));
      const hasUnsafeNullableDefault =
        !col.notNull &&
        col.hasDefault &&
        !isGenerated &&
        !isIdentity &&
        !hasProvablySafeNullableDefault;
      const hasUnsafeExtraStorage =
        col.hasDefault && !isGenerated && !isIdentity && !hasSafeExtraColumnStorage(col);
      // PostgreSQL evaluates domain defaults (when the column omits its own default)
      // and domain NOT NULL / CHECK constraints (including NOT VALID ones) on every INSERT.
      const hasUnsafeDomain =
        (col.isDirectDomain === true &&
          (col.domainHasConstraints === true ||
            (!col.hasDefault && col.domainHasDefault === true))) ||
        (col.isDomain === true &&
          col.domainHasConstraints === true &&
          (col.notNull || (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr))));
      const writeBreaking =
        isGenerated ||
        hasUnsafeDomain ||
        hasUnsafeExtraStorage ||
        (isIdentity && !hasSafeIdentity) ||
        (col.notNull && !hasProvablyNonNullDefault && !hasSafeIdentity) ||
        hasUnsafeNullableDefault;
      if (!writeBreaking) {
        safeExtraColumns.add(cKey);
      }
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_COLUMN" : "EXTRA_COLUMN",
        object: `column:${colDisplay}`,
        message: writeBreaking
          ? isGenerated
            ? `Extra generated column ${colDisplay} (${col.generatedKind === "v" ? "virtual" : "stored"}) evaluates an expression not in reference and may fail existing writes or reads`
            : hasUnsafeExtraStorage
              ? `Extra column ${colDisplay} (${col.pgType}) has a DEFAULT with incompatible inline/TOAST storage (storage=${col.storage !== undefined ? formatColumnStorage(col.storage) : "unknown"}) that can exceed PostgreSQL heap page limits on existing INSERTs`
              : hasUnsafeDomain
                ? `Extra column ${colDisplay} uses domain type ${col.pgType} with domain-level DEFAULT or constraints evaluated on INSERTs and may break existing writes`
                : isIdentity && !hasSafeIdentity
                  ? `Extra IDENTITY column ${colDisplay} has missing, unreadable, unlogged, or low-capacity identity sequence state/configuration (${formatIdentitySequenceSummary(col.identitySequence)}) that may exhaust on existing INSERTs`
                  : hasUnsafeNullableDefault
                    ? `Extra column ${colDisplay} has an unverified DEFAULT expression (${JSON.stringify(col.defaultExpr ?? null)}) evaluated on INSERTs and may break existing writes`
                    : `Extra column ${colDisplay} is NOT NULL without a provably non-null DEFAULT or high-capacity IDENTITY (defaultExpr=${JSON.stringify(col.defaultExpr ?? null)}) and may break existing INSERTs`
          : `Extra column ${colDisplay} exists in live database but not in reference catalog`,
        remediationSql: writeBreaking
          ? hasUnsafeExtraStorage
            ? col.storage === "p"
              ? `ALTER TABLE ${qTable(col.schema, col.table)} ALTER COLUMN ${quoteIdent(col.name)} SET STORAGE EXTENDED; -- or drop/reduce DEFAULT`
              : `-- Reduce DEFAULT size or drop column ${colDisplay} to stay within PostgreSQL heap page limits`
            : isGenerated ||
                hasUnsafeDomain ||
                hasUnsafeNullableDefault ||
                (isIdentity && !hasSafeIdentity)
              ? `ALTER TABLE ${qTable(col.schema, col.table)} DROP COLUMN ${quoteIdent(col.name)}; -- or deploy in exact mode after updating reference migrations`
              : `ALTER TABLE ${qTable(col.schema, col.table)} ALTER COLUMN ${quoteIdent(col.name)} DROP NOT NULL; -- or add a constant DEFAULT / drop column`
          : `ALTER TABLE ${qTable(col.schema, col.table)} DROP COLUMN ${quoteIdent(col.name)};`,
      });
    }
  }

  // Table-level aggregate inline heap tuple width check for matched tables carrying
  // additive extra columns: even when each individual extra column looks safe on its
  // own (e.g. 1,100 nullable `bigint DEFAULT 1` columns), their combined unavoidable
  // inline bytes exceed PostgreSQL's 8 KiB heap page limit (`MaxHeapTupleSize = 8160`)
  // and make every existing INSERT fail with SQLSTATE `54000`.
  const liveColsByTable = new Map<string, CatalogColumnInfo[]>();
  for (const c of liveMap.values()) {
    const tk = tupleKey(c.schema, c.table);
    const list = liveColsByTable.get(tk) ?? [];
    list.push(c);
    liveColsByTable.set(tk, list);
  }
  const refColsByTable = new Map<string, CatalogColumnInfo[]>();
  for (const c of refMap.values()) {
    const tk = tupleKey(c.schema, c.table);
    const list = refColsByTable.get(tk) ?? [];
    list.push(c);
    refColsByTable.set(tk, list);
  }
  const liveAttCountByRel = new Map<string, number>();
  for (const t of live.tables) {
    if (t.physicalAttCount !== undefined) {
      liveAttCountByRel.set(tupleKey(t.schema, t.name), t.physicalAttCount);
    }
  }
  for (const p of live.partitions) {
    if (p.physicalAttCount !== undefined) {
      liveAttCountByRel.set(tupleKey(p.schema, p.name), p.physicalAttCount);
    }
  }
  const refAttCountByRel = new Map<string, number>();
  for (const t of ref.tables) {
    if (t.physicalAttCount !== undefined) {
      refAttCountByRel.set(tupleKey(t.schema, t.name), t.physicalAttCount);
    }
  }
  for (const p of ref.partitions) {
    if (p.physicalAttCount !== undefined) {
      refAttCountByRel.set(tupleKey(p.schema, p.name), p.physicalAttCount);
    }
  }
  const maxHeapTupleBytes = resolveMaxPgHeapTupleBytes(live.blockSize ?? ref.blockSize);
  for (const tk of [...matchedTables].sort()) {
    const tCols = liveColsByTable.get(tk);
    if (tCols === undefined || tCols.length === 0) continue;
    const refCols = refColsByTable.get(tk) ?? [];
    const refColSet = new Set(refCols.map((c) => c.name));
    const hasExtraCols = tCols.some((c) => !refColSet.has(c.name));
    const livePhysicalSlots = Math.max(tCols.length, liveAttCountByRel.get(tk) ?? 0);
    const refPhysicalSlots = Math.max(refCols.length, refAttCountByRel.get(tk) ?? 0);
    const hasDroppedSlots = livePhysicalSlots > tCols.length;
    const hasExpandedPhysicalSlots = livePhysicalSlots > refPhysicalSlots;
    if (!hasExtraCols && !hasExpandedPhysicalSlots) continue;
    const firstCol = tCols[0];
    if (firstCol === undefined) continue;
    const tkDisplay = qualifiedName(firstCol.schema, firstCol.table);
    const qt = qTable(firstCol.schema, firstCol.table);
    const widthCheck = checkTableAdditiveTupleWidth(
      tCols,
      refCols,
      maxHeapTupleBytes,
      liveAttCountByRel.get(tk),
      refAttCountByRel.get(tk),
    );
    if (widthCheck.incompatible) {
      for (const c of tCols) {
        if (!refColSet.has(c.name)) {
          safeExtraColumns.delete(tupleKey(c.schema, c.table, c.name));
        }
      }
      const slotCause =
        hasExtraCols && hasDroppedSlots
          ? "additive and dropped physical column slots"
          : hasExtraCols
            ? "additive columns"
            : "dropped physical column slots";
      const remediationSql =
        !hasExtraCols && hasDroppedSlots
          ? `-- Recreate ${qt} logically from its visible columns (CREATE TABLE ... AS / LIKE + INSERT ... SELECT + atomic rename/swap preserving constraints/indexes/grants, or ALTER COLUMN ... SET STORAGE EXTENDED on STORAGE PLAIN columns) — note VACUUM FULL does NOT reclaim pg_attribute dropped-column slots`
          : `-- Drop or split additive default-populated columns (and/or logically recreate ${qt} to eliminate dropped pg_attribute slots or change STORAGE PLAIN columns to EXTENDED) so inline tuple width stays within PostgreSQL's heap page limit`;
      out.push({
        severity: "error",
        category: "integrity",
        code: "INCOMPATIBLE_TABLE_TUPLE_WIDTH",
        object: `table:${tkDisplay}`,
        message:
          widthCheck.lostPlainHeadroomBytes !== undefined &&
          widthCheck.minInlineBytes <= maxHeapTupleBytes
            ? `Table ${tkDisplay} ${slotCause} reduce inline headroom by ${widthCheck.lostPlainHeadroomBytes} bytes on a table with a STORAGE PLAIN column and can break previously valid large-row INSERTs/COPY`
            : `Table ${tkDisplay} ${slotCause} produce up to ${widthCheck.minInlineBytes} inline heap bytes across ${livePhysicalSlots} physical column slots (exceeding PostgreSQL's ${maxHeapTupleBytes}-byte heap tuple / ${MAX_PG_TUPLE_COLUMNS}-column limit) and can break existing INSERTs/COPY`,
        remediationSql,
      });
    }
  }

  if (mode === "exact") {
    for (const tk of [...matchedTables].sort()) {
      const refEntry = refOrderByTable.get(tk);
      const liveEntry = liveOrderByTable.get(tk);
      const refOrder = refEntry?.cols ?? [];
      const liveOrder = liveEntry?.cols ?? [];
      if (
        refOrder.length === liveOrder.length &&
        refOrder.length > 1 &&
        sameStringSet(liveOrder, refOrder) &&
        !sameStringArray(liveOrder, refOrder)
      ) {
        const display = refEntry?.display ?? liveEntry?.display ?? tk;
        out.push({
          severity: "error",
          category: "integrity",
          code: "COLUMN_ORDER_DRIFT",
          object: `table:${display}`,
          message: `Table ${display} visible column order drifted (live=[${liveOrder.join(", ")}], reference=[${refOrder.join(", ")}])`,
          remediationSql: `-- Align physical column order of ${display} with reference migrations`,
        });
      }
    }
  }

  return safeExtraColumns;
}

interface ConstraintRootCoord {
  readonly schema: string;
  readonly table: string;
  readonly name: string;
}

function buildConstraintRootResolver(constraints: readonly CatalogConstraintInfo[]): {
  readonly byExactKey: ReadonlyMap<string, CatalogConstraintInfo>;
  readonly resolveRoot: (
    schema: string,
    table: string,
    name: string,
    parentSchema: string | null | undefined,
    parentTable: string | null | undefined,
    parentName: string | null | undefined,
  ) => ConstraintRootCoord | undefined;
} {
  const byExactKey = new Map<string, CatalogConstraintInfo>();
  for (const c of constraints) {
    byExactKey.set(tupleKey(c.schema, c.table, c.name), c);
  }
  const resolveRoot = (
    schema: string,
    table: string,
    name: string,
    parentSchema: string | null | undefined,
    parentTable: string | null | undefined,
    parentName: string | null | undefined,
  ): ConstraintRootCoord | undefined => {
    if (
      parentSchema === null ||
      parentSchema === undefined ||
      parentTable === null ||
      parentTable === undefined ||
      parentName === null ||
      parentName === undefined
    ) {
      return undefined;
    }
    let cur: ConstraintRootCoord = { schema: parentSchema, table: parentTable, name: parentName };
    const seen = new Set<string>([tupleKey(schema, table, name)]);
    while (true) {
      const ck = tupleKey(cur.schema, cur.table, cur.name);
      if (seen.has(ck)) return cur;
      seen.add(ck);
      const node = byExactKey.get(ck);
      if (
        node === undefined ||
        node.parentSchema === null ||
        node.parentSchema === undefined ||
        node.parentTable === null ||
        node.parentTable === undefined ||
        node.parentName === null ||
        node.parentName === undefined
      ) {
        return cur;
      }
      cur = { schema: node.parentSchema, table: node.parentTable, name: node.parentName };
    }
  };
  return { byExactKey, resolveRoot };
}

function logicalConstraintKey(
  c: CatalogConstraintInfo,
  resolveRoot: ReturnType<typeof buildConstraintRootResolver>["resolveRoot"],
): string {
  if (c.type === "f" && c.refSchema !== null && c.refTable !== null) {
    const root = resolveRoot(
      c.schema,
      c.table,
      c.name,
      c.parentSchema,
      c.parentTable,
      c.parentName,
    );
    if (root !== undefined) {
      return tupleKey(
        "cloned_fk",
        c.schema,
        c.table,
        root.schema,
        root.table,
        root.name,
        c.refSchema,
        c.refTable,
      );
    }
  }
  return tupleKey(c.schema, c.table, c.name);
}

function compareConstraints(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  extraPartKeys: ReadonlySet<string>,
  safeExtraColumns: ReadonlySet<string>,
  isIgnored: (schema: string, name: string) => boolean,
  mode: VerifyMode,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveRoots = buildConstraintRootResolver(live.constraints);
  const refRoots = buildConstraintRootResolver(ref.constraints);

  const liveMap = new Map<string, CatalogConstraintInfo>();
  for (const c of live.constraints) {
    const tk = tupleKey(c.schema, c.table);
    if (matchedRelations.has(tk)) {
      liveMap.set(logicalConstraintKey(c, liveRoots.resolveRoot), c);
    }
  }
  const refMap = new Map<string, CatalogConstraintInfo>();
  for (const c of ref.constraints) {
    const tk = tupleKey(c.schema, c.table);
    if (matchedRelations.has(tk)) {
      refMap.set(logicalConstraintKey(c, refRoots.resolveRoot), c);
    }
  }

  for (const [cKey, l] of liveMap) {
    const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
    const qt = qTable(l.schema, l.table);
    const qcon = quoteIdent(l.name);
    const inRef = refMap.has(cKey);
    if (!l.enforced) {
      out.push({
        severity: inRef || mode === "exact" ? "error" : extraSeverity,
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${displayKey}`,
        message: `Constraint ${displayKey} is NOT ENFORCED (PG 18 conenforced=false)`,
        remediationSql: `ALTER TABLE ${qt} ALTER CONSTRAINT ${qcon} ENFORCED;`,
      });
    }
    if (!l.validated) {
      out.push({
        severity: inRef || mode === "exact" ? "error" : extraSeverity,
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${displayKey}`,
        message: `Constraint ${displayKey} is NOT VALID (convalidated=false)`,
        remediationSql: `ALTER TABLE ${qt} VALIDATE CONSTRAINT ${qcon};`,
      });
    }
  }

  for (const [cKey, r] of refMap) {
    const l = liveMap.get(cKey);
    const displayKey = `${qualifiedName(r.schema, r.table)}.${r.name}`;
    const qt = qTable(r.schema, r.table);
    const qcon = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_CONSTRAINT",
        object: `constraint:${displayKey}`,
        message: `Constraint ${displayKey} (${r.definition}) is missing or renamed in live database`,
        remediationSql: `-- Restore constraint ${qcon} on ${qt}: ${r.definition}`,
      });
      continue;
    }
    const drifted =
      l.type !== r.type ||
      l.definition !== r.definition ||
      !sameStringArray(l.columns, r.columns) ||
      l.refSchema !== r.refSchema ||
      l.refTable !== r.refTable ||
      !sameStringArray(l.refColumns, r.refColumns) ||
      l.deleteAction !== r.deleteAction ||
      (l.updateAction ?? " ") !== (r.updateAction ?? " ") ||
      !sameStringArray(l.deleteSetColumns ?? [], r.deleteSetColumns ?? []) ||
      l.deferrable !== r.deferrable ||
      l.initDeferred !== r.initDeferred;
    if (drifted) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_DRIFT",
        object: `constraint:${displayKey}`,
        message: `Constraint ${displayKey} drifted (live="${l.definition}", reference="${r.definition}")`,
        remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${qcon}, ADD CONSTRAINT ${qcon} ${r.definition};`,
      });
    }
  }

  const partitionParentByKey = new Map<
    string,
    { readonly schema: string; readonly name: string }
  >();
  for (const p of live.partitions) {
    partitionParentByKey.set(tupleKey(p.schema, p.name), {
      schema: p.parentSchema,
      name: p.parentName,
    });
  }
  const isSafeExtraColumnOrInherited = (
    schema: string,
    table: string,
    colName: string,
  ): boolean => {
    let curSchema = schema;
    let curTable = table;
    const seen = new Set<string>();
    while (true) {
      if (safeExtraColumns.has(tupleKey(curSchema, curTable, colName))) {
        return true;
      }
      const relKey = tupleKey(curSchema, curTable);
      if (seen.has(relKey)) return false;
      seen.add(relKey);
      const parent = partitionParentByKey.get(relKey);
      if (parent === undefined) return false;
      curSchema = parent.schema;
      curTable = parent.name;
    }
  };

  for (const [cKey, l] of liveMap) {
    if (!refMap.has(cKey)) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      const qt = qTable(l.schema, l.table);
      // In PG 18, `ADD COLUMN c ... NOT NULL DEFAULT ...` creates a first-class `contype = 'n'`
      // constraint (inherited by child partitions). Tolerate that constraint in `compatible` mode
      // when its target column is a safe additive extra column on the relation or its parent.
      const isSafeExtraColNotNull =
        mode === "compatible" &&
        l.type === "n" &&
        l.columns.length === 1 &&
        l.columns[0] !== undefined &&
        isSafeExtraColumnOrInherited(l.schema, l.table, l.columns[0]);
      // When a matched partitioned table referenced by an existing FK gains an extra live-only
      // partition, PostgreSQL automatically clones that FK onto the referencing table pointing at
      // the new partition (`conparentid -> parent FK`). Treat faithful clones as part of the
      // extra partition rather than an incompatible hand-written constraint.
      let isAcceptedPartitionClonedFk = false;
      if (
        mode === "compatible" &&
        l.type === "f" &&
        l.enforced &&
        l.validated &&
        l.refSchema !== null &&
        l.refTable !== null &&
        extraPartKeys.has(tupleKey(l.refSchema, l.refTable))
      ) {
        const root = liveRoots.resolveRoot(
          l.schema,
          l.table,
          l.name,
          l.parentSchema,
          l.parentTable,
          l.parentName,
        );
        if (root !== undefined) {
          const refRoot = refRoots.byExactKey.get(tupleKey(root.schema, root.table, root.name));
          if (
            refRoot !== undefined &&
            refRoot.type === "f" &&
            refRoot.enforced &&
            sameStringArray(l.columns, refRoot.columns) &&
            sameStringArray(l.refColumns, refRoot.refColumns) &&
            l.deleteAction === refRoot.deleteAction &&
            (l.updateAction ?? " ") === (refRoot.updateAction ?? " ") &&
            sameStringArray(l.deleteSetColumns ?? [], refRoot.deleteSetColumns ?? []) &&
            l.deferrable === refRoot.deferrable &&
            l.initDeferred === refRoot.initDeferred
          ) {
            isAcceptedPartitionClonedFk = true;
          }
        }
      }
      // In PostgreSQL 18, ANY newly added foreign key (including NOT ENFORCED) enters
      // `pg_constraint` without `conenforced` filtering during `TRUNCATE` / `TRUNCATE CASCADE`,
      // expanding cascading truncates or blocking truncates on the referenced table. Reject all
      // extra FKs unless proven to be PostgreSQL's auto-generated partition clone of a matched FK.
      const isIncompatibleNewFk = l.type === "f" && !isAcceptedPartitionClonedFk;
      const writeBreaking =
        isIncompatibleNewFk ||
        (l.enforced && !isSafeExtraColNotNull && !isAcceptedPartitionClonedFk);
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_CONSTRAINT" : "EXTRA_CONSTRAINT",
        object: `constraint:${displayKey}`,
        message: writeBreaking
          ? isIncompatibleNewFk && !l.enforced
            ? `Extra NOT ENFORCED foreign key ${displayKey} (${l.definition}) exists in live database and expands TRUNCATE CASCADE / blocks TRUNCATE on the referenced table`
            : `Extra enforced constraint ${displayKey} (${l.definition}) exists in live database and may reject existing writes`
          : `Extra constraint ${displayKey} (${l.definition}) exists in live database but not in reference catalog`,
        remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${quoteIdent(l.name)};`,
      });
    }
  }

  // Unified incoming foreign-key edge check across unmatched and ignored source tables:
  // compare against equivalent FK edges in `ref.constraints` first so identical catalogs
  // with `--ignore-schema`/`--ignore-table` never produce false positives, while failing
  // closed on genuinely new or drifted incoming FKs (enforced or NOT ENFORCED) targeting
  // any matched relation or extra partition of one.
  const refFkEdgeSigs = new Set<string>();
  for (const rc of ref.constraints) {
    if (rc.type !== "f" || rc.refSchema === null || rc.refTable === null) continue;
    refFkEdgeSigs.add(
      tupleKey(
        rc.schema,
        rc.table,
        rc.refSchema,
        rc.refTable,
        rc.columns.join(","),
        rc.refColumns.join(","),
        rc.deleteAction,
        String(rc.enforced),
        String(rc.deferrable),
        String(rc.initDeferred),
        rc.definition,
      ),
    );
  }
  for (const l of live.constraints) {
    if (l.type !== "f" || l.refSchema === null || l.refTable === null) continue;
    const ownerKey = tupleKey(l.schema, l.table);
    if (matchedRelations.has(ownerKey) || extraPartKeys.has(ownerKey)) continue;
    const targetKey = tupleKey(l.refSchema, l.refTable);
    if (!matchedRelations.has(targetKey) && !extraPartKeys.has(targetKey)) continue;
    const liveEdgeSig = tupleKey(
      l.schema,
      l.table,
      l.refSchema,
      l.refTable,
      l.columns.join(","),
      l.refColumns.join(","),
      l.deleteAction,
      String(l.enforced),
      String(l.deferrable),
      String(l.initDeferred),
      l.definition,
    );
    if (refFkEdgeSigs.has(liveEdgeSig)) continue;
    const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
    const targetDisplay = qualifiedName(l.refSchema, l.refTable);
    const qt = qTable(l.schema, l.table);
    const ownerPrefix = isIgnored(l.schema, l.table) ? "Ignored table" : "Live-only table";
    out.push({
      severity: "error",
      category: "integrity",
      code: "INCOMPATIBLE_EXTRA_CONSTRAINT",
      object: `constraint:${displayKey}`,
      message: l.enforced
        ? `${ownerPrefix} ${qualifiedName(l.schema, l.table)} declares new/drifted incoming enforced foreign key ${l.name} (${l.definition}) referencing verified relation ${targetDisplay}, which can block DELETE/UPDATE/TRUNCATE or trigger cascades`
        : `${ownerPrefix} ${qualifiedName(l.schema, l.table)} declares new/drifted incoming NOT ENFORCED foreign key ${l.name} (${l.definition}) referencing verified relation ${targetDisplay}, which expands TRUNCATE CASCADE / blocks TRUNCATE on ${targetDisplay}`,
      remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${quoteIdent(l.name)};`,
    });
  }
}

function compareIndexes(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  liveColsByRel: ReadonlyMap<string, ReadonlyMap<string, CatalogColumnInfo>>,
  liveEnumTypes: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const partitionedOwners = new Set<string>();
  for (const t of live.tables) {
    if (t.isPartitioned) partitionedOwners.add(tupleKey(t.schema, t.name));
  }
  for (const p of live.partitions) {
    if (p.isPartitioned === true) partitionedOwners.add(tupleKey(p.schema, p.name));
  }
  const liveMap = new Map<string, CatalogIndexInfo>();
  for (const idx of live.indexes) {
    const tk = tupleKey(idx.schema, idx.table);
    if (matchedTables.has(tk)) liveMap.set(tupleKey(idx.schema, idx.table, idx.name), idx);
  }
  const refMap = new Map<string, CatalogIndexInfo>();
  for (const idx of ref.indexes) {
    const tk = tupleKey(idx.schema, idx.table);
    if (matchedTables.has(tk)) refMap.set(tupleKey(idx.schema, idx.table, idx.name), idx);
  }

  for (const [iKey, l] of liveMap) {
    if (!l.valid || !l.ready) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      const isPart = partitionedOwners.has(tupleKey(l.schema, l.table));
      const refIdx = refMap.get(iKey);
      const bounded = isBoundedExtraIndex(
        l,
        liveColsByRel,
        liveEnumTypes,
        live.blockSize ?? ref.blockSize,
      );
      const writeBreaking =
        l.unique ||
        refIdx?.unique === true ||
        isExpressionIndex(l) ||
        isPartialIndex(l) ||
        !bounded.safe;
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: "INVALID_INDEX",
        object: `index:${displayKey}`,
        message: `Index ${displayKey} is invalid or not ready (indisvalid=${l.valid}, indisready=${l.ready})`,
        remediationSql: indexDropRemediation(l, isPart),
      });
    }
  }

  for (const [iKey, r] of refMap) {
    const l = liveMap.get(iKey);
    const displayKey = `${qualifiedName(r.schema, r.table)}.${r.name}`;
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_INDEX",
        object: `index:${displayKey}`,
        message: `Index ${displayKey} exists in reference catalog but is missing in live database`,
        remediationSql: `${r.definition};`,
      });
      continue;
    }
    const isPart = partitionedOwners.has(tupleKey(l.schema, l.table));
    const drifted =
      l.unique !== r.unique ||
      l.method !== r.method ||
      !sameStringArray(l.columns, r.columns) ||
      l.predicate !== r.predicate ||
      l.definition !== r.definition;
    if (drifted) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "INDEX_DRIFT",
        object: `index:${displayKey}`,
        message: `Index ${displayKey} drifted (live="${l.definition}", reference="${r.definition}")`,
        remediationSql: indexDropRemediation(l, isPart, ` ${r.definition};`),
      });
    }
    if (
      l.isReplicaIdentity !== undefined &&
      r.isReplicaIdentity !== undefined &&
      l.isReplicaIdentity !== r.isReplicaIdentity
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "INDEX_REPLICA_IDENTITY_DRIFT",
        object: `index:${displayKey}`,
        message: `Index ${displayKey} replica-identity selection drifted (live indisreplident=${l.isReplicaIdentity}, reference indisreplident=${r.isReplicaIdentity})`,
        remediationSql: r.isReplicaIdentity
          ? `ALTER TABLE ${qTable(r.schema, r.table)} REPLICA IDENTITY USING INDEX ${quoteIdent(r.name)};`
          : `ALTER TABLE ${qTable(r.schema, r.table)} REPLICA IDENTITY DEFAULT;`,
      });
    }
    if (
      l.isClustered !== undefined &&
      r.isClustered !== undefined &&
      l.isClustered !== r.isClustered
    ) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "INDEX_CLUSTERED_DRIFT",
        object: `index:${displayKey}`,
        message: `Index ${displayKey} CLUSTER ON selection drifted (live indisclustered=${l.isClustered}, reference indisclustered=${r.isClustered})`,
        remediationSql: r.isClustered
          ? `ALTER TABLE ${qTable(r.schema, r.table)} CLUSTER ON ${quoteIdent(r.name)};`
          : `ALTER TABLE ${qTable(r.schema, r.table)} SET WITHOUT CLUSTER;`,
      });
    }
  }

  for (const [iKey, l] of liveMap) {
    if (!refMap.has(iKey)) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      const isPart = partitionedOwners.has(tupleKey(l.schema, l.table));
      const hasExpr = isExpressionIndex(l);
      const hasPred = isPartialIndex(l);
      if (l.isReplicaIdentity === true) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "INDEX_REPLICA_IDENTITY_DRIFT",
          object: `index:${displayKey}`,
          message: `Extra index ${displayKey} is selected as REPLICA IDENTITY USING INDEX (not in reference catalog)`,
          remediationSql: `ALTER TABLE ${qTable(l.schema, l.table)} REPLICA IDENTITY DEFAULT;`,
        });
      }
      if (l.isClustered === true) {
        out.push({
          severity: extraSeverity,
          category: "integrity",
          code: "INDEX_CLUSTERED_DRIFT",
          object: `index:${displayKey}`,
          message: `Extra index ${displayKey} is selected via CLUSTER ON (not in reference catalog)`,
          remediationSql: `ALTER TABLE ${qTable(l.schema, l.table)} SET WITHOUT CLUSTER;`,
        });
      }
      if (l.unique) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "INCOMPATIBLE_EXTRA_UNIQUE_INDEX",
          object: `index:${displayKey}`,
          message: `Extra unique index ${displayKey} exists in live database and may reject existing writes`,
          remediationSql: indexDropRemediation(l, isPart),
        });
      } else if (hasExpr || hasPred) {
        const kindDesc =
          hasExpr && hasPred
            ? "expression + partial predicate"
            : hasExpr
              ? "expression"
              : "partial predicate";
        out.push({
          severity: "error",
          category: "integrity",
          code: "INCOMPATIBLE_EXTRA_INDEX",
          object: `index:${displayKey}`,
          message: `Extra ${kindDesc} index ${displayKey} evaluates expressions on writes and may reject existing INSERT/UPDATE statements`,
          remediationSql: indexDropRemediation(l, isPart),
        });
      } else {
        const bounded = isBoundedExtraIndex(
          l,
          liveColsByRel,
          liveEnumTypes,
          live.blockSize ?? ref.blockSize,
        );
        if (!bounded.safe) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "INCOMPATIBLE_EXTRA_INDEX",
            object: `index:${displayKey}`,
            message: `Extra index ${displayKey} is not provably write-compatible (${bounded.detail ?? "unbounded entry size"})`,
            remediationSql: indexDropRemediation(l, isPart),
          });
        } else {
          out.push({
            severity: extraSeverity,
            category: "integrity",
            code: "EXTRA_INDEX",
            object: `index:${displayKey}`,
            message: `Extra index ${displayKey} exists in live database but not in reference catalog`,
            remediationSql: indexDropRemediation(l, isPart),
          });
        }
      }
    }
  }
}

function compareTriggers(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogTriggerInfo>();
  for (const t of live.triggers) {
    const tk = tupleKey(t.schema, t.table);
    if (matchedRelations.has(tk)) liveMap.set(tupleKey(t.schema, t.table, t.name), t);
  }
  const refMap = new Map<string, CatalogTriggerInfo>();
  for (const t of ref.triggers) {
    const tk = tupleKey(t.schema, t.table);
    if (matchedRelations.has(tk)) refMap.set(tupleKey(t.schema, t.table, t.name), t);
  }

  for (const [trKey, r] of refMap) {
    const l = liveMap.get(trKey);
    const displayKey = `${qualifiedName(r.schema, r.table)}.${r.name}`;
    const qt = qTable(r.schema, r.table);
    const qtrg = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${displayKey}`,
        message: `Trigger ${displayKey} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Restore trigger ${qtrg} on ${qt} calling ${r.functionName}()`,
      });
      continue;
    }
    if (l.enabled !== r.enabled) {
      out.push({
        severity: "error",
        category: "security",
        code: "TRIGGER_ENABLED_DRIFT",
        object: `trigger:${displayKey}`,
        message: `Trigger ${displayKey} tgenabled drifted (live="${l.enabled}", reference="${r.enabled}")`,
        remediationSql: `ALTER TABLE ${qt} ${triggerEnableClause(r.enabled)} TRIGGER ${qtrg};`,
      });
    }
    const defDrifted =
      l.definition !== undefined && r.definition !== undefined && l.definition !== r.definition;
    const drifted =
      defDrifted ||
      l.timing !== r.timing ||
      l.level !== r.level ||
      !sameStringSet(l.events, r.events) ||
      l.deferrable !== r.deferrable ||
      l.initDeferred !== r.initDeferred ||
      l.isConstraintTrigger !== r.isConstraintTrigger ||
      l.newTable !== r.newTable ||
      l.oldTable !== r.oldTable ||
      l.functionName !== r.functionName;
    if (drifted) {
      const detail = defDrifted
        ? `live="${l.definition}", reference="${r.definition}"`
        : `live=${l.timing} ${l.level} [${l.events.join(",")}] -> ${l.functionName}, reference=${r.timing} ${r.level} [${r.events.join(",")}] -> ${r.functionName}`;
      out.push({
        severity: "error",
        category: "security",
        code: "TRIGGER_DEFINITION_DRIFT",
        object: `trigger:${displayKey}`,
        message: `Trigger ${displayKey} definition drifted from reference (${detail})`,
        remediationSql: `-- Recreate trigger ${qtrg} on ${qt} from reference migrations`,
      });
    }
  }

  for (const [trKey, l] of liveMap) {
    if (!refMap.has(trKey)) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      const writeBreaking = l.enabled !== "D";
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "security",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_TRIGGER" : "EXTRA_TRIGGER",
        object: `trigger:${displayKey}`,
        message: writeBreaking
          ? `Extra enabled trigger ${displayKey} exists in live database and alters write behavior`
          : `Extra trigger ${displayKey} exists in live database but not in reference catalog`,
        remediationSql: `DROP TRIGGER ${quoteIdent(l.name)} ON ${qTable(l.schema, l.table)};`,
      });
    }
  }
}

function comparePolicies(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogPolicyInfo>();
  for (const p of live.policies) {
    const tk = tupleKey(p.schema, p.table);
    if (matchedRelations.has(tk)) liveMap.set(tupleKey(p.schema, p.table, p.name), p);
  }
  const refMap = new Map<string, CatalogPolicyInfo>();
  for (const p of ref.policies) {
    const tk = tupleKey(p.schema, p.table);
    if (matchedRelations.has(tk)) refMap.set(tupleKey(p.schema, p.table, p.name), p);
  }

  for (const [pKey, r] of refMap) {
    const l = liveMap.get(pKey);
    const displayKey = `${qualifiedName(r.schema, r.table)}.${r.name}`;
    const qt = qTable(r.schema, r.table);
    const qpol = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_POLICY",
        object: `policy:${displayKey}`,
        message: `Policy ${displayKey} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Recreate policy ${qpol} on ${qt} from reference migrations`,
      });
      continue;
    }
    const drifted =
      l.permissive !== r.permissive ||
      l.command !== r.command ||
      !sameStringSet(l.roles, r.roles) ||
      l.qual !== r.qual ||
      l.withCheck !== r.withCheck;
    if (drifted) {
      out.push({
        severity: "error",
        category: "security",
        code: "POLICY_DRIFT",
        object: `policy:${displayKey}`,
        message: `Policy ${displayKey} drifted from reference (live=${l.permissive ? "PERMISSIVE" : "RESTRICTIVE"} ${l.command} roles=[${l.roles.join(",")}] USING ${l.qual ?? "<none>"} WITH CHECK ${l.withCheck ?? "<none>"}; reference=${r.permissive ? "PERMISSIVE" : "RESTRICTIVE"} ${r.command} roles=[${r.roles.join(",")}] USING ${r.qual ?? "<none>"} WITH CHECK ${r.withCheck ?? "<none>"})`,
        remediationSql: `-- Align policy ${qpol} on ${qt} with reference migrations`,
      });
    }
  }

  for (const [pKey, l] of liveMap) {
    if (!refMap.has(pKey)) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_POLICY",
        object: `policy:${displayKey}`,
        message: `Extra policy ${displayKey} exists in live database but not in reference catalog (permissive policies OR together and can bypass RLS)`,
        remediationSql: `DROP POLICY ${quoteIdent(l.name)} ON ${qTable(l.schema, l.table)};`,
      });
    }
  }
}

function compareEnums(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreSchemas: ReadonlySet<string>,
  mode: VerifyMode,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  if (live.enums === undefined && ref.enums === undefined) return;
  const liveMap = new Map<string, CatalogEnumInfo>();
  for (const e of live.enums ?? []) {
    if (!ignoreSchemas.has(e.schema)) liveMap.set(tupleKey(e.schema, e.name), e);
  }
  const refMap = new Map<string, CatalogEnumInfo>();
  for (const e of ref.enums ?? []) {
    if (!ignoreSchemas.has(e.schema)) refMap.set(tupleKey(e.schema, e.name), e);
  }

  for (const [eKey, r] of refMap) {
    const l = liveMap.get(eKey);
    const displayKey = qualifiedName(r.schema, r.name);
    const qe = qTable(r.schema, r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_ENUM",
        object: `enum:${displayKey}`,
        message: `Enum type ${displayKey} (${r.labels.join(", ")}) exists in reference catalog but is missing in live database`,
        remediationSql: `CREATE TYPE ${qe} AS ENUM (${r.labels.map(sqlStringLiteral).join(", ")});`,
      });
      continue;
    }
    if (!sameStringArray(l.labels, r.labels)) {
      const strictlyAppendedInCompatible =
        mode === "compatible" &&
        l.labels.length > r.labels.length &&
        r.labels.every((lbl, idx) => l.labels[idx] === lbl);
      out.push({
        severity: strictlyAppendedInCompatible ? "warning" : "error",
        category: "integrity",
        code: strictlyAppendedInCompatible ? "EXTRA_ENUM_VALUES" : "ENUM_LABELS_DRIFT",
        object: `enum:${displayKey}`,
        message: strictlyAppendedInCompatible
          ? `Enum type ${displayKey} has extra trailing labels in live database (live=[${l.labels.join(", ")}], reference=[${r.labels.join(", ")}])`
          : `Enum type ${displayKey} labels or sort order drifted (live=[${l.labels.join(", ")}], reference=[${r.labels.join(", ")}])`,
        remediationSql: `-- Align enum ${qe} labels and sort order with reference migrations`,
      });
    }
  }

  for (const [eKey, l] of liveMap) {
    if (!refMap.has(eKey)) {
      const displayKey = qualifiedName(l.schema, l.name);
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_ENUM",
        object: `enum:${displayKey}`,
        message: `Extra enum type ${displayKey} exists in live database but not in reference catalog`,
        remediationSql: `DROP TYPE ${qTable(l.schema, l.name)};`,
      });
    }
  }
}

function compareFunctions(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreSchemas: ReadonlySet<string>,
  checkFunctionBodies: boolean,
  extraSeverity: VerifySeverity,
  ignoreOwners: boolean,
  restrictToTrackedRoles: boolean,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const trackedRoleSet = new Set([
    ...live.roles.map((r) => r.name),
    ...ref.roles.map((r) => r.name),
    ...live.runtimeRoles,
    ...ref.runtimeRoles,
  ]);
  const liveMap = new Map<string, CatalogFunctionInfo>();
  for (const f of live.functions) {
    if (!ignoreSchemas.has(f.schema)) liveMap.set(tupleKey(f.schema, f.name, f.identityArgs), f);
  }
  const refMap = new Map<string, CatalogFunctionInfo>();
  for (const f of ref.functions) {
    if (!ignoreSchemas.has(f.schema)) refMap.set(tupleKey(f.schema, f.name, f.identityArgs), f);
  }

  for (const [fKey, r] of refMap) {
    const l = liveMap.get(fKey);
    const sig = fnKey(r);
    const kindWord = fnWord(r);
    const qsig = qFnSig(r);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FUNCTION",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration defining ${qsig}`,
      });
      continue;
    }
    if (l.kind !== undefined && r.kind !== undefined && l.kind !== r.kind) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "FUNCTION_KIND_DRIFT",
        object: `function:${sig}`,
        message: `Routine ${sig} kind drifted (live=${l.kind}, reference=${r.kind})`,
        remediationSql: `-- Re-apply migration defining ${qsig} as ${kindWord}`,
      });
    }
    if (!ignoreOwners && l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_OWNER_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `ALTER ${kindWord} ${qsig} OWNER TO ${quoteIdent(r.owner)};`,
      });
    }
    if (l.securityDefiner !== r.securityDefiner) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_SECURITY_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} security attribute drifted (live=${l.securityDefiner ? "DEFINER" : "INVOKER"}, reference=${r.securityDefiner ? "DEFINER" : "INVOKER"})`,
        remediationSql: `ALTER ${kindWord} ${qsig} SECURITY ${r.securityDefiner ? "DEFINER" : "INVOKER"};`,
      });
    }
    if (l.leakproof !== undefined && r.leakproof !== undefined && l.leakproof !== r.leakproof) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_LEAKPROOF_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} LEAKPROOF flag drifted (live=${l.leakproof}, reference=${r.leakproof})`,
        remediationSql: `ALTER ${kindWord} ${qsig} ${r.leakproof ? "LEAKPROOF" : "NOT LEAKPROOF"};`,
      });
    }
    if (l.language !== r.language) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_LANGUAGE_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} language drifted (live="${l.language}", reference="${r.language}")`,
        remediationSql: `-- Re-apply migration defining ${qsig} with LANGUAGE ${r.language}`,
      });
    }
    if (!sameStringSet(l.proconfig, r.proconfig)) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_CONFIG_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} proconfig drifted (live=[${l.proconfig.join(", ")}], reference=[${r.proconfig.join(", ")}])`,
        remediationSql: `-- Align ${kindWord.toLowerCase()} ${qsig} configuration settings with reference migrations`,
      });
    }
    const reportedFnGroups = new Set<string>();
    const reportedFnGrantees = new Set<string>();
    if (l.publicExecute !== r.publicExecute) {
      reportedFnGroups.add(tupleKey("PUBLIC", "EXECUTE", ""));
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_PUBLIC_EXECUTE_DRIFT",
        object: `function:${sig}`,
        message: `${kindWord} ${sig} PUBLIC EXECUTE drifted (live=${l.publicExecute}, reference=${r.publicExecute})`,
        remediationSql: r.publicExecute
          ? `GRANT EXECUTE ON ${kindWord} ${qsig} TO PUBLIC;`
          : `REVOKE ALL ON ${kindWord} ${qsig} FROM PUBLIC;`,
      });
    }
    const roleNames = new Set([...Object.keys(l.executeByRole), ...Object.keys(r.executeByRole)]);
    for (const role of roleNames) {
      const liveCan = l.executeByRole[role] === true;
      const refCan = r.executeByRole[role] === true;
      if (liveCan !== refCan) {
        reportedFnGroups.add(tupleKey(role, "EXECUTE", ""));
        out.push({
          severity: "error",
          category: "security",
          code: "FUNCTION_EXECUTE_DRIFT",
          object: `function:${sig}:${role}`,
          message: `${kindWord} ${sig} EXECUTE for role "${role}" drifted (live=${liveCan}, reference=${refCan})`,
          remediationSql: refCan
            ? `GRANT EXECUTE ON ${kindWord} ${qsig} TO ${quoteIdent(role)};`
            : `REVOKE EXECUTE ON ${kindWord} ${qsig} FROM ${quoteIdent(role)};`,
        });
      }
    }
    if (l.nonOwnerExecuteGrantees !== undefined && r.nonOwnerExecuteGrantees !== undefined) {
      const refGranteeSet = new Set(r.nonOwnerExecuteGrantees);
      const liveGranteeSet = new Set(l.nonOwnerExecuteGrantees);
      for (const grantee of l.nonOwnerExecuteGrantees) {
        if (grantee === "PUBLIC" || trackedRoleSet.has(grantee)) continue;
        if (!refGranteeSet.has(grantee)) {
          reportedFnGrantees.add(grantee);
          out.push({
            severity: "error",
            category: "security",
            code: "FUNCTION_EXECUTE_DRIFT",
            object: `function:${sig}:${grantee}`,
            message: `${kindWord} ${sig} grants EXECUTE to untracked role "${grantee}" not present in reference catalog`,
            remediationSql: `REVOKE EXECUTE ON ${kindWord} ${qsig} FROM ${quoteIdent(grantee)};`,
          });
        }
      }
      for (const grantee of r.nonOwnerExecuteGrantees) {
        if (grantee === "PUBLIC" || trackedRoleSet.has(grantee)) continue;
        if (!liveGranteeSet.has(grantee)) {
          reportedFnGrantees.add(grantee);
          out.push({
            severity: "error",
            category: "integrity",
            code: "FUNCTION_EXECUTE_DRIFT",
            object: `function:${sig}:${grantee}`,
            message: `${kindWord} ${sig} is missing reference EXECUTE grant for untracked role "${grantee}"`,
            remediationSql: `GRANT EXECUTE ON ${kindWord} ${qsig} TO ${quoteIdent(grantee)};`,
          });
        }
      }
    }
    compareExplicitAcls({
      kind: "function",
      displayKey: sig,
      sqlTarget: `${kindWord} ${qsig}`,
      liveAcl: l.explicitAcl,
      refAcl: r.explicitAcl,
      liveOwner: l.owner,
      refOwner: r.owner,
      ignoreOwners,
      mode,
      trackedRoles: trackedRoleSet,
      restrictToTrackedRoles,
      alreadyReportedGroups: reportedFnGroups,
      alreadyReportedGrantees: reportedFnGrantees,
      out,
    });
    if (checkFunctionBodies) {
      if (
        l.definition !== undefined &&
        l.definition !== null &&
        r.definition !== undefined &&
        r.definition !== null
      ) {
        const liveNorm = l.definition.trim();
        const refNorm = r.definition.trim();
        if (liveNorm !== refNorm) {
          const liveHash = sha256Hex(liveNorm);
          const refHash = sha256Hex(refNorm);
          out.push({
            severity: "error",
            category: "security",
            code: "FUNCTION_BODY_DRIFT",
            object: `function:${sig}`,
            message: `${kindWord} ${sig} definition SHA-256 drifted (live=${liveHash}, reference=${refHash})`,
            remediationSql: `-- Re-apply migration defining ${qsig} matching the reference database`,
          });
        }
      } else {
        const fallbackDescriptor = (fn: CatalogFunctionInfo): string =>
          JSON.stringify({
            source: sha256Hex(fn.source),
            probin: fn.probin ?? null,
            volatility: fn.volatility ?? null,
            parallel: fn.parallel ?? null,
            strict: fn.strict ?? null,
            returnType: fn.returnType ?? null,
          });
        const liveDesc = fallbackDescriptor(l);
        const refDesc = fallbackDescriptor(r);
        if (liveDesc !== refDesc) {
          const liveHash = sha256Hex(liveDesc);
          const refHash = sha256Hex(refDesc);
          out.push({
            severity: "error",
            category: "security",
            code: "FUNCTION_BODY_DRIFT",
            object: `function:${sig}`,
            message: `${kindWord} ${sig} routine descriptor SHA-256 drifted (live=${liveHash}, reference=${refHash})`,
            remediationSql: `-- Re-apply migration defining ${qsig} matching the reference database`,
          });
        }
      }
    }
  }

  for (const [fKey, fn] of liveMap) {
    if (!refMap.has(fKey)) {
      const sig = fnKey(fn);
      const securityBearing =
        fn.securityDefiner ||
        fn.publicExecute ||
        Object.values(fn.executeByRole).some(Boolean) ||
        (fn.nonOwnerExecuteGrantees?.length ?? 0) > 0;
      const kindWord = fnWord(fn);
      const qsig = qFnSig(fn);
      out.push({
        severity: securityBearing ? "error" : extraSeverity,
        category: "security",
        code: "EXTRA_FUNCTION",
        object: `function:${sig}`,
        message: securityBearing
          ? `Extra security-bearing ${kindWord.toLowerCase()} ${sig} exists in live database (definer=${fn.securityDefiner}, publicExecute=${fn.publicExecute})`
          : `Extra ${kindWord.toLowerCase()} ${sig} exists in live database but not in reference catalog`,
        remediationSql: `REVOKE ALL ON ${kindWord} ${qsig} FROM PUBLIC; -- or drop if unintended`,
      });
    }
  }
}

function compareViewsAndMatviews(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  isIgnored: (schema: string, name: string) => boolean,
  extraSeverity: VerifySeverity,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): {
  readonly matchedViews: readonly string[];
  readonly matchedMatviews: readonly string[];
  readonly liveViews: ReadonlyMap<string, CatalogViewInfo>;
  readonly refViews: ReadonlyMap<string, CatalogViewInfo>;
  readonly liveMvs: ReadonlyMap<string, CatalogMatviewInfo>;
  readonly refMvs: ReadonlyMap<string, CatalogMatviewInfo>;
} {
  const matchedViews: string[] = [];
  const matchedMatviews: string[] = [];
  const liveViews = new Map<string, CatalogViewInfo>();
  for (const v of live.views) {
    if (!isIgnored(v.schema, v.name)) liveViews.set(tupleKey(v.schema, v.name), v);
  }
  const refViews = new Map<string, CatalogViewInfo>();
  for (const v of ref.views) {
    if (!isIgnored(v.schema, v.name)) refViews.set(tupleKey(v.schema, v.name), v);
  }

  for (const [vKey, r] of refViews) {
    const l = liveViews.get(vKey);
    const key = qualifiedName(r.schema, r.name);
    const qv = qTable(r.schema, r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_VIEW",
        object: `view:${key}`,
        message: `View ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration creating view ${qv}`,
      });
      continue;
    }
    matchedViews.push(vKey);
    if (!ignoreOwners && l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_OWNER_DRIFT",
        object: `view:${key}`,
        message: `View ${key} owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `ALTER VIEW ${qv} OWNER TO ${quoteIdent(r.owner)};`,
      });
    }
    if (!sameStringSet(l.reloptions, r.reloptions)) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_OPTIONS_DRIFT",
        object: `view:${key}`,
        message: `View ${key} reloptions drifted (live=[${l.reloptions.join(", ")}], reference=[${r.reloptions.join(", ")}])`,
        remediationSql: `-- Align view ${qv} options (e.g. security_invoker) with reference migrations`,
      });
    }
    if (l.definition !== undefined && r.definition !== undefined && l.definition !== r.definition) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_DEFINITION_DRIFT",
        object: `view:${key}`,
        message: `View ${key} definition drifted from reference`,
        remediationSql: `-- Align view ${qv} definition with reference migrations`,
      });
    }
    if (l.columnDefaults !== undefined || r.columnDefaults !== undefined) {
      const lDefs = l.columnDefaults ?? {};
      const rDefs = r.columnDefaults ?? {};
      const cols = new Set([...Object.keys(lDefs), ...Object.keys(rDefs)]);
      for (const col of [...cols].sort()) {
        const lDef = lDefs[col] ?? null;
        const rDef = rDefs[col] ?? null;
        if (lDef !== rDef) {
          const qc = quoteIdent(col);
          out.push({
            severity: "error",
            category: "integrity",
            code: "VIEW_COLUMN_DEFAULT_DRIFT",
            object: `view:${key}.${col}`,
            message: `View ${key} column "${col}" DEFAULT drifted (live=${JSON.stringify(lDef)}, reference=${JSON.stringify(rDef)})`,
            remediationSql:
              rDef !== null
                ? `ALTER VIEW ${qv} ALTER COLUMN ${qc} SET DEFAULT ${rDef};`
                : `ALTER VIEW ${qv} ALTER COLUMN ${qc} DROP DEFAULT;`,
          });
        }
      }
    }
    if (
      l.hasPublicGrants !== undefined &&
      r.hasPublicGrants !== undefined &&
      l.hasPublicGrants !== r.hasPublicGrants
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_PUBLIC_GRANT_DRIFT",
        object: `view:${key}:public`,
        message: `View ${key} PUBLIC grants drifted (live=${l.hasPublicGrants}, reference=${r.hasPublicGrants})`,
        remediationSql: r.hasPublicGrants
          ? `-- Align PUBLIC grants on view ${qv} with reference migrations`
          : `REVOKE ALL ON ${qv} FROM PUBLIC;`,
      });
    }
    // When full per-operation privilege matrices are present (real PG introspections),
    // comparePrivileges compares every individual privilege (SELECT/INSERT/UPDATE/DELETE/...)
    // and per-column grant on views. Keep the coarse selectByRole/writeByRole fallback
    // for synthetic snapshots that omit privileges.tablePrivs[viewKey].
    const hasViewPrivMatrix =
      live.privileges.tablePrivs[key] !== undefined ||
      ref.privileges.tablePrivs[key] !== undefined ||
      live.privileges.columnPrivs[key] !== undefined ||
      ref.privileges.columnPrivs[key] !== undefined;
    if (!hasViewPrivMatrix) {
      if (l.selectByRole !== undefined && r.selectByRole !== undefined) {
        const roles = new Set([...Object.keys(l.selectByRole), ...Object.keys(r.selectByRole)]);
        for (const role of [...roles].sort()) {
          const liveHas = l.selectByRole[role] === true;
          const refHas = r.selectByRole[role] === true;
          if (liveHas !== refHas) {
            out.push({
              severity: "error",
              category: "security",
              code: "VIEW_PRIVILEGE_DRIFT",
              object: `view:${key}:${role}`,
              message: `View ${key} SELECT privilege for role "${role}" drifted (live=${liveHas}, reference=${refHas})`,
              remediationSql: refHas
                ? `GRANT SELECT ON ${qv} TO ${quoteIdent(role)};`
                : `REVOKE SELECT ON ${qv} FROM ${quoteIdent(role)};`,
            });
          }
        }
      }
      if (l.writeByRole !== undefined && r.writeByRole !== undefined) {
        const roles = new Set([...Object.keys(l.writeByRole), ...Object.keys(r.writeByRole)]);
        for (const role of [...roles].sort()) {
          const liveHas = l.writeByRole[role] === true;
          const refHas = r.writeByRole[role] === true;
          if (liveHas !== refHas) {
            out.push({
              severity: "error",
              category: "security",
              code: "VIEW_WRITE_PRIVILEGE_DRIFT",
              object: `view:${key}:${role}`,
              message: `View ${key} write privilege (INSERT/UPDATE/DELETE) for role "${role}" drifted (live=${liveHas}, reference=${refHas})`,
              remediationSql: refHas
                ? `-- Align view write grants on ${qv} for ${quoteIdent(role)} with reference migrations`
                : `REVOKE INSERT, UPDATE, DELETE ON ${qv} FROM ${quoteIdent(role)};`,
            });
          }
        }
      }
    }
  }
  for (const [vKey, v] of liveViews) {
    if (!refViews.has(vKey)) {
      const key = qualifiedName(v.schema, v.name);
      const hasSecurityInvoker = isSecurityInvokerView(v.reloptions);
      const hasRuntimeWrite = Object.values(v.writeByRole ?? {}).some(Boolean);
      const viewPrivByRole = live.privileges.tablePrivs[key] ?? {};
      const hasOtherRuntimePriv = live.runtimeRoles.some((role) => {
        if (role === v.owner) return false;
        const flags = viewPrivByRole[role];
        return (
          flags !== undefined &&
          Object.entries(flags).some(([priv, granted]) => priv !== "SELECT" && granted === true)
        );
      });
      const securityBearing =
        !hasSecurityInvoker || v.hasPublicGrants === true || hasRuntimeWrite || hasOtherRuntimePriv;
      const qv = qTable(v.schema, v.name);
      out.push({
        severity: securityBearing ? "error" : extraSeverity,
        category: securityBearing ? "security" : "integrity",
        code: "EXTRA_VIEW",
        object: `view:${key}`,
        message: securityBearing
          ? `Extra view ${key} lacks security_invoker=true, grants PUBLIC access, or grants runtime write privileges`
          : `Extra view ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP VIEW ${qv};`,
      });
    }
  }

  const liveMvs = new Map<string, CatalogMatviewInfo>();
  for (const m of live.matviews) {
    if (!isIgnored(m.schema, m.name)) liveMvs.set(tupleKey(m.schema, m.name), m);
  }
  const refMvs = new Map<string, CatalogMatviewInfo>();
  for (const m of ref.matviews) {
    if (!isIgnored(m.schema, m.name)) refMvs.set(tupleKey(m.schema, m.name), m);
  }

  for (const [mKey, r] of refMvs) {
    const l = liveMvs.get(mKey);
    const key = qualifiedName(r.schema, r.name);
    const qm = qTable(r.schema, r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_MATVIEW",
        object: `matview:${key}`,
        message: `Materialized view ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration creating materialized view ${qm}`,
      });
      continue;
    }
    matchedMatviews.push(mKey);
    if (!ignoreOwners && l.owner !== undefined && r.owner !== undefined && l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "MATVIEW_OWNER_DRIFT",
        object: `matview:${key}`,
        message: `Materialized view ${key} owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `ALTER MATERIALIZED VIEW ${qm} OWNER TO ${quoteIdent(r.owner)};`,
      });
    }
    if (l.definition !== undefined && r.definition !== undefined && l.definition !== r.definition) {
      out.push({
        severity: "error",
        category: "security",
        code: "MATVIEW_DEFINITION_DRIFT",
        object: `matview:${key}`,
        message: `Materialized view ${key} definition drifted from reference`,
        remediationSql: `-- Align materialized view ${qm} definition with reference migrations`,
      });
    }
    if (r.populated === true && l.populated === false) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MATVIEW_NOT_POPULATED",
        object: `matview:${key}`,
        message: `Materialized view ${key} is unpopulated (WITH NO DATA) and cannot be scanned while reference is populated`,
        remediationSql: `REFRESH MATERIALIZED VIEW ${qm};`,
      });
    }
    if (
      l.hasPublicGrants !== undefined &&
      r.hasPublicGrants !== undefined &&
      l.hasPublicGrants !== r.hasPublicGrants
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "MATVIEW_PUBLIC_GRANT_DRIFT",
        object: `matview:${key}:public`,
        message: `Materialized view ${key} PUBLIC grants drifted (live=${l.hasPublicGrants}, reference=${r.hasPublicGrants})`,
        remediationSql: r.hasPublicGrants
          ? `-- Align PUBLIC grants on materialized view ${qm} with reference migrations`
          : `REVOKE ALL ON ${qm} FROM PUBLIC;`,
      });
    }
    const hasMatviewPrivMatrix =
      live.privileges.tablePrivs[key] !== undefined ||
      ref.privileges.tablePrivs[key] !== undefined ||
      live.privileges.columnPrivs[key] !== undefined ||
      ref.privileges.columnPrivs[key] !== undefined;
    if (!hasMatviewPrivMatrix && l.selectByRole !== undefined && r.selectByRole !== undefined) {
      const roles = new Set([...Object.keys(l.selectByRole), ...Object.keys(r.selectByRole)]);
      for (const role of [...roles].sort()) {
        const liveHas = l.selectByRole[role] === true;
        const refHas = r.selectByRole[role] === true;
        if (liveHas !== refHas) {
          out.push({
            severity: "error",
            category: "security",
            code: "MATVIEW_PRIVILEGE_DRIFT",
            object: `matview:${key}:${role}`,
            message: `Materialized view ${key} SELECT privilege for role "${role}" drifted (live=${liveHas}, reference=${refHas})`,
            remediationSql: refHas
              ? `GRANT SELECT ON ${qm} TO ${quoteIdent(role)};`
              : `REVOKE SELECT ON ${qm} FROM ${quoteIdent(role)};`,
          });
        }
      }
    }
    if (!sameStringSet(l.referencedTables, r.referencedTables)) {
      out.push({
        severity: "error",
        category: "security",
        code: "MATVIEW_REFS_DRIFT",
        object: `matview:${key}`,
        message: `Materialized view ${key} referenced tables drifted (live=[${l.referencedTables.join(", ")}], reference=[${r.referencedTables.join(", ")}])`,
        remediationSql: `-- Align materialized view ${qm} definition with reference migrations`,
      });
    }
    if (
      l.reloptions !== undefined &&
      r.reloptions !== undefined &&
      !sameStringSet(l.reloptions, r.reloptions)
    ) {
      const refOptKeys = new Set(r.reloptions.map((o) => o.split("=")[0] ?? o).filter(Boolean));
      const extraLiveKeys = l.reloptions
        .map((o) => o.split("=")[0] ?? o)
        .filter((k) => k.length > 0 && !refOptKeys.has(k));
      const remParts: string[] = [];
      if (r.reloptions.length > 0) {
        remParts.push(`ALTER MATERIALIZED VIEW ${qm} SET (${r.reloptions.join(", ")});`);
      }
      if (extraLiveKeys.length > 0) {
        remParts.push(`ALTER MATERIALIZED VIEW ${qm} RESET (${extraLiveKeys.join(", ")});`);
      }
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "MATVIEW_OPTIONS_DRIFT",
        object: `matview:${key}`,
        message: `Materialized view ${key} reloptions drifted (live=[${l.reloptions.join(", ")}], reference=[${r.reloptions.join(", ")}])`,
        remediationSql:
          remParts.length > 0
            ? remParts.join(" ")
            : `-- Align materialized view ${qm} storage options with reference migrations`,
      });
    }
    if (l.columns !== undefined && r.columns !== undefined) {
      const liveMvCols = new Map(l.columns.map((c) => [c.name, c]));
      for (const rCol of r.columns) {
        const lCol = liveMvCols.get(rCol.name);
        if (lCol === undefined) continue;
        const colDisplay = `${key}.${rCol.name}`;
        const qc = quoteIdent(rCol.name);
        if (
          lCol.storage !== undefined &&
          rCol.storage !== undefined &&
          lCol.storage !== rCol.storage
        ) {
          const relaxedOnly = isColumnStorageAtLeastAsPermissive(lCol.storage, rCol.storage);
          out.push({
            severity: relaxedOnly ? extraSeverity : "error",
            category: "integrity",
            code: "MATVIEW_COLUMN_STORAGE_DRIFT",
            object: `matview_column:${colDisplay}`,
            message: `Materialized view column ${colDisplay} TOAST storage drifted (live=${formatColumnStorage(lCol.storage)}, reference=${formatColumnStorage(rCol.storage)})`,
            remediationSql: `ALTER MATERIALIZED VIEW ${qm} ALTER COLUMN ${qc} SET STORAGE ${formatColumnStorage(rCol.storage)};`,
          });
        }
        if (
          lCol.compression !== undefined &&
          rCol.compression !== undefined &&
          lCol.compression !== rCol.compression
        ) {
          out.push({
            severity: extraSeverity,
            category: "integrity",
            code: "MATVIEW_COLUMN_COMPRESSION_DRIFT",
            object: `matview_column:${colDisplay}`,
            message: `Materialized view column ${colDisplay} TOAST compression drifted (live=${formatColumnCompression(lCol.compression)}, reference=${formatColumnCompression(rCol.compression)})`,
            remediationSql: `ALTER MATERIALIZED VIEW ${qm} ALTER COLUMN ${qc} SET COMPRESSION ${formatColumnCompression(rCol.compression)};`,
          });
        }
      }
    }
  }
  for (const [mKey, m] of liveMvs) {
    if (!refMvs.has(mKey)) {
      const key = qualifiedName(m.schema, m.name);
      const mvPrivByRole = live.privileges.tablePrivs[key] ?? {};
      const hasAnyRuntimePriv = live.runtimeRoles.some((role) => {
        if (role === m.owner) return false;
        const flags = mvPrivByRole[role];
        return flags !== undefined && Object.values(flags).some(Boolean);
      });
      const securityBearing =
        m.hasPublicGrants === true ||
        Object.values(m.selectByRole ?? {}).some(Boolean) ||
        hasAnyRuntimePriv;
      out.push({
        severity: securityBearing ? "error" : extraSeverity,
        category: "security",
        code: "EXTRA_MATVIEW",
        object: `matview:${key}`,
        message: securityBearing
          ? `Extra materialized view ${key} grants PUBLIC or runtime-role privileges (materialized views bypass RLS)`
          : `Extra materialized view ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP MATERIALIZED VIEW ${qTable(m.schema, m.name)};`,
      });
    }
  }
  return { matchedViews, matchedMatviews, liveViews, refViews, liveMvs, refMvs };
}

function compareRules(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  out: VerifyDiagnostic[],
): void {
  if (live.rules === undefined && ref.rules === undefined) return;
  const liveMap = new Map<string, NonNullable<CatalogSnapshot["rules"]>[number]>();
  for (const rw of live.rules ?? []) {
    const tk = tupleKey(rw.schema, rw.table);
    if (matchedRelations.has(tk)) liveMap.set(tupleKey(rw.schema, rw.table, rw.name), rw);
  }
  const refMap = new Map<string, NonNullable<CatalogSnapshot["rules"]>[number]>();
  for (const rw of ref.rules ?? []) {
    const tk = tupleKey(rw.schema, rw.table);
    if (matchedRelations.has(tk)) refMap.set(tupleKey(rw.schema, rw.table, rw.name), rw);
  }

  for (const [rKey, r] of refMap) {
    const l = liveMap.get(rKey);
    const displayKey = `${qualifiedName(r.schema, r.table)}.${r.name}`;
    const qt = qTable(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_RULE",
        object: `rule:${displayKey}`,
        message: `Rewrite rule ${displayKey} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Restore rule ${quoteIdent(r.name)} on ${qt}: ${r.definition}`,
      });
      continue;
    }
    if (
      l.event !== r.event ||
      l.instead !== r.instead ||
      l.enabled !== r.enabled ||
      l.definition !== r.definition
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "RULE_DRIFT",
        object: `rule:${displayKey}`,
        message: `Rewrite rule ${displayKey} drifted from reference (live enabled=${l.enabled}, reference enabled=${r.enabled})`,
        remediationSql: `-- Align rule ${quoteIdent(r.name)} on ${qt} with reference migrations`,
      });
    }
  }

  for (const [rKey, l] of liveMap) {
    if (!refMap.has(rKey)) {
      const displayKey = `${qualifiedName(l.schema, l.table)}.${l.name}`;
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_RULE",
        object: `rule:${displayKey}`,
        message: `Unexpected rewrite rule ${displayKey} exists in live database (rules execute with table-owner privileges)`,
        remediationSql: `DROP RULE ${quoteIdent(l.name)} ON ${qTable(l.schema, l.table)};`,
      });
    }
  }
}

function constraintTriggerSignature(t: CatalogConstraintTriggerInfo): string {
  return `${t.functionName}|${t.timing}|${t.level}|${t.events.join(",")}|deferrable=${t.deferrable}|initDeferred=${t.initDeferred}|enabled=${t.enabled}`;
}

/**
 * Compares PostgreSQL internal constraint triggers (`pg_trigger.tgisinternal AND tgconstraint <> 0`,
 * such as FK RI triggers on both referencing/referenced tables and deferrable UNIQUE/PK recheck
 * triggers) using OID-free constraint/relation/operation signatures.
 */
function compareConstraintTriggers(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  extraPartKeys: ReadonlySet<string>,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  if (live.constraintTriggers === undefined || ref.constraintTriggers === undefined) return;

  const liveRoots = buildConstraintRootResolver(live.constraints);
  const refRoots = buildConstraintRootResolver(ref.constraints);

  const triggerGroupKey = (
    t: CatalogConstraintTriggerInfo,
    roots: ReturnType<typeof buildConstraintRootResolver>,
  ): { readonly key: string; readonly clonedRoot?: ConstraintRootCoord | undefined } => {
    const root = roots.resolveRoot(
      t.constraintSchema,
      t.constraintTable,
      t.constraintName,
      t.parentConstraintSchema,
      t.parentConstraintTable,
      t.parentConstraintName,
    );
    if (root !== undefined && t.refSchema != null && t.refTable != null) {
      return {
        key: tupleKey(
          "cloned_fk_trig",
          t.schema,
          t.table,
          root.schema,
          root.table,
          root.name,
          t.refSchema,
          t.refTable,
        ),
        clonedRoot: root,
      };
    }
    return {
      key: tupleKey(t.schema, t.table, t.constraintSchema, t.constraintTable, t.constraintName),
    };
  };

  const liveMatched = new Map<
    string,
    { readonly sample: CatalogConstraintTriggerInfo; readonly sigs: string[] }
  >();
  const refMatched = new Map<
    string,
    { readonly sample: CatalogConstraintTriggerInfo; readonly sigs: string[] }
  >();

  for (const t of ref.constraintTriggers) {
    const trigRelKey = tupleKey(t.schema, t.table);
    const conRelKey = tupleKey(t.constraintSchema, t.constraintTable);
    if (!matchedRelations.has(trigRelKey) || !matchedRelations.has(conRelKey)) continue;
    const { key: gk } = triggerGroupKey(t, refRoots);
    const entry = refMatched.get(gk) ?? { sample: t, sigs: [] };
    entry.sigs.push(constraintTriggerSignature(t));
    refMatched.set(gk, entry);
  }

  for (const t of live.constraintTriggers) {
    const trigRelKey = tupleKey(t.schema, t.table);
    const conRelKey = tupleKey(t.constraintSchema, t.constraintTable);
    const refRelKey =
      t.refSchema != null && t.refTable != null ? tupleKey(t.refSchema, t.refTable) : undefined;
    const { key: gk, clonedRoot } = triggerGroupKey(t, liveRoots);

    const isCompatibleClonedExtraPartTrigger =
      mode === "compatible" &&
      clonedRoot !== undefined &&
      refRelKey !== undefined &&
      extraPartKeys.has(refRelKey) &&
      refRoots.byExactKey.has(tupleKey(clonedRoot.schema, clonedRoot.table, clonedRoot.name));

    if (
      matchedRelations.has(trigRelKey) &&
      matchedRelations.has(conRelKey) &&
      !isCompatibleClonedExtraPartTrigger
    ) {
      const entry = liveMatched.get(gk) ?? { sample: t, sigs: [] };
      entry.sigs.push(constraintTriggerSignature(t));
      liveMatched.set(gk, entry);
      continue;
    }
    const touchesExtraPart =
      isCompatibleClonedExtraPartTrigger ||
      (extraPartKeys.has(trigRelKey) &&
        (extraPartKeys.has(conRelKey) || matchedRelations.has(conRelKey))) ||
      (extraPartKeys.has(conRelKey) && matchedRelations.has(trigRelKey));
    if (touchesExtraPart && t.enabled !== "O") {
      const conDisplay = `${qualifiedName(t.constraintSchema, t.constraintTable)}.${t.constraintName}`;
      const trigDisplay = qualifiedName(t.schema, t.table);
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_TRIGGER_DRIFT",
        object: `constraint:${conDisplay}`,
        message: `Internal constraint trigger for ${conDisplay} on ${trigDisplay} has unexpected tgenabled="${t.enabled}" (expected "O")`,
        remediationSql: `ALTER TABLE ${qTable(t.schema, t.table)} ENABLE TRIGGER ALL; -- restore internal triggers for constraint ${quoteIdent(t.constraintName)}`,
      });
    }
  }

  const allMatchedKeys = new Set([...refMatched.keys(), ...liveMatched.keys()]);
  for (const gk of [...allMatchedKeys].sort()) {
    const rEntry = refMatched.get(gk);
    const lEntry = liveMatched.get(gk);
    const rSigs = [...(rEntry?.sigs ?? [])].sort();
    const lSigs = [...(lEntry?.sigs ?? [])].sort();
    if (!sameStringArray(lSigs, rSigs)) {
      const sample = rEntry?.sample ?? lEntry?.sample;
      if (sample === undefined) continue;
      const conDisplay = `${qualifiedName(sample.constraintSchema, sample.constraintTable)}.${sample.constraintName}`;
      const trigDisplay = qualifiedName(sample.schema, sample.table);
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_TRIGGER_DRIFT",
        object: `constraint:${conDisplay}`,
        message: `Internal constraint trigger execution state for ${conDisplay} on ${trigDisplay} drifted (live=[${lSigs.join("; ")}], reference=[${rSigs.join("; ")}])`,
        remediationSql: `ALTER TABLE ${qTable(sample.schema, sample.table)} ENABLE TRIGGER ALL; -- verify internal triggers for constraint ${quoteIdent(sample.constraintName)}`,
      });
    }
  }
}

/**
 * Compares installed extensions (`pg_extension`) and their `deptype='e'` member inventories
 * so `ALTER EXTENSION ... ADD TABLE/FUNCTION/...` can never hide user objects from verification.
 */
function compareExtensions(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): void {
  if (live.extensions === undefined || ref.extensions === undefined) return;
  const liveMap = new Map<string, CatalogExtensionInfo>(live.extensions.map((e) => [e.name, e]));
  const refMap = new Map<string, CatalogExtensionInfo>(ref.extensions.map((e) => [e.name, e]));

  for (const [name, r] of refMap) {
    const l = liveMap.get(name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_EXTENSION",
        object: `extension:${name}`,
        message: `Extension "${name}" (version ${r.version}) exists in reference catalog but is missing in live database`,
        remediationSql: `CREATE EXTENSION ${quoteIdent(name)} WITH SCHEMA ${quoteIdent(r.schema)} VERSION ${sqlStringLiteral(r.version)};`,
      });
      continue;
    }
    if (l.version !== r.version || l.schema !== r.schema) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "EXTENSION_DRIFT",
        object: `extension:${name}`,
        message: `Extension "${name}" drifted (live version=${l.version}/schema=${l.schema}, reference version=${r.version}/schema=${r.schema})`,
        remediationSql: `-- Align extension ${quoteIdent(name)} version/schema with reference migrations`,
      });
    }
    const bothBootstrapSuperuser =
      l.ownerIsBootstrapSuperuser === true && r.ownerIsBootstrapSuperuser === true;
    if (!ignoreOwners && !bothBootstrapSuperuser && l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTENSION_OWNER_DRIFT",
        object: `extension:${name}`,
        message: `Extension "${name}" owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `-- Align owner of extension ${quoteIdent(name)} to ${quoteIdent(r.owner)}`,
      });
    }
    const refMembers = new Set(r.members);
    const liveMembers = new Set(l.members);
    for (const member of l.members) {
      if (!refMembers.has(member)) {
        out.push({
          severity: "error",
          category: "security",
          code: "EXTRA_EXTENSION_MEMBER",
          object: `extension:${name}:${member}`,
          message: `Extension "${name}" contains unexpected member ${member} not present in reference catalog (objects attached via ALTER EXTENSION ... ADD cannot bypass verification)`,
          remediationSql: `-- Inspect and drop or detach unexpected member ${member} from extension ${quoteIdent(name)}`,
        });
      }
    }
    for (const member of r.members) {
      if (!liveMembers.has(member)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_EXTENSION_MEMBER",
          object: `extension:${name}:${member}`,
          message: `Extension "${name}" is missing expected reference member ${member}`,
          remediationSql: `-- Restore extension ${quoteIdent(name)} to match reference catalog`,
        });
      }
    }
  }

  for (const [name, l] of liveMap) {
    if (!refMap.has(name)) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_EXTENSION",
        object: `extension:${name}`,
        message: `Extension "${name}" (version ${l.version}, schema ${l.schema}) exists in live database but not in reference catalog`,
        remediationSql: `DROP EXTENSION ${quoteIdent(name)};`,
      });
    }
  }
}

const PROTECTED_CATALOG_SCHEMAS = new Set(["app"]);
const PROTECTED_CATALOG_TABLES = new Set(["app._scope_secret", "app._system_audit_secret"]);

/**
 * Pure structural & security diff between a live catalog snapshot and a reference
 * catalog snapshot produced by running the canonical SQL migrations on the same
 * PostgreSQL major (`PGCANON_PG_MAJOR_MISMATCH` otherwise).
 */
export function diffCatalogSnapshots(
  live: CatalogSnapshot,
  reference: CatalogSnapshot,
  options?: CatalogDiffOptions,
): CatalogDiffReport {
  assertSamePgMajor(live.serverVersionNum, reference.serverVersionNum);
  const mode: VerifyMode = assertVerifyMode(options?.mode, "exact");
  const extraSeverity: VerifySeverity = mode === "exact" ? "error" : "warning";
  const defaultSchema = options?.defaultSchema ?? "public";
  const protectedTables = new Set<string>([
    ...PROTECTED_CATALOG_TABLES,
    ...normalizeTableSet(options?.protectedTables, defaultSchema),
  ]);
  const ignoreSchemas = new Set(
    (options?.ignoreSchemas ?? []).filter((s) => !PROTECTED_CATALOG_SCHEMAS.has(s)),
  );
  const ignoreTables = new Set(
    [...normalizeTableSet(options?.ignoreTables, defaultSchema)].filter(
      (t) => !protectedTables.has(t),
    ),
  );
  const allowedRoleMembers = new Set(options?.allowedRoleMembers ?? []);
  const ignoreOwners = options?.ignoreOwners === true;
  const restrictToTrackedRoles = options?.restrictToTrackedRoles === true;
  const checkFunctionBodies = options?.checkFunctionBodies ?? true;
  const checkComments = options?.checkComments ?? true;
  const checkRoleSettings = options?.checkRoleSettings ?? true;

  const baseIsIgnored = (schema: string, name: string): boolean => {
    const fq = qualifiedName(schema, name);
    if (protectedTables.has(fq)) return false;
    return ignoreSchemas.has(schema) || ignoreTables.has(fq);
  };

  // O(V + E) BFS descendant protection: any partition or INHERITS child with a non-ignored
  // direct or transitive ancestor is NEVER ignorable via child-side ignoreSchemas/ignoreTables.
  const baseUnignorableRoots = new Set<string>();
  const extraInheritEdges: (readonly [string, string])[] = [];
  for (const t of [...live.tables, ...reference.tables]) {
    const childKey = tupleKey(t.schema, t.name);
    if (!baseIsIgnored(t.schema, t.name)) {
      baseUnignorableRoots.add(childKey);
    }
    if (t.inherits !== undefined && t.inherits.length > 0) {
      for (const rawParent of t.inherits) {
        const parsed = parsePgQualifiedIdent(rawParent);
        if (parsed !== undefined) {
          extraInheritEdges.push([tupleKey(parsed[0], parsed[1]), childKey]);
        }
      }
    }
  }
  for (const p of [...live.partitions, ...reference.partitions]) {
    if (!baseIsIgnored(p.parentSchema, p.parentName)) {
      baseUnignorableRoots.add(tupleKey(p.parentSchema, p.parentName));
    }
  }
  const unignorableRelations = collectDescendantRelations(
    baseUnignorableRoots,
    [...live.partitions, ...reference.partitions],
    { keyOf: (schema, name) => tupleKey(schema, name), extraEdges: extraInheritEdges },
  );

  const isIgnored = (schema: string, name: string): boolean => {
    if (unignorableRelations.has(tupleKey(schema, name))) return false;
    return baseIsIgnored(schema, name);
  };

  const liveTables = new Map<string, CatalogTableInfo>();
  for (const t of live.tables) {
    if (!isIgnored(t.schema, t.name)) liveTables.set(tupleKey(t.schema, t.name), t);
  }
  const refTables = new Map<string, CatalogTableInfo>();
  for (const t of reference.tables) {
    if (!isIgnored(t.schema, t.name)) refTables.set(tupleKey(t.schema, t.name), t);
  }

  const diagnostics: VerifyDiagnostic[] = [];
  const schemaTargets = compareSchemas(
    live,
    reference,
    ignoreSchemas,
    extraSeverity,
    ignoreOwners,
    diagnostics,
  );
  compareExtensions(live, reference, ignoreOwners, diagnostics);
  compareEnums(live, reference, ignoreSchemas, mode, extraSeverity, diagnostics);
  const {
    matched: matchedTableKeys,
    reportedGroups: tableReportedGroups,
    reportedGrantees: tableReportedGrantees,
  } = compareTables(
    live,
    reference,
    liveTables,
    refTables,
    extraSeverity,
    checkComments,
    ignoreOwners,
    diagnostics,
  );
  const matched = new Set(matchedTableKeys);
  const {
    matched: matchedPartitions,
    liveMap: livePartitions,
    refMap: refPartitions,
  } = comparePartitions(live, reference, isIgnored, extraSeverity, ignoreOwners, diagnostics);
  const matchedRelations = new Set([...matched, ...matchedPartitions]);
  const extraPartKeys = new Set<string>();
  for (const [pKey, part] of livePartitions) {
    if (refPartitions.has(pKey)) continue;
    let curParentKey = tupleKey(part.parentSchema, part.parentName);
    const seen = new Set<string>([pKey]);
    while (!seen.has(curParentKey)) {
      seen.add(curParentKey);
      if (matched.has(curParentKey) || refPartitions.has(curParentKey)) {
        extraPartKeys.add(pKey);
        break;
      }
      const parentPart = livePartitions.get(curParentKey);
      if (parentPart === undefined) break;
      curParentKey = tupleKey(parentPart.parentSchema, parentPart.parentName);
    }
  }
  const { matchedViews, matchedMatviews, liveViews, refViews, liveMvs, refMvs } =
    compareViewsAndMatviews(live, reference, isIgnored, extraSeverity, ignoreOwners, diagnostics);
  const matchedIndexOwners = new Set([...matchedRelations, ...matchedMatviews]);
  const matchedTriggerAndRuleOwners = new Set([...matchedRelations, ...matchedViews]);

  const liveColsByRel = new Map<string, Map<string, CatalogColumnInfo>>();
  const registerLiveColumn = (c: CatalogColumnInfo): void => {
    const rk = tupleKey(c.schema, c.table);
    let map = liveColsByRel.get(rk);
    if (map === undefined) {
      map = new Map();
      liveColsByRel.set(rk, map);
    }
    map.set(c.name, c);
  };
  for (const c of live.columns) {
    registerLiveColumn(c);
  }
  for (const mv of live.matviews ?? []) {
    for (const c of mv.columns ?? []) {
      registerLiveColumn(c);
    }
  }
  // Exact PostgreSQL `format_type`-rendered enum names (case-sensitive, preserving
  // quoting) used ONLY as a fallback for synthetic unit-test snapshots that omit
  // catalog-authoritative `CatalogColumnInfo.typeKind`.
  const liveEnumTypes = new Set<string>();
  for (const e of live.enums ?? []) {
    liveEnumTypes.add(`${quoteIdent(e.schema)}.${quoteIdent(e.name)}`);
    if (e.schema === "public") {
      const qName = quoteIdent(e.name);
      if (!UNBOUNDED_PG_BUILTIN_NAMES.has(qName.toLowerCase())) {
        liveEnumTypes.add(qName);
      }
    }
  }

  const safeExtraColumns = compareColumns(
    live,
    reference,
    matchedRelations,
    mode,
    extraSeverity,
    diagnostics,
  );
  compareConstraints(
    live,
    reference,
    matchedRelations,
    extraPartKeys,
    safeExtraColumns,
    isIgnored,
    mode,
    extraSeverity,
    diagnostics,
  );
  compareIndexes(
    live,
    reference,
    matchedIndexOwners,
    liveColsByRel,
    liveEnumTypes,
    extraSeverity,
    diagnostics,
  );
  compareTriggers(live, reference, matchedTriggerAndRuleOwners, extraSeverity, diagnostics);
  compareConstraintTriggers(live, reference, matchedRelations, extraPartKeys, mode, diagnostics);
  compareRules(live, reference, matchedTriggerAndRuleOwners, diagnostics);
  comparePolicies(live, reference, matchedRelations, diagnostics);
  compareInheritanceChildren(live, reference, matched, liveTables, isIgnored, diagnostics);
  compareExtraPartitionsOfMatchedRoots(
    live,
    reference,
    matched,
    refTables,
    livePartitions,
    refPartitions,
    liveEnumTypes,
    mode,
    extraSeverity,
    diagnostics,
  );
  compareFunctions(
    live,
    reference,
    ignoreSchemas,
    checkFunctionBodies,
    extraSeverity,
    ignoreOwners,
    restrictToTrackedRoles,
    mode,
    diagnostics,
  );
  compareRolesAndAcls(
    live,
    reference,
    ignoreSchemas,
    checkRoleSettings,
    allowedRoleMembers,
    diagnostics,
  );

  const privilegeTargets: PrivilegeRelationTarget[] = [];
  for (const tKey of matched) {
    const refTbl = refTables.get(tKey);
    const liveTbl = liveTables.get(tKey);
    if (refTbl !== undefined && liveTbl !== undefined) {
      privilegeTargets.push({
        kind: "table",
        tupleKey: tKey,
        schema: refTbl.schema,
        name: refTbl.name,
        refOwner: refTbl.owner,
        liveOwner: liveTbl.owner,
        refExplicitAcl: refTbl.explicitAcl,
        liveExplicitAcl: liveTbl.explicitAcl,
        compareAllGrantees: PROTECTED_CATALOG_TABLES.has(qualifiedName(refTbl.schema, refTbl.name)),
        alreadyReportedGroups: tableReportedGroups.get(tKey),
        alreadyReportedGrantees: tableReportedGrantees.get(tKey),
      });
    }
  }
  for (const pKey of matchedPartitions) {
    const refPart = refPartitions.get(pKey);
    const livePart = livePartitions.get(pKey);
    if (refPart !== undefined && livePart !== undefined) {
      const partReported = new Set<string>();
      if (refPart.hasPublicGrants !== true && livePart.hasPublicGrants === true) {
        for (const g of livePart.explicitAcl ?? []) {
          if (g.grantee === "PUBLIC" && g.column === undefined) {
            partReported.add(tupleKey("PUBLIC", g.privilege, ""));
          }
        }
      }
      if (refPart.hasPublicColumnGrants !== true && livePart.hasPublicColumnGrants === true) {
        for (const g of livePart.explicitAcl ?? []) {
          if (g.grantee === "PUBLIC" && g.column !== undefined) {
            partReported.add(tupleKey("PUBLIC", g.privilege, g.column));
          }
        }
      }
      privilegeTargets.push({
        kind: "partition",
        tupleKey: pKey,
        schema: refPart.schema,
        name: refPart.name,
        refOwner: refPart.owner,
        liveOwner: livePart.owner,
        refExplicitAcl: refPart.explicitAcl,
        liveExplicitAcl: livePart.explicitAcl,
        alreadyReportedGroups: partReported,
      });
    }
  }
  for (const vKey of matchedViews) {
    const refView = refViews.get(vKey);
    const liveView = liveViews.get(vKey);
    if (refView !== undefined && liveView !== undefined) {
      const viewReportedGrantees = new Set<string>();
      if (
        liveView.hasPublicGrants !== undefined &&
        refView.hasPublicGrants !== undefined &&
        liveView.hasPublicGrants !== refView.hasPublicGrants
      ) {
        viewReportedGrantees.add("PUBLIC");
      }
      privilegeTargets.push({
        kind: "view",
        tupleKey: vKey,
        schema: refView.schema,
        name: refView.name,
        refOwner: refView.owner,
        liveOwner: liveView.owner,
        refExplicitAcl: refView.explicitAcl,
        liveExplicitAcl: liveView.explicitAcl,
        alreadyReportedGrantees: viewReportedGrantees,
      });
    }
  }
  for (const mKey of matchedMatviews) {
    const refMv = refMvs.get(mKey);
    const liveMv = liveMvs.get(mKey);
    if (refMv !== undefined && liveMv !== undefined) {
      const mvReportedGrantees = new Set<string>();
      if (
        liveMv.hasPublicGrants !== undefined &&
        refMv.hasPublicGrants !== undefined &&
        liveMv.hasPublicGrants !== refMv.hasPublicGrants
      ) {
        mvReportedGrantees.add("PUBLIC");
      }
      privilegeTargets.push({
        kind: "matview",
        tupleKey: mKey,
        schema: refMv.schema,
        name: refMv.name,
        refOwner: refMv.owner,
        liveOwner: liveMv.owner,
        refExplicitAcl: refMv.explicitAcl,
        liveExplicitAcl: liveMv.explicitAcl,
        alreadyReportedGrantees: mvReportedGrantees,
      });
    }
  }
  comparePrivileges(
    live,
    reference,
    privilegeTargets,
    schemaTargets,
    ignoreSchemas,
    ignoreOwners,
    restrictToTrackedRoles,
    mode,
    diagnostics,
  );

  return buildDiffReport(mode, diagnostics);
}
