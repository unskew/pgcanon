/**
 * Core invariant: Pure, zero-I/O catalog snapshot diff engine comparing a live
 * PostgreSQL 18+ `CatalogSnapshot` against a reference `CatalogSnapshot` (built
 * from ordered SQL migrations or a golden database). Zero `pg`, `catalog-introspect`,
 * or filesystem imports; every diagnostic is deterministic, sorted, and carries
 * properly quoted actionable remediation SQL.
 */

import type { VerifyDiagnostic, VerifyMode, VerifySeverity } from "@pgcanon/core";
import { formatPgGucSetValue, quotePgGucName, sha256Hex } from "@pgcanon/core/internal";
import {
  assertVerifyMode,
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogConstraintTriggerInfo,
  type CatalogEnumInfo,
  type CatalogExtensionInfo,
  type CatalogFunctionInfo,
  type CatalogIdentitySequenceInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogRoleInfo,
  type CatalogRoleMembershipInfo,
  type CatalogRuleInfo,
  type CatalogSchemaInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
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

const COLUMN_PRIVS = ["SELECT", "INSERT", "UPDATE"] as const;

function normalizeTableSet(
  entries: readonly string[] | undefined,
  defaultSchema: string,
): Set<string> {
  const out = new Set<string>();
  for (const raw of entries ?? []) {
    out.add(raw.includes(".") ? raw : qualifiedName(defaultSchema, raw));
  }
  return out;
}

function sameStringArray(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function sameStringSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sameStringArray(sa, sb);
}

function canonicalAcl(acl: string): string {
  return [...parsePgTextArray(acl)].sort().join(",");
}

function qTable(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

function qFnSig(fn: CatalogFunctionInfo): string {
  return `${quoteIdent(fn.schema)}.${quoteIdent(fn.name)}(${fn.identityArgs})`;
}

function fnWord(fn: CatalogFunctionInfo): "FUNCTION" | "PROCEDURE" {
  return fn.kind === "p" ? "PROCEDURE" : "FUNCTION";
}

function triggerEnableClause(enabled: string): string {
  switch (enabled) {
    case "A":
      return "ENABLE ALWAYS";
    case "R":
      return "ENABLE REPLICA";
    case "D":
      return "DISABLE";
    default:
      return "ENABLE";
  }
}

function sqlStringLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function sortDiagnostics(diags: VerifyDiagnostic[]): VerifyDiagnostic[] {
  return [...diags].sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === "error" ? -1 : 1;
    if (a.category !== b.category) return a.category < b.category ? -1 : 1;
    if (a.code !== b.code) return a.code < b.code ? -1 : 1;
    if (a.object !== b.object) return a.object < b.object ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}

function buildDiffReport(mode: VerifyMode, diagnostics: VerifyDiagnostic[]): CatalogDiffReport {
  const sorted = sortDiagnostics(diagnostics);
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

/**
 * Collision-free structured identity key for internal catalog comparison maps
 * so dotted PostgreSQL identifiers (e.g. `public.a` column `"b.c"` vs
 * `public."a.b"` column `c`) never collapse onto the same map entry.
 */
function tupleKey(...parts: readonly string[]): string {
  return JSON.stringify(parts);
}

function fnKey(fn: CatalogFunctionInfo): string {
  return `${fn.schema}.${fn.name}(${fn.identityArgs})`;
}

function compareSchemas(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  ignoreSchemas: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): void {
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
    const roles = new Set([...Object.keys(ld.usageByRole), ...Object.keys(rd.usageByRole)]);
    for (const role of [...roles].sort()) {
      const liveHas = ld.usageByRole[role] === true;
      const refHas = rd.usageByRole[role] === true;
      if (liveHas !== refHas) {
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
  }

  for (const name of liveNames) {
    if (!refNames.has(name)) {
      const ld = liveDetails.get(name);
      const securityBearing =
        ld !== undefined &&
        (ld.hasPublicCreate || ld.hasPublicUsage || Object.values(ld.usageByRole).some(Boolean));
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
}

function formatReplicaIdentitySql(mode: "d" | "n" | "f" | "i"): string {
  switch (mode) {
    case "n":
      return "NOTHING";
    case "f":
      return "FULL";
    case "i":
      return "USING INDEX <index_name>";
    default:
      return "DEFAULT";
  }
}

function formatReplicaIdentityLabel(mode: "d" | "n" | "f" | "i"): string {
  switch (mode) {
    case "n":
      return "NOTHING";
    case "f":
      return "FULL";
    case "i":
      return "INDEX";
    default:
      return "DEFAULT";
  }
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
): string[] {
  const matched: string[] = [];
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

  return matched;
}

function comparePartitions(
  liveSnap: CatalogSnapshot,
  refSnap: CatalogSnapshot,
  isIgnored: (schema: string, name: string) => boolean,
  extraSeverity: VerifySeverity,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): {
  readonly matched: readonly string[];
  readonly liveMap: ReadonlyMap<string, CatalogPartitionInfo>;
  readonly refMap: ReadonlyMap<string, CatalogPartitionInfo>;
} {
  const matched: string[] = [];
  const liveMap = new Map<string, CatalogPartitionInfo>();
  for (const p of liveSnap.partitions) {
    if (isIgnored(p.schema, p.name) || isIgnored(p.parentSchema, p.parentName)) continue;
    liveMap.set(tupleKey(p.schema, p.name), p);
  }
  const refMap = new Map<string, CatalogPartitionInfo>();
  for (const p of refSnap.partitions) {
    if (isIgnored(p.schema, p.name) || isIgnored(p.parentSchema, p.parentName)) continue;
    refMap.set(tupleKey(p.schema, p.name), p);
  }

  for (const [pKey, ref] of refMap) {
    const live = liveMap.get(pKey);
    const displayKey = qualifiedName(ref.schema, ref.name);
    const qt = qTable(ref.schema, ref.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_PARTITION",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} of ${qualifiedName(ref.parentSchema, ref.parentName)} is missing in live database`,
        remediationSql: `-- Recreate partition ${qt} from reference migrations`,
      });
      continue;
    }
    matched.push(pKey);

    if (
      !ignoreOwners &&
      live.owner !== undefined &&
      ref.owner !== undefined &&
      live.owner !== ref.owner
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_OWNER_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} owner drifted (live="${live.owner}", reference="${ref.owner}")`,
        remediationSql: `ALTER TABLE ${qt} OWNER TO ${quoteIdent(ref.owner)};`,
      });
    }

    if (live.parentSchema !== ref.parentSchema || live.parentName !== ref.parentName) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_PARENT_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} parent drifted (live=${qualifiedName(live.parentSchema, live.parentName)}, reference=${qualifiedName(ref.parentSchema, ref.parentName)})`,
        remediationSql: `-- Re-attach partition ${qt} to ${qTable(ref.parentSchema, ref.parentName)}`,
      });
    }
    if (live.isForeign === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "FOREIGN_PARTITION",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} is a foreign table (relkind='f'); foreign partitions bypass local PostgreSQL table storage and RLS verification`,
        remediationSql: `ALTER TABLE ${qTable(live.parentSchema, live.parentName)} DETACH PARTITION ${qt};`,
      });
    }
    if (live.detachPending === true) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_DETACH_PENDING",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} of ${qualifiedName(live.parentSchema, live.parentName)} has an unfinished concurrent detach (pg_inherits.inhdetachpending=true) and is excluded from normal READ COMMITTED write routing`,
        remediationSql: `ALTER TABLE ${qTable(live.parentSchema, live.parentName)} DETACH PARTITION ${qt} FINALIZE;`,
      });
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
        code: "PARTITION_PERSISTENCE_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} persistence drifted (live=${live.persistence === "u" ? "UNLOGGED" : "LOGGED"}, reference=${targetVerb})`,
        remediationSql: `ALTER TABLE ${qt} SET ${targetVerb};`,
      });
    }
    if (
      live.replicaIdentity !== undefined &&
      ref.replicaIdentity !== undefined &&
      live.replicaIdentity !== ref.replicaIdentity
    ) {
      const isSubpartitionedNode = live.isPartitioned === true && ref.isPartitioned === true;
      out.push({
        severity: isSubpartitionedNode ? extraSeverity : "error",
        category: "integrity",
        code: "PARTITION_REPLICA_IDENTITY_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} REPLICA IDENTITY drifted (live=${formatReplicaIdentityLabel(live.replicaIdentity)}, reference=${formatReplicaIdentityLabel(ref.replicaIdentity)})`,
        remediationSql: `ALTER TABLE ${qt} REPLICA IDENTITY ${formatReplicaIdentitySql(ref.replicaIdentity)};`,
      });
    }
    if (
      live.isPartitioned !== undefined &&
      ref.isPartitioned !== undefined &&
      live.isPartitioned !== ref.isPartitioned
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_SUBPARTITION_MISMATCH",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} sub-partitioning mismatch (live isPartitioned=${live.isPartitioned}, reference isPartitioned=${ref.isPartitioned})`,
        remediationSql: `-- Align sub-partitioning of ${qt} with the reference migration`,
      });
    } else if (
      live.isPartitioned === true &&
      ref.isPartitioned === true &&
      live.partitionKey !== undefined &&
      ref.partitionKey !== undefined &&
      live.partitionKey !== ref.partitionKey
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_KEY_DRIFT",
        object: `partition:${displayKey}`,
        message: `Sub-partitioned partition ${displayKey} partition key drifted (live=${JSON.stringify(live.partitionKey)}, reference=${JSON.stringify(ref.partitionKey)})`,
        remediationSql: `-- Align PARTITION BY clause of ${qt} with the reference migration`,
      });
    }
    if (
      live.partitionBound !== undefined &&
      ref.partitionBound !== undefined &&
      live.partitionBound !== ref.partitionBound
    ) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_BOUND_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} bound drifted (live=${JSON.stringify(live.partitionBound)}, reference=${JSON.stringify(ref.partitionBound)})`,
        remediationSql: `-- Re-attach partition ${qt} on ${qTable(ref.parentSchema, ref.parentName)} with ${ref.partitionBound ?? "reference partition bound"}`,
      });
    }
    if ((ref.rlsEnabled && !live.rlsEnabled) || (ref.rlsForced && !live.rlsForced)) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_RLS_REGRESSION",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} RLS regressed (live enabled=${live.rlsEnabled}/forced=${live.rlsForced}, reference enabled=${ref.rlsEnabled}/forced=${ref.rlsForced})`,
        remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (!ref.rlsEnabled && live.rlsEnabled) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_UNEXPECTED_RLS_ENABLED",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} has ROW LEVEL SECURITY enabled (reference has rlsEnabled=false)`,
        remediationSql: `ALTER TABLE ${qt} DISABLE ROW LEVEL SECURITY;`,
      });
    }
    if (!ref.rlsForced && live.rlsForced) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_UNEXPECTED_FORCE_RLS",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} has FORCE ROW LEVEL SECURITY enabled (reference has rlsForced=false)`,
        remediationSql: `ALTER TABLE ${qt} NO FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (ref.hasPublicGrants !== true && live.hasPublicGrants === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `partition:${displayKey}:public`,
        message: `Partition ${displayKey} grants direct privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (ref.hasPublicColumnGrants !== true && live.hasPublicColumnGrants === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `partition:${displayKey}:public`,
        message: `Partition ${displayKey} grants direct column-level privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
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
        code: "PARTITION_OPTIONS_DRIFT",
        object: `partition:${displayKey}`,
        message: `Partition ${displayKey} reloptions drifted (live=[${live.reloptions.join(", ")}], reference=[${ref.reloptions.join(", ")}])`,
        remediationSql:
          remParts.length > 0
            ? remParts.join(" ")
            : `-- Align partition ${qt} storage options with reference migrations`,
      });
    }
    const hasPrivMatrix =
      liveSnap.privileges.tablePrivs[displayKey] !== undefined ||
      refSnap.privileges.tablePrivs[displayKey] !== undefined ||
      liveSnap.privileges.columnPrivs[displayKey] !== undefined ||
      refSnap.privileges.columnPrivs[displayKey] !== undefined;
    if (!hasPrivMatrix) {
      const refGrants = new Set(ref.directAppGrants);
      const escalated = live.directAppGrants.filter((g) => !refGrants.has(g));
      if (escalated.length > 0) {
        out.push({
          severity: "error",
          category: "security",
          code: "PARTITION_DIRECT_GRANT_ESCALATION",
          object: `partition:${displayKey}`,
          message: `Partition ${displayKey} grants direct app privileges not in reference: [${escalated.join(", ")}]`,
          remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${escalated.map(quoteIdent).join(", ")};`,
        });
      }
    }
  }

  for (const [pKey, part] of liveMap) {
    if (!refMap.has(pKey)) {
      const displayKey = qualifiedName(part.schema, part.name);
      const qt = qTable(part.schema, part.name);
      if (part.isForeign === true) {
        out.push({
          severity: "error",
          category: "security",
          code: "FOREIGN_PARTITION",
          object: `partition:${displayKey}`,
          message: `Extra partition ${displayKey} is a foreign table (relkind='f') not present in reference catalog; writes routed through ${qualifiedName(part.parentSchema, part.parentName)} can leave local storage`,
          remediationSql: `ALTER TABLE ${qTable(part.parentSchema, part.parentName)} DETACH PARTITION ${qt};`,
        });
        continue;
      }
      if (part.detachPending === true) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "PARTITION_DETACH_PENDING",
          object: `partition:${displayKey}`,
          message: `Extra partition ${displayKey} of ${qualifiedName(part.parentSchema, part.parentName)} has an unfinished concurrent detach (pg_inherits.inhdetachpending=true) and is excluded from normal READ COMMITTED write routing`,
          remediationSql: `ALTER TABLE ${qTable(part.parentSchema, part.parentName)} DETACH PARTITION ${qt} FINALIZE;`,
        });
      }
      const unprotected =
        !part.rlsEnabled ||
        !part.rlsForced ||
        part.directAppGrants.length > 0 ||
        part.hasPublicGrants === true ||
        part.hasPublicColumnGrants === true;
      out.push({
        severity: unprotected ? "error" : extraSeverity,
        category: unprotected ? "security" : "integrity",
        code: unprotected ? "EXTRA_UNPROTECTED_PARTITION" : "EXTRA_PARTITION",
        object: `partition:${displayKey}`,
        message: unprotected
          ? `Extra unprotected partition ${displayKey} exists in live database (rlsEnabled=${part.rlsEnabled}, rlsForced=${part.rlsForced}, directAppGrants=[${part.directAppGrants.join(", ")}], hasPublicGrants=${part.hasPublicGrants === true}, hasPublicColumnGrants=${part.hasPublicColumnGrants === true})`
          : `Extra partition ${displayKey} exists in live database but not in reference catalog`,
        remediationSql: unprotected
          ? `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`
          : `-- Verify partition ${qt} matches retention/migration policy`,
      });
    }
  }

  return { matched, liveMap, refMap };
}

const PG_SINGLE_QUOTED_STR = `'(?:''|[^'])*'`;
const PG_IDENT_PART = `(?:"(?:""|[^"])+"|[a-z_][a-z0-9_$]*)`;
const PG_TYPE_SUFFIX = `(?:\\(\\s*\\d+(?:\\s*,\\s*\\d+)?\\s*\\))?(?:\\s*\\[\\s*\\])*`;
const PG_BUILTIN_MULTIWORD_TYPE = `(?:character\\s+varying|double\\s+precision|timestamp(?:\\s*\\(\\s*\\d+\\s*\\))?\\s+with(?:out)?\\s+time\\s+zone|time(?:\\s*\\(\\s*\\d+\\s*\\))?\\s+with(?:out)?\\s+time\\s+zone|bit\\s+varying)`;
const PG_SINGLE_CAST_TYPE = `(?:${PG_BUILTIN_MULTIWORD_TYPE}|(?:${PG_IDENT_PART}\\.)?${PG_IDENT_PART})${PG_TYPE_SUFFIX}`;
const PG_BUILTIN_NUMERIC_CAST = `(?:pg_catalog\\.)?(?:smallint|integer|bigint|int2|int4|int8|numeric|decimal|real|float4|float8|double\\s+precision|oid)${PG_TYPE_SUFFIX}`;

const STRING_LITERAL_DEFAULT_RE = new RegExp(
  `^(${PG_SINGLE_QUOTED_STR})(?:\\s*::\\s*(${PG_SINGLE_CAST_TYPE}))?$`,
  "i",
);
const NUMERIC_LITERAL_DEFAULT_RE = new RegExp(
  `^(?:([-+]?(?:\\d+(?:\\.\\d*)?|\\.\\d+))|\\(\\s*([-+]?(?:\\d+(?:\\.\\d*)?|\\.\\d+))\\s*\\))(?:\\s*::\\s*(${PG_BUILTIN_NUMERIC_CAST}))?$`,
  "i",
);
const BOOL_LITERAL_DEFAULT_RE = /^(?:true|false)(?:\s*::\s*(?:pg_catalog\.)?bool(?:ean)?)?$/i;
const EMPTY_ARRAY_DEFAULT_RE = new RegExp(
  `^ARRAY\\s*\\[\\s*\\]\\s*::\\s*(${PG_SINGLE_CAST_TYPE})$`,
  "i",
);
const BUILTIN_TS_FN_DEFAULT_RE =
  /^(?:(?:pg_catalog\.)?(?:now|clock_timestamp|statement_timestamp|transaction_timestamp)\(\s*\)|(?:CURRENT_TIMESTAMP|LOCALTIMESTAMP)(?:\(\s*\d+\s*\))?)$/i;
const BUILTIN_DATE_FN_DEFAULT_RE = /^CURRENT_DATE$/i;
const BUILTIN_TIME_FN_DEFAULT_RE = /^(?:CURRENT_TIME|LOCALTIME)(?:\(\s*\d+\s*\))?$/i;
const BUILTIN_UUID_FN_DEFAULT_RE = /^(?:pg_catalog\.)?(?:gen_random_uuid|uuidv4|uuidv7)\(\s*\)$/i;

function normalizePgTypeForDefaultCheck(rawType: string): string {
  const collapsed = rawType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "")
    .replace(/\s*\(\s*/g, "(")
    .replace(/\s*,\s*/g, ",")
    .replace(/\s*\)/g, ")")
    .replace(/\)\s*\[/g, ")[")
    .replace(/\s*\[\s*\]/g, "[]");
  if (collapsed === "int2") return "smallint";
  if (collapsed === "int4" || collapsed === "int") return "integer";
  if (collapsed === "int8") return "bigint";
  if (collapsed === "float4") return "real";
  if (collapsed === "float8") return "double precision";
  if (collapsed === "bool") return "boolean";
  if (collapsed === "timestamptz") return "timestamp with time zone";
  const tzPrec = /^timestamptz\((\d+)\)$/.exec(collapsed);
  if (tzPrec !== null) return `timestamp(${tzPrec[1]}) with time zone`;
  if (collapsed === "timetz") return "time with time zone";
  const ttzPrec = /^timetz\((\d+)\)$/.exec(collapsed);
  if (ttzPrec !== null) return `time(${ttzPrec[1]}) with time zone`;
  if (collapsed === "varchar") return "character varying";
  if (collapsed.startsWith("varchar(")) return `character varying${collapsed.slice(7)}`;
  if (collapsed === "bpchar" || collapsed === "char") return "character";
  if (collapsed.startsWith("char(")) return `character${collapsed.slice(4)}`;
  if (collapsed.startsWith("decimal")) return `numeric${collapsed.slice(7)}`;
  return collapsed;
}

const PG_INT2_MIN = -32_768n;
const PG_INT2_MAX = 32_767n;
const PG_INT4_MIN = -2_147_483_648n;
const PG_INT4_MAX = 2_147_483_647n;
const PG_INT8_MIN = -9_223_372_036_854_775_808n;
const PG_INT8_MAX = 9_223_372_036_854_775_807n;
const PG_OID_MAX = 4_294_967_295n;
const PG_FLOAT4_MIN_NORMAL = 1.1754943508222875e-38;
const PG_FLOAT4_MAX = 3.4028234663852886e38;
const PG_FLOAT8_MIN_NORMAL = 2.2250738585072014e-308;
const PG_ZERO_NUM_LITERAL_RE = /^[+-]?(?:0+(?:\.0*)?|\.0+)$/;

function fitsNumericLiteralInType(literal: string, rawType: string): boolean {
  const norm = normalizePgTypeForDefaultCheck(rawType);
  const isExactInt = /^[+-]?\d+$/.test(literal);
  if (norm === "smallint") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT2_MIN && v <= PG_INT2_MAX;
  }
  if (norm === "integer") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT4_MIN && v <= PG_INT4_MAX;
  }
  if (norm === "bigint") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= PG_INT8_MIN && v <= PG_INT8_MAX;
  }
  if (norm === "oid") {
    if (!isExactInt) return false;
    const v = BigInt(literal);
    return v >= 0n && v <= PG_OID_MAX;
  }
  if (norm === "real") {
    if (PG_ZERO_NUM_LITERAL_RE.test(literal)) return true;
    const n = Number(literal);
    const abs = Math.abs(n);
    const f32 = Math.fround(n);
    return (
      Number.isFinite(n) &&
      abs >= PG_FLOAT4_MIN_NORMAL &&
      abs <= PG_FLOAT4_MAX &&
      f32 !== 0 &&
      Number.isFinite(f32)
    );
  }
  if (norm === "double precision") {
    if (PG_ZERO_NUM_LITERAL_RE.test(literal)) return true;
    const n = Number(literal);
    return Number.isFinite(n) && Math.abs(n) >= PG_FLOAT8_MIN_NORMAL;
  }
  if (norm === "numeric") {
    return /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(literal);
  }
  const numSpec = /^numeric\((\d+)(?:,(\d+))?\)$/.exec(norm);
  if (numSpec !== null) {
    const precision = Number.parseInt(numSpec[1] ?? "0", 10);
    const scale = Number.parseInt(numSpec[2] ?? "0", 10);
    if (!Number.isSafeInteger(precision) || !Number.isSafeInteger(scale) || scale > precision) {
      return false;
    }
    const unsigned = literal.replace(/^[+-]/, "");
    const [intRaw = "", fracRaw = ""] = unsigned.split(".");
    const intDigits = intRaw.replace(/^0+/, "");
    const fracDigits = fracRaw.replace(/0+$/, "");
    return intDigits.length <= precision - scale && fracDigits.length <= scale;
  }
  return false;
}

function stripBalancedOuterParens(raw: string): string {
  let s = raw.trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let inQuote = false;
    let wrapsWhole = true;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (inQuote) {
        if (ch === "'") {
          if (s[i + 1] === "'") {
            i += 1;
          } else {
            inQuote = false;
          }
        }
        continue;
      }
      if (ch === "'") {
        inQuote = true;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
        if (depth === 0 && i < s.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function isProvablyNonNullDefaultExpr(
  defaultExpr: string | null | undefined,
  targetPgType?: string,
): boolean {
  if (typeof defaultExpr !== "string" || defaultExpr.trim() === "") return false;
  const normalized = stripBalancedOuterParens(defaultExpr);
  const targetNorm =
    targetPgType !== undefined ? normalizePgTypeForDefaultCheck(targetPgType) : undefined;

  const numMatch = NUMERIC_LITERAL_DEFAULT_RE.exec(normalized);
  if (numMatch !== null) {
    const literal = numMatch[1] ?? numMatch[2];
    const castType = numMatch[3];
    if (literal === undefined) return false;
    if (castType !== undefined && !fitsNumericLiteralInType(literal, castType)) {
      return false;
    }
    if (targetNorm !== undefined && !fitsNumericLiteralInType(literal, targetNorm)) {
      return false;
    }
    return true;
  }

  const strMatch = STRING_LITERAL_DEFAULT_RE.exec(normalized);
  if (strMatch !== null) {
    const rawQuoted = strMatch[1] ?? "''";
    const strVal = rawQuoted.slice(1, -1).replaceAll("''", "'");
    const castType = strMatch[2];
    if (targetNorm === undefined) return true;
    const castNorm = castType !== undefined ? normalizePgTypeForDefaultCheck(castType) : undefined;
    const boundedStr = /^(?:character varying|character)\((\d+)\)$/.exec(targetNorm);
    if (boundedStr !== null) {
      const maxLen = Number.parseInt(boundedStr[1] ?? "0", 10);
      const codePoints = Array.from(strVal).length;
      if (codePoints > maxLen) return false;
      return (
        castNorm === undefined ||
        castNorm === targetNorm ||
        castNorm === "text" ||
        castNorm === "character varying" ||
        castNorm === "character" ||
        castNorm === "bpchar"
      );
    }
    if (targetNorm === "text" || targetNorm === "character varying") {
      return (
        castNorm === undefined ||
        castNorm === "text" ||
        castNorm === "character varying" ||
        castNorm === "character" ||
        castNorm === "bpchar"
      );
    }
    // PostgreSQL deparses negative numeric literals (e.g. `DEFAULT -3.14` on `double precision`
    // or `DEFAULT -5` on `smallint`) as quoted numeric casts (`'-3.14'::numeric`, `'-5'::integer`).
    // Validate both the cast type and target column type through exact numeric range/underflow bounds.
    if (
      castNorm !== undefined &&
      /^(?:smallint|integer|bigint|oid|real|double precision|numeric(?:\(\d+(?:,\d+)?\))?)$/.test(
        castNorm,
      ) &&
      /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(strVal)
    ) {
      return (
        fitsNumericLiteralInType(strVal, castNorm) && fitsNumericLiteralInType(strVal, targetNorm)
      );
    }
    // For non-string targets (uuid, date, timestamptz, jsonb, enums, etc.), require an explicit
    // matching cast so PG already proved the literal via target typinput at DDL time.
    return castNorm !== undefined && castNorm === targetNorm;
  }

  if (BOOL_LITERAL_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || targetNorm === "boolean";
  }

  const arrMatch = EMPTY_ARRAY_DEFAULT_RE.exec(normalized);
  if (arrMatch !== null) {
    const castType = arrMatch[1];
    if (castType === undefined) return false;
    return targetNorm === undefined || normalizePgTypeForDefaultCheck(castType) === targetNorm;
  }

  if (BUILTIN_TS_FN_DEFAULT_RE.test(normalized)) {
    return (
      targetNorm === undefined || /^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm)
    );
  }
  if (BUILTIN_DATE_FN_DEFAULT_RE.test(normalized)) {
    return (
      targetNorm === undefined ||
      targetNorm === "date" ||
      /^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm)
    );
  }
  if (BUILTIN_TIME_FN_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || /^time(?:\(\d+\))? with(?:out)? time zone$/.test(targetNorm);
  }
  if (BUILTIN_UUID_FN_DEFAULT_RE.test(normalized)) {
    return targetNorm === undefined || targetNorm === "uuid" || targetNorm === "text";
  }
  return false;
}

function sameIdentitySequence(
  a: CatalogIdentitySequenceInfo | null | undefined,
  b: CatalogIdentitySequenceInfo | null | undefined,
): boolean {
  if (a === undefined || b === undefined) return true;
  if (a === null || b === null) return a === b;
  if (a.schema !== undefined && b.schema !== undefined && a.schema !== b.schema) return false;
  if (a.name !== undefined && b.name !== undefined && a.name !== b.name) return false;
  return (
    a.dataType === b.dataType &&
    a.start === b.start &&
    a.increment === b.increment &&
    a.minValue === b.minValue &&
    a.maxValue === b.maxValue &&
    a.cache === b.cache &&
    a.cycle === b.cycle &&
    a.persistence === b.persistence
  );
}

function formatIdentitySequenceSummary(
  seq: CatalogIdentitySequenceInfo | null | undefined,
): string {
  if (seq === null || seq === undefined) return "null";
  const namePrefix =
    seq.schema !== undefined && seq.name !== undefined
      ? `name=${qualifiedName(seq.schema, seq.name)} `
      : seq.name !== undefined
        ? `name=${seq.name} `
        : "";
  const runtimeParts: string[] = [];
  if (seq.readable === false) {
    runtimeParts.push("readable=false");
  } else if (seq.lastValue !== undefined && seq.lastValue !== null) {
    runtimeParts.push(`last=${seq.lastValue}`);
    if (seq.isCalled !== undefined) {
      runtimeParts.push(`called=${seq.isCalled}`);
    }
  }
  const suffix = runtimeParts.length > 0 ? ` ${runtimeParts.join(" ")}` : "";
  return `${namePrefix}${seq.dataType} start=${seq.start} inc=${seq.increment} min=${seq.minValue} max=${seq.maxValue} cache=${seq.cache} cycle=${seq.cycle} persistence=${seq.persistence}${suffix}`;
}

const PROVABLY_NULL_DEFAULT_RE = new RegExp(`^NULL(?:\\s*::\\s*${PG_SINGLE_CAST_TYPE})?$`, "i");

function isProvablyNullDefaultExpr(defaultExpr: string | null | undefined): boolean {
  if (typeof defaultExpr !== "string" || defaultExpr.trim() === "") return false;
  const normalized = stripBalancedOuterParens(defaultExpr);
  return PROVABLY_NULL_DEFAULT_RE.test(normalized);
}

function formatColumnStorage(storage: "p" | "e" | "x" | "m"): string {
  switch (storage) {
    case "p":
      return "PLAIN";
    case "e":
      return "EXTERNAL";
    case "x":
      return "EXTENDED";
    case "m":
      return "MAIN";
  }
}

function formatColumnCompression(compression: "" | "p" | "l"): string {
  switch (compression) {
    case "":
      return "DEFAULT";
    case "p":
      return "pglz";
    case "l":
      return "lz4";
  }
}

/**
 * Returns `true` when `liveStorage` supports at least the same TOAST/compression
 * write capacity as `refStorage` (`PLAIN` < `MAIN`/`EXTERNAL` < `EXTENDED`).
 */
function isColumnStorageAtLeastAsPermissive(
  liveStorage: "p" | "e" | "x" | "m",
  refStorage: "p" | "e" | "x" | "m",
): boolean {
  if (liveStorage === refStorage) return true;
  if (refStorage === "p") return true;
  if (liveStorage === "x") return true;
  return false;
}

/**
 * Estimates the decoded UTF-8 byte length of a single-quoted SQL literal inside a
 * column `DEFAULT` expression, or `undefined` if not a quoted string literal.
 */
function measureQuotedDefaultBytes(defaultExpr: string | null | undefined): number | undefined {
  if (typeof defaultExpr !== "string") return undefined;
  const normalized = stripBalancedOuterParens(defaultExpr);
  const strMatch = STRING_LITERAL_DEFAULT_RE.exec(normalized);
  if (strMatch === null) return undefined;
  const rawLit = strMatch[1];
  if (rawLit === undefined || rawLit.length < 2) return undefined;
  const unescaped = rawLit.slice(1, -1).replaceAll("''", "'");
  return new TextEncoder().encode(unescaped).byteLength;
}

const MAX_INLINE_PLAIN_DEFAULT_BYTES = 64;
const MAX_UNKNOWN_STORAGE_DEFAULT_BYTES = 512;
const DEFAULT_PG_BLOCK_SIZE_BYTES = 8192;
/**
 * PostgreSQL `toast_tuple_find_biggest_attribute` (`src/backend/access/heap/heaptoast.c`)
 * only externalizes datums whose `VARSIZE_ANY(d) > MAXALIGN(TOAST_POINTER_SIZE)` (24 bytes
 * on 64-bit platforms). Any 19–24 byte varlena datum remains inline in the heap tuple.
 */
const PG_MAX_UNTOASTED_INLINE_BYTES = 24;
const MAX_PG_TUPLE_COLUMNS = 1600;

function resolveMaxPgHeapTupleBytes(blockSize: number | undefined): number {
  const bs =
    typeof blockSize === "number" && Number.isInteger(blockSize) && blockSize >= 1024
      ? blockSize
      : DEFAULT_PG_BLOCK_SIZE_BYTES;
  // PostgreSQL `MaxHeapTupleSize` (`src/include/access/htup_details.h`):
  // MAXALIGN_DOWN(BLCKSZ - MAXALIGN(SizeOfPageHeaderData + sizeof(ItemIdData)))
  return Math.floor((bs - 24 - 4) / 8) * 8;
}

function isPlainStringVarlenaType(col: CatalogColumnInfo): boolean {
  if (col.isDomain === true) return false;
  if (col.typeName !== undefined) {
    return (
      (col.typeSchema === undefined || col.typeSchema === "pg_catalog") &&
      (col.typeName === "text" || col.typeName === "varchar")
    );
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  return norm === "text" || norm === "character varying" || /^character varying\(\d+\)$/.test(norm);
}

function extractFixedCharPaddingBytes(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "bpchar" && col.typeMod !== undefined && col.typeMod > 4) {
    return col.typeMod - 4;
  }
  if (col.typeName !== undefined && col.typeName !== "bpchar") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^character\((\d+)\)$/.exec(norm);
  if (m !== null) {
    return Number.parseInt(m[1] ?? "0", 10);
  }
  return undefined;
}

function extractFixedBitPayloadBytes(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "bit" && col.typeMod !== undefined && col.typeMod > 0) {
    // PostgreSQL `VarBit` stores a 4-byte `bit_len` header + ceil(nbits / 8) bytes.
    return 4 + Math.ceil(col.typeMod / 8);
  }
  if (col.typeName !== undefined && col.typeName !== "bit") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^bit\((\d+)\)$/.exec(norm);
  if (m !== null) {
    const nbits = Number.parseInt(m[1] ?? "0", 10);
    return nbits > 0 ? 4 + Math.ceil(nbits / 8) : undefined;
  }
  return undefined;
}

function extractVarcharMaxChars(col: CatalogColumnInfo): number | undefined {
  if (col.typeName === "varchar" && col.typeMod !== undefined && col.typeMod > 4) {
    return col.typeMod - 4;
  }
  if (col.typeName !== undefined && col.typeName !== "varchar") {
    return undefined;
  }
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  const m = /^character varying\((\d+)\)$/.exec(norm);
  if (m !== null) {
    return Number.parseInt(m[1] ?? "0", 10);
  }
  return undefined;
}

function varlenaInlineOffset(
  offset: number,
  payloadBytes: number,
  col?: CatalogColumnInfo,
): number {
  // PostgreSQL `INSERT` packs short varlena payloads (<= 126 bytes) into a 1-byte
  // unaligned header (`VARATT_CAN_MAKE_SHORT`), EXCEPT `COPY` (and `pg_restore`)
  // writes 4-byte aligned varlena headers for `STORAGE PLAIN` columns even when
  // `payloadBytes <= 126` (measured live via pageinspect on PG 18.7). Model the
  // conservative 4-byte aligned worst case for `STORAGE PLAIN` so compatible mode
  // never approves additive columns that break `COPY` / `pg_restore`.
  if (col?.storage === "p") {
    const align = Math.max(4, resolveColumnAlignmentBytes(col));
    return alignUpBytes(offset, align) + payloadBytes + 4;
  }
  if (payloadBytes <= 126) {
    return offset + payloadBytes + 1;
  }
  return alignUpBytes(offset, 4) + payloadBytes + 4;
}

function resolveFixedColumnByteWidth(col: CatalogColumnInfo): number | undefined {
  if (col.typeLen !== undefined && col.typeLen > 0) {
    return col.typeLen;
  }
  if (col.typeKind === "e") {
    return 4;
  }
  if (col.typeLen === undefined) {
    const norm = normalizePgTypeForDefaultCheck(col.pgType);
    if (norm === "timestamp with time zone" || /^timestamp\(\d+\) with time zone$/.test(norm)) {
      return 8;
    }
    if (
      norm === "timestamp without time zone" ||
      /^timestamp\(\d+\) without time zone$/.test(norm)
    ) {
      return 8;
    }
    if (norm === "time without time zone" || /^time\(\d+\) without time zone$/.test(norm)) {
      return 8;
    }
    if (norm === "time with time zone" || /^time\(\d+\) with time zone$/.test(norm)) {
      return 12;
    }
    return FIXED_INDEX_COLUMN_BYTES[norm];
  }
  return undefined;
}

/**
 * Verifies physical TOAST/inline storage feasibility for an additive column's
 * `DEFAULT` value so compatible mode never approves a `STORAGE PLAIN` (no TOAST,
 * no compression) or oversized literal default that exceeds PostgreSQL's 8 KiB
 * heap page limit on existing INSERTs that omit the column.
 */
function hasSafeExtraColumnStorage(col: CatalogColumnInfo): boolean {
  if (!col.hasDefault || isProvablyNullDefaultExpr(col.defaultExpr)) return true;
  const litBytes = measureQuotedDefaultBytes(col.defaultExpr);
  const bpcharPadBytes = extractFixedCharPaddingBytes(col);
  const bitPayloadBytes = extractFixedBitPayloadBytes(col);
  const fixedWidth = resolveFixedColumnByteWidth(col);
  const plainString = isPlainStringVarlenaType(col);
  const effectivePlainStringBytes = plainString && litBytes !== undefined ? litBytes : undefined;
  const effectiveFixedVarlenaBytes =
    bpcharPadBytes !== undefined
      ? litBytes !== undefined
        ? Math.max(litBytes, bpcharPadBytes)
        : bpcharPadBytes
      : bitPayloadBytes;

  if (col.storage === "p") {
    if (fixedWidth !== undefined) {
      return litBytes === undefined || litBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES;
    }
    if (effectiveFixedVarlenaBytes !== undefined) {
      return effectiveFixedVarlenaBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES;
    }
    // Variable-length `STORAGE PLAIN` disables both compression and TOAST: accept ONLY
    // plain `text`/`varchar` columns with provably tiny literal defaults (<= 64 bytes).
    // Never infer PostgreSQL binary datum size of non-string types (`integer[]`, `jsonb`,
    // `numeric`, `bytea`, etc.) from their SQL text literal length.
    return (
      effectivePlainStringBytes !== undefined &&
      effectivePlainStringBytes <= MAX_INLINE_PLAIN_DEFAULT_BYTES
    );
  }
  if (col.storage === undefined) {
    const checkBytes = effectiveFixedVarlenaBytes ?? effectivePlainStringBytes;
    if (checkBytes !== undefined && checkBytes > MAX_UNKNOWN_STORAGE_DEFAULT_BYTES) {
      return false;
    }
    return true;
  }
  // EXTENDED ('x'), MAIN ('m'), and EXTERNAL ('e') all permit out-of-line TOAST storage
  // (bounded above at 24 bytes `MAXALIGN(TOAST_POINTER_SIZE)` + `typalign` padding by
  // `checkTableAdditiveTupleWidth`).
  return true;
}

function alignUpBytes(offset: number, align: number): number {
  if (align <= 1) return offset;
  const rem = offset % align;
  return rem === 0 ? offset : offset + (align - rem);
}

const FIXED_COLUMN_ALIGN_BYTES: Readonly<Record<string, number>> = {
  boolean: 1,
  uuid: 1,
  name: 1,
  macaddr8: 1,
  smallint: 2,
  integer: 4,
  oid: 4,
  real: 4,
  date: 4,
  xid: 4,
  macaddr: 4,
  bigint: 8,
  "double precision": 8,
  xid8: 8,
  money: 8,
  pg_lsn: 8,
  interval: 8,
  point: 8,
  line: 8,
  lseg: 8,
  box: 8,
  circle: 8,
};

function resolveColumnAlignmentBytes(col: CatalogColumnInfo): number {
  if (col.typeAlign === "c") return 1;
  if (col.typeAlign === "s") return 2;
  if (col.typeAlign === "i") return 4;
  if (col.typeAlign === "d") return 8;
  if (col.typeKind === "e") return 4;
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (
    norm === "timestamp with time zone" ||
    /^timestamp\(\d+\) with time zone$/.test(norm) ||
    norm === "timestamp without time zone" ||
    /^timestamp\(\d+\) without time zone$/.test(norm) ||
    norm === "time without time zone" ||
    /^time\(\d+\) without time zone$/.test(norm) ||
    norm === "time with time zone" ||
    /^time\(\d+\) with time zone$/.test(norm)
  ) {
    return 8;
  }
  // Never guess a stricter alignment than PostgreSQL actually uses when `typalign` is omitted.
  return FIXED_COLUMN_ALIGN_BYTES[norm] ?? 1;
}

type InsertRowShapeMode =
  "minimalNotNull" | "matchedDefaults" | "allMatchedPopulated" | "allMatchedPostToast";

function isVariableLengthPlainMatchedColumn(col: CatalogColumnInfo): boolean {
  if (col.storage !== "p") return false;
  if (resolveFixedColumnByteWidth(col) !== undefined) return false;
  if (extractFixedBitPayloadBytes(col) !== undefined) return false;
  return true;
}

/**
 * Worst-case inline byte advance of a post-TOAST varlena column (`EXTENDED`/`MAIN`/`EXTERNAL`).
 * Known short payloads (`payload + 1 <= 24`) pack into a 1-byte unaligned header; arbitrary
 * or >= 24-byte values can compress into a 4-byte-header inline datum up to `24` bytes
 * (`MAXALIGN(TOAST_POINTER_SIZE)` in `heaptoast.c`), which requires `typalign` alignment
 * (at least 4 bytes for every PostgreSQL varlena type, up to 8 bytes for `double`/`int8[]`).
 */
function postToastVarlenaInlineOffset(
  offset: number,
  col: CatalogColumnInfo,
  knownPayloadBytes?: number,
): number {
  if (knownPayloadBytes !== undefined && knownPayloadBytes + 1 <= PG_MAX_UNTOASTED_INLINE_BYTES) {
    return offset + knownPayloadBytes + 1;
  }
  const align = Math.max(4, resolveColumnAlignmentBytes(col));
  return alignUpBytes(offset, align) + PG_MAX_UNTOASTED_INLINE_BYTES;
}

interface PlainPayloadOverride {
  readonly colName: string;
  readonly payloadBytes: number;
}

function extractBoundedPlainMaxPayloadBytes(
  col: CatalogColumnInfo,
  maxHeapTupleBytes: number,
): number {
  const bpcharChars = extractFixedCharPaddingBytes(col);
  if (bpcharChars !== undefined) {
    return Math.min(maxHeapTupleBytes, bpcharChars * 4);
  }
  const varcharMax = extractVarcharMaxChars(col);
  if (varcharMax !== undefined) {
    return Math.min(maxHeapTupleBytes, varcharMax * 4);
  }
  // Built-in varlena types with fixed or modifier-bounded maximum binary payloads
  // (Opus R24 L2): `inet`/`cidr` (max 20B), `numeric(p,s)` (2B per base-10000 digit + 8B),
  // and `varbit(n)` (4B bit_len header + ceil(n/8) bytes).
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (col.typeName === "inet" || col.typeName === "cidr" || norm === "inet" || norm === "cidr") {
    return 20;
  }
  if (col.typeName === "numeric" && col.typeMod !== undefined && col.typeMod > 4) {
    const precision = ((col.typeMod - 4) >> 16) & 0xffff;
    if (precision > 0) {
      return Math.min(maxHeapTupleBytes, Math.ceil(precision / 4) * 2 + 8);
    }
  } else {
    const numMatch = /^numeric\((\d+)(?:,\d+)?\)$/.exec(norm);
    if (numMatch !== null) {
      const precision = Number.parseInt(numMatch[1] ?? "0", 10);
      if (Number.isSafeInteger(precision) && precision > 0) {
        return Math.min(maxHeapTupleBytes, Math.ceil(precision / 4) * 2 + 8);
      }
    }
  }
  if (col.typeName === "varbit" && col.typeMod !== undefined && col.typeMod > 0) {
    return Math.min(maxHeapTupleBytes, 4 + Math.ceil(col.typeMod / 8));
  }
  const varbitMatch = /^bit varying\((\d+)\)$/.exec(norm);
  if (varbitMatch !== null) {
    const nbits = Number.parseInt(varbitMatch[1] ?? "0", 10);
    if (Number.isSafeInteger(nbits) && nbits > 0) {
      return Math.min(maxHeapTupleBytes, 4 + Math.ceil(nbits / 8));
    }
  }
  return maxHeapTupleBytes;
}

function estimateSingleInsertShapeInlineBytes(
  physicalCols: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  shapeMode: InsertRowShapeMode,
  maxHeapTupleBytes = 8160,
  plainPayloadOverride?: PlainPayloadOverride,
  physicalAttCount?: number,
): number {
  const totalTupleSlots = Math.max(
    physicalCols.length,
    typeof physicalAttCount === "number" &&
      Number.isInteger(physicalAttCount) &&
      physicalAttCount > 0
      ? physicalAttCount
      : 0,
  );
  // Dropped attributes (`attisdropped`) and virtual generated columns remain in `relnatts`
  // as NULL slots on every constructed heap tuple (`heaptuple.c`), forcing a null bitmap
  // sized to `BITMAPLEN(relnatts) = ceil(relnatts / 8)`.
  let hasProvablyNull = totalTupleSlots > physicalCols.length;
  for (const col of physicalCols) {
    const isMatched = refColNames.has(col.name);
    const isIdentity = col.identity === "a" || col.identity === "d";
    const hasNonNullDefault =
      isIdentity || (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));
    if (!isMatched) {
      if (!hasNonNullDefault) hasProvablyNull = true;
    } else if (shapeMode === "matchedDefaults" && !col.notNull && !hasNonNullDefault) {
      hasProvablyNull = true;
    }
  }

  let offset = alignUpBytes(23 + (hasProvablyNull ? Math.ceil(totalTupleSlots / 8) : 0), 8);
  if (offset < 24) offset = 24;

  for (const col of physicalCols) {
    const isMatched = refColNames.has(col.name);
    const isIdentity = col.identity === "a" || col.identity === "d";
    const hasNonNullDefault =
      isIdentity || (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));
    const populatedByDefault = !isMatched
      ? hasNonNullDefault
      : shapeMode === "matchedDefaults" && hasNonNullDefault;
    const populated = isMatched
      ? shapeMode === "allMatchedPopulated" ||
        shapeMode === "allMatchedPostToast" ||
        col.notNull ||
        populatedByDefault
      : populatedByDefault;
    if (!populated) continue;

    if (
      plainPayloadOverride !== undefined &&
      isMatched &&
      col.name === plainPayloadOverride.colName
    ) {
      offset = varlenaInlineOffset(offset, plainPayloadOverride.payloadBytes, col);
      continue;
    }

    const fixedWidth = resolveFixedColumnByteWidth(col);
    if (fixedWidth !== undefined) {
      const align = resolveColumnAlignmentBytes(col);
      offset = alignUpBytes(offset, align) + fixedWidth;
      continue;
    }

    // Known fixed-length padded varlena types (`character(n)` and `bit(n)`):
    // physical width applies equally to matched AND extra columns.
    const bpcharPad = extractFixedCharPaddingBytes(col);
    const bitPayload = extractFixedBitPayloadBytes(col);
    const fixedVarlenaPayload = bpcharPad ?? bitPayload;
    if (fixedVarlenaPayload !== undefined) {
      if (col.storage === "p") {
        // In UTF-8 databases, `character(n)` with `STORAGE PLAIN` holds at least `n` ASCII
        // bytes (shapes 1–3) and up to `4 * n` UTF-8 bytes in `allMatchedPostToast`.
        const payload =
          bpcharPad !== undefined &&
          isMatched &&
          !populatedByDefault &&
          shapeMode === "allMatchedPostToast"
            ? bpcharPad * 4
            : fixedVarlenaPayload;
        offset = varlenaInlineOffset(offset, payload, col);
      } else {
        offset = postToastVarlenaInlineOffset(offset, col, fixedVarlenaPayload);
      }
      continue;
    }

    // General variable-length column:
    if (isMatched && !populatedByDefault) {
      if (shapeMode === "allMatchedPostToast") {
        if (col.storage === "p") {
          const varcharMax = extractVarcharMaxChars(col);
          if (varcharMax !== undefined) {
            // Bounded `varchar(n)` with `STORAGE PLAIN` (UTF-8 worst-case: 4 bytes/char).
            offset = varlenaInlineOffset(offset, varcharMax * 4, col);
          } else {
            offset = postToastVarlenaInlineOffset(offset, col);
          }
        } else {
          // Any EXTENDED/MAIN/EXTERNAL varlena stays <= 24B (`MAXALIGN(TOAST_POINTER_SIZE)`)
          // plus `typalign` alignment padding for compressed 4-byte-header inline values.
          offset = postToastVarlenaInlineOffset(offset, col);
        }
      } else {
        // Minimal valid value for matched varlena column without default:
        // 4-byte aligned header under COPY for STORAGE PLAIN, 1-byte short header otherwise.
        offset = varlenaInlineOffset(offset, 0, col);
      }
      continue;
    }

    // Extra or default-populated variable-length column:
    // ONLY plain `text`/`varchar` quoted string literals have a provably exact inline byte
    // width without running PostgreSQL type input functions. For ALL other varlena types
    // (`integer[]`, `jsonb`, `numeric`, `bytea`, `tsvector`, domains, expressions, etc.),
    // use PostgreSQL's 24-byte post-TOAST inline bound (`MAXALIGN(TOAST_POINTER_SIZE)`)
    // plus `typalign` alignment padding so neither compressed inline datums nor wide
    // non-text defaults can slip past.
    const litBytes = isPlainStringVarlenaType(col)
      ? measureQuotedDefaultBytes(col.defaultExpr)
      : undefined;
    if (col.storage === "p") {
      if (litBytes !== undefined) {
        offset = varlenaInlineOffset(offset, litBytes, col);
      } else {
        // Unknown-size `STORAGE PLAIN` default cannot be TOASTed; fail closed.
        offset += maxHeapTupleBytes + 1;
      }
    } else if (litBytes !== undefined) {
      offset = postToastVarlenaInlineOffset(offset, col, litBytes);
    } else {
      offset = postToastVarlenaInlineOffset(offset, col);
    }
  }
  return alignUpBytes(offset, 8);
}

/**
 * Computes the exact maximum byte payload fitting `<= maxHeapTupleBytes` in a
 * matched `STORAGE PLAIN` column at its real physical position & alignment
 * (across `[minPayloadBytes, upperPayloadBytes]`).
 * Returns `-1` if even `minPayloadBytes` overflows the heap tuple limit.
 */
function maxFittingPlainPayloadBytes(
  physicalCols: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  shapeMode: InsertRowShapeMode,
  targetColName: string,
  minPayloadBytes: number,
  upperPayloadBytes: number,
  maxHeapTupleBytes: number,
  physicalAttCount?: number,
): number {
  if (minPayloadBytes > upperPayloadBytes) return -1;
  const minSize = estimateSingleInsertShapeInlineBytes(
    physicalCols,
    refColNames,
    shapeMode,
    maxHeapTupleBytes,
    { colName: targetColName, payloadBytes: minPayloadBytes },
    physicalAttCount,
  );
  if (minSize > maxHeapTupleBytes) return -1;
  let lo = minPayloadBytes;
  let hi = upperPayloadBytes;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const sz = estimateSingleInsertShapeInlineBytes(
      physicalCols,
      refColNames,
      shapeMode,
      maxHeapTupleBytes,
      { colName: targetColName, payloadBytes: mid },
      physicalAttCount,
    );
    if (sz <= maxHeapTupleBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return lo;
}

/**
 * Bounded exact dynamic program over PostgreSQL heap tuple offsets `[0 .. maxHeapTupleBytes]`
 * computing EVERY jointly reachable `(hasNull, byteOffset)` produced by ANY legal combination
 * of matched reference column values (accounting for nullability, `typalign`, `STORAGE PLAIN`
 * bounded/unbounded payload ranges under both `INSERT` 1-byte and `COPY` 4-byte headers,
 * post-TOAST inline bounds for `EXTENDED`/`MAIN`/`EXTERNAL` columns, and `relnatts` dropped-
 * column null-bitmap slots), then appending live's extra default-populated columns.
 *
 * Because PostgreSQL's tuple header `t_hoff = MAXALIGN(23 + bitmapBytes)` is always a multiple
 * of 8 and every `typalign` divides 8, any `deltaHdr` shift preserves exact alignment of all
 * matched prefix columns, so O(C * maxHeapTupleBytes) with difference arrays solves the exact
 * joint multi-column reachability problem (including intermediate multi-column combinations such
 * as 3 x `varchar(1500) STORAGE PLAIN` + `bigint DEFAULT 0`).
 */
function checkJointReachableTupleWidthDp(
  livePhysical: readonly CatalogColumnInfo[],
  refPhysical: readonly CatalogColumnInfo[],
  refColNames: ReadonlySet<string>,
  maxHeapTupleBytes: number,
  livePhysicalAttCount?: number,
  refPhysicalAttCount?: number,
): {
  readonly regressed: boolean;
  readonly maxBreakingLiveBytes: number;
  readonly lostHeadroomBytes: number;
} {
  // Verify matched columns appear in identical relative order in live with extras appended
  // (true for every PostgreSQL `ALTER TABLE ADD COLUMN` deployment).
  const liveMatched: CatalogColumnInfo[] = [];
  const liveExtras: CatalogColumnInfo[] = [];
  let seenExtra = false;
  for (const col of livePhysical) {
    if (refColNames.has(col.name)) {
      if (seenExtra) {
        return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
      }
      liveMatched.push(col);
    } else {
      seenExtra = true;
      liveExtras.push(col);
    }
  }
  if (
    liveMatched.length !== refPhysical.length ||
    !liveMatched.every((c, i) => c.name === refPhysical[i]?.name)
  ) {
    return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
  }

  const refTotalSlots = Math.max(
    refPhysical.length,
    typeof refPhysicalAttCount === "number" &&
      Number.isInteger(refPhysicalAttCount) &&
      refPhysicalAttCount > 0
      ? refPhysicalAttCount
      : 0,
  );
  const liveTotalSlots = Math.max(
    livePhysical.length,
    typeof livePhysicalAttCount === "number" &&
      Number.isInteger(livePhysicalAttCount) &&
      livePhysicalAttCount > 0
      ? livePhysicalAttCount
      : 0,
  );

  const isExtraPopulatedNonNull = (col: CatalogColumnInfo): boolean =>
    col.identity === "a" ||
    col.identity === "d" ||
    (col.hasDefault && !isProvablyNullDefaultExpr(col.defaultExpr));

  const liveExtraHasNull = liveExtras.some((c) => !isExtraPopulatedNonNull(c));
  const refMustHaveNull = refTotalSlots > refPhysical.length;
  const liveMustHaveNull = liveTotalSlots > livePhysical.length || liveExtraHasNull;

  const headerBytes = (slots: number, hasNull: boolean): number => {
    const raw = alignUpBytes(23 + (hasNull ? Math.ceil(slots / 8) : 0), 8);
    return Math.max(raw, 24);
  };
  const refHdrNoNull = headerBytes(refTotalSlots, false);
  const refHdrWithNull = headerBytes(refTotalSlots, true);
  const nullHdrDelta = refHdrWithNull - refHdrNoNull;

  const deltaHdrNoNull = headerBytes(liveTotalSlots, liveMustHaveNull) - refHdrNoNull;
  const deltaHdrWithNull = headerBytes(liveTotalSlots, true) - refHdrWithNull;

  // Compute exact end byte offset after appending all populated live extra columns
  // from a given starting offset `startOffset`.
  const appendLiveExtrasEnd = (startOffset: number): number => {
    let offset = startOffset;
    for (const col of liveExtras) {
      if (!isExtraPopulatedNonNull(col)) continue;
      const fixedWidth = resolveFixedColumnByteWidth(col);
      if (fixedWidth !== undefined) {
        offset = alignUpBytes(offset, resolveColumnAlignmentBytes(col)) + fixedWidth;
        continue;
      }
      const bpcharPad = extractFixedCharPaddingBytes(col);
      const bitPayload = extractFixedBitPayloadBytes(col);
      const fixedVarlenaPayload = bpcharPad ?? bitPayload;
      if (fixedVarlenaPayload !== undefined) {
        offset =
          col.storage === "p"
            ? varlenaInlineOffset(offset, fixedVarlenaPayload, col)
            : postToastVarlenaInlineOffset(offset, col, fixedVarlenaPayload);
        continue;
      }
      const litBytes = isPlainStringVarlenaType(col)
        ? measureQuotedDefaultBytes(col.defaultExpr)
        : undefined;
      if (col.storage === "p") {
        if (litBytes !== undefined) {
          offset = varlenaInlineOffset(offset, litBytes, col);
        } else {
          offset += maxHeapTupleBytes + 1;
        }
      } else if (litBytes !== undefined) {
        offset = postToastVarlenaInlineOffset(offset, col, litBytes);
      } else {
        offset = postToastVarlenaInlineOffset(offset, col);
      }
    }
    return alignUpBytes(offset, 8);
  };

  // Fast exit when live adds zero extra header bytes AND zero populated extra columns.
  const hasPopulatedExtra = liveExtras.some(isExtraPopulatedNonNull);
  if (!hasPopulatedExtra && deltaHdrNoNull <= 0 && deltaHdrWithNull <= 0) {
    return { regressed: false, maxBreakingLiveBytes: 0, lostHeadroomBytes: 0 };
  }

  const M = maxHeapTupleBytes;
  const reachNoNull = new Uint8Array(M + 1);
  const reachWithNull = new Uint8Array(M + 1);
  if (!refMustHaveNull) {
    if (refHdrNoNull <= M) reachNoNull[refHdrNoNull] = 1;
  } else if (refHdrWithNull <= M) {
    reachWithNull[refHdrWithNull] = 1;
  }

  const nextNoNull = new Uint8Array(M + 1);
  const nextWithNull = new Uint8Array(M + 1);
  const diffNoNull = new Int32Array(M + 2);
  const diffWithNull = new Int32Array(M + 2);

  const addInterval = (diff: Int32Array, lo: number, hi: number): void => {
    if (lo > M || hi < lo) return;
    const clampedLo = Math.max(lo, 0);
    const clampedHi = Math.min(hi, M);
    diff[clampedLo] = (diff[clampedLo] ?? 0) + 1;
    diff[clampedHi + 1] = (diff[clampedHi + 1] ?? 0) - 1;
  };

  const applyColumnTransition = (
    col: CatalogColumnInfo,
    src: Uint8Array,
    dstPoint: Uint8Array,
    dstDiff: Int32Array,
  ): void => {
    const fixedWidth = resolveFixedColumnByteWidth(col);
    if (fixedWidth !== undefined) {
      const align = resolveColumnAlignmentBytes(col);
      for (let x = 0; x <= M; x += 1) {
        if (src[x] === 0) continue;
        const end = alignUpBytes(x, align) + fixedWidth;
        if (end <= M) dstPoint[end] = 1;
      }
      return;
    }

    const bpcharPad = extractFixedCharPaddingBytes(col);
    const bitPayload = extractFixedBitPayloadBytes(col);
    const colAlign = resolveColumnAlignmentBytes(col);

    if (col.storage === "p") {
      const plainAlign = Math.max(4, colAlign);
      const pMin = bitPayload ?? bpcharPad ?? 0;
      const pMax =
        bitPayload !== undefined
          ? bitPayload
          : bpcharPad !== undefined
            ? Math.min(M, bpcharPad * 4)
            : extractBoundedPlainMaxPayloadBytes(col, M);
      const shortHi = Math.min(pMax, 126);
      for (let x = 0; x <= M; x += 1) {
        if (src[x] === 0) continue;
        // Under INSERT, short varlena payloads (<= 126B) can pack into 1-byte headers.
        if (pMin <= 126) {
          addInterval(dstDiff, x + 1 + pMin, x + 1 + shortHi);
        }
        // Under COPY (all payloads) and INSERT (> 126B), PG writes 4-byte aligned headers.
        const aligned4 = alignUpBytes(x, plainAlign) + 4;
        addInterval(dstDiff, aligned4 + pMin, aligned4 + pMax);
      }
      return;
    }

    // TOASTable (EXTENDED / MAIN / EXTERNAL) varlena column:
    // Near the 8 KiB heap tuple ceiling, PostgreSQL's toaster compresses/externalizes
    // large values down to <= 24B (`MAXALIGN(TOAST_POINTER_SIZE)`), while small values
    // stay inline down to the minimum valid representation.
    const fixedVarlena = bpcharPad ?? bitPayload;
    const varcharMax = extractVarcharMaxChars(col);
    for (let x = 0; x <= M; x += 1) {
      if (src[x] === 0) continue;
      if (bitPayload !== undefined) {
        const end = postToastVarlenaInlineOffset(x, col, bitPayload);
        if (end <= M) dstPoint[end] = 1;
      } else if (bpcharPad !== undefined) {
        const lo = postToastVarlenaInlineOffset(x, col, bpcharPad);
        const hi = postToastVarlenaInlineOffset(x, col, bpcharPad * 4);
        addInterval(dstDiff, lo, hi);
      } else if (varcharMax !== undefined && varcharMax * 4 < 24) {
        const lo = x + 1;
        const hi = postToastVarlenaInlineOffset(x, col, varcharMax * 4);
        addInterval(dstDiff, lo, hi);
      } else {
        const lo = x + 1;
        const hi = postToastVarlenaInlineOffset(x, col, fixedVarlena);
        addInterval(dstDiff, lo, hi);
      }
    }
  };

  for (const col of refPhysical) {
    nextNoNull.fill(0);
    nextWithNull.fill(0);
    diffNoNull.fill(0);
    diffWithNull.fill(0);

    // NULL branch for nullable columns (transitions noNull -> withNull shifting by nullHdrDelta).
    if (!col.notNull) {
      for (let x = 0; x <= M; x += 1) {
        if (reachNoNull[x] !== 0) {
          const shifted = x + nullHdrDelta;
          if (shifted <= M) nextWithNull[shifted] = 1;
        }
        if (reachWithNull[x] !== 0) {
          nextWithNull[x] = 1;
        }
      }
    }

    // Non-NULL branch preserves each nullness lane.
    applyColumnTransition(col, reachNoNull, nextNoNull, diffNoNull);
    applyColumnTransition(col, reachWithNull, nextWithNull, diffWithNull);

    let accNo = 0;
    let accWith = 0;
    for (let x = 0; x <= M; x += 1) {
      accNo += diffNoNull[x] ?? 0;
      accWith += diffWithNull[x] ?? 0;
      reachNoNull[x] = nextNoNull[x] !== 0 || accNo > 0 ? 1 : 0;
      reachWithNull[x] = nextWithNull[x] !== 0 || accWith > 0 ? 1 : 0;
    }
  }

  let maxBreakingLiveBytes = 0;
  let lostHeadroomBytes = 0;
  for (let x = 0; x <= M; x += 1) {
    if (alignUpBytes(x, 8) > M) continue;
    if (reachNoNull[x] !== 0) {
      const liveEnd = appendLiveExtrasEnd(x + deltaHdrNoNull);
      if (liveEnd > M) {
        maxBreakingLiveBytes = Math.max(maxBreakingLiveBytes, liveEnd);
        lostHeadroomBytes = Math.max(lostHeadroomBytes, liveEnd - M);
      }
    }
    if (reachWithNull[x] !== 0) {
      const liveEnd = appendLiveExtrasEnd(x + deltaHdrWithNull);
      if (liveEnd > M) {
        maxBreakingLiveBytes = Math.max(maxBreakingLiveBytes, liveEnd);
        lostHeadroomBytes = Math.max(lostHeadroomBytes, liveEnd - M);
      }
    }
  }

  return {
    regressed: maxBreakingLiveBytes > M,
    maxBreakingLiveBytes,
    lostHeadroomBytes,
  };
}

/**
 * Evaluates sound physical heap tuple widths across existing INSERT/COPY shapes
 * using real `pg_type.typalign`, `pg_class.relnatts` (including dropped-column
 * null-bitmap slots), `character(n)`/`bit(n)` padding, PostgreSQL's 24-byte
 * post-TOAST inline bound (`MAXALIGN(TOAST_POINTER_SIZE)` in `heaptoast.c`),
 * per-column `STORAGE PLAIN` headroom, AND an exact bounded dynamic program over
 * `[0 .. maxHeapTupleBytes]` proving joint multi-column tuple-width preservation.
 */
function checkTableAdditiveTupleWidth(
  liveCols: readonly CatalogColumnInfo[],
  refCols: readonly CatalogColumnInfo[],
  maxHeapTupleBytes: number,
  livePhysicalAttCount?: number,
  refPhysicalAttCount?: number,
): {
  readonly incompatible: boolean;
  readonly minInlineBytes: number;
  readonly lostPlainHeadroomBytes?: number | undefined;
} {
  const livePhysical = liveCols.filter((c) => c.generatedKind !== "v");
  const refPhysical = refCols.filter((c) => c.generatedKind !== "v");
  const refColNames = new Set(refCols.map((c) => c.name));
  const liveTotalSlots = Math.max(
    liveCols.length,
    typeof livePhysicalAttCount === "number" && Number.isInteger(livePhysicalAttCount)
      ? livePhysicalAttCount
      : 0,
  );

  const liveMinimal = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "minimalNotNull",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const liveDefaults = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "matchedDefaults",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const refAllMatched = estimateSingleInsertShapeInlineBytes(
    refPhysical,
    refColNames,
    "allMatchedPopulated",
    maxHeapTupleBytes,
    undefined,
    refPhysicalAttCount,
  );
  const liveAllMatched = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "allMatchedPopulated",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );
  const refAllPostToast = estimateSingleInsertShapeInlineBytes(
    refPhysical,
    refColNames,
    "allMatchedPostToast",
    maxHeapTupleBytes,
    undefined,
    refPhysicalAttCount,
  );
  const liveAllPostToast = estimateSingleInsertShapeInlineBytes(
    livePhysical,
    refColNames,
    "allMatchedPostToast",
    maxHeapTupleBytes,
    undefined,
    livePhysicalAttCount,
  );

  // For EVERY matched variable-length `STORAGE PLAIN` column (bounded or unbounded,
  // e.g. `varchar(2034)`, `character(2034)`, `text`, `numeric(12,2)`, `inet`, `varbit(16)`),
  // evaluate its exact maximum fitting payload at its actual physical position & alignment
  // (including tuple header, `relnatts` null bitmap, and sibling columns) in both reference
  // and live. Small bounded columns (`varchar(100)`, `numeric(12,2)`, `inet`, `varbit(16)`)
  // keep `liveMax === refMax` (zero false positives), while boundary columns (`varchar(2034)`,
  // `text` with dropped-column null-bitmap expansion) are caught immediately.
  let lostPlainHeadroomBytes = 0;
  for (const col of refPhysical) {
    if (!isVariableLengthPlainMatchedColumn(col)) continue;
    const bpcharChars = extractFixedCharPaddingBytes(col);
    const minPayloadBytes = bpcharChars ?? 0;
    const upperPayloadBytes = extractBoundedPlainMaxPayloadBytes(col, maxHeapTupleBytes);
    const modes: readonly InsertRowShapeMode[] = col.notNull
      ? ["minimalNotNull", "allMatchedPopulated", "allMatchedPostToast"]
      : ["allMatchedPopulated", "allMatchedPostToast"];
    for (const mode of modes) {
      const refMax = maxFittingPlainPayloadBytes(
        refPhysical,
        refColNames,
        mode,
        col.name,
        minPayloadBytes,
        upperPayloadBytes,
        maxHeapTupleBytes,
        refPhysicalAttCount,
      );
      if (refMax < minPayloadBytes) continue;
      const liveMax = maxFittingPlainPayloadBytes(
        livePhysical,
        refColNames,
        mode,
        col.name,
        minPayloadBytes,
        upperPayloadBytes,
        maxHeapTupleBytes,
        livePhysicalAttCount,
      );
      if (liveMax < refMax) {
        lostPlainHeadroomBytes = Math.max(
          lostPlainHeadroomBytes,
          refMax - Math.max(minPayloadBytes - 1, liveMax),
        );
      }
    }
  }
  const jointDp = checkJointReachableTupleWidthDp(
    livePhysical,
    refPhysical,
    refColNames,
    maxHeapTupleBytes,
    livePhysicalAttCount,
    refPhysicalAttCount,
  );
  if (jointDp.regressed && refPhysical.some(isVariableLengthPlainMatchedColumn)) {
    lostPlainHeadroomBytes = Math.max(lostPlainHeadroomBytes, jointDp.lostHeadroomBytes);
  }
  const plainHeadroomRegressed = lostPlainHeadroomBytes > 0;

  const allMatchedRegressed =
    refAllMatched <= maxHeapTupleBytes && liveAllMatched > maxHeapTupleBytes;
  const allPostToastRegressed =
    refAllPostToast <= maxHeapTupleBytes && liveAllPostToast > maxHeapTupleBytes;
  const minInlineBytes = Math.max(
    liveMinimal,
    liveDefaults,
    allMatchedRegressed ? liveAllMatched : 0,
    allPostToastRegressed ? liveAllPostToast : 0,
    jointDp.regressed ? jointDp.maxBreakingLiveBytes : 0,
  );
  return {
    incompatible:
      liveTotalSlots > MAX_PG_TUPLE_COLUMNS ||
      minInlineBytes > maxHeapTupleBytes ||
      allMatchedRegressed ||
      allPostToastRegressed ||
      plainHeadroomRegressed ||
      jointDp.regressed,
    minInlineBytes,
    ...(plainHeadroomRegressed ? { lostPlainHeadroomBytes } : {}),
  };
}

const MIN_SAFE_IDENTITY_REMAINING = 1_000_000n;
const MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS = 1_000n;

function hasSafeExtraIdentitySequence(col: CatalogColumnInfo): boolean {
  if (col.identity !== "a" && col.identity !== "d") return false;
  const seq = col.identitySequence;
  if (seq === undefined || seq === null) return false;
  if (seq.persistence !== "p") return false;
  if (seq.readable === false) return false;
  // `smallint` identity sequences have at most 65,535 values total and are never
  // considered high-capacity for uncoordinated expand-phase writes (even with CYCLE).
  if (normalizePgTypeForDefaultCheck(seq.dataType) === "smallint") {
    return false;
  }
  try {
    const start = BigInt(seq.start);
    const inc = BigInt(seq.increment);
    const min = BigInt(seq.minValue);
    const max = BigInt(seq.maxValue);
    const cache = BigInt(seq.cache);
    if (inc === 0n || cache < 1n || start < min || start > max || min > max) return false;
    const absInc = inc > 0n ? inc : -inc;
    if (seq.cycle) {
      const span = (max - min) / absInc + 1n;
      return (
        span >= MIN_SAFE_IDENTITY_REMAINING && span / cache >= MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS
      );
    }
    // Fail closed when live sequence capacity evidence (`lastValue` / `isCalled`) is
    // absent on a non-cycling extra identity sequence (partial/cached snapshots cannot
    // prove remaining headroom by falling back to `start`).
    if (
      seq.lastValue === undefined ||
      seq.lastValue === null ||
      seq.isCalled === undefined ||
      seq.isCalled === null
    ) {
      return false;
    }
    const last = BigInt(seq.lastValue);
    const remaining =
      seq.isCalled === false
        ? inc > 0n
          ? last > max
            ? 0n
            : (max - last) / inc + 1n
          : last < min
            ? 0n
            : (last - min) / -inc + 1n
        : inc > 0n
          ? last >= max
            ? 0n
            : (max - last) / inc
          : last <= min
            ? 0n
            : (last - min) / -inc;
    return (
      remaining >= MIN_SAFE_IDENTITY_REMAINING &&
      remaining / cache >= MIN_SAFE_IDENTITY_CACHE_ALLOCATIONS
    );
  } catch {
    return false;
  }
}

const FIXED_INDEX_COLUMN_BYTES: Readonly<Record<string, number>> = {
  boolean: 1,
  smallint: 2,
  integer: 4,
  oid: 4,
  real: 4,
  date: 4,
  xid: 4,
  bigint: 8,
  "double precision": 8,
  xid8: 8,
  money: 8,
  pg_lsn: 8,
  uuid: 16,
  interval: 16,
  point: 16,
  inet: 24,
  cidr: 24,
  macaddr: 8,
  macaddr8: 16,
  line: 24,
  circle: 24,
  lseg: 32,
  box: 32,
};

const UNBOUNDED_PG_BUILTIN_NAMES = new Set<string>([
  "text",
  "bytea",
  "json",
  "jsonb",
  "xml",
  "varchar",
  "character varying",
  "character",
  "bpchar",
  "char",
  "numeric",
  "decimal",
  "bit",
  "bit varying",
  "varbit",
  "tsvector",
  "tsquery",
  "path",
  "polygon",
]);

/**
 * Derives PostgreSQL's conservative maximum safe B-tree index tuple size from
 * `block_size` (`BTMaxItemSize` in `src/include/access/nbtree.h`:
 * `MAXALIGN_DOWN((BLCKSZ - MAXALIGN(PageHeader) - MAXALIGN(BTPageOpaqueData)) / 3 - sizeof(ItemIdData))`),
 * capped conservatively at 2,000 bytes on standard 8 KiB pages and scaling down
 * proportionally on 4 KiB / 2 KiB PostgreSQL builds.
 */
function resolveMaxSafeBtreeIndexTupleBytes(blockSize: number | undefined): number {
  const bs =
    typeof blockSize === "number" && Number.isInteger(blockSize) && blockSize >= 1024
      ? blockSize
      : DEFAULT_PG_BLOCK_SIZE_BYTES;
  const btMaxItemSize = Math.floor((Math.floor((bs - 24 - 16) / 3) - 4) / 8) * 8;
  // Reserve conservative headroom for posting-list / deduplication overhead while matching
  // the 2,000-byte budget on 8 KiB builds (`btMaxItemSize = 2704`) and staying strictly
  // below `BTMaxItemSize` on smaller page builds (`1344` on 4 KiB -> `1280`).
  return Math.min(2000, Math.max(0, btMaxItemSize - 64));
}

function boundedColumnMaxBytes(
  col: CatalogColumnInfo,
  enumTypes: ReadonlySet<string>,
): number | undefined {
  if (col.isDomain === true) return undefined;
  // Prefer catalog-authoritative `pg_type` metadata whenever present so user-defined
  // type names (e.g. `public."Text"`) can NEVER collide with built-in PostgreSQL types.
  if (col.typeKind !== undefined) {
    if (col.typeKind === "e") return 4;
    if (col.typeKind !== "b") return undefined;
    if (col.typeSchema !== "pg_catalog") return undefined;
    if (col.typeLen !== undefined && Number.isInteger(col.typeLen) && col.typeLen > 0) {
      return col.typeLen;
    }
    if (col.typeName === "inet" || col.typeName === "cidr") return 24;
    if (
      (col.typeName === "varchar" || col.typeName === "bpchar") &&
      col.typeMod !== undefined &&
      col.typeMod > 4
    ) {
      const maxLen = col.typeMod - 4;
      if (maxLen > 0 && maxLen <= 255) return maxLen * 4 + 4;
      return undefined;
    }
    if (col.typeName === "numeric" && col.typeMod !== undefined && col.typeMod > 4) {
      const precision = ((col.typeMod - 4) >> 16) & 0xffff;
      if (precision > 0 && precision <= 100) return Math.ceil(precision / 2) + 8;
      return undefined;
    }
    if (
      (col.typeName === "bit" || col.typeName === "varbit") &&
      col.typeMod !== undefined &&
      col.typeMod > 0 &&
      col.typeMod <= 2048
    ) {
      return Math.ceil(col.typeMod / 8) + 8;
    }
    return undefined;
  }

  // Fallback for synthetic unit-test snapshots lacking direct `pg_type` metadata.
  const norm = normalizePgTypeForDefaultCheck(col.pgType);
  if (norm.endsWith("[]")) return undefined;
  const fixed = FIXED_INDEX_COLUMN_BYTES[norm];
  if (fixed !== undefined) return fixed;
  if (/^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(norm)) return 8;
  if (/^time(?:\(\d+\))? without time zone$/.test(norm)) return 8;
  if (/^time(?:\(\d+\))? with time zone$/.test(norm)) return 12;
  const numSpec = /^numeric\((\d+)(?:,(\d+))?\)$/.exec(norm);
  if (numSpec !== null) {
    const precision = Number.parseInt(numSpec[1] ?? "0", 10);
    if (Number.isSafeInteger(precision) && precision > 0 && precision <= 100) {
      return Math.ceil(precision / 2) + 8;
    }
    return undefined;
  }
  const strSpec = /^(?:character varying|character)\((\d+)\)$/.exec(norm);
  if (strSpec !== null) {
    const maxLen = Number.parseInt(strSpec[1] ?? "0", 10);
    if (Number.isSafeInteger(maxLen) && maxLen > 0 && maxLen <= 255) {
      return maxLen * 4 + 4;
    }
    return undefined;
  }
  // Never match bare built-in type names against synthetic enum inventories, and
  // match rendered `format_type` enum spellings case-sensitively with quotes intact.
  const trimmed = col.pgType.trim();
  if (!UNBOUNDED_PG_BUILTIN_NAMES.has(norm) && enumTypes.has(trimmed)) {
    return 4;
  }
  return undefined;
}

const SYNTHETICALLY_HASHABLE_SCALAR_TYPES = new Set<string>([
  "boolean",
  "smallint",
  "integer",
  "bigint",
  "real",
  "double precision",
  "numeric",
  "text",
  "character varying",
  "varchar",
  "character",
  "bpchar",
  "bytea",
  "uuid",
  "date",
  "interval",
  "inet",
  "cidr",
  "macaddr",
  "macaddr8",
  "oid",
  "xid",
  "xid8",
  "jsonb",
  "bit",
  "bit varying",
  "varbit",
  "name",
  "char",
  "pg_lsn",
  "int4range",
  "int8range",
  "numrange",
  "tsrange",
  "tstzrange",
  "daterange",
  "int4multirange",
  "int8multirange",
  "nummultirange",
  "tsmultirange",
  "tstzmultirange",
  "datemultirange",
]);

function isSyntheticallyHashableBaseType(
  normType: string,
  enumTypes: ReadonlySet<string>,
): boolean {
  if (SYNTHETICALLY_HASHABLE_SCALAR_TYPES.has(normType)) return true;
  if (/^timestamp(?:\(\d+\))? with(?:out)? time zone$/.test(normType)) return true;
  if (/^time(?:\(\d+\))? with(?:out)? time zone$/.test(normType)) return true;
  if (
    /^(?:character varying|varchar|character|bpchar|numeric|bit|bit varying|varbit)\(/.test(
      normType,
    )
  ) {
    return true;
  }
  return enumTypes.has(normType);
}

/**
 * Fallback hash-opclass safety check for synthetic unit-test snapshots lacking live
 * PostgreSQL `pg_opclass` introspection (`hashOpsSupported === undefined`). Rejects
 * polymorphic arrays/domains/composites whose element type lacks built-in hash support
 * (e.g. `json[]`, `xml[]`, `box[]`, `point[]`).
 */
function isSyntheticallyHashableColumn(
  col: CatalogColumnInfo,
  enumTypes: ReadonlySet<string>,
): boolean {
  if (col.isDomain === true) return false;
  if (col.typeKind === "e") return true;
  if (col.typeKind === "c") return false;
  const trimmed = col.pgType.trim();
  if (enumTypes.has(trimmed)) return true;
  const norm = normalizePgTypeForDefaultCheck(trimmed);
  if (norm.endsWith("[]")) {
    const elemRaw = trimmed.replace(/(?:\[\])+$/, "").trim();
    const elemNorm = normalizePgTypeForDefaultCheck(elemRaw);
    if (enumTypes.has(elemRaw)) return true;
    return isSyntheticallyHashableBaseType(elemNorm, enumTypes);
  }
  return isSyntheticallyHashableBaseType(norm, enumTypes);
}

function isBoundedExtraIndex(
  idx: CatalogIndexInfo,
  colsByRel: ReadonlyMap<string, ReadonlyMap<string, CatalogColumnInfo>>,
  enumTypes: ReadonlySet<string>,
  blockSize?: number | undefined,
): { readonly safe: boolean; readonly detail?: string } {
  if (idx.method !== "btree" && idx.method !== "hash") {
    return {
      safe: false,
      detail: `access method "${idx.method}" has unverified per-entry write bounds`,
    };
  }
  if (idx.includeColumns === undefined && /\bINCLUDE\s*\(/i.test(idx.definition)) {
    return {
      safe: false,
      detail: "INCLUDE columns are not introspected and may contain unbounded values",
    };
  }
  const relCols = colsByRel.get(tupleKey(idx.schema, idx.table));
  if (relCols === undefined) {
    return { safe: false, detail: "target relation columns unavailable for index-size check" };
  }
  const allCols = [...idx.columns, ...(idx.includeColumns ?? [])];
  if (allCols.length === 0) {
    return { safe: false, detail: "index declares no introspected column keys" };
  }
  // PostgreSQL hash indexes store only a 4-byte uint32 hash code in the index tuple
  // (never the raw datum bytes), and do not support INCLUDE columns. However, polymorphic
  // hash opclasses (`array_ops`, `range_ops`, `multirange_ops`, `record_ops`) succeed at
  // `CREATE INDEX` time on empty tables even when an element/subtype lacks a hash function
  // (e.g. `json[]` fails every non-null INSERT at runtime). Require catalog-proved
  // `hashOpsSupported` (or provably hashable built-in scalar/enum elements on synthetic snapshots).
  if (idx.method === "hash") {
    if (idx.hashOpsSupported === false) {
      return {
        safe: false,
        detail:
          "hash index uses a polymorphic operator class whose concrete column/element type lacks PostgreSQL runtime hash support (e.g. json[])",
      };
    }
    for (const colName of allCols) {
      if (colName === "") {
        return { safe: false, detail: "index contains an expression key" };
      }
      const col = relCols.get(colName);
      if (col === undefined) {
        return { safe: false, detail: `column "${colName}" metadata unavailable` };
      }
      if (idx.hashOpsSupported === undefined && !isSyntheticallyHashableColumn(col, enumTypes)) {
        return {
          safe: false,
          detail: `hash index column "${colName}" (${col.pgType}) lacks proven PostgreSQL runtime hash support`,
        };
      }
    }
    return { safe: true };
  }
  const maxSafeIndexBytes = resolveMaxSafeBtreeIndexTupleBytes(blockSize);
  // Start with `IndexTupleData` (8B) + conservative null bitmap (`MAXALIGN(ceil(n/8))`).
  let totalBytes = 8 + alignUpBytes(Math.ceil(allCols.length / 8), 8);
  for (const colName of allCols) {
    if (colName === "") {
      return { safe: false, detail: "index contains an expression key" };
    }
    const col = relCols.get(colName);
    if (col === undefined) {
      return { safe: false, detail: `column "${colName}" metadata unavailable` };
    }
    const maxBytes = boundedColumnMaxBytes(col, enumTypes);
    if (maxBytes === undefined) {
      return {
        safe: false,
        detail: `indexed/INCLUDE column "${colName}" (${col.pgType}) is unbounded and can exceed PostgreSQL index tuple limits on existing writes`,
      };
    }
    const align = resolveColumnAlignmentBytes(col);
    totalBytes = alignUpBytes(totalBytes, align) + maxBytes;
    const alignedTotal = alignUpBytes(totalBytes, 8);
    if (alignedTotal > maxSafeIndexBytes) {
      return {
        safe: false,
        detail: `combined worst-case index tuple size (${alignedTotal} bytes) exceeds safe B-tree bound (${maxSafeIndexBytes} bytes for block_size=${blockSize ?? DEFAULT_PG_BLOCK_SIZE_BYTES})`,
      };
    }
  }
  return { safe: true };
}

function isExpressionIndex(idx: CatalogIndexInfo): boolean {
  return (
    idx.hasExpressions === true || idx.columns.length === 0 || idx.columns.some((c) => c === "")
  );
}

function isPartialIndex(idx: CatalogIndexInfo): boolean {
  return idx.predicate !== null && idx.predicate.trim() !== "";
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

function indexDropRemediation(
  idx: CatalogIndexInfo,
  isPartitionedOwner = false,
  suffix = "",
): string {
  if (idx.backsConstraint === true) {
    return `-- Index ${qTable(idx.schema, idx.name)} backs a constraint; use ALTER TABLE ${qTable(idx.schema, idx.table)} DROP CONSTRAINT / REINDEX instead`;
  }
  if (idx.isPartitionInherited === true) {
    return `-- Index ${qTable(idx.schema, idx.name)} is attached to a parent partitioned index; drop the parent partitioned index instead`;
  }
  if (isPartitionedOwner) {
    return `DROP INDEX ${qTable(idx.schema, idx.name)};${suffix}`;
  }
  return `DROP INDEX CONCURRENTLY ${qTable(idx.schema, idx.name)};${suffix}`;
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

function constraintSignature(c: CatalogConstraintInfo): string {
  return JSON.stringify([
    c.type,
    c.columns,
    c.definition,
    c.refSchema,
    c.refTable,
    c.refColumns,
    c.deleteAction,
    c.deferrable,
    c.initDeferred,
  ]);
}

function indexSignature(i: CatalogIndexInfo): string {
  return JSON.stringify([i.unique, i.method, i.columns, i.predicate, isExpressionIndex(i)]);
}

function triggerSignature(t: CatalogTriggerInfo): string {
  return JSON.stringify([
    t.timing,
    t.level,
    [...t.events].sort(),
    t.functionName,
    t.deferrable,
    t.initDeferred,
    t.isConstraintTrigger,
    t.newTable,
    t.oldTable,
  ]);
}

const SIMPLE_PARTITION_KEY_ITEM = `${PG_IDENT_PART}(?:\\s+COLLATE\\s+(?:${PG_IDENT_PART}\\.)?${PG_IDENT_PART})?(?:\\s+(?:${PG_IDENT_PART}\\.)?${PG_IDENT_PART})?`;
const SIMPLE_PARTITION_KEY_RE = new RegExp(
  `^(?:RANGE|LIST|HASH)\\s*\\(\\s*${SIMPLE_PARTITION_KEY_ITEM}(?:\\s*,\\s*${SIMPLE_PARTITION_KEY_ITEM})*\\s*\\)$`,
  "i",
);
const HASH_PARTITION_BOUND_RE =
  /^FOR\s+VALUES\s+WITH\s*\(\s*(?:modulus\s+(\d+)\s*,\s*remainder\s+(\d+)|remainder\s+(\d+)\s*,\s*modulus\s+(\d+))\s*\)$/i;
const MAX_HASH_COVERAGE_LCM = 4096;

function gcdInt(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);
  while (y !== 0) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function lcmInt(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return (a / gcdInt(a, b)) * b;
}

function resolveSubpartitionStrategy(part: CatalogPartitionInfo): "r" | "l" | "h" | undefined {
  if (
    part.partitionStrategy === "r" ||
    part.partitionStrategy === "l" ||
    part.partitionStrategy === "h"
  ) {
    return part.partitionStrategy;
  }
  const key = part.partitionKey?.trim().toUpperCase();
  if (key === undefined) return undefined;
  if (/^HASH(?:\s|\()/.test(key)) return "h";
  if (/^LIST(?:\s|\()/.test(key)) return "l";
  if (/^RANGE(?:\s|\()/.test(key)) return "r";
  return undefined;
}

function subpartitionHasExpressions(part: CatalogPartitionInfo): boolean {
  if (part.hasPartitionExpressions !== undefined) {
    return part.hasPartitionExpressions;
  }
  const key = part.partitionKey?.trim();
  if (key === undefined || key === "") return true;
  return !SIMPLE_PARTITION_KEY_RE.test(key);
}

function parseHashPartitionBound(
  bound: string | null | undefined,
): { readonly modulus: number; readonly remainder: number } | undefined {
  if (typeof bound !== "string") return undefined;
  const match = HASH_PARTITION_BOUND_RE.exec(bound.trim());
  if (match === null) return undefined;
  const modStr = match[1] ?? match[4];
  const remStr = match[2] ?? match[3];
  if (modStr === undefined || remStr === undefined) return undefined;
  const modulus = Number.parseInt(modStr, 10);
  const remainder = Number.parseInt(remStr, 10);
  if (
    !Number.isSafeInteger(modulus) ||
    modulus < 1 ||
    !Number.isSafeInteger(remainder) ||
    remainder < 0 ||
    remainder >= modulus
  ) {
    return undefined;
  }
  return { modulus, remainder };
}

function readPgIdentSegment(
  raw: string,
  start: number,
): { readonly ident: string; readonly nextIndex: number } | undefined {
  if (start >= raw.length) return undefined;
  if (raw[start] === '"') {
    let out = "";
    let i = start + 1;
    while (i < raw.length) {
      if (raw[i] === '"') {
        if (raw[i + 1] === '"') {
          out += '"';
          i += 2;
          continue;
        }
        return { ident: out, nextIndex: i + 1 };
      }
      out += raw[i];
      i += 1;
    }
    return undefined;
  }
  let i = start;
  while (i < raw.length && raw[i] !== ".") {
    i += 1;
  }
  if (i === start) return undefined;
  return { ident: raw.slice(start, i), nextIndex: i };
}

function parsePgQualifiedIdent(raw: string): readonly [string, string] | undefined {
  const first = readPgIdentSegment(raw, 0);
  if (first === undefined || raw[first.nextIndex] !== ".") return undefined;
  const second = readPgIdentSegment(raw, first.nextIndex + 1);
  if (second === undefined || second.nextIndex !== raw.length) return undefined;
  return [first.ident, second.ident];
}

/**
 * Verifies that no non-partition foreign table (`relkind='f'`) or live-only local
 * table attaches to a verified table via PostgreSQL `INHERITS`, since parent queries
 * and DML include child rows without the parent's PK, unique indexes, FKs, or triggers.
 */
function compareInheritanceChildren(
  live: CatalogSnapshot,
  reference: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  liveTables: ReadonlyMap<string, CatalogTableInfo>,
  isIgnored: (schema: string, name: string) => boolean,
  out: VerifyDiagnostic[],
): void {
  const allLiveTables = new Map<string, CatalogTableInfo>();
  for (const t of live.tables) {
    allLiveTables.set(tupleKey(t.schema, t.name), t);
  }
  const allRefTableKeys = new Set<string>();
  for (const t of reference.tables) {
    allRefTableKeys.add(tupleKey(t.schema, t.name));
  }

  const findMatchedAncestor = (
    startParents: readonly (readonly [string, string])[],
  ): CatalogTableInfo | undefined => {
    const visited = new Set<string>();
    const queue = [...startParents];
    while (queue.length > 0) {
      const next = queue.shift();
      if (next === undefined) break;
      const [schema, name] = next;
      const key = tupleKey(schema, name);
      if (visited.has(key)) continue;
      visited.add(key);
      if (matchedTables.has(key)) {
        return liveTables.get(key) ?? allLiveTables.get(key);
      }
      const parentTbl = allLiveTables.get(key);
      if (parentTbl?.inherits !== undefined) {
        for (const grand of parentTbl.inherits) {
          const parsed = parsePgQualifiedIdent(grand);
          if (parsed !== undefined) queue.push(parsed);
        }
      }
    }
    return undefined;
  };

  for (const fc of live.foreignInheritanceChildren ?? []) {
    const parentIgnored = isIgnored(fc.parentSchema, fc.parentName);
    const matchedAnc = findMatchedAncestor([[fc.parentSchema, fc.parentName]]);
    if (parentIgnored && matchedAnc === undefined) continue;
    const childDisplay = qualifiedName(fc.schema, fc.name);
    const parentDisplay = qualifiedName(fc.parentSchema, fc.parentName);
    out.push({
      severity: "error",
      category: "security",
      code: "FOREIGN_INHERITANCE_CHILD",
      object: `table:${childDisplay}`,
      message: `Foreign table ${childDisplay} inherits from ${parentDisplay} via INHERITS; reads and writes through ${parentDisplay} reach an external server bypassing local primary keys, foreign keys, and triggers`,
      remediationSql: `ALTER FOREIGN TABLE ${qTable(fc.schema, fc.name)} NO INHERIT ${qTable(fc.parentSchema, fc.parentName)};`,
    });
  }

  for (const tbl of live.tables) {
    const tKey = tupleKey(tbl.schema, tbl.name);
    if (allRefTableKeys.has(tKey)) continue;
    if (tbl.inherits === undefined || tbl.inherits.length === 0) continue;
    const parentPairs = tbl.inherits
      .map(parsePgQualifiedIdent)
      .filter((pair): pair is readonly [string, string] => pair !== undefined);
    if (parentPairs.length === 0) continue;
    const matchedAnc = findMatchedAncestor(parentPairs);
    if (matchedAnc === undefined) continue;
    const childDisplay = qualifiedName(tbl.schema, tbl.name);
    const ancDisplay = qualifiedName(matchedAnc.schema, matchedAnc.name);
    out.push({
      severity: "error",
      category: "security",
      code: "INCOMPATIBLE_EXTRA_INHERITANCE_CHILD",
      object: `table:${childDisplay}`,
      message: `Extra table ${childDisplay} inherits from verified table ${ancDisplay} via INHERITS; parent reads and writes include ${childDisplay} rows without the parent's primary key, unique indexes, foreign keys, or triggers`,
      remediationSql: `ALTER TABLE ${qTable(tbl.schema, tbl.name)} NO INHERIT ${qTable(matchedAnc.schema, matchedAnc.name)};`,
    });
  }
}

/**
 * Inspects live-only (`EXTRA_PARTITION`) descendants of matched partition roots so
 * compatible mode never misses partition-local constraints, unique/expression/partial
 * indexes, enabled triggers, disabled inherited triggers, column tightenings, incomplete
 * or expression-keyed sub-partitions, rules, or policies that can break writes routed
 * through the matched parent table.
 */
function compareExtraPartitionsOfMatchedRoots(
  live: CatalogSnapshot,
  reference: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  refTables: ReadonlyMap<string, CatalogTableInfo>,
  livePartitions: ReadonlyMap<string, CatalogPartitionInfo>,
  refPartitions: ReadonlyMap<string, CatalogPartitionInfo>,
  liveEnumTypes: ReadonlySet<string>,
  mode: VerifyMode,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const extraParts: CatalogPartitionInfo[] = [];
  for (const [pKey, part] of livePartitions) {
    if (refPartitions.has(pKey)) continue;
    // Walk up live partition chain to confirm whether this partition belongs to a matched root.
    let curParentKey = tupleKey(part.parentSchema, part.parentName);
    const seen = new Set<string>([pKey]);
    let attachesToMatchedRoot = false;
    while (!seen.has(curParentKey)) {
      seen.add(curParentKey);
      if (matchedTables.has(curParentKey) || refPartitions.has(curParentKey)) {
        attachesToMatchedRoot = true;
        break;
      }
      const parentPart = livePartitions.get(curParentKey);
      if (parentPart === undefined) break;
      curParentKey = tupleKey(parentPart.parentSchema, parentPart.parentName);
    }
    if (attachesToMatchedRoot) {
      extraParts.push(part);
    }
  }
  if (extraParts.length === 0) return;

  const extraPartKeys = new Set(extraParts.map((p) => tupleKey(p.schema, p.name)));
  const relevantParentKeys = new Set(extraParts.map((p) => tupleKey(p.parentSchema, p.parentName)));
  const allRelevantKeys = new Set([...extraPartKeys, ...relevantParentKeys]);

  const colsByRel = new Map<string, Map<string, CatalogColumnInfo>>();
  for (const c of live.columns) {
    const rk = tupleKey(c.schema, c.table);
    if (!allRelevantKeys.has(rk)) continue;
    let map = colsByRel.get(rk);
    if (map === undefined) {
      map = new Map();
      colsByRel.set(rk, map);
    }
    map.set(c.name, c);
  }

  const consByRel = new Map<string, CatalogConstraintInfo[]>();
  for (const c of live.constraints) {
    const rk = tupleKey(c.schema, c.table);
    if (!allRelevantKeys.has(rk)) continue;
    const list = consByRel.get(rk) ?? [];
    list.push(c);
    consByRel.set(rk, list);
  }

  const idxsByRel = new Map<string, CatalogIndexInfo[]>();
  for (const i of live.indexes) {
    const rk = tupleKey(i.schema, i.table);
    if (!allRelevantKeys.has(rk)) continue;
    const list = idxsByRel.get(rk) ?? [];
    list.push(i);
    idxsByRel.set(rk, list);
  }

  const trgsByRel = new Map<string, CatalogTriggerInfo[]>();
  for (const t of live.triggers) {
    const rk = tupleKey(t.schema, t.table);
    if (!allRelevantKeys.has(rk)) continue;
    const list = trgsByRel.get(rk) ?? [];
    list.push(t);
    trgsByRel.set(rk, list);
  }
  const refTrgsByRel = new Map<string, CatalogTriggerInfo[]>();
  for (const t of reference.triggers) {
    const rk = tupleKey(t.schema, t.table);
    if (!allRelevantKeys.has(rk)) continue;
    const list = refTrgsByRel.get(rk) ?? [];
    list.push(t);
    refTrgsByRel.set(rk, list);
  }

  const rulesByRel = new Map<string, CatalogRuleInfo[]>();
  for (const rw of live.rules ?? []) {
    const rk = tupleKey(rw.schema, rw.table);
    if (!extraPartKeys.has(rk)) continue;
    const list = rulesByRel.get(rk) ?? [];
    list.push(rw);
    rulesByRel.set(rk, list);
  }

  const polsByRel = new Map<string, CatalogPolicyInfo[]>();
  for (const p of live.policies) {
    const rk = tupleKey(p.schema, p.table);
    if (!extraPartKeys.has(rk)) continue;
    const list = polsByRel.get(rk) ?? [];
    list.push(p);
    polsByRel.set(rk, list);
  }

  const childrenByParent = new Map<string, CatalogPartitionInfo[]>();
  for (const part of livePartitions.values()) {
    const pk = tupleKey(part.parentSchema, part.parentName);
    const list = childrenByParent.get(pk) ?? [];
    list.push(part);
    childrenByParent.set(pk, list);
  }
  const checkSubpartitionRouting = (
    part: CatalogPartitionInfo,
    visited: Set<string> = new Set(),
  ): {
    readonly ok: boolean;
    readonly kind: "expr" | "hash" | "default" | "unknown";
    readonly detail?: string;
  } => {
    const partKey = tupleKey(part.schema, part.name);
    if (visited.has(partKey)) {
      return { ok: false, kind: "unknown", detail: "cyclic partition hierarchy" };
    }
    visited.add(partKey);

    if (subpartitionHasExpressions(part)) {
      return {
        ok: false,
        kind: "expr",
        detail:
          "uses an expression partition key whose routing evaluation cannot be proven write-safe without reference coverage",
      };
    }

    const strategy = resolveSubpartitionStrategy(part);
    const children = (childrenByParent.get(partKey) ?? []).filter(
      (c) => c.isForeign !== true && c.detachPending !== true,
    );

    if (strategy === "h") {
      const parsedBounds: { readonly modulus: number; readonly remainder: number }[] = [];
      for (const child of children) {
        if (child.isPartitioned === true) {
          const nested = checkSubpartitionRouting(child, new Set(visited));
          if (!nested.ok) continue;
        }
        const parsed = parseHashPartitionBound(child.partitionBound);
        if (parsed !== undefined) {
          parsedBounds.push(parsed);
        }
      }
      if (parsedBounds.length === 0) {
        return {
          ok: false,
          kind: "hash",
          detail: "lacks complete HASH modulus/remainder leaf partitions",
        };
      }
      let modulusLcm = 1;
      for (const b of parsedBounds) {
        modulusLcm = lcmInt(modulusLcm, b.modulus);
        if (modulusLcm > MAX_HASH_COVERAGE_LCM || !Number.isSafeInteger(modulusLcm)) {
          return {
            ok: false,
            kind: "hash",
            detail: `HASH partition modulus LCM exceeds static completeness bound (${MAX_HASH_COVERAGE_LCM})`,
          };
        }
      }
      const covered = new Uint8Array(modulusLcm);
      for (const b of parsedBounds) {
        for (let r = b.remainder; r < modulusLcm; r += b.modulus) {
          covered[r] = 1;
        }
      }
      for (let r = 0; r < modulusLcm; r += 1) {
        if (covered[r] !== 1) {
          return {
            ok: false,
            kind: "hash",
            detail: `HASH sub-partitions do not cover all residues modulo ${modulusLcm} (missing residue ${r})`,
          };
        }
      }
      return { ok: true, kind: "hash" };
    }

    if (strategy === "r" || strategy === "l") {
      for (const child of children) {
        if (child.partitionBound?.trim().toUpperCase() === "DEFAULT") {
          if (child.isPartitioned !== true) return { ok: true, kind: "default" };
          const nested = checkSubpartitionRouting(child, new Set(visited));
          if (nested.ok) return { ok: true, kind: "default" };
        }
      }
      return {
        ok: false,
        kind: "default",
        detail: "lacks a complete leaf DEFAULT child partition",
      };
    }

    return {
      ok: false,
      kind: "unknown",
      detail: "has an unrecognized sub-partition strategy",
    };
  };

  const findExpectedAncestorTrigger = (
    startPart: CatalogPartitionInfo,
    trg: CatalogTriggerInfo,
  ): CatalogTriggerInfo | undefined => {
    let curPart: CatalogPartitionInfo | undefined = startPart;
    let curTrg: CatalogTriggerInfo = trg;
    let expectedName: string | undefined = trg.parentTriggerName ?? trg.name;
    const visited = new Set<string>();
    while (curPart !== undefined) {
      const pk = tupleKey(curPart.parentSchema, curPart.parentName);
      if (visited.has(pk)) break;
      visited.add(pk);
      const isMatchedAncestor = matchedTables.has(pk) || refPartitions.has(pk);
      const searchPool = isMatchedAncestor
        ? (refTrgsByRel.get(pk) ?? trgsByRel.get(pk) ?? [])
        : (trgsByRel.get(pk) ?? []);
      const match: CatalogTriggerInfo | undefined =
        (expectedName !== undefined
          ? searchPool.find((pt) => pt.name === expectedName)
          : undefined) ??
        searchPool.find((pt) => triggerSignature(pt) === triggerSignature(curTrg));
      if (match === undefined) return undefined;
      if (isMatchedAncestor) return match;
      const nextParentPart = livePartitions.get(pk);
      if (nextParentPart === undefined) return match;
      curPart = nextParentPart;
      curTrg = match;
      expectedName = match.parentTriggerName ?? match.name;
    }
    return undefined;
  };

  const findMatchedAncestorKey = (startPart: CatalogPartitionInfo): string | undefined => {
    let curPart: CatalogPartitionInfo | undefined = startPart;
    const visited = new Set<string>();
    while (curPart !== undefined) {
      const pk = tupleKey(curPart.parentSchema, curPart.parentName);
      if (visited.has(pk)) break;
      visited.add(pk);
      if (matchedTables.has(pk) || refPartitions.has(pk)) return pk;
      curPart = livePartitions.get(pk);
    }
    return undefined;
  };

  type EffectiveReplicaIdentity = "full" | "index" | "pk" | "nothing";
  const resolveEffectiveReplicaIdentity = (
    ri: "d" | "n" | "f" | "i",
    hasPk: boolean,
    hasValidReplicaIdx: boolean,
  ): EffectiveReplicaIdentity => {
    if (ri === "f") return "full";
    if (ri === "i") return hasValidReplicaIdx ? "index" : "nothing";
    if (ri === "d") return hasPk ? "pk" : "nothing";
    return "nothing";
  };

  const refHasPkByRel = new Set<string>();
  for (const c of reference.constraints) {
    if (c.type === "p") refHasPkByRel.add(tupleKey(c.schema, c.table));
  }
  const refHasValidReplicaIdxByRel = new Set<string>();
  for (const idx of reference.indexes) {
    if (idx.isReplicaIdentity === true && idx.valid && idx.ready) {
      refHasValidReplicaIdxByRel.add(tupleKey(idx.schema, idx.table));
    }
  }

  const refLeafEffectiveReplicaByAncestor = new Map<string, Set<EffectiveReplicaIdentity>>();
  for (const [rpKey, rp] of refPartitions) {
    if (rp.isForeign === true || rp.isPartitioned === true || rp.replicaIdentity === undefined) {
      continue;
    }
    const eff = resolveEffectiveReplicaIdentity(
      rp.replicaIdentity,
      refHasPkByRel.has(rpKey),
      refHasValidReplicaIdxByRel.has(rpKey),
    );
    let curParentKey = tupleKey(rp.parentSchema, rp.parentName);
    const seenAnc = new Set<string>([rpKey]);
    while (!seenAnc.has(curParentKey)) {
      seenAnc.add(curParentKey);
      let set = refLeafEffectiveReplicaByAncestor.get(curParentKey);
      if (set === undefined) {
        set = new Set();
        refLeafEffectiveReplicaByAncestor.set(curParentKey, set);
      }
      set.add(eff);
      const parentRefPart = refPartitions.get(curParentKey);
      if (parentRefPart === undefined) break;
      curParentKey = tupleKey(parentRefPart.parentSchema, parentRefPart.parentName);
    }
  }

  for (const part of extraParts) {
    const pKey = tupleKey(part.schema, part.name);
    const parentKey = tupleKey(part.parentSchema, part.parentName);
    const pDisplay = qualifiedName(part.schema, part.name);
    const qt = qTable(part.schema, part.name);

    // 0a. Live-only partitions descending from a matched durable (LOGGED) relation must
    //     preserve permanent persistence, and extra leaf partitions must preserve an
    //     effective REPLICA IDENTITY compatible with their reference sibling leaves
    //     (DEFAULT without a PK or USING INDEX without a valid index is effectively
    //     NOTHING and breaks UPDATE/DELETE under publications).
    if (part.isForeign !== true) {
      const matchedAncKey = findMatchedAncestorKey(part);
      const refAnc =
        matchedAncKey !== undefined
          ? (refTables.get(matchedAncKey) ?? refPartitions.get(matchedAncKey))
          : undefined;
      if (part.persistence === "u") {
        const expectedPersistence = refAnc?.persistence ?? "p";
        if (expectedPersistence === "p") {
          const ancDisplay =
            refAnc !== undefined
              ? qualifiedName(refAnc.schema, refAnc.name)
              : qualifiedName(part.parentSchema, part.parentName);
          out.push({
            severity: "error",
            category: "integrity",
            code: "PARTITION_PERSISTENCE_DRIFT",
            object: `partition:${pDisplay}`,
            message: `Extra partition ${pDisplay} descending from durable relation ${ancDisplay} is UNLOGGED (relpersistence='u'); routed writes would not survive crashes or replicate`,
            remediationSql: `ALTER TABLE ${qt} SET LOGGED;`,
          });
        }
      }
      if (part.isPartitioned !== true && part.replicaIdentity !== undefined) {
        const hasValidReplicaIdx = (idxsByRel.get(pKey) ?? []).some(
          (idx) => idx.isReplicaIdentity === true && idx.valid && idx.ready,
        );
        const hasPk = (consByRel.get(pKey) ?? []).some((c) => c.type === "p");
        const liveEffective = resolveEffectiveReplicaIdentity(
          part.replicaIdentity,
          hasPk,
          hasValidReplicaIdx,
        );
        const siblingEffective =
          matchedAncKey !== undefined
            ? refLeafEffectiveReplicaByAncestor.get(matchedAncKey)
            : undefined;
        if (liveEffective === "nothing") {
          const siblingsAllowNothing =
            siblingEffective !== undefined && siblingEffective.size > 0
              ? siblingEffective.has("nothing")
              : refAnc?.replicaIdentity === "n";
          if (!siblingsAllowNothing) {
            const detail =
              part.replicaIdentity === "d"
                ? "REPLICA IDENTITY DEFAULT without a PRIMARY KEY (effectively NOTHING)"
                : part.replicaIdentity === "i"
                  ? "REPLICA IDENTITY USING INDEX without a valid replica-identity index (effectively NOTHING)"
                  : "REPLICA IDENTITY NOTHING";
            out.push({
              severity: "error",
              category: "integrity",
              code: "PARTITION_REPLICA_IDENTITY_DRIFT",
              object: `partition:${pDisplay}`,
              message: `Extra leaf partition ${pDisplay} uses ${detail}, which breaks UPDATE/DELETE under logical replication publications`,
              remediationSql: `ALTER TABLE ${qt} REPLICA IDENTITY ${hasPk ? "DEFAULT" : "FULL"};`,
            });
          }
        } else if (siblingEffective !== undefined && siblingEffective.size > 0) {
          if (siblingEffective.has("full") && liveEffective !== "full") {
            out.push({
              severity: "error",
              category: "integrity",
              code: "PARTITION_REPLICA_IDENTITY_DRIFT",
              object: `partition:${pDisplay}`,
              message: `Extra leaf partition ${pDisplay} effective REPLICA IDENTITY (${liveEffective}) does not match reference sibling leaf partitions requiring FULL`,
              remediationSql: `ALTER TABLE ${qt} REPLICA IDENTITY FULL;`,
            });
          }
        } else if (refAnc?.replicaIdentity === "f" && liveEffective !== "full") {
          out.push({
            severity: "error",
            category: "integrity",
            code: "PARTITION_REPLICA_IDENTITY_DRIFT",
            object: `partition:${pDisplay}`,
            message: `Extra leaf partition ${pDisplay} effective REPLICA IDENTITY (${liveEffective}) does not match reference ancestor specifying FULL`,
            remediationSql: `ALTER TABLE ${qt} REPLICA IDENTITY FULL;`,
          });
        }
      }
    }

    // 0b. Live-only sub-partitioned intermediate nodes must use simple column keys
    //    and have complete routing (complete HASH residue coverage, or a complete
    //    DEFAULT leaf for RANGE/LIST) so parent-routed writes cannot fail.
    if (part.isPartitioned === true) {
      const routing = checkSubpartitionRouting(part);
      if (!routing.ok) {
        const remediationSql =
          routing.kind === "expr"
            ? `-- Update reference migrations to cover expression-keyed sub-partition ${qt}`
            : routing.kind === "hash"
              ? `-- Add remaining HASH modulus/remainder leaf partitions under ${qt} or update reference migrations`
              : `-- Add a complete DEFAULT leaf partition under ${qt} or update reference migrations before deploying`;
        out.push({
          severity: "error",
          category: "integrity",
          code: "INCOMPATIBLE_EXTRA_SUBPARTITION",
          object: `partition:${pDisplay}`,
          message: `Extra sub-partitioned partition ${pDisplay} (${part.partitionKey ?? "partitioned"}) ${routing.detail ?? "lacks provably complete write routing"}; parent-routed writes matching its bound can fail`,
          remediationSql,
        });
      }
    }

    // 1. Partition-local column tightening / generated expression & metadata drift vs parent
    const partCols = colsByRel.get(pKey);
    const parentCols = colsByRel.get(parentKey);
    if (partCols !== undefined && parentCols !== undefined) {
      const parentDisplay = qualifiedName(part.parentSchema, part.parentName);
      for (const [colName, col] of partCols) {
        const pCol = parentCols.get(colName);
        if (pCol === undefined) continue;
        const colDisplay = `${pDisplay}.${colName}`;
        const colGenerated =
          col.generated || col.generatedKind === "s" || col.generatedKind === "v";
        const parentGenerated =
          pCol.generated || pCol.generatedKind === "s" || pCol.generatedKind === "v";
        if (col.pgType !== pCol.pgType) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_TYPE_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" type (${col.pgType}) differs from parent ${parentDisplay} (${pCol.pgType})`,
            remediationSql: `-- Align partition ${qt} column ${quoteIdent(colName)} type with parent`,
          });
        }
        if (col.notNull && !pCol.notNull) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "INCOMPATIBLE_EXTRA_COLUMN",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} tightens column "${colName}" to NOT NULL while parent ${parentDisplay} allows NULL; parent-routed writes may fail`,
            remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} DROP NOT NULL;`,
          });
        }
        if (colGenerated !== parentGenerated) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_GENERATED_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" generated state (${colGenerated}) differs from parent ${parentDisplay} (${parentGenerated}); parent-routed writes may compute or reject different values`,
            remediationSql: `-- Align partition ${qt} column ${quoteIdent(colName)} generation with parent`,
          });
        } else if (colGenerated) {
          const kindDrifted =
            col.generatedKind !== undefined &&
            pCol.generatedKind !== undefined &&
            col.generatedKind !== pCol.generatedKind;
          const exprDrifted =
            col.defaultExpr !== undefined &&
            pCol.defaultExpr !== undefined &&
            col.defaultExpr !== pCol.defaultExpr;
          if (kindDrifted) {
            out.push({
              severity: "error",
              category: "integrity",
              code: "COLUMN_GENERATED_DRIFT",
              object: `column:${colDisplay}`,
              message: `Extra partition ${pDisplay} generated column "${colName}" kind (${JSON.stringify(col.generatedKind)}) differs from parent ${parentDisplay} (${JSON.stringify(pCol.generatedKind)})`,
              remediationSql: `-- Align partition ${qt} generated column ${quoteIdent(colName)} kind with parent`,
            });
          } else if (exprDrifted) {
            out.push({
              severity: "error",
              category: "integrity",
              code: "COLUMN_DEFAULT_DRIFT",
              object: `column:${colDisplay}`,
              message: `Extra partition ${pDisplay} generated column "${colName}" expression (${JSON.stringify(col.defaultExpr)}) differs from parent ${parentDisplay} (${JSON.stringify(pCol.defaultExpr)}); parent-routed writes would store different values`,
              remediationSql: `-- Align partition ${qt} generated column ${quoteIdent(colName)} expression with parent`,
            });
          }
        }
        if (
          col.identity !== undefined &&
          pCol.identity !== undefined &&
          col.identity !== pCol.identity
        ) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_IDENTITY_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" identity (${JSON.stringify(col.identity)}) differs from parent ${parentDisplay} (${JSON.stringify(pCol.identity)})`,
            remediationSql: `-- Align partition ${qt} column ${quoteIdent(colName)} identity with parent`,
          });
        } else if (
          col.identitySequence !== null &&
          pCol.identitySequence !== null &&
          !sameIdentitySequence(col.identitySequence, pCol.identitySequence)
        ) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_IDENTITY_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" identity sequence configuration (${formatIdentitySequenceSummary(col.identitySequence)}) differs from parent ${parentDisplay} (${formatIdentitySequenceSummary(pCol.identitySequence)})`,
            remediationSql: `-- Align identity sequence options on ${qt}.${quoteIdent(colName)} with parent`,
          });
        }
        if (
          col.collation !== undefined &&
          pCol.collation !== undefined &&
          (col.collation ?? null) !== (pCol.collation ?? null)
        ) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_COLLATION_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" collation (${JSON.stringify(col.collation)}) differs from parent ${parentDisplay} (${JSON.stringify(pCol.collation)})`,
            remediationSql: `-- Align partition ${qt} column ${quoteIdent(colName)} collation with parent`,
          });
        }
        if (
          col.storage !== undefined &&
          pCol.storage !== undefined &&
          col.storage !== pCol.storage
        ) {
          const relaxedOnly = isColumnStorageAtLeastAsPermissive(col.storage, pCol.storage);
          out.push({
            severity: relaxedOnly ? extraSeverity : "error",
            category: "integrity",
            code: "COLUMN_STORAGE_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" TOAST storage (${formatColumnStorage(col.storage)}) differs from parent ${parentDisplay} (${formatColumnStorage(pCol.storage)})`,
            remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} SET STORAGE ${formatColumnStorage(pCol.storage)};`,
          });
        }
        if (
          col.compression !== undefined &&
          pCol.compression !== undefined &&
          col.compression !== pCol.compression
        ) {
          out.push({
            severity: extraSeverity,
            category: "integrity",
            code: "COLUMN_COMPRESSION_DRIFT",
            object: `column:${colDisplay}`,
            message: `Extra partition ${pDisplay} column "${colName}" TOAST compression (${formatColumnCompression(col.compression)}) differs from parent ${parentDisplay} (${formatColumnCompression(pCol.compression)})`,
            remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} SET COMPRESSION ${formatColumnCompression(pCol.compression)};`,
          });
        }
      }
    }

    // 2. Partition-local constraints (CHECK, UNIQUE, FK, EXCLUDE, local NOT NULL)
    const parentConSigs = new Set((consByRel.get(parentKey) ?? []).map(constraintSignature));
    for (const c of consByRel.get(pKey) ?? []) {
      const displayKey = `${pDisplay}.${c.name}`;
      const qcon = quoteIdent(c.name);
      if (!c.enforced) {
        out.push({
          severity: mode === "exact" ? "error" : extraSeverity,
          category: "security",
          code: "CONSTRAINT_NOT_ENFORCED",
          object: `constraint:${displayKey}`,
          message: `Constraint ${displayKey} on extra partition ${pDisplay} is NOT ENFORCED (PG 18 conenforced=false)`,
          remediationSql: `ALTER TABLE ${qt} ALTER CONSTRAINT ${qcon} ENFORCED;`,
        });
      }
      if (!c.validated) {
        out.push({
          severity: mode === "exact" ? "error" : extraSeverity,
          category: "integrity",
          code: "CONSTRAINT_NOT_VALID",
          object: `constraint:${displayKey}`,
          message: `Constraint ${displayKey} on extra partition ${pDisplay} is NOT VALID (convalidated=false)`,
          remediationSql: `ALTER TABLE ${qt} VALIDATE CONSTRAINT ${qcon};`,
        });
      }
      const inheritedFromParent =
        c.isLocal === false ||
        (c.isLocal === undefined && parentConSigs.has(constraintSignature(c)));
      if (!inheritedFromParent) {
        // Local FKs on extra partitions (even NOT ENFORCED) participate in TRUNCATE / TRUNCATE CASCADE.
        const writeBreaking = c.enforced || c.type === "f";
        out.push({
          severity: writeBreaking ? "error" : extraSeverity,
          category: "integrity",
          code: writeBreaking ? "INCOMPATIBLE_EXTRA_CONSTRAINT" : "EXTRA_CONSTRAINT",
          object: `constraint:${displayKey}`,
          message: writeBreaking
            ? c.type === "f" && !c.enforced
              ? `Extra partition ${pDisplay} declares local NOT ENFORCED foreign key ${c.name} (${c.definition}) not inherited from parent, which expands TRUNCATE CASCADE / blocks TRUNCATE on the referenced table`
              : `Extra partition ${pDisplay} declares local enforced constraint ${c.name} (${c.definition}) not inherited from parent and may reject parent-routed writes`
            : `Extra partition ${pDisplay} declares local constraint ${c.name} (${c.definition}) not inherited from parent`,
          remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${qcon};`,
        });
      }
    }

    // 3. Partition-local indexes (unique, expression, partial, unbounded, invalid)
    const parentIdxSigs = new Set((idxsByRel.get(parentKey) ?? []).map(indexSignature));
    for (const idx of idxsByRel.get(pKey) ?? []) {
      const displayKey = `${pDisplay}.${idx.name}`;
      const hasExpr = isExpressionIndex(idx);
      const hasPred = isPartialIndex(idx);
      const inheritedFromParent =
        idx.isPartitionInherited === true ||
        (idx.isPartitionInherited === undefined && parentIdxSigs.has(indexSignature(idx)));
      const bounded = inheritedFromParent
        ? { safe: true }
        : isBoundedExtraIndex(idx, colsByRel, liveEnumTypes, live.blockSize ?? reference.blockSize);
      const isPartChild = part.isPartitioned === true;
      if (!idx.valid || !idx.ready) {
        out.push({
          severity: idx.unique || hasExpr || hasPred || !bounded.safe ? "error" : extraSeverity,
          category: "integrity",
          code: "INVALID_INDEX",
          object: `index:${displayKey}`,
          message: `Index ${displayKey} on extra partition ${pDisplay} is invalid or not ready (indisvalid=${idx.valid}, indisready=${idx.ready})`,
          remediationSql: indexDropRemediation(idx, isPartChild),
        });
      }
      if (!inheritedFromParent) {
        if (idx.unique) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "INCOMPATIBLE_EXTRA_UNIQUE_INDEX",
            object: `index:${displayKey}`,
            message: `Extra partition ${pDisplay} defines local unique index ${idx.name} and may reject parent-routed writes`,
            remediationSql: indexDropRemediation(idx, isPartChild),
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
            message: `Extra partition ${pDisplay} defines local ${kindDesc} index ${idx.name} evaluated on writes and may reject parent-routed INSERT/UPDATE statements`,
            remediationSql: indexDropRemediation(idx, isPartChild),
          });
        } else if (!bounded.safe) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "INCOMPATIBLE_EXTRA_INDEX",
            object: `index:${displayKey}`,
            message: `Extra partition ${pDisplay} defines local index ${idx.name} that is not provably write-compatible (${bounded.detail ?? "unbounded entry size"})`,
            remediationSql: indexDropRemediation(idx, isPartChild),
          });
        } else {
          out.push({
            severity: extraSeverity,
            category: "integrity",
            code: "EXTRA_INDEX",
            object: `index:${displayKey}`,
            message: `Extra partition ${pDisplay} defines local index ${idx.name} not present on parent`,
            remediationSql: indexDropRemediation(idx, isPartChild),
          });
        }
      }
    }

    // 4. Partition-local & inherited triggers (compare inherited enabled state against expected ancestor)
    const parentTrgSigs = new Set((trgsByRel.get(parentKey) ?? []).map(triggerSignature));
    const partTrgs = trgsByRel.get(pKey) ?? [];
    const matchedAncestorTrgNames = new Set<string>();
    const matchedAncestorTrgSigs = new Set<string>();
    for (const trg of partTrgs) {
      const displayKey = `${pDisplay}.${trg.name}`;
      const inheritedFromParent =
        trg.isPartitionInherited === true ||
        (trg.isPartitionInherited === undefined && parentTrgSigs.has(triggerSignature(trg)));
      if (inheritedFromParent) {
        const expectedAncestorTrg = findExpectedAncestorTrigger(part, trg);
        if (expectedAncestorTrg !== undefined) {
          matchedAncestorTrgNames.add(expectedAncestorTrg.name);
          matchedAncestorTrgSigs.add(triggerSignature(expectedAncestorTrg));
          if (trg.enabled !== expectedAncestorTrg.enabled) {
            out.push({
              severity: "error",
              category: "security",
              code: "TRIGGER_ENABLED_DRIFT",
              object: `trigger:${displayKey}`,
              message: `Inherited trigger ${displayKey} on extra partition ${pDisplay} tgenabled drifted (live="${trg.enabled}", expected="${expectedAncestorTrg.enabled}")`,
              remediationSql: `ALTER TABLE ${qt} ${triggerEnableClause(expectedAncestorTrg.enabled)} TRIGGER ${quoteIdent(trg.name)};`,
            });
          }
          continue;
        }
        // Claimed inherited trigger with no matching ancestor trigger: fail closed if enabled.
      }
      const writeBreaking = trg.enabled !== "D";
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "security",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_TRIGGER" : "EXTRA_TRIGGER",
        object: `trigger:${displayKey}`,
        message: writeBreaking
          ? `Extra partition ${pDisplay} defines local enabled trigger ${trg.name} not inherited from parent and alters parent-routed writes`
          : `Extra partition ${pDisplay} defines local trigger ${trg.name} not inherited from parent`,
        remediationSql: `DROP TRIGGER ${quoteIdent(trg.name)} ON ${qt};`,
      });
    }
    if (part.isForeign !== true) {
      const matchedAncKey = findMatchedAncestorKey(part);
      if (matchedAncKey !== undefined) {
        const expectedRowTrgs = (
          refTrgsByRel.get(matchedAncKey) ??
          trgsByRel.get(matchedAncKey) ??
          []
        ).filter((t) => t.level === "ROW");
        for (const ancTrg of expectedRowTrgs) {
          const present =
            matchedAncestorTrgNames.has(ancTrg.name) ||
            matchedAncestorTrgSigs.has(triggerSignature(ancTrg));
          if (!present) {
            out.push({
              severity: "error",
              category: "security",
              code: "MISSING_TRIGGER",
              object: `trigger:${pDisplay}.${ancTrg.name}`,
              message: `Extra partition ${pDisplay} is missing inherited ROW trigger ${ancTrg.name} from parent`,
              remediationSql: `-- Ensure inherited ROW trigger ${quoteIdent(ancTrg.name)} is present on ${qt}`,
            });
          }
        }
      }
    }

    // 5. Partition-local rewrite rules & RLS policies
    for (const rw of rulesByRel.get(pKey) ?? []) {
      const displayKey = `${pDisplay}.${rw.name}`;
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_RULE",
        object: `rule:${displayKey}`,
        message: `Extra partition ${pDisplay} defines rewrite rule ${rw.name} (${rw.definition})`,
        remediationSql: `DROP RULE ${quoteIdent(rw.name)} ON ${qt};`,
      });
    }
    for (const pol of polsByRel.get(pKey) ?? []) {
      const displayKey = `${pDisplay}.${pol.name}`;
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_POLICY",
        object: `policy:${displayKey}`,
        message: `Extra partition ${pDisplay} defines RLS policy ${pol.name} not present in reference catalog`,
        remediationSql: `DROP POLICY ${quoteIdent(pol.name)} ON ${qt};`,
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
  out: VerifyDiagnostic[],
): void {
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
    if (l.publicExecute !== r.publicExecute) {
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
      const trackedRoleSet = new Set([
        ...live.roles.map((r) => r.name),
        ...ref.roles.map((r) => r.name),
      ]);
      const refGranteeSet = new Set(r.nonOwnerExecuteGrantees);
      const liveGranteeSet = new Set(l.nonOwnerExecuteGrantees);
      for (const grantee of l.nonOwnerExecuteGrantees) {
        if (grantee === "PUBLIC" || trackedRoleSet.has(grantee)) continue;
        if (!refGranteeSet.has(grantee)) {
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
      const hasSecurityInvoker = v.reloptions.some(
        (o) => o.toLowerCase() === "security_invoker=true",
      );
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

function compareRolesAndAcls(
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

interface PrivilegeRelationTarget {
  readonly kind: "table" | "partition" | "view" | "matview";
  readonly tupleKey: string;
  readonly schema: string;
  readonly name: string;
  readonly refOwner?: string | undefined;
  readonly liveOwner?: string | undefined;
}

function comparePrivileges(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  targets: readonly PrivilegeRelationTarget[],
  ignoreSchemas: ReadonlySet<string>,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const liveRoleNames = new Set(live.roles.map((r) => r.name));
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
      if (ignoreSchemas.has(schema)) continue;
      const liveHas = liveSchemas[schema] === true;
      const refHas = refSchemas[schema] === true;
      const qs = quoteIdent(schema);
      if (liveHas && !refHas) {
        out.push({
          severity: "error",
          category: "security",
          code: "SCHEMA_CREATE_ESCALATION",
          object: `schema:${schema}:${role}`,
          message: `Role "${role}" holds CREATE on schema "${schema}" not present in reference catalog`,
          remediationSql: `REVOKE CREATE ON SCHEMA ${qs} FROM ${qr};`,
        });
      } else if (!liveHas && refHas && liveRoleNames.has(role)) {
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
  }
}

const PROTECTED_CATALOG_SCHEMAS = new Set(["app"]);
const PROTECTED_CATALOG_TABLES = new Set(["app._scope_secret", "app._system_audit_secret"]);

/**
 * Pure structural & security diff between a live PG 18 catalog snapshot and a
 * reference catalog snapshot produced by running the canonical SQL migrations.
 */
export function diffCatalogSnapshots(
  live: CatalogSnapshot,
  reference: CatalogSnapshot,
  options?: CatalogDiffOptions,
): CatalogDiffReport {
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
  const unignorableRelations = new Set<string>();
  const childrenByParent = new Map<string, string[]>();
  const addChildEdge = (parentKey: string, childKey: string): void => {
    let list = childrenByParent.get(parentKey);
    if (list === undefined) {
      list = [];
      childrenByParent.set(parentKey, list);
    }
    list.push(childKey);
  };
  for (const t of live.tables) {
    const childKey = tupleKey(t.schema, t.name);
    if (!baseIsIgnored(t.schema, t.name)) {
      unignorableRelations.add(childKey);
    }
    if (t.inherits !== undefined && t.inherits.length > 0) {
      for (const rawParent of t.inherits) {
        const parsed = parsePgQualifiedIdent(rawParent);
        if (parsed !== undefined) {
          addChildEdge(tupleKey(parsed[0], parsed[1]), childKey);
        }
      }
    }
  }
  for (const t of reference.tables) {
    const childKey = tupleKey(t.schema, t.name);
    if (!baseIsIgnored(t.schema, t.name)) {
      unignorableRelations.add(childKey);
    }
    if (t.inherits !== undefined && t.inherits.length > 0) {
      for (const rawParent of t.inherits) {
        const parsed = parsePgQualifiedIdent(rawParent);
        if (parsed !== undefined) {
          addChildEdge(tupleKey(parsed[0], parsed[1]), childKey);
        }
      }
    }
  }
  for (const p of live.partitions) {
    const parentKey = tupleKey(p.parentSchema, p.parentName);
    const childKey = tupleKey(p.schema, p.name);
    if (!baseIsIgnored(p.parentSchema, p.parentName)) {
      unignorableRelations.add(parentKey);
    }
    addChildEdge(parentKey, childKey);
  }
  for (const p of reference.partitions) {
    const parentKey = tupleKey(p.parentSchema, p.parentName);
    const childKey = tupleKey(p.schema, p.name);
    if (!baseIsIgnored(p.parentSchema, p.parentName)) {
      unignorableRelations.add(parentKey);
    }
    addChildEdge(parentKey, childKey);
  }
  const bfsQueue = [...unignorableRelations];
  for (let head = 0; head < bfsQueue.length; head += 1) {
    const current = bfsQueue[head];
    if (current === undefined) continue;
    const children = childrenByParent.get(current);
    if (children === undefined) continue;
    for (const childKey of children) {
      if (!unignorableRelations.has(childKey)) {
        unignorableRelations.add(childKey);
        bfsQueue.push(childKey);
      }
    }
  }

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
  compareSchemas(live, reference, ignoreSchemas, extraSeverity, ignoreOwners, diagnostics);
  compareExtensions(live, reference, ignoreOwners, diagnostics);
  compareEnums(live, reference, ignoreSchemas, mode, extraSeverity, diagnostics);
  const matched = new Set(
    compareTables(
      live,
      reference,
      liveTables,
      refTables,
      extraSeverity,
      checkComments,
      ignoreOwners,
      diagnostics,
    ),
  );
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
      });
    }
  }
  for (const pKey of matchedPartitions) {
    const refPart = refPartitions.get(pKey);
    const livePart = livePartitions.get(pKey);
    if (refPart !== undefined && livePart !== undefined) {
      privilegeTargets.push({
        kind: "partition",
        tupleKey: pKey,
        schema: refPart.schema,
        name: refPart.name,
        refOwner: refPart.owner,
        liveOwner: livePart.owner,
      });
    }
  }
  for (const vKey of matchedViews) {
    const refView = refViews.get(vKey);
    const liveView = liveViews.get(vKey);
    if (refView !== undefined && liveView !== undefined) {
      privilegeTargets.push({
        kind: "view",
        tupleKey: vKey,
        schema: refView.schema,
        name: refView.name,
        refOwner: refView.owner,
        liveOwner: liveView.owner,
      });
    }
  }
  for (const mKey of matchedMatviews) {
    const refMv = refMvs.get(mKey);
    const liveMv = liveMvs.get(mKey);
    if (refMv !== undefined && liveMv !== undefined) {
      privilegeTargets.push({
        kind: "matview",
        tupleKey: mKey,
        schema: refMv.schema,
        name: refMv.name,
        refOwner: refMv.owner,
        liveOwner: liveMv.owner,
      });
    }
  }
  comparePrivileges(live, reference, privilegeTargets, ignoreSchemas, mode, diagnostics);

  return buildDiffReport(mode, diagnostics);
}
