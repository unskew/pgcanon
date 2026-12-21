/**
 * Core invariant: Pure, zero-I/O catalog snapshot diff engine comparing a live
 * PostgreSQL 18+ `CatalogSnapshot` against a reference `CatalogSnapshot` (built
 * from ordered SQL migrations or a golden database). Zero `pg`, `catalog-introspect`,
 * or filesystem imports; every diagnostic is deterministic, sorted, and carries
 * properly quoted actionable remediation SQL.
 */

import {
  functionBodySha256,
  sha256Hex,
  type VerifyDiagnostic,
  type VerifyMode,
  type VerifySeverity,
} from "@pgcanon/core";
import {
  type CatalogConstraintInfo,
  type CatalogFunctionInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogRoleInfo,
  type CatalogRoleMembershipInfo,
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
] as const;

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

function compareTables(
  liveTables: ReadonlyMap<string, CatalogTableInfo>,
  refTables: ReadonlyMap<string, CatalogTableInfo>,
  extraSeverity: VerifySeverity,
  checkComments: boolean,
  ignoreOwners: boolean,
  out: VerifyDiagnostic[],
): string[] {
  const matched: string[] = [];

  for (const [key, ref] of refTables) {
    const live = liveTables.get(key);
    const qt = qTable(ref.schema, ref.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${key}`,
        message: `Table ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Apply the migration creating table ${qt}`,
      });
      continue;
    }
    matched.push(key);

    if (!ignoreOwners && live.owner !== ref.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "TABLE_OWNER_DRIFT",
        object: `table:${key}`,
        message: `Table ${key} owner drifted (live="${live.owner}", reference="${ref.owner}")`,
        remediationSql: `ALTER TABLE ${qt} OWNER TO ${quoteIdent(ref.owner)};`,
      });
    }
    if (ref.rlsEnabled && !live.rlsEnabled) {
      out.push({
        severity: "error",
        category: "security",
        code: "RLS_DISABLED",
        object: `table:${key}`,
        message: `Table ${key} has ROW LEVEL SECURITY disabled (reference has RLS enabled)`,
        remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY;`,
      });
    }
    if (ref.rlsForced && !live.rlsForced) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FORCE_RLS",
        object: `table:${key}`,
        message: `Table ${key} is missing FORCE ROW LEVEL SECURITY (reference has rlsForced=true)`,
        remediationSql: `ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (!ref.hasPublicGrants && live.hasPublicGrants) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (ref.hasPublicColumnGrants !== true && live.hasPublicColumnGrants === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct column-level privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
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
        code: "TABLE_PERSISTENCE_DRIFT",
        object: `table:${key}`,
        message: `Table ${key} persistence drifted (live=${live.persistence === "u" ? "UNLOGGED" : "LOGGED"}, reference=${targetVerb})`,
        remediationSql: `ALTER TABLE ${qt} SET ${targetVerb};`,
      });
    }
    if (live.isPartitioned !== ref.isPartitioned) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_PARTITION_MISMATCH",
        object: `table:${key}`,
        message: `Table ${key} partitioning mismatch (live=${live.isPartitioned}, reference=${ref.isPartitioned})`,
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
        object: `table:${key}`,
        message: `Partitioned table ${key} partition key drifted (live=${JSON.stringify(live.partitionKey)}, reference=${JSON.stringify(ref.partitionKey)})`,
        remediationSql: `-- Align PARTITION BY clause of ${qt} with the reference migration`,
      });
    }
    if (checkComments && live.comment !== ref.comment) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "TABLE_COMMENT_DRIFT",
        object: `table:${key}`,
        message: `Table ${key} comment drifted (live=${JSON.stringify(live.comment)}, reference=${JSON.stringify(ref.comment)})`,
        remediationSql:
          ref.comment === null
            ? `COMMENT ON TABLE ${qt} IS NULL;`
            : `COMMENT ON TABLE ${qt} IS ${sqlStringLiteral(ref.comment)};`,
      });
    }
  }

  for (const [key, tbl] of liveTables) {
    if (!refTables.has(key)) {
      const unprotected =
        !tbl.rlsEnabled ||
        !tbl.rlsForced ||
        tbl.hasPublicGrants ||
        tbl.hasPublicColumnGrants === true;
      const qt = qTable(tbl.schema, tbl.name);
      out.push({
        severity: unprotected ? "error" : extraSeverity,
        category: "security",
        code: unprotected ? "EXTRA_UNPROTECTED_TABLE" : "EXTRA_TABLE",
        object: `table:${key}`,
        message: unprotected
          ? `Extra unprotected table ${key} exists in live database (rlsEnabled=${tbl.rlsEnabled}, rlsForced=${tbl.rlsForced}, hasPublicGrants=${tbl.hasPublicGrants}, hasPublicColumnGrants=${tbl.hasPublicColumnGrants === true})`
          : `Extra table ${key} exists in live database but not in reference catalog`,
        remediationSql: unprotected
          ? `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`
          : `-- Confirm whether ${qt} belongs in migrations or lock it down / drop it`,
      });
    }
  }

  return matched;
}

function comparePartitions(
  livePartitions: readonly CatalogPartitionInfo[],
  refPartitions: readonly CatalogPartitionInfo[],
  isIgnored: (schema: string, name: string) => boolean,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): string[] {
  const matched: string[] = [];
  const liveMap = new Map<string, CatalogPartitionInfo>();
  for (const p of livePartitions) {
    if (isIgnored(p.schema, p.name) || isIgnored(p.parentSchema, p.parentName)) continue;
    liveMap.set(qualifiedName(p.schema, p.name), p);
  }
  const refMap = new Map<string, CatalogPartitionInfo>();
  for (const p of refPartitions) {
    if (isIgnored(p.schema, p.name) || isIgnored(p.parentSchema, p.parentName)) continue;
    refMap.set(qualifiedName(p.schema, p.name), p);
  }

  for (const [key, ref] of refMap) {
    const live = liveMap.get(key);
    const qt = qTable(ref.schema, ref.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_PARTITION",
        object: `partition:${key}`,
        message: `Partition ${key} of ${qualifiedName(ref.parentSchema, ref.parentName)} is missing in live database`,
        remediationSql: `-- Recreate partition ${qt} from reference migrations`,
      });
      continue;
    }
    matched.push(key);

    if (live.parentSchema !== ref.parentSchema || live.parentName !== ref.parentName) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "PARTITION_PARENT_DRIFT",
        object: `partition:${key}`,
        message: `Partition ${key} parent drifted (live=${qualifiedName(live.parentSchema, live.parentName)}, reference=${qualifiedName(ref.parentSchema, ref.parentName)})`,
        remediationSql: `-- Re-attach partition ${qt} to ${qTable(ref.parentSchema, ref.parentName)}`,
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
        object: `partition:${key}`,
        message: `Partition ${key} persistence drifted (live=${live.persistence === "u" ? "UNLOGGED" : "LOGGED"}, reference=${targetVerb})`,
        remediationSql: `ALTER TABLE ${qt} SET ${targetVerb};`,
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
        object: `partition:${key}`,
        message: `Partition ${key} bound drifted (live=${JSON.stringify(live.partitionBound)}, reference=${JSON.stringify(ref.partitionBound)})`,
        remediationSql: `-- Re-attach partition ${qt} on ${qTable(ref.parentSchema, ref.parentName)} with ${ref.partitionBound ?? "reference partition bound"}`,
      });
    }
    if ((ref.rlsEnabled && !live.rlsEnabled) || (ref.rlsForced && !live.rlsForced)) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_RLS_REGRESSION",
        object: `partition:${key}`,
        message: `Partition ${key} RLS regressed (live enabled=${live.rlsEnabled}/forced=${live.rlsForced}, reference enabled=${ref.rlsEnabled}/forced=${ref.rlsForced})`,
        remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (ref.hasPublicGrants !== true && live.hasPublicGrants === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (ref.hasPublicColumnGrants !== true && live.hasPublicColumnGrants === true) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct column-level privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
    const refGrants = new Set(ref.directAppGrants);
    const escalated = live.directAppGrants.filter((g) => !refGrants.has(g));
    if (escalated.length > 0) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_DIRECT_GRANT_ESCALATION",
        object: `partition:${key}`,
        message: `Partition ${key} grants direct app privileges not in reference: [${escalated.join(", ")}]`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${escalated.map(quoteIdent).join(", ")};`,
      });
    }
  }

  for (const [key, part] of liveMap) {
    if (!refMap.has(key)) {
      const unprotected =
        !part.rlsEnabled ||
        !part.rlsForced ||
        part.directAppGrants.length > 0 ||
        part.hasPublicGrants === true;
      const qt = qTable(part.schema, part.name);
      out.push({
        severity: unprotected ? "error" : extraSeverity,
        category: unprotected ? "security" : "integrity",
        code: unprotected ? "EXTRA_UNPROTECTED_PARTITION" : "EXTRA_PARTITION",
        object: `partition:${key}`,
        message: unprotected
          ? `Extra unprotected partition ${key} exists in live database (rlsEnabled=${part.rlsEnabled}, rlsForced=${part.rlsForced}, directAppGrants=[${part.directAppGrants.join(", ")}], hasPublicGrants=${part.hasPublicGrants === true})`
          : `Extra partition ${key} exists in live database but not in reference catalog`,
        remediationSql: unprotected
          ? `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`
          : `-- Verify partition ${qt} matches retention/migration policy`,
      });
    }
  }

  return matched;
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
  const liveOrderByTable = new Map<string, string[]>();
  for (const c of live.columns) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) {
      liveMap.set(`${tk}.${c.name}`, c);
      let list = liveOrderByTable.get(tk);
      if (list === undefined) {
        list = [];
        liveOrderByTable.set(tk, list);
      }
      list.push(c.name);
    }
  }
  const refMap = new Map<string, (typeof ref.columns)[number]>();
  const refOrderByTable = new Map<string, string[]>();
  for (const c of ref.columns) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) {
      refMap.set(`${tk}.${c.name}`, c);
      let list = refOrderByTable.get(tk);
      if (list === undefined) {
        list = [];
        refOrderByTable.set(tk, list);
      }
      list.push(c.name);
    }
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const tk = qualifiedName(r.schema, r.table);
    const qt = qTable(r.schema, r.table);
    const qc = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_COLUMN",
        object: `column:${key}`,
        message: `Column ${key} (${r.pgType}) exists in reference catalog but is missing in live database`,
        remediationSql: `-- Add missing column ${qc} (${r.pgType}) to ${qt}`,
      });
      continue;
    }
    if (l.pgType !== r.pgType) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_TYPE_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} type drifted (live="${l.pgType}", reference="${r.pgType}")`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} TYPE ${r.pgType};`,
      });
    }
    if (l.notNull !== r.notNull) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_NOT_NULL_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} NOT NULL drifted (live=${l.notNull}, reference=${r.notNull})`,
        remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${qc} ${r.notNull ? "SET" : "DROP"} NOT NULL;`,
      });
    }
    if (l.defaultExpr !== undefined && r.defaultExpr !== undefined) {
      if (l.defaultExpr !== r.defaultExpr) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "COLUMN_DEFAULT_DRIFT",
          object: `column:${key}`,
          message: `Column ${key} DEFAULT expression drifted (live=${JSON.stringify(l.defaultExpr)}, reference=${JSON.stringify(r.defaultExpr)})`,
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
        object: `column:${key}`,
        message: `Column ${key} DEFAULT presence drifted (live=${l.hasDefault}, reference=${r.hasDefault})`,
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
          object: `column:${key}`,
          message: `Column ${key} generated kind drifted (live=${JSON.stringify(l.generatedKind)}, reference=${JSON.stringify(r.generatedKind)})`,
          remediationSql: `-- Align generated expression for ${qt}.${qc} with reference migrations`,
        });
      }
    } else if (l.generated !== r.generated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_GENERATED_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} generated flag drifted (live=${l.generated}, reference=${r.generated})`,
        remediationSql: `-- Align generated expression for ${tk}.${r.name} with reference migrations`,
      });
    }
    if (l.identity !== undefined && r.identity !== undefined && l.identity !== r.identity) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_IDENTITY_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} identity kind drifted (live=${JSON.stringify(l.identity)}, reference=${JSON.stringify(r.identity)})`,
        remediationSql: `-- Align IDENTITY property for ${qt}.${qc} with reference migrations`,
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
        object: `column:${key}`,
        message: `Column ${key} collation drifted (live=${JSON.stringify(l.collation)}, reference=${JSON.stringify(r.collation)})`,
        remediationSql: `-- Align collation on ${qt}.${qc} with reference migrations`,
      });
    }
  }

  const safeExtraColumns = new Set<string>();
  for (const [key, col] of liveMap) {
    if (!refMap.has(key)) {
      const writeBreaking =
        col.notNull && !col.hasDefault && !col.generated && (col.identity ?? "") === "";
      if (!writeBreaking) {
        safeExtraColumns.add(key);
      }
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_COLUMN" : "EXTRA_COLUMN",
        object: `column:${key}`,
        message: writeBreaking
          ? `Extra column ${key} is NOT NULL with no DEFAULT/identity/generation expression and will break existing INSERTs`
          : `Extra column ${key} exists in live database but not in reference catalog`,
        remediationSql: writeBreaking
          ? `ALTER TABLE ${qTable(col.schema, col.table)} ALTER COLUMN ${quoteIdent(col.name)} DROP NOT NULL; -- or add a DEFAULT / drop column`
          : `ALTER TABLE ${qTable(col.schema, col.table)} DROP COLUMN ${quoteIdent(col.name)};`,
      });
    }
  }

  if (mode === "exact") {
    for (const tk of [...matchedTables].sort()) {
      const refOrder = refOrderByTable.get(tk) ?? [];
      const liveOrder = liveOrderByTable.get(tk) ?? [];
      if (
        refOrder.length === liveOrder.length &&
        refOrder.length > 1 &&
        sameStringSet(liveOrder, refOrder) &&
        !sameStringArray(liveOrder, refOrder)
      ) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "COLUMN_ORDER_DRIFT",
          object: `table:${tk}`,
          message: `Table ${tk} visible column order drifted (live=[${liveOrder.join(", ")}], reference=[${refOrder.join(", ")}])`,
          remediationSql: `-- Align physical column order of ${tk} with reference migrations`,
        });
      }
    }
  }

  return safeExtraColumns;
}

function compareConstraints(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedRelations: ReadonlySet<string>,
  safeExtraColumns: ReadonlySet<string>,
  mode: VerifyMode,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogConstraintInfo>();
  for (const c of live.constraints) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedRelations.has(tk)) liveMap.set(`${tk}.${c.name}`, c);
  }
  const refMap = new Map<string, CatalogConstraintInfo>();
  for (const c of ref.constraints) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedRelations.has(tk)) refMap.set(`${tk}.${c.name}`, c);
  }

  for (const [key, l] of liveMap) {
    const qt = qTable(l.schema, l.table);
    const qcon = quoteIdent(l.name);
    const inRef = refMap.has(key);
    if (!l.enforced) {
      out.push({
        severity: inRef || mode === "exact" ? "error" : extraSeverity,
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${key}`,
        message: `Constraint ${key} is NOT ENFORCED (PG 18 conenforced=false)`,
        remediationSql: `ALTER TABLE ${qt} ALTER CONSTRAINT ${qcon} ENFORCED;`,
      });
    }
    if (!l.validated) {
      out.push({
        severity: inRef || mode === "exact" ? "error" : extraSeverity,
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${key}`,
        message: `Constraint ${key} is NOT VALID (convalidated=false)`,
        remediationSql: `ALTER TABLE ${qt} VALIDATE CONSTRAINT ${qcon};`,
      });
    }
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const qt = qTable(r.schema, r.table);
    const qcon = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_CONSTRAINT",
        object: `constraint:${key}`,
        message: `Constraint ${key} (${r.definition}) is missing or renamed in live database`,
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
      l.deferrable !== r.deferrable ||
      l.initDeferred !== r.initDeferred;
    if (drifted) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_DRIFT",
        object: `constraint:${key}`,
        message: `Constraint ${key} drifted (live="${l.definition}", reference="${r.definition}")`,
        remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${qcon}, ADD CONSTRAINT ${qcon} ${r.definition};`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      const qt = qTable(l.schema, l.table);
      const tk = qualifiedName(l.schema, l.table);
      // In PG 18, `ADD COLUMN c ... NOT NULL DEFAULT ...` creates a first-class `contype = 'n'`
      // constraint. Tolerate that constraint in `compatible` mode when its target column is a
      // safe additive extra column (has a DEFAULT, identity, or generated expression).
      const isSafeExtraColNotNull =
        mode === "compatible" &&
        l.type === "n" &&
        l.columns.length === 1 &&
        l.columns[0] !== undefined &&
        safeExtraColumns.has(`${tk}.${l.columns[0]}`);
      const writeBreaking = l.enforced && !isSafeExtraColNotNull;
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_CONSTRAINT" : "EXTRA_CONSTRAINT",
        object: `constraint:${key}`,
        message: writeBreaking
          ? `Extra enforced constraint ${key} (${l.definition}) exists in live database and may reject existing writes`
          : `Extra constraint ${key} (${l.definition}) exists in live database but not in reference catalog`,
        remediationSql: `ALTER TABLE ${qt} DROP CONSTRAINT ${quoteIdent(l.name)};`,
      });
    }
  }
}

function indexDropRemediation(idx: CatalogIndexInfo, suffix = ""): string {
  if (idx.backsConstraint === true) {
    return `-- Index ${qTable(idx.schema, idx.name)} backs a constraint; use ALTER TABLE ${qTable(idx.schema, idx.table)} DROP CONSTRAINT / REINDEX instead`;
  }
  return `DROP INDEX CONCURRENTLY ${qTable(idx.schema, idx.name)};${suffix}`;
}

function compareIndexes(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogIndexInfo>();
  for (const idx of live.indexes) {
    const tk = qualifiedName(idx.schema, idx.table);
    if (matchedTables.has(tk)) liveMap.set(`${tk}.${idx.name}`, idx);
  }
  const refMap = new Map<string, CatalogIndexInfo>();
  for (const idx of ref.indexes) {
    const tk = qualifiedName(idx.schema, idx.table);
    if (matchedTables.has(tk)) refMap.set(`${tk}.${idx.name}`, idx);
  }

  for (const [key, l] of liveMap) {
    if (!l.valid || !l.ready) {
      const refIdx = refMap.get(key);
      const isUnique = l.unique || refIdx?.unique === true;
      out.push({
        severity: isUnique ? "error" : extraSeverity,
        category: "integrity",
        code: "INVALID_INDEX",
        object: `index:${key}`,
        message: `Index ${key} is invalid or not ready (indisvalid=${l.valid}, indisready=${l.ready})`,
        remediationSql: indexDropRemediation(l),
      });
    }
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_INDEX",
        object: `index:${key}`,
        message: `Index ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `${r.definition};`,
      });
      continue;
    }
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
        object: `index:${key}`,
        message: `Index ${key} drifted (live="${l.definition}", reference="${r.definition}")`,
        remediationSql: indexDropRemediation(l, ` ${r.definition};`),
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      const writeBreaking = l.unique;
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "integrity",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_UNIQUE_INDEX" : "EXTRA_INDEX",
        object: `index:${key}`,
        message: writeBreaking
          ? `Extra unique index ${key} exists in live database and may reject existing writes`
          : `Extra index ${key} exists in live database but not in reference catalog`,
        remediationSql: indexDropRemediation(l),
      });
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
    const tk = qualifiedName(t.schema, t.table);
    if (matchedRelations.has(tk)) liveMap.set(`${tk}.${t.name}`, t);
  }
  const refMap = new Map<string, CatalogTriggerInfo>();
  for (const t of ref.triggers) {
    const tk = qualifiedName(t.schema, t.table);
    if (matchedRelations.has(tk)) refMap.set(`${tk}.${t.name}`, t);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const qt = qTable(r.schema, r.table);
    const qtrg = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${key}`,
        message: `Trigger ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Restore trigger ${qtrg} on ${qt} calling ${r.functionName}()`,
      });
      continue;
    }
    if (l.enabled !== r.enabled) {
      out.push({
        severity: "error",
        category: "security",
        code: "TRIGGER_ENABLED_DRIFT",
        object: `trigger:${key}`,
        message: `Trigger ${key} tgenabled drifted (live="${l.enabled}", reference="${r.enabled}")`,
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
        object: `trigger:${key}`,
        message: `Trigger ${key} definition drifted from reference (${detail})`,
        remediationSql: `-- Recreate trigger ${qtrg} on ${qt} from reference migrations`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      const writeBreaking = l.enabled !== "D";
      out.push({
        severity: writeBreaking ? "error" : extraSeverity,
        category: "security",
        code: writeBreaking ? "INCOMPATIBLE_EXTRA_TRIGGER" : "EXTRA_TRIGGER",
        object: `trigger:${key}`,
        message: writeBreaking
          ? `Extra enabled trigger ${key} exists in live database and alters write behavior`
          : `Extra trigger ${key} exists in live database but not in reference catalog`,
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
    const tk = qualifiedName(p.schema, p.table);
    if (matchedRelations.has(tk)) liveMap.set(`${tk}.${p.name}`, p);
  }
  const refMap = new Map<string, CatalogPolicyInfo>();
  for (const p of ref.policies) {
    const tk = qualifiedName(p.schema, p.table);
    if (matchedRelations.has(tk)) refMap.set(`${tk}.${p.name}`, p);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const qt = qTable(r.schema, r.table);
    const qpol = quoteIdent(r.name);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_POLICY",
        object: `policy:${key}`,
        message: `Policy ${key} exists in reference catalog but is missing in live database`,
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
        object: `policy:${key}`,
        message: `Policy ${key} drifted from reference (live=${l.permissive ? "PERMISSIVE" : "RESTRICTIVE"} ${l.command} roles=[${l.roles.join(",")}] USING ${l.qual ?? "<none>"} WITH CHECK ${l.withCheck ?? "<none>"}; reference=${r.permissive ? "PERMISSIVE" : "RESTRICTIVE"} ${r.command} roles=[${r.roles.join(",")}] USING ${r.qual ?? "<none>"} WITH CHECK ${r.withCheck ?? "<none>"})`,
        remediationSql: `-- Align policy ${qpol} on ${qt} with reference migrations`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_POLICY",
        object: `policy:${key}`,
        message: `Extra policy ${key} exists in live database but not in reference catalog (permissive policies OR together and can bypass RLS)`,
        remediationSql: `DROP POLICY ${quoteIdent(l.name)} ON ${qTable(l.schema, l.table)};`,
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
    if (!ignoreSchemas.has(f.schema)) liveMap.set(fnKey(f), f);
  }
  const refMap = new Map<string, CatalogFunctionInfo>();
  for (const f of ref.functions) {
    if (!ignoreSchemas.has(f.schema)) refMap.set(fnKey(f), f);
  }

  for (const [sig, r] of refMap) {
    const l = liveMap.get(sig);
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
    if (checkFunctionBodies) {
      if (
        l.definition !== undefined &&
        l.definition !== null &&
        r.definition !== undefined &&
        r.definition !== null
      ) {
        const liveNorm = l.definition.replaceAll("\r\n", "\n").trim();
        const refNorm = r.definition.replaceAll("\r\n", "\n").trim();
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
        const liveHash = functionBodySha256(l.source);
        const refHash = functionBodySha256(r.source);
        if (liveHash !== refHash) {
          out.push({
            severity: "error",
            category: "security",
            code: "FUNCTION_BODY_DRIFT",
            object: `function:${sig}`,
            message: `${kindWord} ${sig} body SHA-256 drifted (live=${liveHash}, reference=${refHash})`,
            remediationSql: `-- Re-apply migration defining ${qsig} matching the reference database`,
          });
        }
      }
    }
  }

  for (const [sig, fn] of liveMap) {
    if (!refMap.has(sig)) {
      const securityBearing =
        fn.securityDefiner || fn.publicExecute || Object.values(fn.executeByRole).some(Boolean);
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
): void {
  const liveViews = new Map<string, CatalogViewInfo>();
  for (const v of live.views) {
    if (!isIgnored(v.schema, v.name)) liveViews.set(qualifiedName(v.schema, v.name), v);
  }
  const refViews = new Map<string, CatalogViewInfo>();
  for (const v of ref.views) {
    if (!isIgnored(v.schema, v.name)) refViews.set(qualifiedName(v.schema, v.name), v);
  }

  for (const [key, r] of refViews) {
    const l = liveViews.get(key);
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
  for (const [key, v] of liveViews) {
    if (!refViews.has(key)) {
      const hasSecurityInvoker = v.reloptions.some(
        (o) => o.toLowerCase() === "security_invoker=true",
      );
      const hasRuntimeWrite = Object.values(v.writeByRole ?? {}).some(Boolean);
      const securityBearing = !hasSecurityInvoker || v.hasPublicGrants === true || hasRuntimeWrite;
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
    if (!isIgnored(m.schema, m.name)) liveMvs.set(qualifiedName(m.schema, m.name), m);
  }
  const refMvs = new Map<string, CatalogMatviewInfo>();
  for (const m of ref.matviews) {
    if (!isIgnored(m.schema, m.name)) refMvs.set(qualifiedName(m.schema, m.name), m);
  }

  for (const [key, r] of refMvs) {
    const l = liveMvs.get(key);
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
    if (l.selectByRole !== undefined && r.selectByRole !== undefined) {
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
  }
  for (const [key, m] of liveMvs) {
    if (!refMvs.has(key)) {
      const securityBearing =
        m.hasPublicGrants === true || Object.values(m.selectByRole ?? {}).some(Boolean);
      out.push({
        severity: securityBearing ? "error" : extraSeverity,
        category: "security",
        code: "EXTRA_MATVIEW",
        object: `matview:${key}`,
        message: securityBearing
          ? `Extra materialized view ${key} grants PUBLIC or runtime-role SELECT (materialized views bypass RLS)`
          : `Extra materialized view ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP MATERIALIZED VIEW ${qTable(m.schema, m.name)};`,
      });
    }
  }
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
    const tk = qualifiedName(rw.schema, rw.table);
    if (matchedRelations.has(tk)) liveMap.set(`${tk}.${rw.name}`, rw);
  }
  const refMap = new Map<string, NonNullable<CatalogSnapshot["rules"]>[number]>();
  for (const rw of ref.rules ?? []) {
    const tk = qualifiedName(rw.schema, rw.table);
    if (matchedRelations.has(tk)) refMap.set(`${tk}.${rw.name}`, rw);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const qt = qTable(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_RULE",
        object: `rule:${key}`,
        message: `Rewrite rule ${key} exists in reference catalog but is missing in live database`,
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
        object: `rule:${key}`,
        message: `Rewrite rule ${key} drifted from reference (live enabled=${l.enabled}, reference enabled=${r.enabled})`,
        remediationSql: `-- Align rule ${quoteIdent(r.name)} on ${qt} with reference migrations`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_RULE",
        object: `rule:${key}`,
        message: `Unexpected rewrite rule ${key} exists in live database (rules execute with table-owner privileges)`,
        remediationSql: `DROP RULE ${quoteIdent(l.name)} ON ${qTable(l.schema, l.table)};`,
      });
    }
  }
}

function compareRolesAndAcls(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  checkRoleSettings: boolean,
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
      const ls = normalizeRoleSettings(l.settings);
      const rs = normalizeRoleSettings(r.settings);
      const keys = new Set([...Object.keys(ls), ...Object.keys(rs)]);
      for (const k of [...keys].sort()) {
        if (ls[k] !== rs[k]) {
          out.push({
            severity: "error",
            category: "security",
            code: "ROLE_SETTINGS_DRIFT",
            object: `role:${name}.${k}`,
            message: `Role "${name}" setting "${k}" drifted (live=${JSON.stringify(ls[k] ?? null)}, reference=${JSON.stringify(rs[k] ?? null)})`,
            remediationSql:
              rs[k] !== undefined
                ? `ALTER ROLE ${qr} SET ${quoteIdent(k)} = ${sqlStringLiteral(rs[k])};`
                : `ALTER ROLE ${qr} RESET ${quoteIdent(k)};`,
          });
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
              ? `-- Run against target DB: ALTER DATABASE "<database_name>" SET ${quoteIdent(k)} = ${sqlStringLiteral(rdb[k])};`
              : `-- Run against target DB: ALTER DATABASE "<database_name>" RESET ${quoteIdent(k)};`,
        });
      }
    }
  }

  const liveMemberList = live.trackedMemberships ?? live.runtimeMemberships;
  const refMemberList = ref.trackedMemberships ?? ref.runtimeMemberships;
  const liveMembers = new Map<string, CatalogRoleMembershipInfo>(
    liveMemberList.map((m) => [`${m.member}->${m.granted}`, m]),
  );
  const refMembers = new Map<string, CatalogRoleMembershipInfo>(
    refMemberList.map((m) => [`${m.member}->${m.granted}`, m]),
  );
  for (const [key, m] of liveMembers) {
    const r = refMembers.get(key);
    if (r === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_ROLE_MEMBERSHIP",
        object: `role:${key}`,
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
        object: `role:${key}`,
        message: `Role membership ${key} options drifted (live admin=${m.adminOption}/inherit=${m.inheritOption}/set=${m.setOption}, reference admin=${r.adminOption}/inherit=${r.inheritOption}/set=${r.setOption})`,
        remediationSql: `-- Align GRANT ${quoteIdent(r.granted)} TO ${quoteIdent(r.member)} WITH ADMIN/INHERIT/SET options`,
      });
    }
  }
  for (const [key, m] of refMembers) {
    if (!liveMembers.has(key)) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE_MEMBERSHIP",
        object: `role:${key}`,
        message: `Role "${m.member}" is missing reference membership in "${m.granted}"`,
        remediationSql: `GRANT ${quoteIdent(m.granted)} TO ${quoteIdent(m.member)};`,
      });
    }
  }

  const defAclKey = (d: (typeof live.defaultAcls)[number]): string =>
    `${d.role}:${d.schema ?? "*"}:${d.objType}`;
  const liveDefAcls = new Map(live.defaultAcls.map((d) => [defAclKey(d), d]));
  const refDefAcls = new Map(ref.defaultAcls.map((d) => [defAclKey(d), d]));
  for (const [key, r] of refDefAcls) {
    const l = liveDefAcls.get(key);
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
        object: `default_acl:${key}`,
        message: `Default ACL ${key} drifted (live=${l === undefined ? "<missing>" : `${l.acl} pubExec=${l.grantsPublicExecute}`}, reference=${r.acl} pubExec=${r.grantsPublicExecute})`,
        remediationSql:
          r.objType === "f" && !r.grantsPublicExecute
            ? `ALTER DEFAULT PRIVILEGES FOR ROLE ${quoteIdent(r.role)} ${inSchema}REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;`
            : `-- Align pg_default_acl entry ${key} with reference migrations`,
      });
    }
  }
  for (const [key, l] of liveDefAcls) {
    if (!refDefAcls.has(key)) {
      out.push({
        severity: "error",
        category: "security",
        code: "DEFAULT_ACL_DRIFT",
        object: `default_acl:${key}`,
        message: `Extra default ACL ${key} (${l.acl}, pubExec=${l.grantsPublicExecute}) exists in live database`,
        remediationSql: `-- Remove unexpected pg_default_acl entry ${key}`,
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

function comparePrivileges(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  ignoreSchemas: ReadonlySet<string>,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const liveRoleNames = new Set(live.roles.map((r) => r.name));
  const refTableOwners = new Map(ref.tables.map((t) => [qualifiedName(t.schema, t.name), t.owner]));
  const liveTableOwners = new Map(
    live.tables.map((t) => [qualifiedName(t.schema, t.name), t.owner]),
  );
  const tableCoords = new Map(
    [...ref.tables, ...live.tables].map((t) => [
      qualifiedName(t.schema, t.name),
      { schema: t.schema, name: t.name },
    ]),
  );
  const refColsByTable = new Map<string, Set<string>>();
  for (const c of ref.columns) {
    const tk = qualifiedName(c.schema, c.table);
    let set = refColsByTable.get(tk);
    if (set === undefined) {
      set = new Set();
      refColsByTable.set(tk, set);
    }
    set.add(c.name);
  }
  const liveColsByTable = new Map<string, Set<string>>();
  for (const c of live.columns) {
    const tk = qualifiedName(c.schema, c.table);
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

  const allTableKeys = new Set([
    ...Object.keys(ref.privileges.tablePrivs),
    ...Object.keys(live.privileges.tablePrivs),
    ...Object.keys(ref.privileges.columnPrivs),
    ...Object.keys(live.privileges.columnPrivs),
  ]);
  for (const tk of [...allTableKeys].sort()) {
    if (!matchedTables.has(tk)) continue;
    const coords = tableCoords.get(tk);
    const qt = coords !== undefined ? qTable(coords.schema, coords.name) : tk;
    const refByRole = ref.privileges.tablePrivs[tk] ?? {};
    const liveByRole = live.privileges.tablePrivs[tk] ?? {};
    const liveColByRole = live.privileges.columnPrivs[tk] ?? {};
    const refColByRole = ref.privileges.columnPrivs[tk] ?? {};
    const refOwner = refTableOwners.get(tk);
    const liveOwner = liveTableOwners.get(tk);
    const refCols = refColsByTable.get(tk) ?? new Set<string>();
    const liveCols = liveColsByTable.get(tk) ?? new Set<string>();

    const roles = new Set([
      ...Object.keys(refByRole),
      ...Object.keys(liveByRole),
      ...Object.keys(refColByRole),
      ...Object.keys(liveColByRole),
    ]);
    for (const role of [...roles].sort()) {
      if (role === refOwner && role === liveOwner) continue;
      const liveFlags = liveByRole[role] ?? {};
      const refFlags = refByRole[role] ?? {};
      const qr = quoteIdent(role);

      for (const priv of TABLE_PRIVS) {
        const liveHas = liveFlags[priv] === true;
        const refHas = refFlags[priv] === true;
        if (liveHas && !refHas) {
          out.push({
            severity: "error",
            category: "security",
            code: "TABLE_PRIVILEGE_ESCALATION",
            object: `table:${tk}:${role}`,
            message: `Role "${role}" holds escalated ${priv} privilege on ${tk} not present in reference catalog`,
            remediationSql: `REVOKE ${priv} ON TABLE ${qt} FROM ${qr};`,
          });
        } else if (!liveHas && refHas && liveRoleNames.has(role)) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_TABLE_PRIVILEGE",
            object: `table:${tk}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${tk}`,
            remediationSql: `GRANT ${priv} ON TABLE ${qt} TO ${qr};`,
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
          if (mode === "compatible" && wholeTableLive && wholeTableRef && !refCols.has(col)) {
            return false;
          }
          return true;
        });
        const missing = liveRoleNames.has(role)
          ? [...refSet].filter((col) => !liveSet.has(col) && liveCols.has(col))
          : [];

        if (escalated.length > 0) {
          out.push({
            severity: "error",
            category: "security",
            code: "COLUMN_PRIVILEGE_ESCALATION",
            object: `column:${tk}.${escalated.join(",")}:${role}`,
            message: `Role "${role}" holds escalated ${priv} privilege on ${tk} column(s) [${escalated.join(", ")}]`,
            remediationSql: `REVOKE ${priv} (${escalated.map(quoteIdent).join(", ")}) ON TABLE ${qt} FROM ${qr};`,
          });
        }
        if (missing.length > 0) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_COLUMN_PRIVILEGE",
            object: `column:${tk}.${missing.join(",")}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${tk} column(s) [${missing.join(", ")}]`,
            remediationSql: `GRANT ${priv} (${missing.map(quoteIdent).join(", ")}) ON TABLE ${qt} TO ${qr};`,
          });
        }
      }
    }
  }
}

/**
 * Pure structural & security diff between a live PG 18 catalog snapshot and a
 * reference catalog snapshot produced by running the canonical SQL migrations.
 */
export function diffCatalogSnapshots(
  live: CatalogSnapshot,
  reference: CatalogSnapshot,
  options?: CatalogDiffOptions,
): CatalogDiffReport {
  const mode: VerifyMode = options?.mode ?? "exact";
  const extraSeverity: VerifySeverity = mode === "exact" ? "error" : "warning";
  const ignoreSchemas = new Set(options?.ignoreSchemas ?? []);
  const ignoreTables = normalizeTableSet(options?.ignoreTables, options?.defaultSchema ?? "public");
  const ignoreOwners = options?.ignoreOwners === true;
  const checkFunctionBodies = options?.checkFunctionBodies ?? true;
  const checkComments = options?.checkComments ?? true;
  const checkRoleSettings = options?.checkRoleSettings ?? true;

  const isIgnored = (schema: string, name: string): boolean =>
    ignoreSchemas.has(schema) || ignoreTables.has(qualifiedName(schema, name));

  const liveTables = new Map<string, CatalogTableInfo>();
  for (const t of live.tables) {
    if (!isIgnored(t.schema, t.name)) liveTables.set(qualifiedName(t.schema, t.name), t);
  }
  const refTables = new Map<string, CatalogTableInfo>();
  for (const t of reference.tables) {
    if (!isIgnored(t.schema, t.name)) refTables.set(qualifiedName(t.schema, t.name), t);
  }

  const diagnostics: VerifyDiagnostic[] = [];
  compareSchemas(live, reference, ignoreSchemas, extraSeverity, ignoreOwners, diagnostics);
  const matched = new Set(
    compareTables(liveTables, refTables, extraSeverity, checkComments, ignoreOwners, diagnostics),
  );
  const matchedPartitions = comparePartitions(
    live.partitions,
    reference.partitions,
    isIgnored,
    extraSeverity,
    diagnostics,
  );
  const matchedRelations = new Set([...matched, ...matchedPartitions]);

  const safeExtraColumns = compareColumns(
    live,
    reference,
    matched,
    mode,
    extraSeverity,
    diagnostics,
  );
  compareConstraints(
    live,
    reference,
    matchedRelations,
    safeExtraColumns,
    mode,
    extraSeverity,
    diagnostics,
  );
  compareIndexes(live, reference, matchedRelations, extraSeverity, diagnostics);
  compareTriggers(live, reference, matchedRelations, extraSeverity, diagnostics);
  compareRules(live, reference, matchedRelations, diagnostics);
  comparePolicies(live, reference, matchedRelations, diagnostics);
  compareFunctions(
    live,
    reference,
    ignoreSchemas,
    checkFunctionBodies,
    extraSeverity,
    ignoreOwners,
    diagnostics,
  );
  compareViewsAndMatviews(live, reference, isIgnored, extraSeverity, ignoreOwners, diagnostics);
  compareRolesAndAcls(live, reference, checkRoleSettings, diagnostics);
  comparePrivileges(live, reference, matched, ignoreSchemas, mode, diagnostics);

  return buildDiffReport(mode, diagnostics);
}
