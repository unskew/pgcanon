/**
 * Core invariant: Pure, zero-I/O catalog snapshot diff engine comparing a live
 * PostgreSQL 18+ `CatalogSnapshot` against a reference `CatalogSnapshot` (built
 * from ordered SQL migrations or a golden database). Zero `pg` or filesystem
 * imports; every diagnostic is deterministic, sorted, and carries actionable
 * remediation SQL.
 */

import {
  type CatalogConstraintInfo,
  type CatalogFunctionInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogRoleInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  qualifiedName,
} from "./catalog-types.js";
import {
  functionBodySha256,
  type VerifyDiagnostic,
  type VerifySeverity,
} from "./verify-checks-security.js";
import type { VerifyMode } from "./verify-schema.js";

export interface CatalogDiffOptions {
  readonly mode?: VerifyMode | undefined;
  readonly ignoreSchemas?: readonly string[] | undefined;
  readonly ignoreTables?: readonly string[] | undefined;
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

function compareTables(
  liveTables: ReadonlyMap<string, CatalogTableInfo>,
  refTables: ReadonlyMap<string, CatalogTableInfo>,
  extraSeverity: VerifySeverity,
  checkComments: boolean,
  out: VerifyDiagnostic[],
): string[] {
  const matched: string[] = [];

  for (const [key, ref] of refTables) {
    const live = liveTables.get(key);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${key}`,
        message: `Table ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Apply the migration creating table ${key}`,
      });
      continue;
    }
    matched.push(key);

    if (live.owner !== ref.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "TABLE_OWNER_DRIFT",
        object: `table:${key}`,
        message: `Table ${key} owner drifted (live="${live.owner}", reference="${ref.owner}")`,
        remediationSql: `ALTER TABLE ${key} OWNER TO ${ref.owner};`,
      });
    }
    if (ref.rlsEnabled && !live.rlsEnabled) {
      out.push({
        severity: "error",
        category: "security",
        code: "RLS_DISABLED",
        object: `table:${key}`,
        message: `Table ${key} has ROW LEVEL SECURITY disabled (reference has RLS enabled)`,
        remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY;`,
      });
    }
    if (ref.rlsForced && !live.rlsForced) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FORCE_RLS",
        object: `table:${key}`,
        message: `Table ${key} is missing FORCE ROW LEVEL SECURITY (reference has rlsForced=true)`,
        remediationSql: `ALTER TABLE ${key} FORCE ROW LEVEL SECURITY;`,
      });
    }
    if (!ref.hasPublicGrants && live.hasPublicGrants) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct privileges to PUBLIC (reference has none)`,
        remediationSql: `REVOKE ALL ON TABLE ${key} FROM PUBLIC;`,
      });
    }
    if (live.isPartitioned !== ref.isPartitioned) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "TABLE_PARTITION_MISMATCH",
        object: `table:${key}`,
        message: `Table ${key} partitioning mismatch (live=${live.isPartitioned}, reference=${ref.isPartitioned})`,
        remediationSql: `-- Align partitioning of ${key} with the reference migration`,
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
            ? `COMMENT ON TABLE ${key} IS NULL;`
            : `COMMENT ON TABLE ${key} IS ${sqlStringLiteral(ref.comment)};`,
      });
    }
  }

  for (const key of liveTables.keys()) {
    if (!refTables.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "security",
        code: "EXTRA_TABLE",
        object: `table:${key}`,
        message: `Extra table ${key} exists in live database but not in reference catalog`,
        remediationSql: `-- Confirm whether ${key} belongs in migrations or lock it down / drop it`,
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
): void {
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
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_PARTITION",
        object: `partition:${key}`,
        message: `Partition ${key} of ${qualifiedName(ref.parentSchema, ref.parentName)} is missing in live database`,
        remediationSql: `-- Recreate partition ${key} from reference migrations`,
      });
      continue;
    }
    if ((ref.rlsEnabled && !live.rlsEnabled) || (ref.rlsForced && !live.rlsForced)) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_RLS_REGRESSION",
        object: `partition:${key}`,
        message: `Partition ${key} RLS regressed (live enabled=${live.rlsEnabled}/forced=${live.rlsForced}, reference enabled=${ref.rlsEnabled}/forced=${ref.rlsForced})`,
        remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY;`,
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
        remediationSql: `REVOKE ALL ON TABLE ${key} FROM ${escalated.join(", ")};`,
      });
    }
  }

  for (const key of liveMap.keys()) {
    if (!refMap.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_PARTITION",
        object: `partition:${key}`,
        message: `Extra partition ${key} exists in live database but not in reference catalog`,
        remediationSql: `-- Verify partition ${key} matches retention/migration policy`,
      });
    }
  }
}

function compareColumns(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, (typeof live.columns)[number]>();
  for (const c of live.columns) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) liveMap.set(`${tk}.${c.name}`, c);
  }
  const refMap = new Map<string, (typeof ref.columns)[number]>();
  for (const c of ref.columns) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) refMap.set(`${tk}.${c.name}`, c);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const tk = qualifiedName(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_COLUMN",
        object: `column:${key}`,
        message: `Column ${key} (${r.pgType}) exists in reference catalog but is missing in live database`,
        remediationSql: `-- Add missing column ${r.name} (${r.pgType}) to ${tk}`,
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
        remediationSql: `ALTER TABLE ${tk} ALTER COLUMN ${r.name} TYPE ${r.pgType};`,
      });
    }
    if (l.notNull !== r.notNull) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_NOT_NULL_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} NOT NULL drifted (live=${l.notNull}, reference=${r.notNull})`,
        remediationSql: `ALTER TABLE ${tk} ALTER COLUMN ${r.name} ${r.notNull ? "SET" : "DROP"} NOT NULL;`,
      });
    }
    if (l.hasDefault !== r.hasDefault) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_DEFAULT_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} DEFAULT presence drifted (live=${l.hasDefault}, reference=${r.hasDefault})`,
        remediationSql: r.hasDefault
          ? `-- Restore DEFAULT on ${tk}.${r.name} from reference migrations`
          : `ALTER TABLE ${tk} ALTER COLUMN ${r.name} DROP DEFAULT;`,
      });
    }
    if (l.generated !== r.generated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "COLUMN_GENERATED_DRIFT",
        object: `column:${key}`,
        message: `Column ${key} generated flag drifted (live=${l.generated}, reference=${r.generated})`,
        remediationSql: `-- Align generated expression for ${tk}.${r.name} with reference migrations`,
      });
    }
  }

  for (const key of liveMap.keys()) {
    if (!refMap.has(key)) {
      const col = liveMap.get(key);
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_COLUMN",
        object: `column:${key}`,
        message: `Extra column ${key} exists in live database but not in reference catalog`,
        remediationSql:
          col !== undefined
            ? `ALTER TABLE ${qualifiedName(col.schema, col.table)} DROP COLUMN ${col.name};`
            : `-- Remove or migrate extra column ${key}`,
      });
    }
  }
}

function compareConstraints(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogConstraintInfo>();
  for (const c of live.constraints) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) liveMap.set(`${tk}.${c.name}`, c);
  }
  const refMap = new Map<string, CatalogConstraintInfo>();
  for (const c of ref.constraints) {
    const tk = qualifiedName(c.schema, c.table);
    if (matchedTables.has(tk)) refMap.set(`${tk}.${c.name}`, c);
  }

  for (const [key, l] of liveMap) {
    const tk = qualifiedName(l.schema, l.table);
    if (!l.enforced) {
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${key}`,
        message: `Constraint ${key} is NOT ENFORCED (PG 18 conenforced=false)`,
        remediationSql: `ALTER TABLE ${tk} ALTER CONSTRAINT ${l.name} ENFORCED;`,
      });
    }
    if (!l.validated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${key}`,
        message: `Constraint ${key} is NOT VALID (convalidated=false)`,
        remediationSql: `ALTER TABLE ${tk} VALIDATE CONSTRAINT ${l.name};`,
      });
    }
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const tk = qualifiedName(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_CONSTRAINT",
        object: `constraint:${key}`,
        message: `Constraint ${key} (${r.definition}) is missing or renamed in live database`,
        remediationSql: `-- Restore constraint ${r.name} on ${tk}: ${r.definition}`,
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
        remediationSql: `ALTER TABLE ${tk} DROP CONSTRAINT ${r.name}, ADD CONSTRAINT ${r.name} ${r.definition};`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      const tk = qualifiedName(l.schema, l.table);
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_CONSTRAINT",
        object: `constraint:${key}`,
        message: `Extra constraint ${key} (${l.definition}) exists in live database but not in reference catalog`,
        remediationSql: `ALTER TABLE ${tk} DROP CONSTRAINT ${l.name};`,
      });
    }
  }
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
        remediationSql: `DROP INDEX CONCURRENTLY ${l.schema}.${l.name};`,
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
        remediationSql: `DROP INDEX CONCURRENTLY ${r.schema}.${r.name}; ${r.definition};`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_INDEX",
        object: `index:${key}`,
        message: `Extra index ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP INDEX CONCURRENTLY ${l.schema}.${l.name};`,
      });
    }
  }
}

function compareTriggers(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogTriggerInfo>();
  for (const t of live.triggers) {
    const tk = qualifiedName(t.schema, t.table);
    if (matchedTables.has(tk)) liveMap.set(`${tk}.${t.name}`, t);
  }
  const refMap = new Map<string, CatalogTriggerInfo>();
  for (const t of ref.triggers) {
    const tk = qualifiedName(t.schema, t.table);
    if (matchedTables.has(tk)) refMap.set(`${tk}.${t.name}`, t);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const tk = qualifiedName(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${key}`,
        message: `Trigger ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Restore trigger ${r.name} on ${tk} calling ${r.functionName}()`,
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
        remediationSql: `ALTER TABLE ${tk} ENABLE${r.enabled === "A" ? " ALWAYS" : ""} TRIGGER ${r.name};`,
      });
    }
    const drifted =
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
      out.push({
        severity: "error",
        category: "security",
        code: "TRIGGER_DEFINITION_DRIFT",
        object: `trigger:${key}`,
        message: `Trigger ${key} definition drifted from reference (live=${l.timing} ${l.level} [${l.events.join(",")}] -> ${l.functionName}, reference=${r.timing} ${r.level} [${r.events.join(",")}] -> ${r.functionName})`,
        remediationSql: `-- Recreate trigger ${r.name} on ${tk} from reference migrations`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      const tk = qualifiedName(l.schema, l.table);
      out.push({
        severity: extraSeverity,
        category: "security",
        code: "EXTRA_TRIGGER",
        object: `trigger:${key}`,
        message: `Extra trigger ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP TRIGGER ${l.name} ON ${tk};`,
      });
    }
  }
}

function comparePolicies(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  matchedTables: ReadonlySet<string>,
  extraSeverity: VerifySeverity,
  out: VerifyDiagnostic[],
): void {
  const liveMap = new Map<string, CatalogPolicyInfo>();
  for (const p of live.policies) {
    const tk = qualifiedName(p.schema, p.table);
    if (matchedTables.has(tk)) liveMap.set(`${tk}.${p.name}`, p);
  }
  const refMap = new Map<string, CatalogPolicyInfo>();
  for (const p of ref.policies) {
    const tk = qualifiedName(p.schema, p.table);
    if (matchedTables.has(tk)) refMap.set(`${tk}.${p.name}`, p);
  }

  for (const [key, r] of refMap) {
    const l = liveMap.get(key);
    const tk = qualifiedName(r.schema, r.table);
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_POLICY",
        object: `policy:${key}`,
        message: `Policy ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Recreate policy ${r.name} on ${tk} from reference migrations`,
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
        remediationSql: `-- Align policy ${r.name} on ${tk} with reference migrations`,
      });
    }
  }

  for (const [key, l] of liveMap) {
    if (!refMap.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "security",
        code: "EXTRA_POLICY",
        object: `policy:${key}`,
        message: `Extra policy ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP POLICY ${l.name} ON ${qualifiedName(l.schema, l.table)};`,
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
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FUNCTION",
        object: `function:${sig}`,
        message: `Function ${sig} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration defining ${sig}`,
      });
      continue;
    }
    if (l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_OWNER_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `ALTER FUNCTION ${sig} OWNER TO ${r.owner};`,
      });
    }
    if (l.securityDefiner !== r.securityDefiner) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_SECURITY_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} security attribute drifted (live=${l.securityDefiner ? "DEFINER" : "INVOKER"}, reference=${r.securityDefiner ? "DEFINER" : "INVOKER"})`,
        remediationSql: `ALTER FUNCTION ${sig} SECURITY ${r.securityDefiner ? "DEFINER" : "INVOKER"};`,
      });
    }
    if (l.language !== r.language) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_LANGUAGE_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} language drifted (live="${l.language}", reference="${r.language}")`,
        remediationSql: `-- Re-apply migration defining ${sig} with LANGUAGE ${r.language}`,
      });
    }
    if (!sameStringSet(l.proconfig, r.proconfig)) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_CONFIG_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} proconfig drifted (live=[${l.proconfig.join(", ")}], reference=[${r.proconfig.join(", ")}])`,
        remediationSql: `-- Align function ${sig} configuration settings with reference migrations`,
      });
    }
    if (l.publicExecute !== r.publicExecute) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_PUBLIC_EXECUTE_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} PUBLIC EXECUTE drifted (live=${l.publicExecute}, reference=${r.publicExecute})`,
        remediationSql: r.publicExecute
          ? `GRANT EXECUTE ON FUNCTION ${sig} TO PUBLIC;`
          : `REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC;`,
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
          message: `Function ${sig} EXECUTE for role "${role}" drifted (live=${liveCan}, reference=${refCan})`,
          remediationSql: refCan
            ? `GRANT EXECUTE ON FUNCTION ${sig} TO ${role};`
            : `REVOKE EXECUTE ON FUNCTION ${sig} FROM ${role};`,
        });
      }
    }
    if (checkFunctionBodies) {
      const liveHash = functionBodySha256(l.source);
      const refHash = functionBodySha256(r.source);
      if (liveHash !== refHash) {
        out.push({
          severity: "error",
          category: "security",
          code: "FUNCTION_BODY_DRIFT",
          object: `function:${sig}`,
          message: `Function ${sig} body SHA-256 drifted (live=${liveHash}, reference=${refHash})`,
          remediationSql: `-- Re-apply migration defining ${sig} matching the reference database`,
        });
      }
    }
  }

  for (const sig of liveMap.keys()) {
    if (!refMap.has(sig)) {
      out.push({
        severity: extraSeverity,
        category: "security",
        code: "EXTRA_FUNCTION",
        object: `function:${sig}`,
        message: `Extra function ${sig} exists in live database but not in reference catalog`,
        remediationSql: `REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC; -- or drop if unintended`,
      });
    }
  }
}

function compareViewsAndMatviews(
  live: CatalogSnapshot,
  ref: CatalogSnapshot,
  isIgnored: (schema: string, name: string) => boolean,
  extraSeverity: VerifySeverity,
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
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_VIEW",
        object: `view:${key}`,
        message: `View ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration creating view ${key}`,
      });
      continue;
    }
    if (l.owner !== r.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_OWNER_DRIFT",
        object: `view:${key}`,
        message: `View ${key} owner drifted (live="${l.owner}", reference="${r.owner}")`,
        remediationSql: `ALTER VIEW ${key} OWNER TO ${r.owner};`,
      });
    }
    if (!sameStringSet(l.reloptions, r.reloptions)) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_OPTIONS_DRIFT",
        object: `view:${key}`,
        message: `View ${key} reloptions drifted (live=[${l.reloptions.join(", ")}], reference=[${r.reloptions.join(", ")}])`,
        remediationSql: `-- Align view ${key} options (e.g. security_invoker) with reference migrations`,
      });
    }
  }
  for (const key of liveViews.keys()) {
    if (!refViews.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "integrity",
        code: "EXTRA_VIEW",
        object: `view:${key}`,
        message: `Extra view ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP VIEW ${key};`,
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
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_MATVIEW",
        object: `matview:${key}`,
        message: `Materialized view ${key} exists in reference catalog but is missing in live database`,
        remediationSql: `-- Re-apply migration creating materialized view ${key}`,
      });
      continue;
    }
    if (!sameStringSet(l.referencedTables, r.referencedTables)) {
      out.push({
        severity: "error",
        category: "security",
        code: "MATVIEW_REFS_DRIFT",
        object: `matview:${key}`,
        message: `Materialized view ${key} referenced tables drifted (live=[${l.referencedTables.join(", ")}], reference=[${r.referencedTables.join(", ")}])`,
        remediationSql: `-- Align materialized view ${key} definition with reference migrations`,
      });
    }
  }
  for (const key of liveMvs.keys()) {
    if (!refMvs.has(key)) {
      out.push({
        severity: extraSeverity,
        category: "security",
        code: "EXTRA_MATVIEW",
        object: `matview:${key}`,
        message: `Extra materialized view ${key} exists in live database but not in reference catalog`,
        remediationSql: `DROP MATERIALIZED VIEW ${key};`,
      });
    }
  }
}

function normalizeRoleSettings(settings: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(settings)) {
    out[k.toLowerCase()] = v.toLowerCase();
  }
  return out;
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
    if (l === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE",
        object: `role:${name}`,
        message: `Role "${name}" exists in reference catalog but is missing in live database`,
        remediationSql: `CREATE ROLE ${name} ${r.login ? "LOGIN" : "NOLOGIN"} ${r.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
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
        remediationSql: `ALTER ROLE ${name} WITH ${r.login ? "LOGIN" : "NOLOGIN"} ${r.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"} ${r.superuser ? "SUPERUSER" : "NOSUPERUSER"} ${r.createRole ? "CREATEROLE" : "NOCREATEROLE"} ${r.createDb ? "CREATEDB" : "NOCREATEDB"} ${r.replication ? "REPLICATION" : "NOREPLICATION"};`,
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
                ? `ALTER ROLE ${name} SET ${k} = ${sqlStringLiteral(rs[k])};`
                : `ALTER ROLE ${name} RESET ${k};`,
          });
        }
      }
    }
  }

  const liveMembers = new Set(live.runtimeMemberships.map((m) => `${m.member}->${m.granted}`));
  const refMembers = new Set(ref.runtimeMemberships.map((m) => `${m.member}->${m.granted}`));
  for (const m of live.runtimeMemberships) {
    if (!refMembers.has(`${m.member}->${m.granted}`)) {
      out.push({
        severity: "error",
        category: "security",
        code: "EXTRA_ROLE_MEMBERSHIP",
        object: `role:${m.member}->${m.granted}`,
        message: `Runtime role "${m.member}" holds unexpected membership in "${m.granted}"`,
        remediationSql: `REVOKE ${m.granted} FROM ${m.member};`,
      });
    }
  }
  for (const m of ref.runtimeMemberships) {
    if (!liveMembers.has(`${m.member}->${m.granted}`)) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE_MEMBERSHIP",
        object: `role:${m.member}->${m.granted}`,
        message: `Runtime role "${m.member}" is missing reference membership in "${m.granted}"`,
        remediationSql: `GRANT ${m.granted} TO ${m.member};`,
      });
    }
  }

  const liveDefAcls = new Map(live.defaultAcls.map((d) => [`${d.role}:${d.objType}`, d]));
  const refDefAcls = new Map(ref.defaultAcls.map((d) => [`${d.role}:${d.objType}`, d]));
  for (const [key, r] of refDefAcls) {
    const l = liveDefAcls.get(key);
    if (l === undefined || l.grantsPublicExecute !== r.grantsPublicExecute || l.acl !== r.acl) {
      out.push({
        severity: "error",
        category: "security",
        code: "DEFAULT_ACL_DRIFT",
        object: `default_acl:${key}`,
        message: `Default ACL ${key} drifted (live=${l === undefined ? "<missing>" : `${l.acl} pubExec=${l.grantsPublicExecute}`}, reference=${r.acl} pubExec=${r.grantsPublicExecute})`,
        remediationSql:
          r.objType === "f" && !r.grantsPublicExecute
            ? `ALTER DEFAULT PRIVILEGES FOR ROLE ${r.role} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;`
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
    if (l === undefined || l.acl !== r.acl) {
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
        remediationSql: `REVOKE ALL ON PARAMETER ${name} FROM PUBLIC;`,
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

  for (const [role, refSchemas] of Object.entries(ref.privileges.schemaCreate)) {
    if (!liveRoleNames.has(role)) continue;
    const liveSchemas = live.privileges.schemaCreate[role] ?? {};
    for (const [schema, refHas] of Object.entries(refSchemas)) {
      if (ignoreSchemas.has(schema)) continue;
      const liveHas = liveSchemas[schema] === true;
      if (liveHas && !refHas) {
        out.push({
          severity: "error",
          category: "security",
          code: "SCHEMA_CREATE_ESCALATION",
          object: `schema:${schema}:${role}`,
          message: `Role "${role}" holds CREATE on schema "${schema}" not present in reference catalog`,
          remediationSql: `REVOKE CREATE ON SCHEMA ${schema} FROM ${role};`,
        });
      } else if (!liveHas && refHas) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_SCHEMA_CREATE",
          object: `schema:${schema}:${role}`,
          message: `Role "${role}" is missing reference CREATE privilege on schema "${schema}"`,
          remediationSql: `GRANT CREATE ON SCHEMA ${schema} TO ${role};`,
        });
      }
    }
  }

  for (const [tk, refByRole] of Object.entries(ref.privileges.tablePrivs)) {
    if (!matchedTables.has(tk)) continue;
    const liveByRole = live.privileges.tablePrivs[tk] ?? {};
    const liveColByRole = live.privileges.columnPrivs[tk] ?? {};
    const refColByRole = ref.privileges.columnPrivs[tk] ?? {};
    const refOwner = refTableOwners.get(tk);
    const liveOwner = liveTableOwners.get(tk);
    const refCols = refColsByTable.get(tk) ?? new Set<string>();
    const liveCols = liveColsByTable.get(tk) ?? new Set<string>();

    for (const [role, refFlags] of Object.entries(refByRole)) {
      if (!liveRoleNames.has(role)) continue;
      if (role === refOwner && role === liveOwner) continue;
      const liveFlags = liveByRole[role] ?? {};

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
            remediationSql: `REVOKE ${priv} ON TABLE ${tk} FROM ${role};`,
          });
        } else if (!liveHas && refHas) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_TABLE_PRIVILEGE",
            object: `table:${tk}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${tk}`,
            remediationSql: `GRANT ${priv} ON TABLE ${tk} TO ${role};`,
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
        const missing = [...refSet].filter((col) => !liveSet.has(col) && liveCols.has(col));

        if (escalated.length > 0) {
          out.push({
            severity: "error",
            category: "security",
            code: "COLUMN_PRIVILEGE_ESCALATION",
            object: `column:${tk}.${escalated.join(",")}:${role}`,
            message: `Role "${role}" holds escalated ${priv} privilege on ${tk} column(s) [${escalated.join(", ")}]`,
            remediationSql: `REVOKE ${priv} (${escalated.join(", ")}) ON TABLE ${tk} FROM ${role};`,
          });
        }
        if (missing.length > 0) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_COLUMN_PRIVILEGE",
            object: `column:${tk}.${missing.join(",")}:${role}`,
            message: `Role "${role}" is missing reference ${priv} privilege on ${tk} column(s) [${missing.join(", ")}]`,
            remediationSql: `GRANT ${priv} (${missing.join(", ")}) ON TABLE ${tk} TO ${role};`,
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
  const ignoreTables = normalizeTableSet(options?.ignoreTables, "public");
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
  const matched = new Set(
    compareTables(liveTables, refTables, extraSeverity, checkComments, diagnostics),
  );

  comparePartitions(live.partitions, reference.partitions, isIgnored, extraSeverity, diagnostics);
  compareColumns(live, reference, matched, extraSeverity, diagnostics);
  compareConstraints(live, reference, matched, extraSeverity, diagnostics);
  compareIndexes(live, reference, matched, extraSeverity, diagnostics);
  compareTriggers(live, reference, matched, extraSeverity, diagnostics);
  comparePolicies(live, reference, matched, extraSeverity, diagnostics);
  compareFunctions(live, reference, ignoreSchemas, checkFunctionBodies, extraSeverity, diagnostics);
  compareViewsAndMatviews(live, reference, isIgnored, extraSeverity, diagnostics);
  compareRolesAndAcls(live, reference, checkRoleSettings, diagnostics);
  comparePrivileges(live, reference, matched, ignoreSchemas, mode, diagnostics);

  return buildDiffReport(mode, diagnostics);
}
