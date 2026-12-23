/**
 * Core invariant: Pure, zero-I/O shared helper predicates and formatting
 * primitives for `@pgcanon/verify` catalog comparison modules.
 */

import {
  type CatalogIndexInfo,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";

export const PG_IDENT_PART = `(?:"(?:""|[^"])+"|[a-z_][a-z0-9_$]*)`;

export function sameStringArray(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function sameStringSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sameStringArray(sa, sb);
}

export function canonicalAcl(acl: string): string {
  return [...parsePgTextArray(acl)].sort().join(",");
}

export function qTable(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

/** Table names from an option such as `ignoreTables`; a bare name means `defaultSchema`. */
export function normalizeTableSet(
  entries: readonly string[] | undefined,
  defaultSchema: string,
): Set<string> {
  const names = (entries ?? []).map((raw) => raw.trim()).filter((raw) => raw !== "");
  return new Set(names.map((raw) => (raw.includes(".") ? raw : qualifiedName(defaultSchema, raw))));
}

export function triggerEnableClause(enabled: string): string {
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

export function sqlStringLiteral(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

/**
 * Collision-free structured identity key for internal catalog comparison maps
 * so dotted PostgreSQL identifiers never collapse onto the same map entry.
 */
export function tupleKey(...parts: readonly string[]): string {
  return JSON.stringify(parts);
}

export function formatReplicaIdentitySql(mode: "d" | "n" | "f" | "i"): string {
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

export function formatReplicaIdentityLabel(mode: "d" | "n" | "f" | "i"): string {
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

export function isExpressionIndex(idx: CatalogIndexInfo): boolean {
  return (
    idx.hasExpressions === true || idx.columns.length === 0 || idx.columns.some((c) => c === "")
  );
}

export function isPartialIndex(idx: CatalogIndexInfo): boolean {
  return idx.predicate !== null && idx.predicate.trim() !== "";
}

export function indexDropRemediation(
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
