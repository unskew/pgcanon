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

/** Splits `schema.name`, where either part may be double-quoted. */
export function parsePgQualifiedIdent(raw: string): readonly [string, string] | undefined {
  const first = readPgIdentSegment(raw, 0);
  if (first === undefined || raw[first.nextIndex] !== ".") return undefined;
  const second = readPgIdentSegment(raw, first.nextIndex + 1);
  if (second === undefined || second.nextIndex !== raw.length) return undefined;
  return [first.ident, second.ident];
}

/**
 * Table names from an option such as `ignoreTables`, as `qualifiedName` writes them. A bare name
 * means `defaultSchema`. A name that contains a dot should be quoted (`app."v1.orders"`): without
 * quotes, `app.v1.orders` stands for every table it could mean.
 */
export function normalizeTableSet(
  entries: readonly string[] | undefined,
  defaultSchema: string,
): Set<string> {
  const names = (entries ?? []).map((raw) => raw.trim()).filter((raw) => raw !== "");
  return new Set(
    names.flatMap((raw) => {
      const qualified = parsePgQualifiedIdent(raw);
      if (qualified !== undefined) return qualifiedName(...qualified);
      const bare = readPgIdentSegment(raw, 0);
      if (bare?.nextIndex === raw.length) return qualifiedName(defaultSchema, bare.ident);
      return [...raw.matchAll(/\./g)].map((dot) =>
        qualifiedName(raw.slice(0, dot.index), raw.slice(dot.index + 1)),
      );
    }),
  );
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
