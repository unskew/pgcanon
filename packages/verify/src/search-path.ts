/**
 * Core invariant: Pure reader for a function's pinned `search_path` (`pg_proc.proconfig`),
 * following PostgreSQL's own `SplitIdentifierString` quoting and case rules. Zero I/O.
 */

/**
 * The schemas a function pins with `SET search_path`, or `undefined` when it does not pin one.
 * Empty names are dropped: `SET search_path = ''` is stored as `search_path=""` and searches
 * nothing beyond `pg_temp` and `pg_catalog`.
 */
export function parsePinnedSearchPath(proconfig: readonly string[]): readonly string[] | undefined {
  const prefix = "search_path=";
  const raw = proconfig.find((entry) => entry.startsWith(prefix))?.slice(prefix.length);
  if (raw === undefined) return undefined;
  const schemas: string[] = [];
  for (const [, quoted, bare] of raw.matchAll(/\s*(?:"((?:[^"]|"")*)"|([^",]*))\s*(?:,|$)/g)) {
    const name = quoted?.replaceAll('""', '"') ?? bare?.trim().toLowerCase() ?? "";
    if (name !== "") schemas.push(name);
  }
  return schemas;
}

/**
 * Whether `pg_temp` is searched only after every pinned schema. When a path does not name it,
 * PostgreSQL searches it first for tables and types, even before `pg_catalog`.
 */
export function searchesTempLast(schemas: readonly string[]): boolean {
  return schemas.length > 0 && schemas.indexOf("pg_temp") === schemas.length - 1;
}
