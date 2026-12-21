/**
 * Core invariant: Pure, zero-I/O PostgreSQL 15+ partition topology, subpartition
 * bound/coverage, inheritance child, and extra-partition safety checks for
 * catalog diffing.
 */

import type { VerifyDiagnostic, VerifyMode, VerifySeverity } from "@pgcanon/core";
import {
  formatReplicaIdentityLabel,
  formatReplicaIdentitySql,
  indexDropRemediation,
  isExpressionIndex,
  isPartialIndex,
  PG_IDENT_PART,
  qTable,
  sameStringSet,
  triggerEnableClause,
  tupleKey,
} from "./catalog-diff-helpers.js";
import {
  formatColumnCompression,
  formatColumnStorage,
  formatIdentitySequenceSummary,
  isBoundedExtraIndex,
  isColumnStorageAtLeastAsPermissive,
  sameIdentitySequence,
} from "./catalog-tuple-width.js";
import {
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogIndexInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogRuleInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";

export function comparePartitions(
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

export function parsePgQualifiedIdent(raw: string): readonly [string, string] | undefined {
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
export function compareInheritanceChildren(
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
export function compareExtraPartitionsOfMatchedRoots(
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
