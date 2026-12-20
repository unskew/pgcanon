/**
 * Core invariant: Pure, I/O-free lock-strength derivation (wired into scopeLock
 * defaults and update-effect key-column checks), lock-order DAG & counter-anchor
 * planner with locale-independent code-unit ordering, and canonical `scopeLock` /
 * `advisoryLock` / `lockPeers` SQL compiler (deterministic PK `ORDER BY`,
 * `COLLATE "C"` strictly on `text`, never `uuid`; caller-supplied tenant keys
 * must match the scope's tenant).
 */

import { canonicalJsonStringify } from "./canonical-json.js";
import { PgCanonInvariantError } from "./errors.js";
import { assertSqlIdentifier, opComment, ParamCollector, quoteDoubleIdent } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type { LockSpec, LockStrength } from "./types/transition-types.js";

/** Locale-independent UTF-16 code-unit comparison (identical on every host / ICU build). */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function getTableOrThrow(graph: Graph, tableName: string): AnyTableDef {
  const tbl = graph.tables[tableName];
  if (tbl === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_TABLE",
      `Unknown table "${tableName}" in Transition`,
    );
  }
  return tbl;
}

export function isAppendOnlyTable(tbl: AnyTableDef): boolean {
  return tbl.lifecycle.kind === "appendOnly" || tbl.lifecycle.kind === "appendOnlyWithRetention";
}

export function encodeColValue(
  tbl: AnyTableDef,
  colName: string,
  raw: unknown,
): {
  readonly encoded: unknown;
  readonly pgType: string;
  readonly sensitive: boolean;
} {
  const colDef = tbl.columns[colName];
  if (colDef === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_COLUMN",
      `Unknown column "${tbl.name}.${colName}"`,
    );
  }
  if (raw === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNDEFINED_PARAM",
      `Undefined value cannot be bound to column "${tbl.name}.${colName}"`,
    );
  }
  return {
    encoded: raw === null ? null : colDef.codec.encode(raw),
    pgType: colDef.codec.pgType,
    sensitive: colDef.isSensitive,
  };
}

export function buildTenantWhereForTable(
  tbl: AnyTableDef,
  where: Readonly<Record<string, unknown>>,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
): Readonly<Record<string, unknown>> {
  if (
    (tbl.scope.kind === "tenant" || tbl.scope.kind === "sink") &&
    (scope.kind === "tenant" || scope.kind === "system" || scope.kind === "invite") &&
    runtimeCtx.tenantId !== undefined
  ) {
    const tenantKey =
      tbl.scope.kind === "tenant" ? (tbl.scope.tenantKey ?? "tenant_id") : "tenant_id";
    if (!(tenantKey in where)) {
      return { [tenantKey]: runtimeCtx.tenantId, ...where };
    }
    assertTenantKeyMatchesScope(tbl, tenantKey, where[tenantKey], runtimeCtx.tenantId);
  }
  return where;
}

/** Rejects a caller-supplied tenant key that differs from the scope's tenant (never silently trusted). */
export function assertTenantKeyMatchesScope(
  tbl: AnyTableDef,
  tenantKey: string,
  supplied: unknown,
  scopeTenantId: string,
): void {
  if (supplied !== scopeTenantId) {
    throw new PgCanonInvariantError(
      "PGCANON_TENANT_MISMATCH",
      `Caller-supplied "${tbl.name}.${tenantKey}" does not match the scope's tenant`,
    );
  }
}

/**
 * Fails closed when an UPDATE, DELETE, or reconcileChildren predicate is empty or
 * carries only `tenant_id` on a multi-row tenant table (unless all PK columns are
 * pinned, as when updating the tenant root row `tenants WHERE id = $tenantId`).
 */
export function assertDiscriminatingWhere(
  tbl: AnyTableDef,
  fullWhere: Readonly<Record<string, unknown>>,
  label: string,
  code: "PGCANON_EMPTY_WHERE" | "PGCANON_EMPTY_PARENT_KEY" = "PGCANON_EMPTY_WHERE",
): void {
  const keys = Object.keys(fullWhere);
  if (keys.length === 0) {
    throw new PgCanonInvariantError(
      code,
      `${label} on "${tbl.name}" requires a non-empty predicate`,
    );
  }
  const coversPk = tbl.primaryKey.length > 0 && tbl.primaryKey.every((pk) => pk in fullWhere);
  if (coversPk) return;
  if (tbl.scope.kind === "tenant" || tbl.scope.kind === "sink") {
    const tenantKey =
      tbl.scope.kind === "tenant" ? (tbl.scope.tenantKey ?? "tenant_id") : "tenant_id";
    if (!keys.some((k) => k !== tenantKey)) {
      throw new PgCanonInvariantError(
        code,
        `${label} on "${tbl.name}" requires a discriminating key beyond "${tenantKey}" (refusing tenant-wide mutation)`,
      );
    }
  }
}

export function formatReturningSelectList(
  tbl: AnyTableDef,
  cols: readonly string[] | undefined,
  oldNewCols: readonly string[] | undefined,
  oldCols: readonly string[] | undefined,
): string {
  const parts: string[] = [];
  for (const c of cols ?? []) {
    const colDef = tbl.columns[c];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown RETURNING column "${tbl.name}.${c}"`,
      );
    }
    const ident = assertSqlIdentifier(c, `returning:${c}`);
    parts.push(`${colDef.codec.sqlExpr(ident)} AS ${quoteDoubleIdent(c)}`);
  }
  for (const c of oldNewCols ?? []) {
    const colDef = tbl.columns[c];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown RETURNING OLD/NEW column "${tbl.name}.${c}"`,
      );
    }
    const ident = assertSqlIdentifier(c, `returningOldNew:${c}`);
    parts.push(`${colDef.codec.sqlExpr(`OLD.${ident}`)} AS ${quoteDoubleIdent(`old_${c}`)}`);
    parts.push(`${colDef.codec.sqlExpr(`NEW.${ident}`)} AS ${quoteDoubleIdent(`new_${c}`)}`);
  }
  for (const c of oldCols ?? []) {
    const colDef = tbl.columns[c];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown RETURNING OLD column "${tbl.name}.${c}"`,
      );
    }
    const ident = assertSqlIdentifier(c, `returningOld:${c}`);
    parts.push(`${colDef.codec.sqlExpr(`OLD.${ident}`)} AS ${quoteDoubleIdent(`old_${c}`)}`);
  }
  return parts.join(", ");
}

/**
 * Derives PostgreSQL row lock strength from `Graph` PK and non-partial unique indexes:
 * PG treats any column in a non-partial unique index as a key column requiring `FOR UPDATE`.
 */
export function deriveLockStrength(
  table: AnyTableDef,
  action: "read" | "update" | "delete" | "queueClaim",
  updatedColumns?: readonly string[],
): LockStrength {
  if (action === "read") return "FOR SHARE";
  if (action === "queueClaim") return "FOR NO KEY UPDATE SKIP LOCKED";
  if (action === "delete") return "FOR UPDATE";

  const keyCols = new Set<string>(table.primaryKey);
  for (const uq of table.uniques) {
    for (const c of uq.columns) keyCols.add(c);
  }
  for (const idx of table.indexes) {
    if (idx.unique === true && idx.where === undefined) {
      for (const c of idx.columns) keyCols.add(c);
    }
  }
  if (updatedColumns?.some((c) => keyCols.has(c))) {
    return "FOR UPDATE";
  }
  return "FOR NO KEY UPDATE";
}

function computeFkDepthMap(graph: Graph): ReadonlyMap<string, number> {
  const memo = new Map<string, number>();
  const visiting = new Set<string>();
  const visit = (tableName: string): number => {
    const cached = memo.get(tableName);
    if (cached !== undefined) return cached;
    if (visiting.has(tableName)) return 0;
    visiting.add(tableName);
    const tbl = graph.tables[tableName];
    let maxParent = -1;
    if (tbl !== undefined) {
      for (const fk of tbl.foreignKeys) {
        if (fk.referencesTable !== tableName) {
          maxParent = Math.max(maxParent, visit(fk.referencesTable));
        }
      }
    }
    visiting.delete(tableName);
    const depth = maxParent + 1;
    memo.set(tableName, depth);
    return depth;
  };
  for (const name of Object.keys(graph.tables)) {
    visit(name);
  }
  return memo;
}

function buildTotalLockOrder(
  graph: Graph,
  fkDepth: ReadonlyMap<string, number>,
): ReadonlyMap<string, number> {
  const tableNames = Object.keys(graph.tables).sort(compareCodeUnits);
  const adj = new Map<string, Set<string>>();
  const indegree = new Map<string, number>();
  for (const name of tableNames) {
    adj.set(name, new Set());
    indegree.set(name, 0);
  }

  const canReach = (start: string, target: string): boolean => {
    const visited = new Set<string>();
    const stack = [start];
    while (stack.length > 0) {
      const cur = stack.pop();
      if (cur === undefined || visited.has(cur)) continue;
      if (cur === target) return true;
      visited.add(cur);
      const nexts = adj.get(cur);
      if (nexts !== undefined) {
        for (const n of nexts) {
          if (!visited.has(n)) stack.push(n);
        }
      }
    }
    return false;
  };

  const addEdgeIfAcyclic = (from: string, to: string): void => {
    if (from === to) return;
    const fromSet = adj.get(from);
    if (fromSet === undefined || !adj.has(to)) return;
    if (fromSet.has(to)) return;
    // Skip any lower-priority edge that would introduce a cycle against higher-priority edges.
    if (canReach(to, from)) return;
    fromSet.add(to);
    indegree.set(to, (indegree.get(to) ?? 0) + 1);
  };

  // Priority 1: Explicit consecutive Graph.spec.lockOrder edges.
  const seenDeclared = new Set<string>();
  const declaredOrder: string[] = [];
  for (const name of graph.spec.lockOrder) {
    if (adj.has(name) && !seenDeclared.has(name)) {
      seenDeclared.add(name);
      declaredOrder.push(name);
    }
  }
  for (let i = 0; i + 1 < declaredOrder.length; i += 1) {
    const from = declaredOrder[i];
    const to = declaredOrder[i + 1];
    if (from !== undefined && to !== undefined) addEdgeIfAcyclic(from, to);
  }

  // Priority 2: Counter anchor -> source edges (sorted deterministically).
  const anchorEdges: { readonly from: string; readonly to: string }[] = [];
  for (const inv of graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor" && inv.anchorTable !== inv.sourceTable) {
      anchorEdges.push({ from: inv.anchorTable, to: inv.sourceTable });
    }
  }
  anchorEdges.sort((a, b) => compareCodeUnits(a.from, b.from) || compareCodeUnits(a.to, b.to));
  for (const edge of anchorEdges) addEdgeIfAcyclic(edge.from, edge.to);

  // Priority 3: FK parent -> child edges (ignoring self-FKs, sorted deterministically).
  const fkEdges: { readonly from: string; readonly to: string }[] = [];
  for (const name of tableNames) {
    const tbl = graph.tables[name];
    if (tbl === undefined) continue;
    for (const fk of tbl.foreignKeys) {
      if (fk.referencesTable !== tbl.name) {
        fkEdges.push({ from: fk.referencesTable, to: tbl.name });
      }
    }
  }
  fkEdges.sort((a, b) => compareCodeUnits(a.from, b.from) || compareCodeUnits(a.to, b.to));
  for (const edge of fkEdges) addEdgeIfAcyclic(edge.from, edge.to);

  // Kahn's topological sort with deterministic (fkDepth, codeUnits) tie-breaking.
  const compareTables = (a: string, b: string): number => {
    const depthDiff = (fkDepth.get(a) ?? 0) - (fkDepth.get(b) ?? 0);
    return depthDiff !== 0 ? depthDiff : compareCodeUnits(a, b);
  };
  const ready: string[] = [];
  for (const name of tableNames) {
    if ((indegree.get(name) ?? 0) === 0) ready.push(name);
  }
  ready.sort(compareTables);

  const rank = new Map<string, number>();
  let nextRank = 0;
  while (ready.length > 0) {
    const current = ready.shift();
    if (current === undefined) break;
    rank.set(current, nextRank);
    nextRank += 1;
    const nexts = adj.get(current);
    if (nexts !== undefined) {
      let inserted = false;
      for (const target of nexts) {
        const nextDeg = (indegree.get(target) ?? 0) - 1;
        indegree.set(target, nextDeg);
        if (nextDeg === 0) {
          ready.push(target);
          inserted = true;
        }
      }
      if (inserted) ready.sort(compareTables);
    }
  }
  return rank;
}

export interface PlannedLockWithIndex {
  readonly lock: LockSpec;
  readonly originalIndex: number;
}

function canonicalLockTieKey(lock: Exclude<LockSpec, { readonly kind: "advisoryLock" }>): string {
  if (lock.kind === "scopeLock") {
    return canonicalJsonStringify(lock.where);
  }
  const encodedKeys = lock.keys.map((k) => canonicalJsonStringify(k)).sort(compareCodeUnits);
  return canonicalJsonStringify(encodedKeys);
}

/**
 * Validates and orders locks, returning each lock paired with its original index
 * in `locks` so callers can map results back to declared order:
 * - Bans locking `appendOnly` / `appendOnlyWithRetention` tables (`PGCANON_APPEND_ONLY_LOCK`).
 * - Rejects declared `Graph.spec.lockOrder` inversions (`PGCANON_LOCK_ORDER_INVERSION`).
 * - Rejects counter `sourceTable` locked before its `anchorTable` (`PGCANON_ANCHOR_LOCK_ORDER`).
 * - Emits advisory locks first (sorted by key), then table locks by a single transitive
 *   graph-wide topological rank combining `lockOrder`, counter anchors, and FK edges,
 *   breaking same-table ties deterministically by `kind` and canonical key JSON.
 */
export function planLockOrderWithIndices(
  graph: Graph,
  locks: readonly LockSpec[],
  options?: { readonly strictDeclaredOrder?: boolean },
): readonly PlannedLockWithIndex[] {
  const lockOrderIndex = new Map<string, number>(
    graph.spec.lockOrder.map((name, idx) => [name, idx]),
  );

  const tablePositions = new Map<string, number>();
  for (let i = 0; i < locks.length; i += 1) {
    const lock = locks[i];
    if (lock === undefined || lock.kind === "advisoryLock") continue;
    const tbl = getTableOrThrow(graph, lock.table);
    if (isAppendOnlyTable(tbl)) {
      throw new PgCanonInvariantError(
        "PGCANON_APPEND_ONLY_LOCK",
        `Row lock (${lock.kind}) is forbidden on append-only table "${tbl.name}"`,
      );
    }
    if (!tablePositions.has(tbl.name)) {
      tablePositions.set(tbl.name, i);
    }
  }

  if (options?.strictDeclaredOrder === true) {
    let maxRank = -1;
    let maxRankTable = "";
    for (const lock of locks) {
      if (lock.kind === "advisoryLock") continue;
      const rank = lockOrderIndex.get(lock.table);
      if (rank !== undefined) {
        if (rank < maxRank) {
          throw new PgCanonInvariantError(
            "PGCANON_LOCK_ORDER_INVERSION",
            `Lock order inversion: "${lock.table}" (rank ${rank}) appears after "${maxRankTable}" (rank ${maxRank}) in violation of Graph.lockOrder`,
          );
        }
        maxRank = rank;
        maxRankTable = lock.table;
      }
    }

    for (const inv of graph.spec.invariants) {
      if (inv.kind !== "counterOnAnchor") continue;
      const anchorPos = tablePositions.get(inv.anchorTable);
      const sourcePos = tablePositions.get(inv.sourceTable);
      if (anchorPos !== undefined && sourcePos !== undefined && sourcePos < anchorPos) {
        throw new PgCanonInvariantError(
          "PGCANON_ANCHOR_LOCK_ORDER",
          `Counter source "${inv.sourceTable}" cannot be locked before its anchor "${inv.anchorTable}"`,
        );
      }
    }
  }

  const fkDepth = computeFkDepthMap(graph);
  const totalOrder = buildTotalLockOrder(graph, fkDepth);
  const indexed: PlannedLockWithIndex[] = locks.map((lock, originalIndex) => ({
    lock,
    originalIndex,
  }));

  const advisory = indexed
    .filter(
      (
        item,
      ): item is {
        readonly lock: Extract<LockSpec, { readonly kind: "advisoryLock" }>;
        readonly originalIndex: number;
      } => item.lock.kind === "advisoryLock",
    )
    .sort((a, b) => compareCodeUnits(a.lock.key, b.lock.key) || a.originalIndex - b.originalIndex);

  const tableLocks = indexed
    .filter(
      (
        item,
      ): item is {
        readonly lock: Exclude<LockSpec, { readonly kind: "advisoryLock" }>;
        readonly originalIndex: number;
      } => item.lock.kind !== "advisoryLock",
    )
    .sort((a, b) => {
      const rankDiff = (totalOrder.get(a.lock.table) ?? 0) - (totalOrder.get(b.lock.table) ?? 0);
      if (rankDiff !== 0) return rankDiff;
      const kindDiff = compareCodeUnits(a.lock.kind, b.lock.kind);
      if (kindDiff !== 0) return kindDiff;
      const keyDiff = compareCodeUnits(canonicalLockTieKey(a.lock), canonicalLockTieKey(b.lock));
      if (keyDiff !== 0) return keyDiff;
      return a.originalIndex - b.originalIndex;
    });

  return [...advisory, ...tableLocks];
}

/**
 * Validates and orders locks (delegating to `planLockOrderWithIndices`).
 */
export function planLockOrder(
  graph: Graph,
  locks: readonly LockSpec[],
  options?: { readonly strictDeclaredOrder?: boolean },
): readonly LockSpec[] {
  return planLockOrderWithIndices(graph, locks, options).map((item) => item.lock);
}

export function compileLockStatement(
  graph: Graph,
  lock: LockSpec,
  scope: AnyScope,
  runtimeCtx: ScopeRuntimeContext,
  operation: string,
): CompiledSqlQuery {
  const params = new ParamCollector();

  if (lock.kind === "advisoryLock") {
    const fn = lock.shared === true ? "pg_advisory_xact_lock_shared" : "pg_advisory_xact_lock";
    const keyParam = params.add(lock.key, "text", false);
    return {
      label: `${operation}.advisory_lock`,
      sql: `${opComment(`${operation}.advisory_lock`)}\nSELECT pg_catalog.${fn}(pg_catalog.hashtextextended(${keyParam}, 0))`,
      params: params.params,
      redactedParams: params.redactedParams,
    };
  }

  const tbl = getTableOrThrow(graph, lock.table);
  if (isAppendOnlyTable(tbl)) {
    throw new PgCanonInvariantError(
      "PGCANON_APPEND_ONLY_LOCK",
      `Row lock (${lock.kind}) is forbidden on append-only table "${tbl.name}"`,
    );
  }

  if (lock.kind === "scopeLock") {
    const fullWhere = buildTenantWhereForTable(tbl, lock.where, scope, runtimeCtx);
    const whereParts: string[] = [];
    for (const [col, val] of Object.entries(fullWhere)) {
      const { encoded, pgType, sensitive } = encodeColValue(tbl, col, val);
      const pSql = params.add(encoded, pgType, sensitive);
      whereParts.push(`${assertSqlIdentifier(col, "lockWhere")} = ${pSql}`);
    }
    if (whereParts.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_EMPTY_LOCK_WHERE",
        `scopeLock on "${tbl.name}" has an empty WHERE (would lock the whole table)`,
      );
    }
    const selectList =
      lock.selectColumns !== undefined && lock.selectColumns.length > 0
        ? formatReturningSelectList(tbl, lock.selectColumns, undefined, undefined)
        : "1::text AS locked";
    const strength = lock.strength ?? deriveLockStrength(tbl, "update");
    // Deterministic PK order on (possibly multi-row) scope locks; table-qualified so output
    // aliases (e.g. `id::text AS "id"`) never shadow the key columns.
    const orderBy = tbl.primaryKey.map((pkCol) => {
      const colDef = tbl.columns[pkCol];
      const ident = `${tbl.name}.${assertSqlIdentifier(pkCol, "pkOrder")}`;
      return colDef?.codec.pgType === "text" ? `${ident} COLLATE "C" ASC` : `${ident} ASC`;
    });
    return {
      label: `${operation}.lock.${tbl.name}`,
      sql: [
        opComment(`${operation}.lock.${tbl.name}`),
        `SELECT ${selectList}`,
        `FROM ${tbl.schema}.${tbl.name}`,
        `WHERE ${whereParts.join(" AND ")}`,
        ...(orderBy.length > 0 ? [`ORDER BY ${orderBy.join(", ")}`] : []),
        `  ${strength}`,
      ].join("\n"),
      params: params.params,
      redactedParams: params.redactedParams,
    };
  }

  // lockPeers: canonical PK ordering (`COLLATE "C"` on text columns ONLY, never uuid!)
  if (lock.keys.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_LOCK_PEERS",
      `lockPeers on "${tbl.name}" requires at least one key tuple`,
    );
  }

  const tenantKey = tbl.scope.kind === "tenant" ? (tbl.scope.tenantKey ?? "tenant_id") : undefined;
  const whereParts: string[] = [];
  if (
    tenantKey !== undefined &&
    (scope.kind === "tenant" || scope.kind === "system") &&
    runtimeCtx.tenantId !== undefined
  ) {
    const tParam = params.add(runtimeCtx.tenantId, "uuid", false);
    whereParts.push(`t.${assertSqlIdentifier(tenantKey, "tenantKey")} = ${tParam}`);
  }

  if (tenantKey !== undefined && runtimeCtx.tenantId !== undefined) {
    for (const k of lock.keys) {
      if (tenantKey in k)
        assertTenantKeyMatchesScope(tbl, tenantKey, k[tenantKey], runtimeCtx.tenantId);
    }
  }
  const firstKeyObj = lock.keys[0] ?? {};
  const keyCols = Object.keys(firstKeyObj).filter((k) => k !== tenantKey);
  if (keyCols.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_LOCK_PEERS",
      `lockPeers on "${tbl.name}" has no non-tenant key columns`,
    );
  }

  let joinClause = "";
  if (keyCols.length === 1 && keyCols[0] !== undefined) {
    const colName = keyCols[0];
    const colDef = tbl.columns[colName];
    if (colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Unknown key "${tbl.name}.${colName}"`,
      );
    }
    const distinctSorted = [
      ...new Set(
        lock.keys.map((k) => {
          const v = k[colName];
          if (v === undefined || v === null) {
            throw new PgCanonInvariantError(
              "PGCANON_UNDEFINED_PARAM",
              `Null/undefined lockPeers key "${colName}"`,
            );
          }
          return colDef.codec.encode(v);
        }),
      ),
    ].sort((a, b) => compareCodeUnits(String(a), String(b)));
    const arrParam = params.add(distinctSorted, `${colDef.codec.pgType}[]`, colDef.isSensitive);
    whereParts.push(`t.${assertSqlIdentifier(colName, "peerKey")} = ANY(${arrParam})`);
  } else {
    const seen = new Set<string>();
    const colArrays: unknown[][] = keyCols.map(() => []);
    for (const k of lock.keys) {
      const encodedTuple = keyCols.map((c) => encodeColValue(tbl, c, k[c]).encoded);
      const sig = encodedTuple.join("\u0000");
      if (seen.has(sig)) continue;
      seen.add(sig);
      for (let i = 0; i < encodedTuple.length; i += 1) {
        colArrays[i]?.push(encodedTuple[i]);
      }
    }
    const unnestArgs = keyCols.map((c, i) => {
      const colDef = tbl.columns[c];
      if (colDef === undefined) {
        throw new PgCanonInvariantError("PGCANON_UNKNOWN_COLUMN", `Unknown key "${tbl.name}.${c}"`);
      }
      return params.add(colArrays[i] ?? [], `${colDef.codec.pgType}[]`, colDef.isSensitive);
    });
    const aliasCols = keyCols.map((_c, i) => `k${i}`);
    const onParts = keyCols.map((c, i) => `t.${assertSqlIdentifier(c, "peerKey")} = __peers.k${i}`);
    joinClause = `INNER JOIN unnest(${unnestArgs.join(", ")}) AS __peers(${aliasCols.join(", ")}) ON ${onParts.join(" AND ")}`;
  }

  const orderByParts = tbl.primaryKey.map((pkCol) => {
    const colDef = tbl.columns[pkCol];
    const ident = `t.${assertSqlIdentifier(pkCol, "pkOrder")}`;
    return colDef?.codec.pgType === "text" ? `${ident} COLLATE "C" ASC` : `${ident} ASC`;
  });

  const selectList =
    lock.selectColumns !== undefined && lock.selectColumns.length > 0
      ? lock.selectColumns
          .map((c) => {
            const colDef = tbl.columns[c];
            if (colDef === undefined) {
              throw new PgCanonInvariantError(
                "PGCANON_UNKNOWN_COLUMN",
                `Unknown column "${tbl.name}.${c}"`,
              );
            }
            const ident = `t.${assertSqlIdentifier(c, "lockSel")}`;
            return `${colDef.codec.sqlExpr(ident)} AS ${quoteDoubleIdent(c)}`;
          })
          .join(", ")
      : "1::text AS locked";

  const sqlLines = [
    opComment(`${operation}.lock_peers.${tbl.name}`),
    `SELECT ${selectList}`,
    `FROM ${tbl.schema}.${tbl.name} t`,
    ...(joinClause !== "" ? [joinClause] : []),
    ...(whereParts.length > 0 ? [`WHERE ${whereParts.join(" AND ")}`] : []),
    `ORDER BY ${orderByParts.join(", ")}`,
    `  ${lock.strength}`,
  ];
  return {
    label: `${operation}.lock_peers.${tbl.name}`,
    sql: sqlLines.join("\n"),
    params: params.params,
    redactedParams: params.redactedParams,
  };
}

/**
 * Wires `deriveLockStrength` into execution: an UPDATE that writes a PK / non-partial
 * unique key column requires `FOR UPDATE`; holding only a weaker row lock on that table
 * (`FOR NO KEY UPDATE` / `FOR SHARE`) would allow lock-upgrade deadlocks, so it fails closed.
 */
export function assertLockStrengthCoversUpdate(
  graph: Graph,
  heldLocks: readonly LockSpec[],
  tableName: string,
  updatedColumns: readonly string[],
): void {
  const tbl = getTableOrThrow(graph, tableName);
  const required = deriveLockStrength(tbl, "update", updatedColumns);
  for (const lock of heldLocks) {
    if (lock.kind === "advisoryLock" || lock.table !== tbl.name) continue;
    const held =
      lock.kind === "scopeLock"
        ? (lock.strength ?? deriveLockStrength(tbl, "update"))
        : lock.strength;
    if (required === "FOR UPDATE" && held !== "FOR UPDATE") {
      throw new PgCanonInvariantError(
        "PGCANON_LOCK_STRENGTH_TOO_WEAK",
        `UPDATE of key column(s) [${updatedColumns.join(", ")}] on "${tbl.name}" requires FOR UPDATE, but the transition holds ${held}`,
      );
    }
    if (required === "FOR NO KEY UPDATE" && held === "FOR SHARE") {
      throw new PgCanonInvariantError(
        "PGCANON_LOCK_STRENGTH_TOO_WEAK",
        `UPDATE of column(s) [${updatedColumns.join(", ")}] on "${tbl.name}" requires at least FOR NO KEY UPDATE, but the transition holds ${held}`,
      );
    }
  }
}
