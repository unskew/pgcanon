/**
 * Core invariant: Pure, I/O-free lock-strength derivation, lock-order DAG &
 * counter-anchor planner, and canonical `scopeLock` / `advisoryLock` /
 * `lockPeers` SQL compiler (`COLLATE "C"` strictly on `text`, never `uuid`).
 */

import { PgCanonInvariantError } from "./errors.js";
import { assertSqlIdentifier, ParamCollector, quoteDoubleIdent } from "./format-sql.js";
import type { AnyScope } from "./scopes.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { CompiledSqlQuery, ScopeRuntimeContext } from "./types/projection-types.js";
import type { LockSpec, LockStrength } from "./types/transition-types.js";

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
  }
  return where;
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

/**
 * Validates and orders locks:
 * - Bans locking `appendOnly` / `appendOnlyWithRetention` tables (`PGCANON_APPEND_ONLY_LOCK`).
 * - Rejects declared `Graph.spec.lockOrder` inversions (`PGCANON_LOCK_ORDER_INVERSION`).
 * - Rejects counter `sourceTable` locked before its `anchorTable` (`PGCANON_ANCHOR_LOCK_ORDER`).
 * - Emits advisory locks first (sorted by key), then table locks in `lockOrder` -> FK-topological order.
 */
export function planLockOrder(
  graph: Graph,
  locks: readonly LockSpec[],
  options?: { readonly strictDeclaredOrder?: boolean },
): readonly LockSpec[] {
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
  const advisory = locks
    .filter((l) => l.kind === "advisoryLock")
    .sort((a, b) => a.key.localeCompare(b.key));

  const tableLocks = locks
    .filter((l) => l.kind !== "advisoryLock")
    .sort((a, b) => {
      const rankA = lockOrderIndex.get(a.table);
      const rankB = lockOrderIndex.get(b.table);
      if (rankA !== undefined && rankB !== undefined && rankA !== rankB) {
        return rankA - rankB;
      }
      const depthA = fkDepth.get(a.table) ?? 0;
      const depthB = fkDepth.get(b.table) ?? 0;
      if (depthA !== depthB) return depthA - depthB;
      return a.table.localeCompare(b.table);
    });

  return [...advisory, ...tableLocks];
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
      sql: `/* pgcanon:op=${operation}.advisory_lock */\nSELECT pg_catalog.${fn}(pg_catalog.hashtextextended(${keyParam}, 0))`,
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
    const selectList =
      lock.selectColumns !== undefined && lock.selectColumns.length > 0
        ? formatReturningSelectList(tbl, lock.selectColumns, undefined, undefined)
        : "1::text AS locked";
    const strength = lock.strength ?? "FOR NO KEY UPDATE";
    return {
      label: `${operation}.lock.${tbl.name}`,
      sql: [
        `/* pgcanon:op=${operation}.lock.${tbl.name} */`,
        `SELECT ${selectList}`,
        `FROM ${tbl.schema}.${tbl.name}`,
        `WHERE ${whereParts.join(" AND ")}`,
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
    ].sort((a, b) => String(a).localeCompare(String(b)));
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
    `/* pgcanon:op=${operation}.lock_peers.${tbl.name} */`,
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
