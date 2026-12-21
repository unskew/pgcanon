/**
 * Core invariant: Pure, Graph-free overlay lock planner (`planOverlayLockOrder`),
 * deterministic SQL compiler (`compileOverlayLock`), and composable executor
 * (`acquireLocks`) for `@pgcanon/tx`. Orders advisory locks before row locks
 * along an explicit `overlay.spec.lockOrder` + `counterOnAnchor` DAG (failing
 * closed on explicit cycles), emits `COLLATE "C"` strictly on text/varchar
 * keys, auto-injects and verifies tenant keys against `SemanticOverlay`, and
 * maps results back to the caller's declared index order.
 */

import {
  type AnyPgCodec,
  assertPgTypeName,
  assertSqlIdentifier,
  assertValidCodec,
  canonicalJsonStringify,
  codecs,
  type LockStrength,
  type OutputShapeField,
  type OutputShapeSpec,
  type OutputValueOf,
  opComment,
  PgCanonInvariantError,
  quoteDoubleIdent,
  type SemanticOverlay,
} from "@pgcanon/core";
import type { ScopedTxContext } from "./exec-with-scope.js";

export type OverlayLockStrength =
  | LockStrength
  | "FOR KEY SHARE"
  | "FOR UPDATE SKIP LOCKED"
  | "FOR NO KEY UPDATE NOWAIT"
  | "FOR UPDATE NOWAIT"
  | "FOR SHARE NOWAIT"
  | "FOR KEY SHARE NOWAIT";

export interface OverlayAdvisoryLockRequest {
  readonly kind: "advisory";
  /** Namespace + key string hashed deterministically via `pg_catalog.hashtextextended(key, 0)`. */
  readonly key: string;
  /** Optional operation label suffix. */
  readonly label?: string | undefined;
}

export interface OverlayRowLockRequest<
  TKeyCodecs extends Readonly<Record<string, AnyPgCodec>> = Readonly<Record<string, AnyPgCodec>>,
  TReturning extends OutputShapeSpec | undefined = OutputShapeSpec | undefined,
> {
  readonly kind: "rows";
  /** Table name (`"wallets"` or `"schema.wallets"`). */
  readonly table: string;
  /** Optional explicit schema (defaults to `overlay.spec.defaultSchema ?? "public"` unless qualified). */
  readonly schema?: string | undefined;
  /** One or more row key objects to lock (e.g. `[{ id: walletA }, { id: walletB }]`). */
  readonly keys: readonly Readonly<Record<string, unknown>>[];
  /** Codecs for every key column present in `keys` (plus `tenantKey` when tenant-scoped, defaulting to `codecs.uuid` if auto-injected!). */
  readonly keyCodecs: TKeyCodecs;
  /** Optional explicit ORDER BY key columns (defaults to canonical sorted key column names). */
  readonly orderBy?: readonly string[] | undefined;
  /** Row lock strength (default `"FOR NO KEY UPDATE"`). */
  readonly strength?: OverlayLockStrength | undefined;
  /**
   * Optional columns to return & decode (defaults to the locked key columns).
   * Supports bare `PgCodec` (non-null; SQL `NULL` throws `PGCANON_LOCK_NULL_COLUMN`)
   * and `nullableField(codec)` (`T | null`).
   */
  readonly returning?: TReturning;
  /** Allow `keys: []` as a no-op instead of throwing `PGCANON_EMPTY_LOCK_KEYS` (default `false`). */
  readonly allowEmpty?: boolean | undefined;
}

export type OverlayLockRequest = OverlayAdvisoryLockRequest | OverlayRowLockRequest;

export interface PlannedOverlayLock {
  readonly lock: OverlayLockRequest;
  readonly originalIndex: number;
}

export interface CompiledOverlayLock {
  readonly sql: string;
  readonly params: readonly unknown[];
  readonly returnCodecs: Readonly<Record<string, AnyPgCodec>>;
  readonly returnNullable?: Readonly<Record<string, boolean>> | undefined;
  readonly isNoop: boolean;
}

export interface CompileOverlayLockOptions {
  readonly overlay?: SemanticOverlay | undefined;
  readonly scope?: ScopedTxContext["scope"] | undefined;
  readonly runtime?: ScopedTxContext["runtime"] | undefined;
  readonly operation?: string | undefined;
}

export type AcquiredLockResult =
  | { readonly kind: "advisory"; readonly key: string }
  | {
      readonly kind: "rows";
      readonly table: string;
      readonly rows: readonly Readonly<Record<string, unknown>>[];
    };

/** Infers the precise decoded lock result element for a single `OverlayLockRequest`. */
export type AcquiredLockResultFor<TLock> = TLock extends OverlayAdvisoryLockRequest
  ? { readonly kind: "advisory"; readonly key: string }
  : TLock extends { readonly kind: "rows"; readonly returning: infer TRet extends OutputShapeSpec }
    ? {
        readonly kind: "rows";
        readonly table: string;
        readonly rows: readonly OutputValueOf<TRet>[];
      }
    : TLock extends {
          readonly kind: "rows";
          readonly keys: readonly (infer TKeyObj extends Readonly<Record<string, unknown>>)[];
          readonly keyCodecs: infer TKeys extends Readonly<Record<string, AnyPgCodec>>;
        }
      ? string extends keyof TKeyObj
        ? {
            readonly kind: "rows";
            readonly table: string;
            readonly rows: readonly (Partial<OutputValueOf<TKeys>> &
              Readonly<Record<string, unknown>>)[];
          }
        : {
            readonly kind: "rows";
            readonly table: string;
            readonly rows: readonly (Pick<
              OutputValueOf<TKeys>,
              keyof TKeyObj & keyof TKeys & string
            > &
              Readonly<Record<string, unknown>>)[];
          }
      : AcquiredLockResult;

/** Tuple-preserving decoded results array returned by `acquireLocks`. */
export type AcquiredLockResults<TLocks extends readonly OverlayLockRequest[]> = {
  readonly [K in keyof TLocks]: AcquiredLockResultFor<TLocks[K]>;
};

const ALLOWED_LOCK_STRENGTHS = new Set<string>([
  "FOR NO KEY UPDATE",
  "FOR UPDATE",
  "FOR SHARE",
  "FOR KEY SHARE",
  "FOR NO KEY UPDATE SKIP LOCKED",
  "FOR UPDATE SKIP LOCKED",
  "FOR NO KEY UPDATE NOWAIT",
  "FOR UPDATE NOWAIT",
  "FOR SHARE NOWAIT",
  "FOR KEY SHARE NOWAIT",
]);

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function needsCollateC(pgType: string): boolean {
  const lower = pgType.toLowerCase();
  return (
    lower === "text" ||
    lower === "varchar" ||
    lower === "character varying" ||
    lower.startsWith("varchar(") ||
    lower.startsWith("character varying(")
  );
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function qualifyTable(
  rawTable: string,
  explicitSchema: string | undefined,
  overlay: SemanticOverlay | undefined,
): { readonly schema: string; readonly table: string; readonly qualified: string } {
  const defaultSchema = overlay?.spec.defaultSchema ?? "public";
  if (rawTable.includes(".")) {
    const parts = rawTable.split(".");
    if (parts.length !== 2 || parts[0] === undefined || parts[1] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_IDENTIFIER",
        `Invalid qualified table identifier: ${JSON.stringify(rawTable)}`,
      );
    }
    const schema = assertSqlIdentifier(parts[0], "lockSchema");
    const table = assertSqlIdentifier(parts[1], "lockTable");
    if (explicitSchema !== undefined) {
      const checkedExplicit = assertSqlIdentifier(explicitSchema, "lockSchema");
      if (checkedExplicit !== schema) {
        throw new PgCanonInvariantError(
          "PGCANON_SCHEMA_CONFLICT",
          `Table "${rawTable}" specifies schema "${schema}" which conflicts with explicit schema "${checkedExplicit}"`,
        );
      }
    }
    return { schema, table, qualified: `${schema}.${table}` };
  }
  const schema = assertSqlIdentifier(explicitSchema ?? defaultSchema, "lockSchema");
  const table = assertSqlIdentifier(rawTable, "lockTable");
  return { schema, table, qualified: `${schema}.${table}` };
}

function buildOverlayTopoRank(overlay: SemanticOverlay | undefined): ReadonlyMap<string, number> {
  if (overlay === undefined) return new Map();

  const adj = new Map<string, Set<string>>();
  const indegree = new Map<string, number>();

  const ensureNode = (name: string): void => {
    if (!adj.has(name)) {
      adj.set(name, new Set());
      indegree.set(name, 0);
    }
  };

  for (const key of overlay.tables.keys()) {
    ensureNode(key);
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

  const addEdge = (from: string, to: string, conflictCode: string | null): void => {
    ensureNode(from);
    ensureNode(to);
    if (from === to) {
      if (conflictCode !== null) {
        throw new PgCanonInvariantError(
          conflictCode,
          `Cycle detected in overlay lock order: "${from}" precedes itself`,
        );
      }
      return;
    }
    const fromSet = adj.get(from);
    if (fromSet === undefined || fromSet.has(to)) return;
    if (canReach(to, from)) {
      if (conflictCode !== null) {
        throw new PgCanonInvariantError(
          conflictCode,
          `Lock order conflict involving "${from}" -> "${to}" (contradicts existing lock order)`,
        );
      }
      return;
    }
    fromSet.add(to);
    indegree.set(to, (indegree.get(to) ?? 0) + 1);
  };

  // Priority 1: Explicit overlay.spec.lockOrder [before, after] pairs (fail closed on cycle).
  for (const [before, after] of overlay.spec.lockOrder ?? []) {
    const from = qualifyTable(before, undefined, overlay).qualified;
    const to = qualifyTable(after, undefined, overlay).qualified;
    addEdge(from, to, "PGCANON_LOCK_ORDER_CYCLE");
  }

  // Priority 2: counterOnAnchor edges (anchorTable -> sourceTable); fail closed if explicit lockOrder contradicts anchor ordering.
  const anchorEdges: { readonly from: string; readonly to: string }[] = [];
  for (const inv of overlay.spec.invariants ?? []) {
    if (inv.kind !== "counterOnAnchor") continue;
    const from = qualifyTable(inv.anchorTable, undefined, overlay).qualified;
    const to = qualifyTable(inv.sourceTable, undefined, overlay).qualified;
    if (from !== to) anchorEdges.push({ from, to });
  }
  anchorEdges.sort((a, b) => compareCodeUnits(a.from, b.from) || compareCodeUnits(a.to, b.to));
  for (const edge of anchorEdges) {
    addEdge(edge.from, edge.to, "PGCANON_LOCK_ORDER_CONFLICT");
  }

  // Kahn's topological sort breaking ties by locale-independent UTF-16 code units.
  const ready: string[] = [];
  for (const [name, deg] of indegree) {
    if (deg === 0) ready.push(name);
  }
  ready.sort(compareCodeUnits);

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
      if (inserted) ready.sort(compareCodeUnits);
    }
  }
  return rank;
}

function canonicalRowTieKey(lock: OverlayRowLockRequest): string {
  const encodedKeys = lock.keys.map((k) => canonicalJsonStringify(k)).sort(compareCodeUnits);
  return canonicalJsonStringify(encodedKeys);
}

/**
 * Deterministically orders overlay lock requests without a `Graph`:
 * - All `"advisory"` locks first, sorted by UTF-16 code units of `key`, then `originalIndex`.
 * - All `"rows"` locks next, ordered by topological rank from `overlay.spec.lockOrder`
 *   (strict, failing closed on cycles) and acyclic `counterOnAnchor` edges; tables
 *   outside the overlay follow ranked tables ordered by qualified name; same-table
 *   ties break by canonical JSON of sorted key objects, then `originalIndex`.
 */
export function planOverlayLockOrder(
  locks: readonly OverlayLockRequest[],
  overlay?: SemanticOverlay,
): readonly PlannedOverlayLock[] {
  const topoRank = buildOverlayTopoRank(overlay);

  const advisory: {
    readonly lock: OverlayAdvisoryLockRequest;
    readonly originalIndex: number;
  }[] = [];
  const rows: {
    readonly lock: OverlayRowLockRequest;
    readonly originalIndex: number;
    readonly qualified: string;
    readonly rank: number | undefined;
    readonly tieKey: string;
  }[] = [];

  for (let originalIndex = 0; originalIndex < locks.length; originalIndex += 1) {
    const lock = locks[originalIndex];
    if (lock === undefined) continue;
    if (lock.kind === "advisory") {
      advisory.push({ lock, originalIndex });
    } else {
      const { qualified } = qualifyTable(lock.table, lock.schema, overlay);
      rows.push({
        lock,
        originalIndex,
        qualified,
        rank: topoRank.get(qualified),
        tieKey: canonicalRowTieKey(lock),
      });
    }
  }

  advisory.sort(
    (a, b) => compareCodeUnits(a.lock.key, b.lock.key) || a.originalIndex - b.originalIndex,
  );
  rows.sort((a, b) => {
    const aRanked = a.rank !== undefined;
    const bRanked = b.rank !== undefined;
    if (aRanked !== bRanked) return aRanked ? -1 : 1;
    if (a.rank !== undefined && b.rank !== undefined && a.rank !== b.rank) {
      return a.rank - b.rank;
    }
    const nameDiff = compareCodeUnits(a.qualified, b.qualified);
    if (nameDiff !== 0) return nameDiff;
    const keyDiff = compareCodeUnits(a.tieKey, b.tieKey);
    if (keyDiff !== 0) return keyDiff;
    return a.originalIndex - b.originalIndex;
  });

  return [...advisory, ...rows.map(({ lock, originalIndex }) => ({ lock, originalIndex }))];
}

/**
 * Compiles one overlay lock request into deterministic, parameterized PG 18 SQL.
 * Pure and I/O-free: performs tenant verification/injection, codec validation,
 * deduplication, canonical key sorting, and `COLLATE "C"` solely on text/varchar keys.
 */
export function compileOverlayLock(
  lock: OverlayLockRequest,
  options?: CompileOverlayLockOptions,
): CompiledOverlayLock {
  const baseOp = options?.operation ?? "overlay_lock";

  if (lock.kind === "advisory") {
    if (typeof lock.key !== "string" || lock.key.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_EMPTY_ADVISORY_KEY",
        "Advisory lock key must be a non-empty string",
      );
    }
    const op = lock.label !== undefined ? `${baseOp}.${lock.label}` : `${baseOp}.advisory`;
    return {
      sql: `${opComment(op)}\nSELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))`,
      params: [lock.key],
      returnCodecs: {},
      isNoop: false,
    };
  }

  const { schema, table, qualified } = qualifyTable(lock.table, lock.schema, options?.overlay);
  const strength = lock.strength ?? "FOR NO KEY UPDATE";
  if (!ALLOWED_LOCK_STRENGTHS.has(strength)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_STRENGTH",
      `Unsupported row lock strength ${JSON.stringify(strength)} on "${qualified}"`,
    );
  }

  if (lock.keys.length === 0) {
    if (lock.allowEmpty === true) {
      return { sql: "", params: [], returnCodecs: {}, isNoop: true };
    }
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_LOCK_KEYS",
      `Row lock on "${qualified}" requires at least one key object (set allowEmpty: true to treat [] as a no-op)`,
    );
  }

  const tableOverlay = options?.overlay?.tables.get(qualified);
  const scope = options?.scope;
  const runtimeTenantId = options?.runtime?.tenantId;
  const shouldEnforceTenant =
    tableOverlay !== undefined &&
    (tableOverlay.scope.kind === "tenant" || tableOverlay.scope.kind === "sink") &&
    scope !== undefined &&
    (scope.kind === "tenant" || scope.kind === "system" || scope.kind === "invite") &&
    runtimeTenantId !== undefined;
  const tenantKey =
    tableOverlay?.scope.kind === "tenant" || tableOverlay?.scope.kind === "sink"
      ? (tableOverlay.scope.tenantKey ?? "tenant_id")
      : "tenant_id";

  let injectedTenantKey: string | undefined;
  const normalizedKeys: Readonly<Record<string, unknown>>[] = lock.keys.map((rawKey, idx) => {
    if (!isPlainRecord(rawKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock key at index ${idx} on "${qualified}" must be a plain object`,
      );
    }
    if (!shouldEnforceTenant || runtimeTenantId === undefined) {
      return rawKey;
    }
    if (Object.hasOwn(rawKey, tenantKey)) {
      if (rawKey[tenantKey] !== runtimeTenantId) {
        throw new PgCanonInvariantError(
          "PGCANON_TENANT_MISMATCH",
          `Caller-supplied "${qualified}.${tenantKey}" does not match the scope's tenant`,
        );
      }
      return rawKey;
    }
    injectedTenantKey = tenantKey;
    return { [tenantKey]: runtimeTenantId, ...rawKey };
  });

  const firstKey = normalizedKeys[0];
  if (firstKey === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_LOCK_KEYS",
      `Row lock on "${qualified}" requires at least one key object`,
    );
  }
  const keyCols = Object.keys(firstKey).sort(compareCodeUnits);
  if (keyCols.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_KEY",
      `Row lock key on "${qualified}" must specify at least one column`,
    );
  }

  for (let i = 1; i < normalizedKeys.length; i += 1) {
    const keyObj = normalizedKeys[i];
    if (keyObj === undefined) continue;
    const cols = Object.keys(keyObj).sort(compareCodeUnits);
    if (cols.length !== keyCols.length || cols.some((c, idx) => c !== keyCols[idx])) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock key at index ${i} on "${qualified}" has columns [${cols.join(", ")}], expected [${keyCols.join(", ")}]`,
      );
    }
  }

  const keyColSet = new Set(keyCols);
  const resolvedKeyCodecs = new Map<string, AnyPgCodec>();
  for (const col of keyCols) {
    assertSqlIdentifier(col, `lockKey:${col}`);
    const candidate = Object.hasOwn(lock.keyCodecs, col)
      ? lock.keyCodecs[col]
      : col === injectedTenantKey
        ? codecs.uuid
        : undefined;
    const codec = assertValidCodec(candidate, `keyCodecs.${col}`);
    assertPgTypeName(codec.pgType, `keyCodecs.${col}.pgType`);
    resolvedKeyCodecs.set(col, codec);
  }

  const requestedOrderBy = lock.orderBy !== undefined ? [...lock.orderBy] : keyCols;
  if (requestedOrderBy.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_KEY",
      `Row lock orderBy on "${qualified}" must contain at least one key column`,
    );
  }
  const seenOrderBy = new Set<string>();
  const orderByCols: string[] = [];
  for (const col of requestedOrderBy) {
    if (!keyColSet.has(col)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock orderBy column "${col}" on "${qualified}" is not present in key columns [${keyCols.join(", ")}]`,
      );
    }
    if (!seenOrderBy.has(col)) {
      seenOrderBy.add(col);
      orderByCols.push(col);
    }
  }
  // Guarantee total deterministic ordering across all key columns (prevent tie-order deadlocks).
  for (const col of keyCols) {
    if (!seenOrderBy.has(col)) {
      orderByCols.push(col);
    }
  }

  function unwrapReturningField(
    field: OutputShapeField,
    label: string,
  ): { readonly codec: AnyPgCodec; readonly nullable: boolean } {
    if (
      typeof field === "object" &&
      field !== null &&
      "kind" in field &&
      field.kind === "outputField"
    ) {
      return { codec: assertValidCodec(field.codec, label), nullable: field.nullable };
    }
    return { codec: assertValidCodec(field, label), nullable: false };
  }

  const returnCodecsObj: Record<string, AnyPgCodec> = {};
  const returnNullableObj: Record<string, boolean> = {};
  if (lock.returning !== undefined) {
    const entries = Object.entries(lock.returning);
    if (entries.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock returning map on "${qualified}" must be non-empty when provided`,
      );
    }
    for (const [col, field] of entries) {
      assertSqlIdentifier(col, `returning:${col}`);
      const unwrapped = unwrapReturningField(field, `returning.${col}`);
      returnCodecsObj[col] = unwrapped.codec;
      returnNullableObj[col] = unwrapped.nullable;
    }
  } else {
    for (const col of keyCols) {
      const codec = resolvedKeyCodecs.get(col);
      if (codec !== undefined) {
        returnCodecsObj[col] = codec;
        returnNullableObj[col] = false;
      }
    }
  }
  const returnCodecs = Object.freeze(returnCodecsObj);
  const returnNullable = Object.freeze(returnNullableObj);

  // Encode, deduplicate, and deterministically sort key tuples before emitting SQL.
  const seen = new Set<string>();
  const uniqueRows: Record<string, string | number | boolean>[] = [];
  for (let i = 0; i < normalizedKeys.length; i += 1) {
    const keyObj = normalizedKeys[i];
    if (keyObj === undefined) continue;
    const encodedRow: Record<string, string | number | boolean> = {};
    const tuple: (string | number | boolean)[] = [];
    for (const col of keyCols) {
      const rawVal = keyObj[col];
      if (rawVal === undefined || rawVal === null) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_LOCK_KEY",
          `Row lock key "${qualified}.${col}" at index ${i} cannot be null or undefined`,
        );
      }
      const codec = resolvedKeyCodecs.get(col);
      if (codec === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_CODEC",
          `Missing validated codec for "${qualified}.${col}"`,
        );
      }
      const encoded = codec.encode(rawVal);
      encodedRow[col] = encoded;
      tuple.push(encoded);
    }
    const sig = canonicalJsonStringify(tuple);
    if (seen.has(sig)) continue;
    seen.add(sig);
    uniqueRows.push(encodedRow);
  }

  uniqueRows.sort((a, b) => {
    for (const col of orderByCols) {
      const diff = compareCodeUnits(String(a[col] ?? ""), String(b[col] ?? ""));
      if (diff !== 0) return diff;
    }
    return 0;
  });

  const selectList = Object.entries(returnCodecs)
    .map(
      ([col, codec]) =>
        `${codec.sqlExpr(`t.${quoteDoubleIdent(col)}`)} AS ${quoteDoubleIdent(col)}`,
    )
    .join(", ");

  const orderByClause = orderByCols
    .map((col) => {
      const codec = resolvedKeyCodecs.get(col);
      const expr = `t.${quoteDoubleIdent(col)}`;
      return codec !== undefined && needsCollateC(codec.pgType)
        ? `${expr} COLLATE "C" ASC`
        : `${expr} ASC`;
    })
    .join(", ");

  const op = `${baseOp}.lock.${table}`;
  const tableRef = `${quoteDoubleIdent(schema)}.${quoteDoubleIdent(table)} t`;
  const params: unknown[] = [];

  let sqlLines: string[];
  if (uniqueRows.length === 1) {
    const onlyRow = uniqueRows[0];
    const whereParts = keyCols.map((col, idx) => {
      const codec = resolvedKeyCodecs.get(col);
      const pgType = codec?.pgType ?? "text";
      params.push(onlyRow?.[col]);
      return `t.${quoteDoubleIdent(col)} = $${idx + 1}::${pgType}`;
    });
    sqlLines = [
      opComment(op),
      `SELECT ${selectList}`,
      `FROM ${tableRef}`,
      `WHERE ${whereParts.join(" AND ")}`,
      `ORDER BY ${orderByClause}`,
      `  ${strength}`,
    ];
  } else {
    const unnestArgs = keyCols.map((col, idx) => {
      const codec = resolvedKeyCodecs.get(col);
      const arrType = assertPgTypeName(`${codec?.pgType ?? "text"}[]`, `keyCodecs.${col}[]`);
      params.push(uniqueRows.map((row) => row[col]));
      return `$${idx + 1}::${arrType}`;
    });
    const aliasCols = keyCols.map((col) => quoteDoubleIdent(col));
    const onParts = keyCols.map(
      (col) => `t.${quoteDoubleIdent(col)} = _k.${quoteDoubleIdent(col)}`,
    );
    sqlLines = [
      opComment(op),
      `SELECT ${selectList}`,
      `FROM ${tableRef}`,
      `INNER JOIN unnest(${unnestArgs.join(", ")}) AS _k(${aliasCols.join(", ")}) ON ${onParts.join(" AND ")}`,
      `ORDER BY ${orderByClause}`,
      `  ${strength}`,
    ];
  }

  return {
    sql: sqlLines.join("\n"),
    params,
    returnCodecs,
    returnNullable,
    isNoop: false,
  };
}

/**
 * Acquires advisory and multi-table row locks inside an active `withScope`
 * transaction in deadlock-free canonical order, compiling and validating all
 * lock statements before issuing SQL, coalescing compatible same-table row lock
 * requests into a single total-ordered acquisition (and failing closed with
 * `PGCANON_SPLIT_TABLE_LOCK` on incompatible same-table splits), and returning
 * decoded results aligned 1:1 with the caller's declared `locks` array order.
 */
export async function acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
  tx: ScopedTxContext,
  locks: TLocks,
  overlay?: SemanticOverlay,
): Promise<AcquiredLockResults<TLocks>> {
  const planned = planOverlayLockOrder(locks, overlay);
  const compileOpts: CompileOverlayLockOptions = {
    overlay,
    scope: tx.scope,
    runtime: tx.runtime,
    operation: "acquire_locks",
  };
  const compiledPlan = planned.map((item) => ({
    item,
    compiled: compileOverlayLock(item.lock, compileOpts),
  }));

  // Group non-noop same-table row-lock requests in planned table order so multi-request
  // groups on one table (e.g. `[1,3]` + `[2]`) execute as ONE total-ordered query rather
  // than acquiring rows in opposing orders across transactions.
  type RowPlanEntry = {
    readonly item: { readonly lock: OverlayRowLockRequest; readonly originalIndex: number };
    readonly compiled: CompiledOverlayLock;
    readonly qualified: string;
    readonly keyCols: readonly string[];
    readonly orderBySig: string;
    readonly strength: OverlayLockStrength;
    readonly keySigs: ReadonlySet<string>;
  };
  type ExecGroup =
    | {
        readonly kind: "advisory";
        readonly item: {
          readonly lock: OverlayAdvisoryLockRequest;
          readonly originalIndex: number;
        };
        readonly compiled: CompiledOverlayLock;
      }
    | { readonly kind: "rowNoop"; readonly originalIndex: number; readonly table: string }
    | {
        readonly kind: "rows";
        readonly qualified: string;
        readonly mergedCompiled: CompiledOverlayLock;
        readonly members: readonly RowPlanEntry[];
      };

  const groups: ExecGroup[] = [];
  const activeRowGroupByTable = new Map<string, RowPlanEntry[]>();
  const rowGroupPlaceholderIndex = new Map<string, number>();

  for (const { item, compiled } of compiledPlan) {
    if (item.lock.kind === "advisory") {
      groups.push({
        kind: "advisory",
        item: { lock: item.lock, originalIndex: item.originalIndex },
        compiled,
      });
      continue;
    }
    if (compiled.isNoop) {
      groups.push({ kind: "rowNoop", originalIndex: item.originalIndex, table: item.lock.table });
      continue;
    }
    const rowLock = item.lock;
    const { qualified } = qualifyTable(rowLock.table, rowLock.schema, overlay);
    const strength = rowLock.strength ?? "FOR NO KEY UPDATE";
    const tableOverlay = overlay?.tables.get(qualified);
    const tenantKey =
      tableOverlay?.scope.kind === "tenant" || tableOverlay?.scope.kind === "sink"
        ? (tableOverlay.scope.tenantKey ?? "tenant_id")
        : "tenant_id";
    const shouldEnforceTenant =
      tableOverlay !== undefined &&
      (tableOverlay.scope.kind === "tenant" || tableOverlay.scope.kind === "sink") &&
      (tx.scope.kind === "tenant" || tx.scope.kind === "system" || tx.scope.kind === "invite") &&
      tx.runtime.tenantId !== undefined;
    const normalizedKeys = rowLock.keys.map((k) =>
      shouldEnforceTenant && tx.runtime.tenantId !== undefined && !Object.hasOwn(k, tenantKey)
        ? { [tenantKey]: tx.runtime.tenantId, ...k }
        : k,
    );
    const keyCols = Object.keys(normalizedKeys[0] ?? {}).sort(compareCodeUnits);
    const requestedOrder = rowLock.orderBy ?? keyCols;
    const effectiveOrder = [...new Set([...requestedOrder, ...keyCols])];
    const orderBySig = effectiveOrder.join(",");
    const keySigs = new Set<string>();
    for (const nk of normalizedKeys) {
      const tuple = keyCols.map((col) => {
        const codec = Object.hasOwn(rowLock.keyCodecs, col) ? rowLock.keyCodecs[col] : codecs.uuid;
        return codec !== undefined ? codec.encode(nk[col]) : nk[col];
      });
      keySigs.add(canonicalJsonStringify(tuple));
    }

    const entry: RowPlanEntry = {
      item: { lock: rowLock, originalIndex: item.originalIndex },
      compiled,
      qualified,
      keyCols,
      orderBySig,
      strength,
      keySigs,
    };

    const existing = activeRowGroupByTable.get(qualified);
    if (existing === undefined) {
      activeRowGroupByTable.set(qualified, [entry]);
      rowGroupPlaceholderIndex.set(qualified, groups.length);
      groups.push({ kind: "rows", qualified, mergedCompiled: compiled, members: [entry] });
    } else {
      const first = existing[0];
      if (
        first === undefined ||
        first.strength !== entry.strength ||
        first.orderBySig !== entry.orderBySig ||
        first.keyCols.join(",") !== entry.keyCols.join(",")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_SPLIT_TABLE_LOCK",
          `Conflicting multi-request row locks on "${qualified}": same-table requests must share strength, key columns, and orderBy so PostgreSQL acquires them in one total order.`,
        );
      }
      existing.push(entry);
    }
  }

  for (const [qualified, members] of activeRowGroupByTable) {
    const idx = rowGroupPlaceholderIndex.get(qualified);
    if (idx === undefined || members.length <= 1) continue;
    const first = members[0];
    if (first === undefined) continue;
    const mergedKeys = members.flatMap((m) => m.item.lock.keys);
    const mergedKeyCodecs: Record<string, AnyPgCodec> = {};
    const mergedReturning: Record<string, OutputShapeField> = {};
    const unwrapCodec = (field: OutputShapeField): AnyPgCodec =>
      "kind" in field && field.kind === "outputField" ? field.codec : (field as AnyPgCodec);
    for (const m of members) {
      for (const col of m.keyCols) {
        const codec = Object.hasOwn(m.item.lock.keyCodecs, col)
          ? m.item.lock.keyCodecs[col]
          : codecs.uuid;
        if (codec === undefined) continue;
        const prevKeyCodec = mergedKeyCodecs[col];
        if (prevKeyCodec !== undefined && prevKeyCodec !== codec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting multi-request keyCodecs on "${qualified}.${col}": same-table merged requests must use identical codecs for shared key columns.`,
          );
        }
        mergedKeyCodecs[col] = codec;
      }
      for (const [col, codec] of Object.entries(m.compiled.returnCodecs)) {
        const isNullable = m.compiled.returnNullable?.[col] === true;
        const prev = mergedReturning[col];
        if (prev !== undefined && unwrapCodec(prev) !== codec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting multi-request return codecs on "${qualified}.${col}": same-table merged requests must use identical codecs for shared returned columns.`,
          );
        }
        const prevNullable =
          prev !== undefined && "kind" in prev && prev.kind === "outputField" && prev.nullable;
        mergedReturning[col] =
          isNullable || prevNullable ? { kind: "outputField", codec, nullable: true } : codec;
      }
      // Ensure every key column is selected so rows can be fanned back out cleanly.
      for (const col of m.keyCols) {
        const keyCodec = mergedKeyCodecs[col] ?? codecs.uuid;
        const existingRet = mergedReturning[col];
        if (existingRet !== undefined && unwrapCodec(existingRet) !== keyCodec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting keyCodec and returning codec on "${qualified}.${col}" during multi-request lock merge.`,
          );
        }
        if (existingRet === undefined) {
          mergedReturning[col] = keyCodec;
        }
      }
    }
    const mergedLock: OverlayRowLockRequest = {
      kind: "rows",
      table: first.item.lock.table,
      ...(first.item.lock.schema !== undefined ? { schema: first.item.lock.schema } : {}),
      keys: mergedKeys,
      keyCodecs: mergedKeyCodecs,
      ...(first.item.lock.orderBy !== undefined ? { orderBy: first.item.lock.orderBy } : {}),
      strength: first.strength,
      returning: mergedReturning,
    };
    groups[idx] = {
      kind: "rows",
      qualified,
      mergedCompiled: compileOverlayLock(mergedLock, compileOpts),
      members,
    };
  }

  const results = new Array<AcquiredLockResult>(locks.length);
  for (const group of groups) {
    if (group.kind === "advisory") {
      if (!group.compiled.isNoop) {
        await tx.conn.query(group.compiled.sql, group.compiled.params);
      }
      results[group.item.originalIndex] = { kind: "advisory", key: group.item.lock.key };
      continue;
    }
    if (group.kind === "rowNoop") {
      results[group.originalIndex] = { kind: "rows", table: group.table, rows: [] };
      continue;
    }
    const res = await tx.conn.query<Record<string, unknown>>(
      group.mergedCompiled.sql,
      group.mergedCompiled.params,
    );
    const returnEntries = Object.entries(group.mergedCompiled.returnCodecs);
    const returnNullable = group.mergedCompiled.returnNullable ?? {};
    const decodedAll = res.rows.map((rawRow) => {
      const decoded: Record<string, unknown> = {};
      for (const [col, codec] of returnEntries) {
        const rawVal = rawRow[col];
        if (rawVal === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_MISSING_LOCK_COLUMN",
            `Lock query on "${group.qualified}" did not return expected column "${col}"`,
          );
        }
        if (rawVal === null) {
          if (returnNullable[col] !== true) {
            throw new PgCanonInvariantError(
              "PGCANON_LOCK_NULL_COLUMN",
              `Lock query on "${group.qualified}" returned SQL NULL for non-nullable column "${col}"`,
              {
                remediation: `Wrap "${col}" in nullableField(...) inside acquireLocks returning if SQL NULL is valid.`,
              },
            );
          }
          decoded[col] = null;
        } else {
          decoded[col] = codec.decode(typeof rawVal === "string" ? rawVal : String(rawVal));
        }
      }
      return decoded;
    });

    if (group.members.length === 1) {
      const only = group.members[0];
      if (only !== undefined) {
        results[only.item.originalIndex] = {
          kind: "rows",
          table: only.item.lock.table,
          rows: decodedAll,
        };
      }
      continue;
    }

    for (const member of group.members) {
      const memberReturnCols = Object.keys(member.compiled.returnCodecs);
      const memberNullable = member.compiled.returnNullable ?? {};
      const memberRows: Record<string, unknown>[] = [];
      for (const row of decodedAll) {
        const tuple = member.keyCols.map((col) => {
          const codec = Object.hasOwn(member.item.lock.keyCodecs, col)
            ? member.item.lock.keyCodecs[col]
            : codecs.uuid;
          return codec !== undefined ? codec.encode(row[col]) : row[col];
        });
        if (!member.keySigs.has(canonicalJsonStringify(tuple))) continue;
        const projected: Record<string, unknown> = {};
        for (const col of memberReturnCols) {
          const val = row[col];
          if (val === null && memberNullable[col] !== true) {
            throw new PgCanonInvariantError(
              "PGCANON_LOCK_NULL_COLUMN",
              `Lock query on "${group.qualified}" returned SQL NULL for non-nullable column "${col}"`,
              {
                remediation: `Wrap "${col}" in nullableField(...) inside acquireLocks returning if SQL NULL is valid.`,
              },
            );
          }
          projected[col] = val;
        }
        memberRows.push(projected);
      }
      results[member.item.originalIndex] = {
        kind: "rows",
        table: member.item.lock.table,
        rows: memberRows,
      };
    }
  }

  return results as unknown as AcquiredLockResults<TLocks>;
}
