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
  type AnyScope,
  assertValidCodec,
  canonicalJsonStringify,
  codecs,
  type LockStrength,
  type OutputShapeField,
  type OutputShapeSpec,
  type OutputValueOf,
  PgCanonInvariantError,
  type ScopeRuntimeContext,
  type SemanticOverlay,
} from "@pgcanon/core";
import {
  assertPgTypeName,
  assertSqlIdentifier,
  canonicalizeIdentityArg,
  defineOwnDataProp,
  extractStrictPlainEntries,
  formatPgArrayLiteral,
  getCachedOverlayLockOrderRank,
  isNonOrderablePgType,
  isPgTextCollateType,
  opComment,
  quoteDoubleIdent,
  resolveCodecArrayDelimiter,
  resolveOverlayTableKey,
  resolveOverlayTenantColumn,
  validateOverlayLockOrder,
} from "@pgcanon/core/internal";
import type { ScopedTxQueryContext } from "./exec-with-scope.js";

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
  TTable extends string = string,
> {
  readonly kind: "rows";
  /** Table name (`"wallets"` or `"schema.wallets"`). */
  readonly table: TTable;
  /** Optional explicit schema (defaults to `overlay.spec.defaultSchema ?? "public"` unless qualified). */
  readonly schema?: string | undefined;
  /** One or more row key objects to lock (e.g. `[{ id: walletA }, { id: walletB }]`). */
  readonly keys: readonly Readonly<Record<string, unknown>>[];
  /** Codecs for every key column present in `keys` (plus `tenantKey` when tenant-scoped, defaulting to `codecs.uuid` if auto-injected!). */
  readonly keyCodecs: TKeyCodecs;
  /**
   * Optional explicit ORDER BY columns:
   * - When `overlay.tables[table].primaryKey` is declared, `primaryKey` is ALWAYS
   *   the canonical leading ORDER BY sequence across all selectors so concurrent
   *   transactions never lock overlapping rows in opposing orders; omit `orderBy`
   *   (recommended) or lead `orderBy` with `overlay.primaryKey` in exact order
   *   (conflicting overrides throw `PGCANON_CONFLICTING_LOCK_ORDER`).
   * - When `overlay.tables[table].primaryKey` is NOT declared, defaults to canonical
   *   sorted orderable `keys` columns, and explicit `orderBy` tiebreakers (e.g.
   *   `orderBy: ["batch_id", "id"]` with `orderByCodecs`) may be supplied.
   */
  readonly orderBy?: readonly string[] | undefined;
  /**
   * Optional codecs for non-key `orderBy` (or `overlay.primaryKey`) tiebreaker columns
   * (used to apply `COLLATE "C"` strictly on `text`/`varchar` tiebreakers, completely
   * independent of `returning` projections so lock order never drifts with `returning`).
   */
  readonly orderByCodecs?: Readonly<Record<string, AnyPgCodec>> | undefined;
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

export type OverlayLockRequest<TTable extends string = string> =
  | OverlayAdvisoryLockRequest
  | OverlayRowLockRequest<
      Readonly<Record<string, AnyPgCodec>>,
      OutputShapeSpec | undefined,
      TTable
    >;

/** Row-lock request bound to a typed `SemanticOverlay` (schema is governed by the overlay table key). */
export type OverlayBoundRowLockRequest<
  TKeyCodecs extends Readonly<Record<string, AnyPgCodec>> = Readonly<Record<string, AnyPgCodec>>,
  TReturning extends OutputShapeSpec | undefined = OutputShapeSpec | undefined,
  TTable extends string = string,
> = Omit<OverlayRowLockRequest<TKeyCodecs, TReturning, TTable>, "schema"> & {
  readonly schema?: undefined;
};

/** Lock request accepted by 1-arg overlay-bound `tx.acquireLocks(locks)`. */
export type OverlayBoundLockRequest<TTable extends string = string> =
  | OverlayAdvisoryLockRequest
  | OverlayBoundRowLockRequest<
      Readonly<Record<string, AnyPgCodec>>,
      OutputShapeSpec | undefined,
      TTable
    >;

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
  readonly scope?: ScopedTxQueryContext["scope"] | undefined;
  readonly runtime?: ScopedTxQueryContext["runtime"] | undefined;
  readonly operation?: string | undefined;
}

export type AcquiredLockResult =
  | { readonly kind: "advisory"; readonly key: string }
  | {
      readonly kind: "rows";
      readonly table: string;
      readonly rows: readonly Readonly<Record<string, unknown>>[];
    };

type IsOptionalOrUndefKey<TKeyObj, K extends keyof TKeyObj> =
  Record<never, never> extends Pick<TKeyObj, K>
    ? true
    : undefined extends TKeyObj[K]
      ? true
      : false;

type ProjectLockedKeyRow<
  TKeyObj extends Readonly<Record<string, unknown>>,
  TKeys extends Readonly<Record<string, AnyPgCodec>>,
> = {
  readonly [K in keyof TKeyObj & keyof TKeys & string as IsOptionalOrUndefKey<
    TKeyObj,
    K
  > extends true
    ? never
    : IsOptionalOrUndefKey<TKeys, K> extends true
      ? never
      : K]: OutputValueOf<TKeys>[K];
} & {
  readonly [K in keyof TKeyObj & keyof TKeys & string as IsOptionalOrUndefKey<
    TKeyObj,
    K
  > extends true
    ? K
    : IsOptionalOrUndefKey<TKeys, K> extends true
      ? K
      : never]?: OutputValueOf<TKeys>[K];
};

type DefaultRowLockResult<TLock> = TLock extends {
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
        readonly rows: readonly (ProjectLockedKeyRow<TKeyObj, TKeys> &
          Readonly<Record<string, unknown>>)[];
      }
  : AcquiredLockResult;

type RowLockResultForReturning<TRet, TLock> = TRet extends OutputShapeSpec
  ? {
      readonly kind: "rows";
      readonly table: string;
      readonly rows: readonly OutputValueOf<TRet>[];
    }
  : DefaultRowLockResult<TLock>;

/**
 * Infers the precise decoded lock result element for a single `OverlayLockRequest`,
 * distributing cleanly over union-valued `returning` projections (e.g. `cond ? {...} : undefined`).
 */
export type AcquiredLockResultFor<TLock> = TLock extends OverlayAdvisoryLockRequest
  ? { readonly kind: "advisory"; readonly key: string }
  : TLock extends { readonly kind: "rows" }
    ? "returning" extends keyof TLock
      ? RowLockResultForReturning<TLock["returning"], TLock>
      : DefaultRowLockResult<TLock>
    : AcquiredLockResult;

type KeysOfUnion<T> = T extends unknown ? keyof T & string : never;

type ExpectedLockKeyObject<TKeyCodecs extends Readonly<Record<string, AnyPgCodec>>> =
  string extends keyof TKeyCodecs
    ? Readonly<Record<string, unknown>>
    : { readonly [K in keyof TKeyCodecs & string]?: OutputValueOf<TKeyCodecs>[K] };

type OverlayKeyNameVariant<
  K extends string,
  TDefaultSchema extends string,
> = K extends `${TDefaultSchema}.${infer Unqual}`
  ? K | Unqual
  : K extends `${string}.${string}`
    ? K
    : K | `${TDefaultSchema}.${K}`;

/** Union of valid table names (bare and default-schema-qualified) declared in a `SemanticOverlay`. */
export type OverlayTableNameOf<TOverlay extends SemanticOverlay | undefined> =
  TOverlay extends SemanticOverlay<infer TTables, infer TDefaultSchema>
    ? string extends keyof TTables
      ? string
      : OverlayKeyNameVariant<keyof TTables & string, TDefaultSchema>
    : string;

type ValidateLockRequest<TLock> = TLock extends {
  readonly kind: "rows";
  readonly keys: readonly (infer TKeyObj extends Readonly<Record<string, unknown>>)[];
  readonly keyCodecs: infer TKeyCodecs extends Readonly<Record<string, AnyPgCodec>>;
}
  ? string extends keyof TKeyCodecs
    ? unknown
    : [Exclude<KeysOfUnion<TKeyObj>, keyof TKeyCodecs & string>] extends [never]
      ? [TKeyObj] extends [ExpectedLockKeyObject<TKeyCodecs>]
        ? unknown
        : { readonly keys: readonly ExpectedLockKeyObject<TKeyCodecs>[] }
      : { readonly keys: readonly ExpectedLockKeyObject<TKeyCodecs>[] }
  : unknown;

/** Validates every row-lock request's `keys` against its `keyCodecs`. */
export type ValidatedOverlayLockRequests<TLocks extends readonly OverlayLockRequest[]> = {
  readonly [K in keyof TLocks]: ValidateLockRequest<TLocks[K]>;
};

/** Tuple-preserving decoded results array returned by `acquireLocks`. */
export type AcquiredLockResults<TLocks extends readonly OverlayLockRequest[]> = {
  readonly [K in keyof TLocks]: AcquiredLockResultFor<TLocks[K]>;
};

interface ParsedLockStrength {
  readonly clause: "FOR NO KEY UPDATE" | "FOR UPDATE" | "FOR SHARE" | "FOR KEY SHARE";
  readonly waitPolicy?: "NOWAIT" | "SKIP LOCKED" | undefined;
}

const PARSED_LOCK_STRENGTHS: Readonly<Record<string, ParsedLockStrength>> = {
  "FOR NO KEY UPDATE": { clause: "FOR NO KEY UPDATE" },
  "FOR UPDATE": { clause: "FOR UPDATE" },
  "FOR SHARE": { clause: "FOR SHARE" },
  "FOR KEY SHARE": { clause: "FOR KEY SHARE" },
  "FOR NO KEY UPDATE SKIP LOCKED": { clause: "FOR NO KEY UPDATE", waitPolicy: "SKIP LOCKED" },
  "FOR UPDATE SKIP LOCKED": { clause: "FOR UPDATE", waitPolicy: "SKIP LOCKED" },
  "FOR NO KEY UPDATE NOWAIT": { clause: "FOR NO KEY UPDATE", waitPolicy: "NOWAIT" },
  "FOR UPDATE NOWAIT": { clause: "FOR UPDATE", waitPolicy: "NOWAIT" },
  "FOR SHARE NOWAIT": { clause: "FOR SHARE", waitPolicy: "NOWAIT" },
  "FOR KEY SHARE NOWAIT": { clause: "FOR KEY SHARE", waitPolicy: "NOWAIT" },
};

/**
 * Renders a locking clause placing any `OF <targetAlias>` strictly
 * BEFORE `NOWAIT` / `SKIP LOCKED` (`FOR UPDATE OF t NOWAIT`, never `FOR UPDATE NOWAIT OF t`).
 */
function formatLockClause(strength: string, qualified: string, targetAlias?: string): string {
  const parsed = Object.hasOwn(PARSED_LOCK_STRENGTHS, strength)
    ? PARSED_LOCK_STRENGTHS[strength]
    : undefined;
  if (parsed === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_STRENGTH",
      `Unsupported row lock strength ${JSON.stringify(strength)} on "${qualified}"`,
    );
  }
  const parts: string[] = [parsed.clause];
  if (targetAlias !== undefined) {
    parts.push(`OF ${targetAlias}`);
  }
  if (parsed.waitPolicy !== undefined) {
    parts.push(parsed.waitPolicy);
  }
  return parts.join(" ");
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function ownCodec(
  record: Readonly<Record<string, AnyPgCodec>> | undefined,
  col: string,
): AnyPgCodec | undefined {
  return record !== undefined && Object.hasOwn(record, col) ? record[col] : undefined;
}

function resolveEffectiveOrderBy(
  keyCols: readonly string[],
  requestedOrderBy: readonly string[] | undefined,
  overlayPrimaryKey: readonly string[] | undefined,
  overlayPrimaryKeyCodecs: Readonly<Record<string, AnyPgCodec>> | undefined,
  knownOrderCodecs: ReadonlyMap<string, AnyPgCodec>,
  qualified: string,
): readonly string[] {
  const overlayPkSet = new Set(overlayPrimaryKey ?? []);
  const keyColSet = new Set(keyCols);
  const seen = new Set<string>();
  const out: string[] = [];
  const push = (col: string, label: string): void => {
    assertSqlIdentifier(col, label);
    if (!seen.has(col)) {
      seen.add(col);
      out.push(col);
    }
  };

  if (overlayPrimaryKey !== undefined) {
    // Table-wide canonical lock ordering (deadlock prevention across selectors):
    // When `overlay.tables[table].primaryKey` is declared, it is ALWAYS the leading
    // ordering sequence regardless of which filter columns a request selects by, and
    // its `COLLATE "C"` behavior is governed solely by `overlay.tables[table].primaryKeyCodecs`.
    for (const pkCol of overlayPrimaryKey) {
      assertSqlIdentifier(pkCol, `overlay.primaryKey:${pkCol}`);
      const pkCodec = ownCodec(overlayPrimaryKeyCodecs, pkCol);
      const callerCodec = knownOrderCodecs.get(pkCol);
      const effectivePgType = pkCodec?.pgType ?? callerCodec?.pgType;
      if (isNonOrderablePgType(effectivePgType)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNORDERABLE_LOCK_KEY",
          `Overlay primaryKey column "${pkCol}" on "${qualified}" has non-orderable PostgreSQL type "${effectivePgType}" (no B-tree ordering operator)`,
          {
            remediation: `Use an orderable PRIMARY KEY / UNIQUE index on "${qualified}" in overlay.tables["${qualified}"].primaryKey.`,
          },
        );
      }
      if (
        pkCodec !== undefined &&
        callerCodec !== undefined &&
        isPgTextCollateType(pkCodec.pgType) !== isPgTextCollateType(callerCodec.pgType)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_CONFLICTING_LOCK_ORDER",
          `Caller codec for primaryKey column "${pkCol}" on "${qualified}" ("${callerCodec.pgType}") conflicts with overlay.primaryKeyCodecs["${pkCol}"] ("${pkCodec.pgType}")`,
        );
      }
      if (
        pkCodec === undefined &&
        callerCodec !== undefined &&
        isPgTextCollateType(callerCodec.pgType)
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_PRIMARY_KEY_CODEC",
          `Table "${qualified}" declares text/varchar primaryKey column "${pkCol}" without overlay.tables["${qualified}"].primaryKeyCodecs["${pkCol}"]`,
          {
            remediation: `Add primaryKeyCodecs: { ${pkCol}: codecs.text } to overlay.tables["${qualified}"] so all selectors emit identical COLLATE "C" ordering.`,
          },
        );
      }
    }

    if (requestedOrderBy !== undefined) {
      if (requestedOrderBy.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_LOCK_KEY",
          `Row lock orderBy on "${qualified}" must contain at least one column`,
        );
      }
      for (const col of requestedOrderBy) {
        if (!keyColSet.has(col) && !knownOrderCodecs.has(col) && !overlayPkSet.has(col)) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_LOCK_KEY",
            `Row lock orderBy column "${col}" on "${qualified}" must be declared in keys, orderByCodecs, or overlay.primaryKey`,
          );
        }
        const codecPgType =
          ownCodec(overlayPrimaryKeyCodecs, col)?.pgType ?? knownOrderCodecs.get(col)?.pgType;
        if (isNonOrderablePgType(codecPgType)) {
          throw new PgCanonInvariantError(
            "PGCANON_UNORDERABLE_LOCK_KEY",
            `Row lock orderBy column "${col}" on "${qualified}" has non-orderable PostgreSQL type "${codecPgType}" (no B-tree ordering operator)`,
            {
              remediation: `Remove "${col}" from orderBy and order by an orderable key or tiebreaker column.`,
            },
          );
        }
      }
      const matchesCanonicalPrefix =
        requestedOrderBy.length >= overlayPrimaryKey.length &&
        overlayPrimaryKey.every((pkCol, idx) => requestedOrderBy[idx] === pkCol);
      if (!matchesCanonicalPrefix) {
        throw new PgCanonInvariantError(
          "PGCANON_CONFLICTING_LOCK_ORDER",
          `Row lock orderBy [${requestedOrderBy.join(", ")}] on "${qualified}" conflicts with canonical overlay.primaryKey [${overlayPrimaryKey.join(", ")}]`,
          {
            remediation: `Omit orderBy to acquire rows in canonical overlay.primaryKey order across all selectors, or lead orderBy with [${overlayPrimaryKey.join(", ")}].`,
          },
        );
      }
      for (const col of requestedOrderBy) {
        push(col, `orderBy:${col}`);
      }
      return out;
    }

    for (const pkCol of overlayPrimaryKey) {
      push(pkCol, `overlay.primaryKey:${pkCol}`);
    }
    return out;
  }

  if (requestedOrderBy !== undefined) {
    if (requestedOrderBy.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock orderBy on "${qualified}" must contain at least one column`,
      );
    }
    for (const col of requestedOrderBy) {
      if (!keyColSet.has(col) && !knownOrderCodecs.has(col)) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_LOCK_KEY",
          `Row lock orderBy column "${col}" on "${qualified}" must be declared in keys, orderByCodecs, or overlay.primaryKey`,
        );
      }
      const codecPgType = knownOrderCodecs.get(col)?.pgType;
      if (isNonOrderablePgType(codecPgType)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNORDERABLE_LOCK_KEY",
          `Row lock orderBy column "${col}" on "${qualified}" has non-orderable PostgreSQL type "${codecPgType}" (no B-tree ordering operator)`,
          {
            remediation: `Remove "${col}" from orderBy and order by an orderable key or tiebreaker column (via orderBy + orderByCodecs or overlay.tables["${qualified}"].primaryKey).`,
          },
        );
      }
      push(col, `orderBy:${col}`);
    }
  }
  // Without an overlay-declared canonical primaryKey, order deterministically across
  // all orderable key columns (excluding non-B-tree geometric/JSON/XML types regardless
  // of alphabetical column order).
  for (const col of keyCols) {
    if (isNonOrderablePgType(knownOrderCodecs.get(col)?.pgType)) {
      continue;
    }
    push(col, `orderBy:${col}`);
  }
  if (out.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_UNORDERABLE_LOCK_KEY",
      `Row lock on "${qualified}" has no orderable column for deterministic ORDER BY (all candidate key columns use non-B-tree PostgreSQL types)`,
      {
        remediation: `Specify an orderable tiebreaker column via orderBy + orderByCodecs or declare overlay.tables["${qualified}"].primaryKey.`,
      },
    );
  }
  return out;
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
  const qualified = resolveOverlayTableKey(rawTable, explicitSchema ?? defaultSchema, "lockTable");
  const dot = qualified.indexOf(".");
  return {
    schema: qualified.slice(0, dot),
    table: qualified.slice(dot + 1),
    qualified,
  };
}

function buildOverlayTopoRank(overlay: SemanticOverlay | undefined): ReadonlyMap<string, number> {
  if (overlay === undefined) return new Map();
  return (
    getCachedOverlayLockOrderRank(overlay) ?? validateOverlayLockOrder(overlay.spec, overlay.tables)
  );
}

function normalizeOverlayLockKeys(
  lock: OverlayRowLockRequest,
  qualified: string,
  overlay: SemanticOverlay | undefined,
  scope?: AnyScope,
  runtime?: ScopeRuntimeContext,
): {
  readonly normalizedKeys: readonly Readonly<Record<string, unknown>>[];
  readonly injectedTenantKey: string | undefined;
} {
  const tableOverlay = overlay?.tables.get(qualified);
  const resolvedTenantCol =
    tableOverlay !== undefined ? resolveOverlayTenantColumn(tableOverlay.scope) : undefined;
  const rawRuntimeTenantId =
    runtime?.tenantId ??
    (scope !== undefined && "tenantId" in scope && typeof scope.tenantId === "string"
      ? scope.tenantId
      : undefined);
  const runtimeTenantId =
    rawRuntimeTenantId !== undefined && rawRuntimeTenantId.trim() !== ""
      ? canonicalizeIdentityArg(rawRuntimeTenantId, `${qualified}.runtimeTenantId`)
      : rawRuntimeTenantId;
  const shouldEnforceTenant =
    resolvedTenantCol !== undefined &&
    scope !== undefined &&
    (scope.kind === "tenant" || scope.kind === "system" || scope.kind === "invite") &&
    runtimeTenantId !== undefined;
  const tenantKey = resolvedTenantCol ?? "tenant_id";

  let injectedTenantKey: string | undefined;
  const normalizedKeys: Readonly<Record<string, unknown>>[] = lock.keys.map((rawKey, idx) => {
    if (!isPlainRecord(rawKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock key at index ${idx} on "${qualified}" must be a plain object`,
      );
    }
    if (resolvedTenantCol !== undefined && Object.hasOwn(rawKey, tenantKey)) {
      const suppliedTenant = rawKey[tenantKey];
      const canonicalSupplied =
        typeof suppliedTenant === "string" && suppliedTenant.trim() !== ""
          ? canonicalizeIdentityArg(suppliedTenant, `${qualified}.${tenantKey}`)
          : suppliedTenant;
      if (
        shouldEnforceTenant &&
        runtimeTenantId !== undefined &&
        canonicalSupplied !== runtimeTenantId
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_TENANT_MISMATCH",
          `Caller-supplied "${qualified}.${tenantKey}" does not match the scope's tenant`,
        );
      }
      if (canonicalSupplied !== suppliedTenant) {
        return { ...rawKey, [tenantKey]: canonicalSupplied };
      }
      return rawKey;
    }
    if (!shouldEnforceTenant || runtimeTenantId === undefined) {
      return rawKey;
    }
    injectedTenantKey = tenantKey;
    return { [tenantKey]: runtimeTenantId, ...rawKey };
  });

  return { normalizedKeys, injectedTenantKey };
}

function canonicalRowTieKey(
  lock: OverlayRowLockRequest,
  qualified: string,
  overlay: SemanticOverlay | undefined,
): string {
  const tableOverlay = overlay?.tables.get(qualified);
  const resolvedTenantCol =
    tableOverlay !== undefined ? resolveOverlayTenantColumn(tableOverlay.scope) : undefined;
  const encodedKeys = lock.keys
    .map((rawKey) => {
      if (!isPlainRecord(rawKey)) {
        return canonicalJsonStringify(rawKey);
      }
      const cols = Object.keys(rawKey).sort(compareCodeUnits);
      const tuple: (readonly [string, unknown])[] = cols.map((col) => {
        let val = rawKey[col];
        if (
          resolvedTenantCol !== undefined &&
          col === resolvedTenantCol &&
          typeof val === "string" &&
          val.trim() !== ""
        ) {
          val = canonicalizeIdentityArg(val, `${qualified}.${col}`);
        }
        const codec = Object.hasOwn(lock.keyCodecs, col) ? lock.keyCodecs[col] : undefined;
        if (codec !== undefined && val !== undefined && val !== null) {
          assertValidCodec(codec, `keyCodecs.${col}`);
          return [col, codec.encode(val)] as const;
        }
        return [col, val] as const;
      });
      return JSON.stringify(tuple);
    })
    .sort(compareCodeUnits);
  return JSON.stringify(encodedKeys);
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
        tieKey: canonicalRowTieKey(lock, qualified, overlay),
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

interface PreparedRowLock {
  readonly isNoop: false;
  readonly resultTable: string;
  readonly schema: string;
  readonly table: string;
  readonly qualified: string;
  readonly strength: OverlayLockStrength;
  readonly singleLockClause: string;
  readonly joinedLockClause: string;
  readonly keyCols: readonly string[];
  readonly resolvedKeyCodecs: ReadonlyMap<string, AnyPgCodec>;
  readonly resolvedOrderByCodecs: ReadonlyMap<string, AnyPgCodec>;
  readonly overlayPkSet: ReadonlySet<string>;
  readonly overlayPrimaryKeyCodecs: Readonly<Record<string, AnyPgCodec>> | undefined;
  readonly orderByCols: readonly string[];
  readonly orderBySig: string;
  readonly returnCodecs: Readonly<Record<string, AnyPgCodec>>;
  readonly returnNullable: Readonly<Record<string, boolean>>;
  readonly encodedRows: readonly ReadonlyMap<string, string | number | boolean>[];
  readonly uniqueRows: readonly ReadonlyMap<string, string | number | boolean>[];
  readonly tieKey: string;
}

interface PreparedRowLockNoop {
  readonly isNoop: true;
  readonly resultTable: string;
  readonly qualified: string;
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

function prepareRowLockRequest(
  lock: OverlayRowLockRequest,
  options?: CompileOverlayLockOptions,
): PreparedRowLock | PreparedRowLockNoop {
  const resultTable = lock.table;
  const { schema, table, qualified } = qualifyTable(resultTable, lock.schema, options?.overlay);
  const strength = lock.strength ?? "FOR NO KEY UPDATE";
  const singleLockClause = formatLockClause(strength, qualified);
  const joinedLockClause = formatLockClause(strength, qualified, "t");

  if (lock.keys.length === 0) {
    if (lock.allowEmpty === true) {
      return { isNoop: true, resultTable, qualified };
    }
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_LOCK_KEYS",
      `Row lock on "${qualified}" requires at least one key object (set allowEmpty: true to treat [] as a no-op)`,
    );
  }

  const { normalizedKeys, injectedTenantKey } = normalizeOverlayLockKeys(
    lock,
    qualified,
    options?.overlay,
    options?.scope,
    options?.runtime,
  );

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

  const overlayTable = options?.overlay?.tables.get(qualified);
  const overlayPrimaryKey = overlayTable?.primaryKey;
  const overlayPrimaryKeyCodecs = overlayTable?.primaryKeyCodecs;
  const overlayPkSet = new Set(overlayPrimaryKey ?? []);
  const resolvedOrderByCodecs = new Map<string, AnyPgCodec>();
  if (lock.orderByCodecs !== undefined) {
    for (const [col, codec] of extractStrictPlainEntries(
      lock.orderByCodecs,
      `compileOverlayLock("${qualified}").orderByCodecs`,
      "PGCANON_INVALID_LOCK_KEY",
    )) {
      assertSqlIdentifier(col, `orderByCodecs:${col}`);
      const validated = assertValidCodec(codec, `orderByCodecs.${col}`);
      assertPgTypeName(validated.pgType, `orderByCodecs.${col}.pgType`);
      resolvedOrderByCodecs.set(col, validated);
    }
  }

  const returnCodecsObj: Record<string, AnyPgCodec> = {};
  const returnNullableObj: Record<string, boolean> = {};
  if (lock.returning !== undefined) {
    const entries = extractStrictPlainEntries(
      lock.returning,
      `compileOverlayLock("${qualified}").returning`,
      "PGCANON_INVALID_LOCK_KEY",
    );
    if (entries.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_KEY",
        `Row lock returning map on "${qualified}" must be non-empty when provided`,
      );
    }
    for (const [col, field] of entries) {
      assertSqlIdentifier(col, `returning:${col}`);
      const unwrapped = unwrapReturningField(field, `returning.${col}`);
      defineOwnDataProp(returnCodecsObj, col, unwrapped.codec);
      defineOwnDataProp(returnNullableObj, col, unwrapped.nullable);
    }
  } else {
    for (const col of keyCols) {
      const codec = resolvedKeyCodecs.get(col);
      if (codec !== undefined) {
        defineOwnDataProp(returnCodecsObj, col, codec);
        defineOwnDataProp(returnNullableObj, col, false);
      }
    }
  }
  const returnCodecs = Object.freeze(returnCodecsObj);
  const returnNullable = Object.freeze(returnNullableObj);

  // Ordering codecs are strictly projection-independent (`keyCodecs` + `orderByCodecs` only)
  // so changing `returning` can never alter lock acquisition order or `COLLATE "C"` emission.
  const knownOrderCodecs = new Map<string, AnyPgCodec>(resolvedKeyCodecs);
  for (const [col, codec] of resolvedOrderByCodecs) {
    if (!knownOrderCodecs.has(col)) knownOrderCodecs.set(col, codec);
  }
  const orderByCols = resolveEffectiveOrderBy(
    keyCols,
    lock.orderBy,
    overlayPrimaryKey,
    overlayPrimaryKeyCodecs,
    knownOrderCodecs,
    qualified,
  );
  const orderBySig = orderByCols
    .map((col) => {
      const c = overlayPkSet.has(col)
        ? ownCodec(overlayPrimaryKeyCodecs, col)
        : (resolvedKeyCodecs.get(col) ?? resolvedOrderByCodecs.get(col));
      return c !== undefined && isPgTextCollateType(c.pgType) ? `${col}:C` : col;
    })
    .join(",");

  // Encode ONCE, deduplicate, build tie-break signature, and deterministically sort key tuples.
  const seen = new Set<string>();
  const encodedRows: Map<string, string | number | boolean>[] = [];
  const uniqueRows: Map<string, string | number | boolean>[] = [];
  const tieTuples: string[] = [];
  for (let i = 0; i < normalizedKeys.length; i += 1) {
    const keyObj = normalizedKeys[i];
    if (keyObj === undefined) continue;
    const encodedRow = new Map<string, string | number | boolean>();
    const tuple: (string | number | boolean)[] = [];
    const namedTuple: (readonly [string, string | number | boolean])[] = [];
    for (const col of keyCols) {
      const rawVal = Object.hasOwn(keyObj, col) ? keyObj[col] : undefined;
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
      encodedRow.set(col, encoded);
      tuple.push(encoded);
      namedTuple.push([col, encoded]);
    }
    encodedRows.push(encodedRow);
    tieTuples.push(JSON.stringify(namedTuple));
    const sig = canonicalJsonStringify(tuple);
    if (seen.has(sig)) continue;
    seen.add(sig);
    uniqueRows.push(encodedRow);
  }
  tieTuples.sort(compareCodeUnits);

  uniqueRows.sort((a, b) => {
    for (const col of orderByCols) {
      const diff = compareCodeUnits(String(a.get(col) ?? ""), String(b.get(col) ?? ""));
      if (diff !== 0) return diff;
    }
    for (const col of keyCols) {
      const diff = compareCodeUnits(String(a.get(col) ?? ""), String(b.get(col) ?? ""));
      if (diff !== 0) return diff;
    }
    return 0;
  });

  return {
    isNoop: false,
    resultTable,
    schema,
    table,
    qualified,
    strength,
    singleLockClause,
    joinedLockClause,
    keyCols,
    resolvedKeyCodecs,
    resolvedOrderByCodecs,
    overlayPkSet,
    overlayPrimaryKeyCodecs,
    orderByCols,
    orderBySig,
    returnCodecs,
    returnNullable,
    encodedRows,
    uniqueRows,
    tieKey: JSON.stringify(tieTuples),
  };
}

function compilePreparedRowLock(prepared: PreparedRowLock, baseOp: string): CompiledOverlayLock {
  const {
    schema,
    table,
    qualified,
    singleLockClause,
    joinedLockClause,
    keyCols,
    resolvedKeyCodecs,
    resolvedOrderByCodecs,
    overlayPkSet,
    overlayPrimaryKeyCodecs,
    orderByCols,
    returnCodecs,
    returnNullable,
    uniqueRows,
  } = prepared;

  const selectList = Object.entries(returnCodecs)
    .map(
      ([col, codec]) =>
        `${codec.sqlExpr(`t.${quoteDoubleIdent(col)}`)} AS ${quoteDoubleIdent(col)}`,
    )
    .join(", ");

  const orderByClause = orderByCols
    .map((col) => {
      const codec = overlayPkSet.has(col)
        ? ownCodec(overlayPrimaryKeyCodecs, col)
        : (resolvedKeyCodecs.get(col) ?? resolvedOrderByCodecs.get(col));
      const expr = `t.${quoteDoubleIdent(col)}`;
      return codec !== undefined && isPgTextCollateType(codec.pgType)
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
      params.push(onlyRow?.get(col));
      return `t.${quoteDoubleIdent(col)} = $${idx + 1}::${pgType}`;
    });
    sqlLines = [
      opComment(op),
      `SELECT ${selectList}`,
      `FROM ${tableRef}`,
      `WHERE ${whereParts.join(" AND ")}`,
      `ORDER BY ${orderByClause}`,
      `  ${singleLockClause}`,
    ];
  } else {
    const aliasCols = keyCols.map((col) => quoteDoubleIdent(col));
    // Keep parameter count O(K) even for array-valued keys: scalar key columns
    // bind directly as `$n::type[]`, while array-valued key columns bind canonical
    // PG array literals as `$n::text[]` and cast each row via `_u."col"::type[]`
    // (avoiding both 2D `unnest()` flattening and PostgreSQL's 65,535 bind limit).
    const unnestArgs = keyCols.map((col, idx) => {
      const codec = resolvedKeyCodecs.get(col);
      const rawPgType = codec?.pgType ?? "text";
      if (rawPgType.endsWith("[]")) {
        assertPgTypeName(rawPgType, `keyCodecs.${col}`);
        params.push(uniqueRows.map((row) => String(row.get(col))));
        return `$${idx + 1}::text[]`;
      }
      const arrType = assertPgTypeName(`${rawPgType}[]`, `keyCodecs.${col}[]`);
      const colVals = uniqueRows.map((row) => row.get(col) as string | number | boolean);
      const arrayDelim = codec !== undefined ? resolveCodecArrayDelimiter(codec) : ",";
      // Custom PostgreSQL scalar types with non-comma `typdelim` (e.g. `box` using `";"`)
      // MUST bind a delimiter-aware PG array literal rather than a JS array (which `pg`
      // always joins with `","`).
      params.push(arrayDelim === ";" ? formatPgArrayLiteral(colVals, ";") : colVals);
      return `$${idx + 1}::${arrType}`;
    });
    if (params.length > 65_535) {
      throw new PgCanonInvariantError(
        "PGCANON_MAX_BIND_PARAMS_EXCEEDED",
        `Lock query on "${qualified}" requires ${params.length} parameters, exceeding PostgreSQL's 65,535 parameter limit`,
      );
    }
    // Use a semijoin (`WHERE EXISTS`) so PostgreSQL evaluates equality under the
    // target column's own collation (including nondeterministic case-insensitive
    // collations) and locks/returns each matching physical row at most once.
    const existsWhereParts = keyCols.map((col) => {
      const qCol = quoteDoubleIdent(col);
      const rawPgType = resolvedKeyCodecs.get(col)?.pgType ?? "text";
      if (rawPgType.endsWith("[]")) {
        const safeType = assertPgTypeName(rawPgType, `keyCodecs.${col}`);
        return `t.${qCol} = _u.${qCol}::${safeType}`;
      }
      return `t.${qCol} = _u.${qCol}`;
    });
    const fromKeySetSql = `unnest(${unnestArgs.join(", ")}) AS _u(${aliasCols.join(", ")})`;
    sqlLines = [
      opComment(op),
      `SELECT ${selectList}`,
      `FROM ${tableRef}`,
      `WHERE EXISTS (`,
      `  SELECT 1`,
      `    FROM ${fromKeySetSql}`,
      `   WHERE ${existsWhereParts.join(" AND ")}`,
      `)`,
      `ORDER BY ${orderByClause}`,
      `  ${joinedLockClause}`,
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
 * Compiles one overlay lock request into deterministic, parameterized SQL.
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

  const prepared = prepareRowLockRequest(lock, options);
  if (prepared.isNoop) {
    return { sql: "", params: [], returnCodecs: {}, isNoop: true };
  }
  return compilePreparedRowLock(prepared, baseOp);
}

function parsePgInt4Array(raw: unknown, qualified: string, alias: string): readonly number[] {
  if (Array.isArray(raw)) {
    return raw.map((v) => {
      const n = typeof v === "number" ? v : Number.parseInt(String(v), 10);
      if (!Number.isInteger(n) || n < 0) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_LOCK_MEMBERSHIP",
          `Merged lock query on "${qualified}" returned invalid membership index ${JSON.stringify(v)} in "${alias}"`,
        );
      }
      return n;
    });
  }
  if (typeof raw !== "string" || !raw.startsWith("{") || !raw.endsWith("}")) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_MEMBERSHIP",
      `Merged lock query on "${qualified}" returned unexpected "${alias}" value: ${JSON.stringify(raw)}`,
    );
  }
  const inner = raw.slice(1, -1).trim();
  if (inner === "") return [];
  return inner.split(",").map((part) => {
    const n = Number.parseInt(part.trim(), 10);
    if (!Number.isInteger(n) || n < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LOCK_MEMBERSHIP",
        `Merged lock query on "${qualified}" returned non-integer membership index ${JSON.stringify(part)} in "${alias}"`,
      );
    }
    return n;
  });
}

function chooseUniqueAlias(existing: ReadonlySet<string>, base: string): string {
  if (!existing.has(base)) return base;
  for (let n = 1; n < 10_000; n += 1) {
    const candidate = `${base}_${n}`;
    if (!existing.has(candidate)) return candidate;
  }
  throw new PgCanonInvariantError(
    "PGCANON_ALIAS_CONFLICT",
    `Unable to allocate unique internal alias from "${base}"`,
  );
}

/**
 * Acquires advisory and multi-table row locks inside an active `withScope`
 * transaction in deadlock-free canonical order, compiling and validating all
 * lock statements before issuing SQL, coalescing compatible same-table row lock
 * requests into a single total-ordered acquisition (and failing closed with
 * `PGCANON_SPLIT_TABLE_LOCK` on incompatible same-table splits), and returning
 * decoded results aligned 1:1 with the caller's declared `locks` array order.
 *
 * Pass your `SemanticOverlay` as the third argument (or `null` explicitly for
 * ad-hoc unmodeled tables) so two call sites cannot silently diverge in table
 * lock ordering. Prefer `tx.acquireLocks(locks)` when `overlay` is bound via
 * `withScope(..., { overlay })` or `createTxRunner(driver, { overlay })`.
 */
export function acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
  tx: ScopedTxQueryContext,
  locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
  overlay: SemanticOverlay | null,
): Promise<AcquiredLockResults<TLocks>> {
  const pending = acquireLocksNow<TLocks>(tx, locks, overlay);
  // Like tx.query: a lock request that fails before the caller awaits it (the body is
  // awaiting another statement) must not surface as an unhandledRejection, which ends the
  // process by default. A caller that awaits it still gets the rejection.
  pending.catch(() => {});
  return pending;
}

async function acquireLocksNow<const TLocks extends readonly OverlayLockRequest[]>(
  tx: ScopedTxQueryContext,
  locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
  overlay: SemanticOverlay | null,
): Promise<AcquiredLockResults<TLocks>> {
  if (overlay === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LOCK_OVERLAY",
      "acquireLocks requires an explicit SemanticOverlay or null (for overlay-less locking)",
      {
        remediation:
          "Pass your SemanticOverlay (or explicit null) as the third argument to acquireLocks(tx, locks, overlay), or use tx.acquireLocks(locks) with an overlay-bound runner/withScope.",
      },
    );
  }
  const effectiveOverlay = overlay ?? undefined;
  const topoRank = buildOverlayTopoRank(effectiveOverlay);
  const compileOpts: CompileOverlayLockOptions = {
    overlay: effectiveOverlay,
    scope: tx.scope,
    runtime: tx.runtime,
    operation: "acquire_locks",
  };

  // Validate, normalize, and encode every lock request ONCE upfront before sorting,
  // grouping, and emitting SQL once per final group (eliminating duplicate key encoding
  // and wasted single-request SQL compilation for merged same-table groups).
  type RowPlanEntry = {
    readonly originalIndex: number;
    readonly prepared: PreparedRowLock;
  };
  type ExecGroup =
    | {
        readonly kind: "advisory";
        readonly originalIndex: number;
        /** Snapshot of the advisory key compiled into SQL, immune to post-await caller mutation. */
        readonly key: string;
        readonly compiled: CompiledOverlayLock;
      }
    | { readonly kind: "rowNoop"; readonly originalIndex: number; readonly table: string }
    | {
        readonly kind: "rows";
        readonly qualified: string;
        readonly mergedCompiled: CompiledOverlayLock;
        readonly reqIdxsAlias?: string | undefined;
        readonly members: readonly RowPlanEntry[];
      };

  const advisoryEntries: {
    readonly originalIndex: number;
    readonly key: string;
    readonly compiled: CompiledOverlayLock;
  }[] = [];
  const rowEntries: (
    | {
        readonly isNoop: true;
        readonly originalIndex: number;
        readonly resultTable: string;
        readonly qualified: string;
        readonly rank: number | undefined;
        readonly tieKey: string;
      }
    | {
        readonly isNoop: false;
        readonly originalIndex: number;
        readonly prepared: PreparedRowLock;
        readonly qualified: string;
        readonly rank: number | undefined;
        readonly tieKey: string;
      }
  )[] = [];

  for (let originalIndex = 0; originalIndex < locks.length; originalIndex += 1) {
    const lock = locks[originalIndex];
    if (lock === undefined) continue;
    if (lock.kind === "advisory") {
      const compiled = compileOverlayLock(lock, compileOpts);
      const key = typeof compiled.params[0] === "string" ? compiled.params[0] : lock.key;
      advisoryEntries.push({ originalIndex, key, compiled });
    } else {
      const prepared = prepareRowLockRequest(lock, compileOpts);
      if (prepared.isNoop) {
        rowEntries.push({
          isNoop: true,
          originalIndex,
          resultTable: prepared.resultTable,
          qualified: prepared.qualified,
          rank: topoRank.get(prepared.qualified),
          tieKey: "[]",
        });
      } else {
        rowEntries.push({
          isNoop: false,
          originalIndex,
          prepared,
          qualified: prepared.qualified,
          rank: topoRank.get(prepared.qualified),
          tieKey: prepared.tieKey,
        });
      }
    }
  }

  advisoryEntries.sort(
    (a, b) => compareCodeUnits(a.key, b.key) || a.originalIndex - b.originalIndex,
  );
  rowEntries.sort((a, b) => {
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

  // Group non-noop same-table row-lock requests in planned table order so multi-request
  // groups on one table (e.g. `[1,3]` + `[2]`) execute as ONE total-ordered query rather
  // than acquiring rows in opposing orders across transactions. Membership fan-out is
  // computed inside PostgreSQL via typed `GROUP BY` + `array_agg(DISTINCT __pgcanon_req_idx)`
  // so non-canonical spellings (e.g. uppercase UUIDs, unscaled numerics) follow DB equality.
  const groups: ExecGroup[] = [];
  for (const adv of advisoryEntries) {
    groups.push({
      kind: "advisory",
      originalIndex: adv.originalIndex,
      key: adv.key,
      compiled: adv.compiled,
    });
  }

  const activeRowGroupByTable = new Map<string, RowPlanEntry[]>();
  const rowGroupPlaceholderIndex = new Map<string, number>();

  for (const rowEntry of rowEntries) {
    if (rowEntry.isNoop) {
      groups.push({
        kind: "rowNoop",
        originalIndex: rowEntry.originalIndex,
        table: rowEntry.resultTable,
      });
      continue;
    }
    const entry: RowPlanEntry = {
      originalIndex: rowEntry.originalIndex,
      prepared: rowEntry.prepared,
    };
    const existing = activeRowGroupByTable.get(rowEntry.qualified);
    if (existing === undefined) {
      activeRowGroupByTable.set(rowEntry.qualified, [entry]);
      rowGroupPlaceholderIndex.set(rowEntry.qualified, groups.length);
      // Placeholder replaced once group cardinality (1 vs >1) is finalized below.
      groups.push({
        kind: "rowNoop",
        originalIndex: rowEntry.originalIndex,
        table: rowEntry.prepared.resultTable,
      });
    } else {
      const first = existing[0];
      if (
        first === undefined ||
        first.prepared.strength !== entry.prepared.strength ||
        first.prepared.orderBySig !== entry.prepared.orderBySig ||
        first.prepared.keyCols.join(",") !== entry.prepared.keyCols.join(",")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_SPLIT_TABLE_LOCK",
          `Conflicting multi-request row locks on "${rowEntry.qualified}": same-table requests must share strength, key columns, and orderBy so PostgreSQL acquires them in one total order.`,
        );
      }
      existing.push(entry);
    }
  }

  for (const [qualified, members] of activeRowGroupByTable) {
    const idx = rowGroupPlaceholderIndex.get(qualified);
    if (idx === undefined) continue;
    const firstMember = members[0];
    if (firstMember === undefined) continue;
    if (members.length === 1) {
      groups[idx] = {
        kind: "rows",
        qualified,
        mergedCompiled: compilePreparedRowLock(firstMember.prepared, "acquire_locks"),
        members,
      };
      continue;
    }

    const first = firstMember.prepared;
    const mergedKeyCodecs = new Map<string, AnyPgCodec>();
    const mergedOrderByCodecs = new Map<string, AnyPgCodec>();
    const mergedReturnCodecs = new Map<string, AnyPgCodec>();
    const mergedReturnNullable = new Map<string, boolean>();
    const returnColRequestingMembers = new Map<string, number[]>();

    for (let memberIdx = 0; memberIdx < members.length; memberIdx += 1) {
      const m = members[memberIdx];
      if (m === undefined) continue;
      for (const [col, codec] of m.prepared.resolvedOrderByCodecs) {
        const prevOrd = mergedOrderByCodecs.get(col);
        if (prevOrd !== undefined && prevOrd !== codec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting multi-request orderByCodecs on "${qualified}.${col}": same-table merged requests must use identical ordering codecs.`,
          );
        }
        mergedOrderByCodecs.set(col, codec);
      }
      for (const col of m.prepared.keyCols) {
        const codec = m.prepared.resolvedKeyCodecs.get(col);
        if (codec === undefined) continue;
        const prevKeyCodec = mergedKeyCodecs.get(col);
        if (prevKeyCodec !== undefined && prevKeyCodec !== codec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting multi-request keyCodecs on "${qualified}.${col}": same-table merged requests must use identical codecs for shared key columns.`,
          );
        }
        mergedKeyCodecs.set(col, codec);
      }
      for (const [col, codec] of Object.entries(m.prepared.returnCodecs)) {
        const isNullable =
          Object.hasOwn(m.prepared.returnNullable, col) && m.prepared.returnNullable[col] === true;
        const prev = mergedReturnCodecs.get(col);
        if (prev !== undefined && prev !== codec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting multi-request return codecs on "${qualified}.${col}": same-table merged requests must use identical codecs for shared returned columns.`,
          );
        }
        mergedReturnCodecs.set(col, codec);
        mergedReturnNullable.set(col, isNullable || mergedReturnNullable.get(col) === true);
        const reqList = returnColRequestingMembers.get(col) ?? [];
        reqList.push(memberIdx);
        returnColRequestingMembers.set(col, reqList);
      }
      for (const col of m.prepared.keyCols) {
        const keyCodec = mergedKeyCodecs.get(col) ?? codecs.uuid;
        const existingRet = mergedReturnCodecs.get(col);
        if (existingRet !== undefined && existingRet !== keyCodec) {
          throw new PgCanonInvariantError(
            "PGCANON_SPLIT_TABLE_LOCK",
            `Conflicting keyCodec and returning codec on "${qualified}.${col}" during multi-request lock merge.`,
          );
        }
      }
    }

    const existingColNames = new Set<string>([...first.keyCols, ...mergedReturnCodecs.keys()]);
    const reqIdxCol = chooseUniqueAlias(existingColNames, "__pgcanon_req_idx");
    existingColNames.add(reqIdxCol);
    const reqIdxsAlias = chooseUniqueAlias(existingColNames, "__pgcanon_req_idxs");
    existingColNames.add(reqIdxsAlias);
    const reqArrCol = chooseUniqueAlias(existingColNames, "__pgcanon_req_arr");
    existingColNames.add(reqArrCol);
    const ordCol = chooseUniqueAlias(existingColNames, "__pgcanon_ord");

    const encodedColArrays = new Map<string, (string | number | boolean)[]>();
    for (const col of first.keyCols) encodedColArrays.set(col, []);
    const reqIdxArray: number[] = [];

    for (let memberIdx = 0; memberIdx < members.length; memberIdx += 1) {
      const m = members[memberIdx];
      if (m === undefined) continue;
      for (const encodedRow of m.prepared.encodedRows) {
        for (const col of first.keyCols) {
          const val = encodedRow.get(col);
          if (val !== undefined) {
            encodedColArrays.get(col)?.push(val);
          }
        }
        reqIdxArray.push(memberIdx);
      }
    }

    const params: unknown[] = [];
    const qKeyCols = first.keyCols.map((col) => quoteDoubleIdent(col));
    const qReqIdxCol = quoteDoubleIdent(reqIdxCol);
    const qReqIdxsAlias = quoteDoubleIdent(reqIdxsAlias);
    const qReqArrCol = quoteDoubleIdent(reqArrCol);
    const qOrdCol = quoteDoubleIdent(ordCol);
    // Keep merged lock parameters O(K + 1) regardless of row count (even for array-valued keys).
    const unnestArgs = first.keyCols.map((col, colIdx) => {
      const codec = mergedKeyCodecs.get(col) ?? codecs.uuid;
      if (codec.pgType.endsWith("[]")) {
        assertPgTypeName(codec.pgType, `keyCodecs.${col}`);
        params.push((encodedColArrays.get(col) ?? []).map((v) => String(v)));
        return `$${colIdx + 1}::text[]`;
      }
      const arrType = assertPgTypeName(`${codec.pgType}[]`, `keyCodecs.${col}[]`);
      const colVals = encodedColArrays.get(col) ?? [];
      const arrayDelim = resolveCodecArrayDelimiter(codec);
      params.push(arrayDelim === ";" ? formatPgArrayLiteral(colVals, ";") : colVals);
      return `$${colIdx + 1}::${arrType}`;
    });
    params.push(reqIdxArray);
    unnestArgs.push(`$${first.keyCols.length + 1}::int4[]`);
    if (params.length > 65_535) {
      throw new PgCanonInvariantError(
        "PGCANON_MAX_BIND_PARAMS_EXCEEDED",
        `Merged lock query on "${qualified}" requires ${params.length} parameters, exceeding PostgreSQL's 65,535 parameter limit`,
      );
    }
    const mergedFromSql = `unnest(${unnestArgs.join(", ")}) AS _u(${[...qKeyCols, qReqIdxCol].join(", ")})`;

    const allRawCols = [...new Set([...first.keyCols, ...mergedReturnCodecs.keys()])];
    const innerRawSelectList = allRawCols.map((col) => `t.${quoteDoubleIdent(col)}`).join(", ");
    const lockedRawSelectList = allRawCols.map((col) => `_s.${quoteDoubleIdent(col)}`).join(", ");
    const selectList = [...mergedReturnCodecs.entries()]
      .map(([col, codec]) => {
        const expr = codec.sqlExpr(`_l.${quoteDoubleIdent(col)}`);
        const reqMembers = returnColRequestingMembers.get(col) ?? [];
        // Guard SQL-side codec evaluation by requesting-member membership so unrequested
        // columns (e.g. `app.canonical_instant` on an `'infinity'` timestamp) are never
        // evaluated for rows belonging only to members that did not request `col`.
        const guardedExpr =
          reqMembers.length === members.length
            ? expr
            : `CASE WHEN _m.${qReqArrCol} && ARRAY[${reqMembers.join(", ")}]::int4[] THEN ${expr} ELSE NULL END`;
        return `${guardedExpr} AS ${quoteDoubleIdent(col)}`;
      })
      .join(", ");
    const orderByClause = first.orderByCols
      .map((col) => {
        const codec = first.overlayPkSet.has(col)
          ? ownCodec(first.overlayPrimaryKeyCodecs, col)
          : (mergedKeyCodecs.get(col) ?? mergedOrderByCodecs.get(col));
        const expr = `t.${quoteDoubleIdent(col)}`;
        return codec !== undefined && isPgTextCollateType(codec.pgType)
          ? `${expr} COLLATE "C" ASC`
          : `${expr} ASC`;
      })
      .join(", ");
    const rkMatchSql = first.keyCols
      .map((col) => `t.${quoteDoubleIdent(col)} = _rk.${quoteDoubleIdent(col)}`)
      .join(" AND ");
    const lockedRkMatchSql = first.keyCols
      .map((col) => `_l.${quoteDoubleIdent(col)} = _rk.${quoteDoubleIdent(col)}`)
      .join(" AND ");
    const uKeySelectCols = first.keyCols
      .map((col) => {
        const qCol = quoteDoubleIdent(col);
        const codec = mergedKeyCodecs.get(col) ?? codecs.uuid;
        if (codec.pgType.endsWith("[]")) {
          const safeType = assertPgTypeName(codec.pgType, `keyCodecs.${col}`);
          return `_u.${qCol}::${safeType} AS ${qCol}`;
        }
        return `_u.${qCol}`;
      })
      .join(", ");
    // Lock each physical row in `t` at most once in deterministic order via
    // `WHERE EXISTS` (evaluating equality under target-column collation, including
    // nondeterministic ICU collations), assign a partition-safe ordinal via
    // `row_number() OVER ()`, and compute per-request membership with one O(N + K)
    // hash/merge join rather than an O(N * K) per-row LATERAL scan.
    const sqlLines = [
      opComment(`acquire_locks.lock.${first.table}`),
      `WITH _req_keys AS MATERIALIZED (`,
      `  SELECT ${uKeySelectCols}, _u.${qReqIdxCol}`,
      `    FROM ${mergedFromSql}`,
      `),`,
      `_locked AS MATERIALIZED (`,
      `  SELECT pg_catalog.row_number() OVER () AS ${qOrdCol}, ${lockedRawSelectList}`,
      `    FROM (`,
      `      SELECT ${innerRawSelectList}`,
      `        FROM ${quoteDoubleIdent(first.schema)}.${quoteDoubleIdent(first.table)} t`,
      `       WHERE EXISTS (`,
      `         SELECT 1`,
      `           FROM _req_keys _rk`,
      `          WHERE ${rkMatchSql}`,
      `       )`,
      `       ORDER BY ${orderByClause}`,
      `         ${first.joinedLockClause}`,
      `    ) _s`,
      `),`,
      `_membership AS (`,
      `  SELECT _l.${qOrdCol},`,
      `         pg_catalog.array_agg(DISTINCT _rk.${qReqIdxCol} ORDER BY _rk.${qReqIdxCol}) AS ${qReqArrCol}`,
      `    FROM _locked _l`,
      `    INNER JOIN _req_keys _rk ON ${lockedRkMatchSql}`,
      `   GROUP BY _l.${qOrdCol}`,
      `)`,
      `SELECT ${selectList}, _m.${qReqArrCol}::text AS ${qReqIdxsAlias}`,
      `FROM _locked _l`,
      `INNER JOIN _membership _m ON _m.${qOrdCol} = _l.${qOrdCol}`,
      `ORDER BY _l.${qOrdCol} ASC`,
    ];

    const frozenMergedReturnCodecs: Record<string, AnyPgCodec> = {};
    for (const [col, codec] of mergedReturnCodecs) {
      defineOwnDataProp(frozenMergedReturnCodecs, col, codec);
    }
    const frozenMergedReturnNullable: Record<string, boolean> = {};
    for (const [col, nullable] of mergedReturnNullable) {
      defineOwnDataProp(frozenMergedReturnNullable, col, nullable);
    }

    groups[idx] = {
      kind: "rows",
      qualified,
      reqIdxsAlias,
      mergedCompiled: {
        sql: sqlLines.join("\n"),
        params,
        returnCodecs: Object.freeze(frozenMergedReturnCodecs),
        returnNullable: Object.freeze(frozenMergedReturnNullable),
        isNoop: false,
      },
      members,
    };
  }

  const results = new Array<AcquiredLockResult>(locks.length);
  for (const group of groups) {
    if (group.kind === "advisory") {
      if (!group.compiled.isNoop) {
        await tx.conn.query(group.compiled.sql, group.compiled.params);
      }
      results[group.originalIndex] = { kind: "advisory", key: group.key };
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
    const reqIdxsAlias = group.reqIdxsAlias;

    if (group.members.length === 1) {
      const only = group.members[0];
      if (only !== undefined) {
        const returnEntries = Object.entries(only.prepared.returnCodecs);
        const returnNullable = only.prepared.returnNullable;
        const decodedRows = res.rows.map((rawRow) => {
          const decoded: Record<string, unknown> = {};
          for (const [col, codec] of returnEntries) {
            const rawVal = Object.hasOwn(rawRow, col) ? rawRow[col] : undefined;
            if (rawVal === undefined) {
              throw new PgCanonInvariantError(
                "PGCANON_MISSING_LOCK_COLUMN",
                `Lock query on "${group.qualified}" did not return expected column "${col}"`,
              );
            }
            if (rawVal === null) {
              if (!Object.hasOwn(returnNullable, col) || returnNullable[col] !== true) {
                throw new PgCanonInvariantError(
                  "PGCANON_LOCK_NULL_COLUMN",
                  `Lock query on "${group.qualified}" returned SQL NULL for non-nullable column "${col}"`,
                  {
                    remediation: `Wrap "${col}" in nullableField(...) inside acquireLocks returning if SQL NULL is valid.`,
                  },
                );
              }
              defineOwnDataProp(decoded, col, null);
            } else {
              defineOwnDataProp(
                decoded,
                col,
                codec.decode(typeof rawVal === "string" ? rawVal : String(rawVal)),
              );
            }
          }
          return decoded;
        });
        results[only.originalIndex] = {
          kind: "rows",
          table: only.prepared.resultTable,
          rows: decodedRows,
        };
      }
      continue;
    }

    // Merged execution preserves exact equivalence with independent execution:
    // resolve row membership FIRST, enforce SQL nullability strictly against
    // raw SQL `null` (so JSONB `"null"` -> JS `null` is NOT mistaken for SQL NULL),
    // and decode only columns requested by owning members.
    const rowsByMember: Record<string, unknown>[][] = group.members.map(() => []);
    for (const rawRow of res.rows) {
      if (reqIdxsAlias === undefined) continue;
      const memberIdxs = parsePgInt4Array(rawRow[reqIdxsAlias], group.qualified, reqIdxsAlias);
      const rowDecoded = new Map<string, unknown>();

      for (const memberIdx of memberIdxs) {
        const member = group.members[memberIdx];
        const bucket = rowsByMember[memberIdx];
        if (member === undefined || bucket === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_LOCK_MEMBERSHIP",
            `Merged lock query on "${group.qualified}" returned out-of-range member index ${memberIdx}`,
          );
        }
        const memberReturnEntries = Object.entries(member.prepared.returnCodecs);
        const memberNullable = member.prepared.returnNullable;
        const projected: Record<string, unknown> = {};
        for (const [col, codec] of memberReturnEntries) {
          const rawVal = Object.hasOwn(rawRow, col) ? rawRow[col] : undefined;
          if (rawVal === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_MISSING_LOCK_COLUMN",
              `Lock query on "${group.qualified}" did not return expected column "${col}"`,
            );
          }
          if (rawVal === null) {
            if (!Object.hasOwn(memberNullable, col) || memberNullable[col] !== true) {
              throw new PgCanonInvariantError(
                "PGCANON_LOCK_NULL_COLUMN",
                `Lock query on "${group.qualified}" returned SQL NULL for non-nullable column "${col}"`,
                {
                  remediation: `Wrap "${col}" in nullableField(...) inside acquireLocks returning if SQL NULL is valid.`,
                },
              );
            }
            defineOwnDataProp(projected, col, null);
          } else {
            if (!rowDecoded.has(col)) {
              rowDecoded.set(
                col,
                codec.decode(typeof rawVal === "string" ? rawVal : String(rawVal)),
              );
            }
            defineOwnDataProp(projected, col, rowDecoded.get(col));
          }
        }
        bucket.push(projected);
      }
    }

    for (let memberIdx = 0; memberIdx < group.members.length; memberIdx += 1) {
      const member = group.members[memberIdx];
      const bucket = rowsByMember[memberIdx];
      if (member !== undefined && bucket !== undefined) {
        results[member.originalIndex] = {
          kind: "rows",
          table: member.prepared.resultTable,
          rows: bucket,
        };
      }
    }
  }

  return results as unknown as AcquiredLockResults<TLocks>;
}
