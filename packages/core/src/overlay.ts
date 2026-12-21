/**
 * Core invariant: Pure, zero-I/O compact semantic overlay (`defineOverlay`)
 * expressing only the facts PostgreSQL cannot infer from SQL DDL alone — table
 * scopes, lifecycles, companion secret isolation, invariants, lock ordering, and
 * receipt-store identifiers. Lives in `@pgcanon/core` so runtime apps using
 * `@pgcanon/tx` never need to bundle `@pgcanon/verify`.
 */

import { assertValidCodec, isPgCodec } from "./codecs.js";
import {
  defineOwnDataProp,
  isNonOrderablePgType,
  resolveOverlayTableKey,
  resolveReceiptStoreSpec,
  validateOverlayLockOrder,
  validateQueueColumnRoleDisjointness,
  validateQueueLifecycleFieldCompatibility,
} from "./contracts.js";
import { PgCanonInvariantError } from "./errors.js";
import type {
  OverlayTableLifecycle,
  OverlayTableSpec,
  SemanticOverlay,
  SemanticOverlaySpec,
} from "./shared-types.js";
import { assertPgTypeName } from "./sql-ident.js";

const PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const PG_QUALIFIED_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const VALID_SCOPE_KINDS = new Set<string>([
  "tenant",
  "principal",
  "system",
  "sink",
  "global",
  "world",
]);

function deepFreezeClone<T>(value: T): T {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (isPgCodec(value)) {
    return value;
  }
  if (Array.isArray(value)) {
    return Object.freeze(value.map((item) => deepFreezeClone(item))) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined) {
      defineOwnDataProp(out, k, deepFreezeClone(v));
    }
  }
  return Object.freeze(out) as T;
}

function createReadonlyMap<K, V>(backing: Map<K, V>): ReadonlyMap<K, V> {
  return Object.freeze({
    get size(): number {
      return backing.size;
    },
    get(key: K): V | undefined {
      return backing.get(key);
    },
    has(key: K): boolean {
      return backing.has(key);
    },
    keys(): MapIterator<K> {
      return backing.keys();
    },
    values(): MapIterator<V> {
      return backing.values();
    },
    entries(): MapIterator<[K, V]> {
      return backing.entries();
    },
    forEach(
      callbackfn: (value: V, key: K, map: ReadonlyMap<K, V>) => void,
      thisArg?: unknown,
    ): void {
      backing.forEach((v, k) => {
        callbackfn.call(thisArg, v, k, this);
      });
    },
    [Symbol.iterator](): MapIterator<[K, V]> {
      return backing[Symbol.iterator]();
    },
  });
}

function createReadonlySet<V>(backing: Set<V>): ReadonlySet<V> {
  return Object.freeze({
    get size(): number {
      return backing.size;
    },
    has(value: V): boolean {
      return backing.has(value);
    },
    keys(): SetIterator<V> {
      return backing.keys();
    },
    values(): SetIterator<V> {
      return backing.values();
    },
    entries(): SetIterator<[V, V]> {
      return backing.entries();
    },
    forEach(
      callbackfn: (value: V, value2: V, set: ReadonlySet<V>) => void,
      thisArg?: unknown,
    ): void {
      backing.forEach((v) => {
        callbackfn.call(thisArg, v, v, this);
      });
    },
    [Symbol.iterator](): SetIterator<V> {
      return backing[Symbol.iterator]();
    },
  });
}

function qualifyOverlayTableKey(raw: string, defaultSchema: string, label: string): string {
  if (raw.includes(".")) {
    if (!PG_QUALIFIED_IDENT_RE.test(raw)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_IDENT",
        `Invalid qualified identifier for ${label}: ${JSON.stringify(raw)}`,
      );
    }
    return raw;
  }
  if (!PG_IDENT_RE.test(raw)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Invalid identifier for ${label}: ${JSON.stringify(raw)}`,
    );
  }
  return `${defaultSchema}.${raw}`;
}

function assertOverlayIdent(value: string, label: string): string {
  if (typeof value !== "string" || !PG_IDENT_RE.test(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Invalid identifier for ${label}: ${JSON.stringify(value)}`,
    );
  }
  return value;
}

function assertOverlayQualifiedIdent(value: string, label: string): string {
  if (typeof value !== "string" || !PG_QUALIFIED_IDENT_RE.test(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Invalid qualified identifier for ${label}: ${JSON.stringify(value)}`,
    );
  }
  return value;
}

function validateOverlayLifecycle(
  key: string,
  lifecycle: OverlayTableLifecycle | undefined,
  primaryKey?: readonly string[] | undefined,
): void {
  if (lifecycle === undefined) return;
  switch (lifecycle.kind) {
    case "mutable":
    case "appendOnly":
      return;
    case "softArchivable":
      if (lifecycle.archivedAtColumn !== undefined) {
        assertOverlayIdent(lifecycle.archivedAtColumn, `tables[${key}].lifecycle.archivedAtColumn`);
      }
      return;
    case "appendOnlyWithRetention":
      if (lifecycle.minAgeDays !== undefined) {
        if (
          typeof lifecycle.minAgeDays !== "number" ||
          !Number.isSafeInteger(lifecycle.minAgeDays) ||
          lifecycle.minAgeDays < 0
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_OVERLAY_INVALID_LIFECYCLE",
            `Table "${key}" appendOnlyWithRetention.minAgeDays must be a non-negative safe integer, got ${String(lifecycle.minAgeDays)}`,
          );
        }
      }
      if (lifecycle.actor !== undefined) {
        assertOverlayIdent(lifecycle.actor, `tables[${key}].lifecycle.actor`);
      }
      if (lifecycle.ageColumn !== undefined) {
        assertOverlayIdent(lifecycle.ageColumn, `tables[${key}].lifecycle.ageColumn`);
      }
      if (lifecycle.pruneFunction !== undefined) {
        assertOverlayQualifiedIdent(
          lifecycle.pruneFunction,
          `tables[${key}].lifecycle.pruneFunction`,
        );
      }
      return;
    case "queue": {
      const rawAttemptedRev = (lifecycle as { readonly attemptedRevColumn?: unknown })
        .attemptedRevColumn;
      const rawRevCol = (lifecycle as { readonly revColumn?: unknown }).revColumn;
      const normalizedMode = validateQueueLifecycleFieldCompatibility(
        key,
        {
          mode: lifecycle.mode,
          revColumn: rawRevCol,
          attemptedRevColumn: rawAttemptedRev,
        },
        { fieldErrorCode: "PGCANON_OVERLAY_INVALID_LIFECYCLE" },
      );
      if (normalizedMode === "coalescing") {
        assertOverlayIdent(rawRevCol as string, `tables[${key}].lifecycle.revColumn`);
      }
      if (lifecycle.leaseEpochColumn !== undefined) {
        assertOverlayIdent(lifecycle.leaseEpochColumn, `tables[${key}].lifecycle.leaseEpochColumn`);
      }
      if (normalizedMode === "coalescing" && typeof rawAttemptedRev === "string") {
        assertOverlayIdent(rawAttemptedRev, `tables[${key}].lifecycle.attemptedRevColumn`);
      }
      if (lifecycle.ageColumn !== undefined) {
        assertOverlayIdent(lifecycle.ageColumn, `tables[${key}].lifecycle.ageColumn`);
      }
      if (lifecycle.pruneFunction !== undefined) {
        assertOverlayQualifiedIdent(
          lifecycle.pruneFunction,
          `tables[${key}].lifecycle.pruneFunction`,
        );
      }
      if (lifecycle.retentionDays !== undefined) {
        if (
          typeof lifecycle.retentionDays !== "number" ||
          !Number.isSafeInteger(lifecycle.retentionDays) ||
          lifecycle.retentionDays < 0
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_OVERLAY_INVALID_LIFECYCLE",
            `Table "${key}" queue.retentionDays must be a non-negative safe integer, got ${String(lifecycle.retentionDays)}`,
          );
        }
      }
      for (const col of lifecycle.mutableDeliveryColumns ?? []) {
        assertOverlayIdent(col, `tables[${key}].lifecycle.mutableDeliveryColumns`);
      }
      if (lifecycle.mutableDeliveryColumns !== undefined) {
        const mutableSet = new Set(lifecycle.mutableDeliveryColumns);
        if (
          lifecycle.leaseEpochColumn !== undefined &&
          !mutableSet.has(lifecycle.leaseEpochColumn)
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_OVERLAY_INVALID_LIFECYCLE",
            `Queue "${key}" declares leaseEpochColumn "${lifecycle.leaseEpochColumn}" but omits it from mutableDeliveryColumns`,
            {
              remediation: `Include "${lifecycle.leaseEpochColumn}" in tables["${key}"].lifecycle.mutableDeliveryColumns so app_worker can stamp leases on claim.`,
            },
          );
        }
        if (
          normalizedMode === "coalescing" &&
          typeof rawAttemptedRev === "string" &&
          !mutableSet.has(rawAttemptedRev)
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_OVERLAY_INVALID_LIFECYCLE",
            `Queue "${key}" declares attemptedRevColumn "${rawAttemptedRev}" but omits it from mutableDeliveryColumns`,
            {
              remediation: `Include "${rawAttemptedRev}" in tables["${key}"].lifecycle.mutableDeliveryColumns so app_worker can track attempted revisions on claim.`,
            },
          );
        }
        if (
          normalizedMode === "coalescing" &&
          typeof rawRevCol === "string" &&
          mutableSet.has(rawRevCol)
        ) {
          throw new PgCanonInvariantError(
            "PGCANON_OVERLAY_INVALID_LIFECYCLE",
            `Queue "${key}" includes producer revision column revColumn "${rawRevCol}" inside worker mutableDeliveryColumns`,
            {
              remediation: `Remove "${rawRevCol}" from mutableDeliveryColumns; workers compare revColumn on completion and must not mutate it directly.`,
            },
          );
        }
      }
      validateQueueColumnRoleDisjointness(key, {
        primaryKey,
        revColumn: normalizedMode === "coalescing" ? lifecycle.revColumn : undefined,
        attemptedRevColumn:
          normalizedMode === "coalescing" ? lifecycle.attemptedRevColumn : undefined,
        leaseEpochColumn: lifecycle.leaseEpochColumn,
      });
      return;
    }
    default:
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_LIFECYCLE",
        `Table "${key}" has invalid lifecycle kind: ${JSON.stringify((lifecycle as { readonly kind?: unknown }).kind)}`,
      );
  }
}

function assertNonEmptyInvariantField(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.trim() !== value) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_OVERLAY_INVARIANT",
      `Overlay invariant field "${field}" must be a non-empty string without leading/trailing whitespace, got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

export function validateOverlayInvariant(
  inv: unknown,
  index: number,
  defaultSchema: string,
  tables: ReadonlyMap<string, OverlayTableSpec> | undefined,
  options?: { readonly allowKernelOnlyKinds?: boolean | undefined },
): void {
  if (typeof inv !== "object" || inv === null) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_OVERLAY_INVARIANT",
      `Overlay invariant[${index}] must be an object`,
    );
  }
  const kind = (inv as { readonly kind?: unknown }).kind;
  if (kind === "counterOnAnchor") {
    const c = inv as {
      readonly name?: unknown;
      readonly anchorTable?: unknown;
      readonly counterColumn?: unknown;
      readonly sourceTable?: unknown;
      readonly triggerName?: unknown;
      readonly constraintName?: unknown;
    };
    const name = assertNonEmptyInvariantField(c.name, `invariants[${index}].name`);
    assertNonEmptyInvariantField(c.counterColumn, `invariants[${name}].counterColumn`);
    assertNonEmptyInvariantField(c.triggerName, `invariants[${name}].triggerName`);
    assertNonEmptyInvariantField(c.constraintName, `invariants[${name}].constraintName`);
    const anchorKey = resolveOverlayTableKey(
      assertNonEmptyInvariantField(c.anchorTable, `invariants[${name}].anchorTable`),
      defaultSchema,
      `invariants[${name}].anchorTable`,
    );
    const sourceKey = resolveOverlayTableKey(
      assertNonEmptyInvariantField(c.sourceTable, `invariants[${name}].sourceTable`),
      defaultSchema,
      `invariants[${name}].sourceTable`,
    );
    if (tables !== undefined && tables.size > 0 && !tables.has(anchorKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Overlay counter-on-anchor invariant "${name}" references undeclared anchorTable "${anchorKey}"`,
      );
    }
    if (tables !== undefined && tables.size > 0 && !tables.has(sourceKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Overlay counter-on-anchor invariant "${name}" references undeclared sourceTable "${sourceKey}"`,
      );
    }
    return;
  }
  if (kind === "states") {
    const s = inv as {
      readonly table?: unknown;
      readonly column?: unknown;
      readonly constraintName?: unknown;
      readonly triggerName?: unknown;
    };
    const tableRaw = assertNonEmptyInvariantField(s.table, `invariants[${index}].table`);
    const targetKey = resolveOverlayTableKey(tableRaw, defaultSchema, "invariants.states.table");
    if (tables !== undefined && tables.size > 0 && !tables.has(targetKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Overlay state-machine invariant references undeclared table "${targetKey}"`,
      );
    }
    assertNonEmptyInvariantField(s.column, `invariants.states[${targetKey}].column`);
    assertNonEmptyInvariantField(
      s.constraintName,
      `invariants.states[${targetKey}].constraintName`,
    );
    assertNonEmptyInvariantField(s.triggerName, `invariants.states[${targetKey}].triggerName`);
    return;
  }
  if (kind === "setInvariant") {
    const si = inv as {
      readonly name?: unknown;
      readonly table?: unknown;
      readonly triggerName?: unknown;
      readonly constraintNames?: unknown;
      readonly deferred?: unknown;
    };
    const name = assertNonEmptyInvariantField(si.name, `invariants[${index}].name`);
    const tableRaw = assertNonEmptyInvariantField(si.table, `invariants[${name}].table`);
    const targetKey = resolveOverlayTableKey(tableRaw, defaultSchema, `invariants[${name}].table`);
    if (tables !== undefined && tables.size > 0 && !tables.has(targetKey)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Overlay set-invariant "${name}" references undeclared table "${targetKey}"`,
      );
    }
    if (typeof si.triggerName !== "string" || si.triggerName.trim() !== si.triggerName) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_INVARIANT",
        `Overlay set-invariant "${name}" triggerName must be a string without leading/trailing whitespace`,
      );
    }
    if (!Array.isArray(si.constraintNames)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_INVARIANT",
        `Overlay set-invariant "${name}" constraintNames must be an array of non-empty strings`,
      );
    }
    for (let j = 0; j < si.constraintNames.length; j += 1) {
      assertNonEmptyInvariantField(
        si.constraintNames[j],
        `invariants[${name}].constraintNames[${j}]`,
      );
    }
    if (si.deferred === true && si.triggerName.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_INVARIANT",
        `Overlay deferred set-invariant "${name}" requires a non-empty triggerName`,
      );
    }
    if (si.triggerName.length === 0 && si.constraintNames.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_INVARIANT",
        `Overlay set-invariant "${name}" must declare a non-empty triggerName or at least one constraintName`,
      );
    }
    return;
  }
  if (kind === "footprint" && options?.allowKernelOnlyKinds === true) {
    const fp = inv as {
      readonly name?: unknown;
      readonly anchor?: unknown;
      readonly covers?: unknown;
    };
    const name = assertNonEmptyInvariantField(fp.name, `invariants[${index}].name`);
    assertNonEmptyInvariantField(fp.anchor, `invariants[${name}].anchor`);
    if (!Array.isArray(fp.covers) || fp.covers.length === 0) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_INVARIANT",
        `Overlay footprint invariant "${name}" must cover at least one table`,
      );
    }
    for (let j = 0; j < fp.covers.length; j += 1) {
      assertNonEmptyInvariantField(fp.covers[j], `invariants[${name}].covers[${j}]`);
    }
    return;
  }
  throw new PgCanonInvariantError(
    "PGCANON_INVALID_OVERLAY_INVARIANT",
    `Unsupported overlay invariant kind ${JSON.stringify(kind)} at invariants[${index}]`,
  );
}

const OVERLAY_LOCK_ORDER_RANKS = new WeakMap<object, ReadonlyMap<string, number>>();

/** @internal Returns the precomputed topological lock-order rank for a branded overlay. */
export function getCachedOverlayLockOrderRank(
  overlay: SemanticOverlay,
): ReadonlyMap<string, number> | undefined {
  return OVERLAY_LOCK_ORDER_RANKS.get(overlay);
}
/**
 * Validates and deeply freezes a compact `SemanticOverlay` descriptor while
 * preserving literal table keys, lifecycles, and primary keys at the type level.
 */
export function defineOverlay<
  const TTables extends Readonly<Record<string, OverlayTableSpec>>,
  const TDefaultSchema extends string = "public",
>(rawSpec: SemanticOverlaySpec<TTables, TDefaultSchema>): SemanticOverlay<TTables, TDefaultSchema> {
  const spec = deepFreezeClone(rawSpec);
  const defaultSchema = spec.defaultSchema ?? "public";
  if (!PG_IDENT_RE.test(defaultSchema)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Overlay defaultSchema must match ${PG_IDENT_RE.source}, got ${JSON.stringify(defaultSchema)}`,
    );
  }

  const rawEntries = Object.entries(spec.tables);
  const hasConfigOnlyOptions =
    (spec.trackedRoles !== undefined && spec.trackedRoles.length > 0) ||
    (spec.runtimeRoles !== undefined && spec.runtimeRoles.length > 0) ||
    (spec.ignoreSchemas !== undefined && spec.ignoreSchemas.length > 0) ||
    (spec.ignoreTables !== undefined && spec.ignoreTables.length > 0) ||
    (spec.unclassifiedTables !== undefined && spec.unclassifiedTables.length > 0);
  if (rawEntries.length === 0 && !hasConfigOnlyOptions) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_EMPTY",
      "SemanticOverlay must declare at least one table (or diff config such as trackedRoles/ignoreSchemas)",
    );
  }

  if (spec.receipts !== undefined) {
    resolveReceiptStoreSpec(spec.receipts);
  }

  const tables = new Map<string, OverlayTableSpec>();
  for (const [rawKey, tblSpec] of rawEntries) {
    const key = qualifyOverlayTableKey(rawKey, defaultSchema, `tables[${JSON.stringify(rawKey)}]`);
    if (tables.has(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_DUPLICATE_TABLE",
        `Duplicate normalized table key "${key}" in SemanticOverlay`,
      );
    }
    if (!VALID_SCOPE_KINDS.has(tblSpec.scope?.kind)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_SCOPE",
        `Table "${key}" has invalid scope kind: ${JSON.stringify(tblSpec.scope?.kind)}`,
      );
    }
    if (tblSpec.scope.kind === "tenant" && tblSpec.scope.tenantKey !== undefined) {
      assertOverlayIdent(tblSpec.scope.tenantKey, `tables[${key}].scope.tenantKey`);
    } else if (tblSpec.scope.kind === "sink" && tblSpec.scope.tenantKey !== undefined) {
      assertOverlayIdent(tblSpec.scope.tenantKey, `tables[${key}].scope.tenantKey`);
    } else if (tblSpec.scope.kind === "principal") {
      assertOverlayIdent(tblSpec.scope.userKey, `tables[${key}].scope.userKey`);
      if (tblSpec.scope.coMemberHelper !== undefined) {
        assertOverlayQualifiedIdent(
          tblSpec.scope.coMemberHelper,
          `tables[${key}].scope.coMemberHelper`,
        );
      }
    }
    validateOverlayLifecycle(key, tblSpec.lifecycle, tblSpec.primaryKey);
    if (tblSpec.primaryKey !== undefined) {
      if (!Array.isArray(tblSpec.primaryKey) || tblSpec.primaryKey.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_OVERLAY_TABLE",
          `tables[${key}].primaryKey must be a non-empty array of column identifiers when provided`,
        );
      }
      const seenPkCols = new Set<string>();
      for (const col of tblSpec.primaryKey) {
        assertOverlayIdent(col, `tables[${key}].primaryKey`);
        if (seenPkCols.has(col)) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_OVERLAY_TABLE",
            `tables[${key}].primaryKey contains duplicate column "${col}"`,
          );
        }
        seenPkCols.add(col);
      }
      if (tblSpec.primaryKeyCodecs !== undefined) {
        for (const [col, codec] of Object.entries(tblSpec.primaryKeyCodecs)) {
          assertOverlayIdent(col, `tables[${key}].primaryKeyCodecs`);
          if (!seenPkCols.has(col)) {
            throw new PgCanonInvariantError(
              "PGCANON_INVALID_OVERLAY_TABLE",
              `tables[${key}].primaryKeyCodecs["${col}"] must reference a column declared in tables[${key}].primaryKey`,
            );
          }
          const validated = assertValidCodec(codec, `tables[${key}].primaryKeyCodecs.${col}`);
          assertPgTypeName(validated.pgType, `tables[${key}].primaryKeyCodecs.${col}.pgType`);
          if (isNonOrderablePgType(validated.pgType)) {
            throw new PgCanonInvariantError(
              "PGCANON_INVALID_OVERLAY_TABLE",
              `tables[${key}].primaryKeyCodecs["${col}"] uses non-orderable PostgreSQL type "${validated.pgType}"`,
            );
          }
        }
      }
    } else if (tblSpec.primaryKeyCodecs !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_OVERLAY_TABLE",
        `tables[${key}].primaryKeyCodecs requires tables[${key}].primaryKey to be declared`,
      );
    }
    for (const col of tblSpec.sensitive ?? []) {
      assertOverlayIdent(col, `tables[${key}].sensitive`);
    }
    // `spec` is already deeply frozen above, so `tblSpec` is immutable without re-cloning.
    tables.set(key, tblSpec);
  }

  const companionParent = new Map<string, string>();
  for (const [key, tblSpec] of tables) {
    if (tblSpec.companionOf !== undefined) {
      const targetKey = resolveOverlayTableKey(
        tblSpec.companionOf,
        defaultSchema,
        `tables[${key}].companionOf`,
      );
      if (targetKey === key) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION_CYCLE",
          `Companion table "${key}" cannot reference itself`,
        );
      }
      if (!tables.has(targetKey)) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION",
          `Companion table "${key}" references undeclared parent "${tblSpec.companionOf}"`,
        );
      }
      companionParent.set(key, targetKey);
    }
  }

  for (const startKey of companionParent.keys()) {
    const visited = new Set<string>();
    let cur: string | undefined = startKey;
    while (cur !== undefined) {
      if (visited.has(cur)) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION_CYCLE",
          `Companion table cycle detected involving "${cur}"`,
        );
      }
      visited.add(cur);
      cur = companionParent.get(cur);
    }
  }

  const ignoreTables = new Set<string>();
  for (const rawIgnore of spec.ignoreTables ?? []) {
    ignoreTables.add(qualifyOverlayTableKey(rawIgnore, defaultSchema, "ignoreTables"));
  }
  const unclassifiedTables = new Set<string>();
  for (const rawUnclassified of spec.unclassifiedTables ?? []) {
    unclassifiedTables.add(
      qualifyOverlayTableKey(rawUnclassified, defaultSchema, "unclassifiedTables"),
    );
  }
  const ignoreSchemas = new Set<string>();
  for (const rawSchema of spec.ignoreSchemas ?? []) {
    if (!PG_IDENT_RE.test(rawSchema)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_IDENT",
        `Invalid schema identifier for ignoreSchemas: ${JSON.stringify(rawSchema)}`,
      );
    }
    ignoreSchemas.add(rawSchema);
  }

  const reservedTrackedRoles = new Set<string>([
    "migrator",
    "app_web",
    "app_worker",
    "invariant_owner",
    "audit_writer",
    "retention_owner",
    "purge_owner",
    "search_owner",
    ...(spec.trackedRoles ?? []),
    ...(spec.runtimeRoles ?? []),
  ]);
  for (const rawMember of spec.allowedRoleMembers ?? []) {
    assertOverlayIdent(rawMember, "allowedRoleMembers");
    if (reservedTrackedRoles.has(rawMember)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_ALLOW_MEMBER",
        `Tracked or kernel role "${rawMember}" cannot be placed in allowedRoleMembers`,
      );
    }
  }

  for (let i = 0; i < (spec.invariants ?? []).length; i += 1) {
    validateOverlayInvariant(spec.invariants?.[i], i, defaultSchema, tables);
  }
  const lockOrderRank = validateOverlayLockOrder(spec, tables);

  const frozenOverlay = Object.freeze({
    spec,
    tables: createReadonlyMap(tables),
    ignoreTables: createReadonlySet(ignoreTables),
    unclassifiedTables: createReadonlySet(unclassifiedTables),
    ignoreSchemas: createReadonlySet(ignoreSchemas),
  });
  OVERLAY_LOCK_ORDER_RANKS.set(frozenOverlay, createReadonlyMap(new Map(lockOrderRank)));
  return frozenOverlay;
}
