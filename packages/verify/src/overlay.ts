/**
 * Core invariant: Pure, zero-I/O compact semantic overlay (`defineOverlay` /
 * `verifyOverlay`) expressing only the facts PostgreSQL cannot infer from SQL
 * DDL alone — table scopes, lifecycles, companion secret isolation, append-only
 * guards, invariant contracts, lock ordering, and receipt-store identifiers.
 */

import {
  assertValidCodec,
  isPgCodec,
  type OverlayTableLifecycle,
  type OverlayTableSpec,
  PgCanonInvariantError,
  type PolicyCommand,
  type SemanticOverlay,
  type SemanticOverlaySpec,
  type VerifyDiagnostic,
  type VerifyMode,
} from "@pgcanon/core";
import {
  assertPgTypeName,
  BOOTSTRAP_SECRET_TABLES,
  isNonOrderablePgType,
  isPgTextCollateType,
  isValidQueueLeaseTimestampPgType,
  normalizeQueueMode,
  QUEUE_INTEGER_PG_TYPES,
  resolveOverlayTableKey,
  resolveReceiptStoreSpec,
  validateCoalescingAttemptedRevCompatibility,
  validateOverlayLockOrder,
  validateQueueColumnRoleDisjointness,
  validateQueueLifecycleFieldCompatibility,
  validateReceiptTableColumns,
} from "@pgcanon/core/internal";
import type { CatalogDiffReport } from "./catalog-diff.js";
import {
  assertVerifyMode,
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogFunctionInfo,
  type CatalogIndexInfo,
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  type CatalogTriggerInfo,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";

export type { OverlayTableSpec, SemanticOverlay, SemanticOverlaySpec } from "@pgcanon/core";

const PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const PG_QUALIFIED_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const WHEN_FALSE_RE = /\bWHEN\s*\(\s*false\s*\)/i;
const NON_MUTATING_FK_ACTIONS = new Set(["a", "r", " ", ""]);

function formatFkActionName(code: string | undefined): string {
  switch (code) {
    case "c":
      return "CASCADE";
    case "n":
      return "SET NULL";
    case "d":
      return "SET DEFAULT";
    default:
      return `action(${JSON.stringify(code ?? "")})`;
  }
}

function classifyQueueFkIdentityRisk(
  fk: CatalogConstraintInfo,
  pkColSet: ReadonlySet<string>,
): { readonly mutatesRowOrPk: false } | { readonly mutatesRowOrPk: true; readonly reason: string } {
  if (fk.type !== "f") return { mutatesRowOrPk: false };
  const reasons: string[] = [];

  const del = fk.deleteAction;
  if (!NON_MUTATING_FK_ACTIONS.has(del)) {
    if (del === "c") {
      reasons.push(`ON DELETE CASCADE (${fk.name})`);
    } else if (del === "d" || del === "n") {
      const affectedCols =
        fk.deleteSetColumns !== undefined && fk.deleteSetColumns.length > 0
          ? fk.deleteSetColumns
          : fk.columns;
      if (pkColSet.size === 0 || affectedCols.some((col) => pkColSet.has(col))) {
        reasons.push(`PK-mutating ON DELETE ${formatFkActionName(del)} (${fk.name})`);
      }
    } else {
      reasons.push(`unrecognized ON DELETE ${formatFkActionName(del)} (${fk.name})`);
    }
  }

  const upd = fk.updateAction ?? " ";
  if (!NON_MUTATING_FK_ACTIONS.has(upd)) {
    if (upd === "c" || upd === "d" || upd === "n") {
      if (pkColSet.size === 0 || fk.columns.some((col) => pkColSet.has(col))) {
        reasons.push(`PK-mutating ON UPDATE ${formatFkActionName(upd)} (${fk.name})`);
      }
    } else {
      reasons.push(`unrecognized ON UPDATE ${formatFkActionName(upd)} (${fk.name})`);
    }
  }

  if (reasons.length === 0) return { mutatesRowOrPk: false };
  return { mutatesRowOrPk: true, reason: reasons.join(" & ") };
}

/**
 * Checks whether a trigger's `WHEN (...)` predicate is statically neutered to `false`.
 * Prefers structured `pg_trigger.tgqual` (`whenClause`, completely separate from trigger
 * function arguments `tgargs`), falling back to `definition` regex ONLY on synthetic
 * unit-test snapshots that omit `whenClause`.
 */
function isNeuteredTrigger(trig: CatalogTriggerInfo): boolean {
  if (trig.whenClause !== undefined) {
    if (trig.whenClause === null) return false;
    let expr = trig.whenClause.trim();
    while (expr.startsWith("(") && expr.endsWith(")")) {
      const inner = expr.slice(1, -1).trim();
      let depth = 0;
      let balanced = true;
      for (const ch of inner) {
        if (ch === "(") depth += 1;
        else if (ch === ")") {
          depth -= 1;
          if (depth < 0) {
            balanced = false;
            break;
          }
        }
      }
      if (!balanced || depth !== 0) break;
      expr = inner;
    }
    const lowered = expr
      .toLowerCase()
      .replace(/::(?:pg_catalog\.)?(?:boolean|bool)$/, "")
      .trim();
    return lowered === "false" || lowered === "null";
  }
  return trig.definition !== undefined && WHEN_FALSE_RE.test(trig.definition);
}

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
      out[k] = deepFreezeClone(v);
    }
  }
  return Object.freeze(out) as T;
}

function normalizePgTypeAliasForPrimaryKey(pgType: string): string {
  const norm = pgType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "")
    .replace(/\s*\(\s*/g, "(")
    .replace(/\s*\)/g, ")");
  if (norm === "int2") return "smallint";
  if (norm === "int4" || norm === "int") return "integer";
  if (norm === "int8") return "bigint";
  if (norm === "bool") return "boolean";
  if (norm === "float4") return "real";
  if (norm === "float8") return "double precision";
  if (norm === "timestamptz" || /^timestamptz\(\d+\)$/.test(norm)) {
    return "timestamp with time zone";
  }
  if (/^timestamp\(\d+\) with time zone$/.test(norm)) return "timestamp with time zone";
  if (
    norm === "timestamp" ||
    /^timestamp\(\d+\)$/.test(norm) ||
    /^timestamp\(\d+\) without time zone$/.test(norm)
  ) {
    return "timestamp without time zone";
  }
  if (
    norm === "timetz" ||
    /^timetz\(\d+\)$/.test(norm) ||
    /^time\(\d+\) with time zone$/.test(norm)
  ) {
    return "time with time zone";
  }
  if (/^time\(\d+\)(?: without time zone)?$/.test(norm)) return "time without time zone";
  if (/^numeric\(\d+(?:,\d+)?\)$/.test(norm)) return "numeric";
  if (norm === "varchar") return "character varying";
  if (norm.startsWith("varchar(")) return `character varying${norm.slice("varchar".length)}`;
  if (norm === "bpchar" || norm === "char") return "character";
  if (norm.startsWith("char(")) return `character${norm.slice("char".length)}`;
  return norm;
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
const EXPECTED_RECEIPT_UNIQUE_COLS = [
  "tenant_id",
  "scope_kind",
  "principal_key",
  "transition_name",
  "idempotency_key",
] as const;
const WEB_SCOPE_KINDS = new Set<string>(["user", "tenant", "invite", "share", "guest", "actor"]);
const WORKER_SCOPE_KINDS = new Set<string>(["worker", "system"]);
const VALID_SCOPE_KINDS = new Set<string>([
  "tenant",
  "principal",
  "system",
  "sink",
  "global",
  "world",
]);
const DML_COMMANDS: readonly Exclude<PolicyCommand, "ALL">[] = [
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
];
const WRITE_DML_COMMANDS: readonly Exclude<PolicyCommand, "ALL">[] = ["INSERT", "UPDATE", "DELETE"];

/**
 * Data-driven scope -> role -> required `pg_depend` proof function matrix shared
 * across all scoped table kinds (`tenant`, `principal`, `sink`, `system`,
 * non-public `global`, and `world`).
 */
function requiredCeilingProofForScope(
  scope: OverlayTableSpec["scope"],
  role: string,
  hasWebProofFn: boolean,
  hasSystemProofFn: boolean,
): string | undefined {
  if (role === "app_web") {
    return hasWebProofFn ? "app.web_scope_proven" : undefined;
  }
  if (role === "app_worker") {
    if (!hasSystemProofFn) return undefined;
    if (
      scope.kind === "tenant" ||
      scope.kind === "principal" ||
      (scope.kind === "global" && !scope.public)
    ) {
      return "app.system_entry_proven";
    }
    return undefined;
  }
  return undefined;
}

function qTableKey(key: string): string {
  const dot = key.indexOf(".");
  if (dot === -1) return quoteIdent(key);
  return `${quoteIdent(key.slice(0, dot))}.${quoteIdent(key.slice(dot + 1))}`;
}

function qualifyTableKey(raw: string, defaultSchema: string, label: string): string {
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
  return qualifiedName(defaultSchema, raw);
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

function validateOverlayInvariant(
  inv: unknown,
  index: number,
  defaultSchema: string,
  tables: ReadonlyMap<string, OverlayTableSpec> | undefined,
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
  if (kind === "footprint") {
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

/** Validates and deeply freezes a compact `SemanticOverlay` descriptor. */
export function defineOverlay(rawSpec: SemanticOverlaySpec): SemanticOverlay {
  // Deeply clone & freeze the caller-supplied specification upfront so mutating
  // nested lockOrder tuples, lifecycle objects, invariants, or arrays after
  // construction can never alter a validated overlay's lock plan or behavior.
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
    (spec.ignoreOverlayTables !== undefined && spec.ignoreOverlayTables.length > 0);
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
    const key = qualifyTableKey(rawKey, defaultSchema, `tables[${JSON.stringify(rawKey)}]`);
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
    tables.set(key, deepFreezeClone(tblSpec));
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
    ignoreTables.add(qualifyTableKey(rawIgnore, defaultSchema, "ignoreTables"));
  }
  const ignoreOverlayTables = new Set<string>();
  for (const rawIgnore of spec.ignoreOverlayTables ?? []) {
    ignoreOverlayTables.add(qualifyTableKey(rawIgnore, defaultSchema, "ignoreOverlayTables"));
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
  validateOverlayLockOrder(spec, tables);

  return Object.freeze({
    spec,
    tables: createReadonlyMap(tables),
    ignoreTables: createReadonlySet(ignoreTables),
    ignoreOverlayTables: createReadonlySet(ignoreOverlayTables),
    ignoreSchemas: createReadonlySet(ignoreSchemas),
  });
}

function resolveTableKey(name: string, overlay: SemanticOverlay): string {
  const defaultSchema = overlay.spec.defaultSchema ?? "public";
  return resolveOverlayTableKey(name, defaultSchema, "overlay.table");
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

function roleHoldsAnyPrivilege(snap: CatalogSnapshot, tableKey: string, role: string): boolean {
  const tbl = snap.privileges.tablePrivs[tableKey]?.[role];
  if (tbl !== undefined && Object.values(tbl).some(Boolean)) return true;
  const anyCol = snap.privileges.anyColumnPrivs[tableKey]?.[role];
  if (anyCol !== undefined && Object.values(anyCol).some(Boolean)) return true;
  const cols = snap.privileges.columnPrivs[tableKey]?.[role];
  if (cols !== undefined) {
    return cols.SELECT.length > 0 || cols.INSERT.length > 0 || cols.UPDATE.length > 0;
  }
  return false;
}

function roleGrantedDmlCommands(
  snap: CatalogSnapshot,
  tableKey: string,
  role: string,
): Exclude<PolicyCommand, "ALL">[] {
  const tbl = snap.privileges.tablePrivs[tableKey]?.[role];
  const anyCol = snap.privileges.anyColumnPrivs[tableKey]?.[role];
  const cols = snap.privileges.columnPrivs[tableKey]?.[role];
  const cmds: Exclude<PolicyCommand, "ALL">[] = [];
  for (const cmd of DML_COMMANDS) {
    if (tbl?.[cmd] === true) {
      cmds.push(cmd);
      continue;
    }
    if (cmd !== "DELETE") {
      if (anyCol?.[cmd] === true || (cols?.[cmd]?.length ?? 0) > 0) {
        cmds.push(cmd);
      }
    }
  }
  return cmds;
}

function sameColumnSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((v, i) => v === sb[i]);
}

function checkInvariantTrigger(
  triggerName: string,
  tableKey: string,
  triggersByTable: ReadonlyMap<string, readonly CatalogTriggerInfo[]>,
  out: VerifyDiagnostic[],
  requireDeferred = false,
): void {
  const trig = (triggersByTable.get(tableKey) ?? []).find((t) => t.name === triggerName);
  const qt = qTableKey(tableKey);
  const qtrg = quoteIdent(triggerName);
  if (trig === undefined) {
    out.push({
      severity: "error",
      category: "security",
      code: "MISSING_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" is missing on ${tableKey}`,
      remediationSql: `-- Restore trigger ${qtrg} on ${qt}`,
    });
  } else if (trig.enabled !== "O" && trig.enabled !== "A") {
    out.push({
      severity: "error",
      category: "security",
      code: "DISABLED_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" on ${tableKey} has tgenabled='${trig.enabled}' (expected 'O' or 'A')`,
      remediationSql: `ALTER TABLE ${qt} ENABLE TRIGGER ${qtrg};`,
    });
  } else if (isNeuteredTrigger(trig)) {
    out.push({
      severity: "error",
      category: "security",
      code: "NEUTERED_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" on ${tableKey} has a neutered WHEN (false) predicate`,
      remediationSql: `-- Recreate trigger ${qtrg} on ${qt} without WHEN (false)`,
    });
  } else if (
    requireDeferred &&
    (!trig.isConstraintTrigger || !trig.deferrable || !trig.initDeferred)
  ) {
    out.push({
      severity: "error",
      category: "security",
      code: "SET_INVARIANT_NOT_DEFERRED",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Deferred set-invariant trigger "${triggerName}" on ${tableKey} must be a DEFERRABLE INITIALLY DEFERRED CONSTRAINT TRIGGER (isConstraint=${trig.isConstraintTrigger}, deferrable=${trig.deferrable}, initDeferred=${trig.initDeferred})`,
      remediationSql: `-- Recreate ${qtrg} on ${qt} as CREATE CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED`,
    });
  }
}

function checkInvariantConstraint(
  constraintName: string,
  primaryTableKey: string,
  fallbackTriggerTables: readonly string[],
  constraintsByTable: ReadonlyMap<string, readonly CatalogConstraintInfo[]>,
  triggersByTable: ReadonlyMap<string, readonly CatalogTriggerInfo[]>,
  label: string,
  out: VerifyDiagnostic[],
  raisedBy?: {
    readonly triggerName: string;
    readonly functionsByName: ReadonlyMap<string, readonly CatalogFunctionInfo[]>;
  },
): void {
  const qt = qTableKey(primaryTableKey);
  const qcon = quoteIdent(constraintName);
  const con = (constraintsByTable.get(primaryTableKey) ?? []).find(
    (c) => c.name === constraintName,
  );
  if (con !== undefined) {
    if (!con.enforced) {
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${primaryTableKey}.${constraintName}`,
        message: `${label} constraint ${constraintName} on ${primaryTableKey} is NOT ENFORCED`,
        remediationSql: `ALTER TABLE ${qt} ALTER CONSTRAINT ${qcon} ENFORCED;`,
      });
    } else if (!con.validated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${primaryTableKey}.${constraintName}`,
        message: `${label} constraint ${constraintName} on ${primaryTableKey} is NOT VALID`,
        remediationSql: `ALTER TABLE ${qt} VALIDATE CONSTRAINT ${qcon};`,
      });
    }
    return;
  }

  // PG constraint triggers live in pg_trigger (isConstraintTrigger=true) rather than pg_constraint.
  const searchTables = [primaryTableKey, ...fallbackTriggerTables];
  let conTrig: CatalogTriggerInfo | undefined;
  for (const tk of searchTables) {
    conTrig = (triggersByTable.get(tk) ?? []).find(
      (t) => t.isConstraintTrigger && t.name === constraintName,
    );
    if (conTrig !== undefined) break;
  }
  if (conTrig !== undefined) {
    if (conTrig.enabled !== "O" && conTrig.enabled !== "A") {
      out.push({
        severity: "error",
        category: "security",
        code: "DISABLED_TRIGGER",
        object: `trigger:${conTrig.schema}.${conTrig.table}.${conTrig.name}`,
        message: `Constraint trigger ${conTrig.name} has tgenabled='${conTrig.enabled}' (expected 'O' or 'A')`,
        remediationSql: `ALTER TABLE ${quoteIdent(conTrig.schema)}.${quoteIdent(conTrig.table)} ENABLE TRIGGER ${quoteIdent(conTrig.name)};`,
      });
    } else if (isNeuteredTrigger(conTrig)) {
      out.push({
        severity: "error",
        category: "security",
        code: "NEUTERED_TRIGGER",
        object: `trigger:${conTrig.schema}.${conTrig.table}.${conTrig.name}`,
        message: `Constraint trigger ${conTrig.name} has a neutered WHEN (false) predicate`,
        remediationSql: `-- Recreate constraint trigger ${quoteIdent(conTrig.name)} on ${quoteIdent(conTrig.schema)}.${quoteIdent(conTrig.table)} without WHEN (false)`,
      });
    }
    return;
  }

  // State-machine and set invariants may declare SQL error CONSTRAINT labels raised by their
  // trigger function. Per ADR-002 we never regex/substring-scan PL/pgSQL `prosrc`; verify that
  // the linked trigger exists, is enabled, and is not neutered (`diffCatalogSnapshots` verifies
  // the function's exact `pg_get_functiondef` digest against the reference database).
  if (raisedBy !== undefined && raisedBy.triggerName.length > 0) {
    const linked = (triggersByTable.get(primaryTableKey) ?? []).find(
      (t) =>
        t.name === raisedBy.triggerName &&
        (t.enabled === "O" || t.enabled === "A") &&
        !isNeuteredTrigger(t),
    );
    if (
      linked !== undefined &&
      (raisedBy.functionsByName.get(linked.functionName)?.length ?? 0) > 0
    ) {
      return;
    }
  }

  out.push({
    severity: "error",
    category: "integrity",
    code: "MISSING_OR_RENAMED_CONSTRAINT",
    object: `constraint:${primaryTableKey}.${constraintName}`,
    message: `${label} constraint ${constraintName} is missing or renamed on ${primaryTableKey}`,
    remediationSql: `-- Restore constraint ${qcon} on ${qt}`,
  });
}

/** Verifies a live PG 18 catalog snapshot against a compact `SemanticOverlay`. */
export function verifyOverlay(
  snapshot: CatalogSnapshot,
  overlay: SemanticOverlay,
  options?: {
    readonly mode?: VerifyMode | undefined;
    readonly ignoreSchemas?: readonly string[] | undefined;
    readonly ignoreTables?: readonly string[] | undefined;
  },
): CatalogDiffReport {
  const mode: VerifyMode = assertVerifyMode(options?.mode, "exact");
  const defaultSchema = overlay.spec.defaultSchema ?? "public";
  const diagnostics: VerifyDiagnostic[] = [];

  try {
    validateOverlayLockOrder(overlay.spec, overlay.tables);
  } catch (err) {
    diagnostics.push({
      severity: "error",
      category: "integrity",
      code: "INVALID_LOCK_ORDER",
      object: "overlay:lockOrder",
      message: err instanceof Error ? err.message : String(err),
      remediationSql:
        "-- Remove cyclic or conflicting edges from overlay.lockOrder / counterOnAnchor invariants",
    });
  }

  const ignoredSchemas = new Set<string>(
    [...(overlay.ignoreSchemas ?? []), ...(options?.ignoreSchemas ?? [])].filter(
      (s) => s !== "app",
    ),
  );
  const extraIgnoredTables = new Set<string>();
  for (const raw of options?.ignoreTables ?? []) {
    const qualified = raw.includes(".") ? raw : qualifiedName(defaultSchema, raw);
    if (!BOOTSTRAP_SECRET_TABLES.has(qualified)) {
      extraIgnoredTables.add(qualified);
    }
  }
  const isOverlayClassificationIgnored = (schema: string, key: string): boolean =>
    ignoredSchemas.has(schema) ||
    extraIgnoredTables.has(key) ||
    overlay.ignoreTables.has(key) ||
    (overlay.ignoreOverlayTables?.has(key) ?? false) ||
    BOOTSTRAP_SECRET_TABLES.has(key);
  const isCatalogIgnored = (schema: string, key: string): boolean =>
    ignoredSchemas.has(schema) || extraIgnoredTables.has(key);

  const liveTables = new Map(snapshot.tables.map((t) => [qualifiedName(t.schema, t.name), t]));
  const policiesByTable = new Map<string, CatalogPolicyInfo[]>();
  for (const p of snapshot.policies) {
    const key = qualifiedName(p.schema, p.table);
    const list = policiesByTable.get(key) ?? [];
    list.push(p);
    policiesByTable.set(key, list);
  }
  const constraintsByTable = new Map<string, CatalogConstraintInfo[]>();
  for (const c of snapshot.constraints) {
    const key = qualifiedName(c.schema, c.table);
    const list = constraintsByTable.get(key) ?? [];
    list.push(c);
    constraintsByTable.set(key, list);
  }
  const indexesByTable = new Map<string, CatalogIndexInfo[]>();
  for (const idx of snapshot.indexes) {
    const key = qualifiedName(idx.schema, idx.table);
    const list = indexesByTable.get(key) ?? [];
    list.push(idx);
    indexesByTable.set(key, list);
  }
  const triggersByTable = new Map<string, CatalogTriggerInfo[]>();
  for (const t of snapshot.triggers) {
    const key = qualifiedName(t.schema, t.table);
    const list = triggersByTable.get(key) ?? [];
    list.push(t);
    triggersByTable.set(key, list);
  }
  const functionsByName = new Map<string, CatalogFunctionInfo[]>();
  for (const fn of snapshot.functions) {
    const key = qualifiedName(fn.schema, fn.name);
    const list = functionsByName.get(key) ?? [];
    list.push(fn);
    functionsByName.set(key, list);
  }
  const columnsByTable = new Map<string, Map<string, CatalogColumnInfo>>();
  for (const col of snapshot.columns) {
    const key = qualifiedName(col.schema, col.table);
    let colMap = columnsByTable.get(key);
    if (colMap === undefined) {
      colMap = new Map();
      columnsByTable.set(key, colMap);
    }
    colMap.set(col.name, col);
  }

  for (const live of snapshot.tables) {
    const key = qualifiedName(live.schema, live.name);
    if (isCatalogIgnored(live.schema, key)) continue;
    const qt = `${quoteIdent(live.schema)}.${quoteIdent(live.name)}`;
    if (live.hasPublicGrants) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (live.hasPublicColumnGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct column-level privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
    // Protect bootstrap secret tables directly even when runtime contract checks are skipped.
    if (BOOTSTRAP_SECRET_TABLES.has(key)) {
      const expectedOwner = key === "app._scope_secret" ? "invariant_owner" : "audit_writer";
      if (live.owner !== expectedOwner) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "SECRET_TABLE_OWNER",
          object: `table:${key}`,
          message: `Bootstrap secret table ${key} must be owned by ${expectedOwner} (found ${live.owner})`,
          remediationSql: `ALTER TABLE ${qt} OWNER TO ${quoteIdent(expectedOwner)};`,
        });
      }
      for (const role of snapshot.runtimeRoles) {
        if (roleHoldsAnyPrivilege(snapshot, key, role)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "SECRET_TABLE_RUNTIME_GRANT",
            object: `table:${key}:${role}`,
            message: `Runtime role ${role} must not hold any privilege on bootstrap secret table ${key}`,
            remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${quoteIdent(role)};`,
          });
        }
      }
      const runtimeRoleSet = new Set(snapshot.runtimeRoles);
      for (const grantee of live.nonOwnerGrantees ?? []) {
        if (grantee === "PUBLIC" || runtimeRoleSet.has(grantee)) continue;
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "SECRET_TABLE_UNTRACKED_GRANT",
          object: `table:${key}:${grantee}`,
          message: `Bootstrap secret table ${key} must be strictly owner-only; non-owner role "${grantee}" holds direct privileges`,
          remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${quoteIdent(grantee)};`,
        });
      }
    }
    // Config-only overlays (`tables.size === 0`) do not require classifying every table.
    if (
      overlay.tables.size > 0 &&
      !isOverlayClassificationIgnored(live.schema, key) &&
      !overlay.tables.has(key)
    ) {
      const runtimeReachable = snapshot.runtimeRoles.some((role) =>
        roleHoldsAnyPrivilege(snapshot, key, role),
      );
      const unprotected =
        !live.rlsEnabled ||
        !live.rlsForced ||
        live.hasPublicGrants ||
        live.hasPublicColumnGrants === true ||
        runtimeReachable;
      diagnostics.push({
        severity: mode === "exact" || unprotected ? "error" : "warning",
        category: "security",
        code: "UNCLASSIFIED_TABLE",
        object: `table:${key}`,
        message:
          mode === "compatible" && unprotected
            ? `Unclassified table ${key} lacks FORCE RLS or is reachable by a runtime role`
            : `Table ${key} is not classified in SemanticOverlay (and not listed in ignoreTables/ignoreOverlayTables)`,
        remediationSql: `-- Classify ${qt} in overlay.tables or lock down grants + add it to ignoreOverlayTables`,
      });
    }
  }

  for (const part of snapshot.partitions) {
    const key = qualifiedName(part.schema, part.name);
    if (isCatalogIgnored(part.schema, key)) continue;
    const qt = `${quoteIdent(part.schema)}.${quoteIdent(part.name)}`;
    if (part.hasPublicGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (part.hasPublicColumnGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct column-level privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
    for (const role of snapshot.runtimeRoles) {
      const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
      const anyColPriv = snapshot.privileges.anyColumnPrivs[key]?.[role];
      const forbidden: string[] = [];
      if (tblPriv?.["TRUNCATE"] === true) forbidden.push("TRUNCATE");
      if (tblPriv?.["TRIGGER"] === true) forbidden.push("TRIGGER");
      if (tblPriv?.["MAINTAIN"] === true) forbidden.push("MAINTAIN");
      if (tblPriv?.["REFERENCES"] === true || anyColPriv?.["REFERENCES"] === true) {
        forbidden.push("REFERENCES");
      }
      if (forbidden.length > 0) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_RUNTIME_PRIVILEGE",
          object: `partition:${key}:${role}`,
          message: `Runtime role "${role}" holds RLS-bypassing privilege(s) [${forbidden.join(", ")}] on partition ${key}`,
          remediationSql: `REVOKE ${forbidden.join(", ")} ON TABLE ${qt} FROM ${quoteIdent(role)};`,
        });
      }
    }
  }

  for (const mv of snapshot.matviews) {
    const key = qualifiedName(mv.schema, mv.name);
    if (isCatalogIgnored(mv.schema, key)) continue;
    const qm = `${quoteIdent(mv.schema)}.${quoteIdent(mv.name)}`;
    for (const role of snapshot.runtimeRoles) {
      const mvPriv = snapshot.privileges.tablePrivs[key]?.[role];
      if (mvPriv?.["MAINTAIN"] === true) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_RUNTIME_PRIVILEGE",
          object: `matview:${key}:${role}`,
          message: `Runtime role "${role}" holds MAINTAIN privilege on materialized view ${key} (allows REFRESH / ACCESS EXCLUSIVE lock)`,
          remediationSql: `REVOKE MAINTAIN ON ${qm} FROM ${quoteIdent(role)};`,
        });
      }
    }
  }

  for (const [key, tblSpec] of overlay.tables) {
    const live = liveTables.get(key);
    const qt = qTableKey(key);
    if (live === undefined) {
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${key}`,
        message: `Overlay table ${key} is missing from database`,
        remediationSql: `-- Apply migration creating table ${qt}`,
      });
      continue;
    }

    const pols = policiesByTable.get(key) ?? [];
    const cons = constraintsByTable.get(key) ?? [];
    const idxs = indexesByTable.get(key) ?? [];
    const trigs = triggersByTable.get(key) ?? [];
    let checkedForceRls = false;
    let checkedPermissive = false;
    let checkedRestrictive = false;

    for (const role of snapshot.runtimeRoles) {
      const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
      const anyColPriv = snapshot.privileges.anyColumnPrivs[key]?.[role];
      const forbidden: string[] = [];
      if (tblPriv?.["TRUNCATE"] === true) forbidden.push("TRUNCATE");
      if (tblPriv?.["TRIGGER"] === true) forbidden.push("TRIGGER");
      if (tblPriv?.["MAINTAIN"] === true) forbidden.push("MAINTAIN");
      if (tblPriv?.["REFERENCES"] === true || anyColPriv?.["REFERENCES"] === true) {
        forbidden.push("REFERENCES");
      }
      if (forbidden.length > 0) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_RUNTIME_PRIVILEGE",
          object: `table:${key}:${role}`,
          message: `Runtime role "${role}" holds RLS-bypassing privilege(s) [${forbidden.join(", ")}] on ${key}`,
          remediationSql: `REVOKE ${forbidden.join(", ")} ON TABLE ${qt} FROM ${quoteIdent(role)};`,
        });
      }
    }

    for (const pol of pols) {
      const unsafePin = pol.referencedFunctions?.find(
        (fn) => fn === "app.system_scope_pinned" || fn === "app.web_scope_pinned",
      );
      if (!pol.permissive && unsafePin !== undefined) {
        const replacement =
          unsafePin === "app.web_scope_pinned"
            ? "app.web_scope_proven()"
            : "app.system_entry_proven()";
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "UNSAFE_POLICY_PROOF_FUNCTION",
          object: `policy:${key}.${pol.name}`,
          message: `Restrictive policy "${pol.name}" on ${key} references ${unsafePin}(), which is a self-acquirable advisory-lock re-entry detector and NOT an unforgeable security proof`,
          remediationSql: `-- Replace ${unsafePin}() with (SELECT ${replacement}) in policy ${quoteIdent(pol.name)} on ${qt}`,
        });
      }
    }

    const hasWebProofFn = functionsByName.has("app.web_scope_proven");
    const hasSystemProofFn = functionsByName.has("app.system_entry_proven");
    const isLiteralFalse = (expr: string | null): boolean =>
      expr !== null && expr.trim().toLowerCase() === "false";
    const policyDeniesCmd = (p: CatalogPolicyInfo, cmd: Exclude<PolicyCommand, "ALL">): boolean =>
      cmd === "INSERT" ? isLiteralFalse(p.withCheck) : isLiteralFalse(p.qual);

    const checkRuntimeScopeCeilings = (
      label: string,
      requireAnyRestrictive: boolean,
      commandsFilter?: ReadonlySet<Exclude<PolicyCommand, "ALL">>,
    ): void => {
      const hasRestrictive = pols.some((p) => !p.permissive);
      if (requireAnyRestrictive && !hasRestrictive) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_SCOPE_CEILING",
          object: `table:${key}`,
          message: `${label} ${key} is missing an AS RESTRICTIVE scope ceiling policy`,
          remediationSql: `-- Add an AS RESTRICTIVE scope ceiling policy keyed on app.scope_kind() on ${qt}`,
        });
        return;
      }
      for (const role of snapshot.runtimeRoles) {
        const allCmds = roleGrantedDmlCommands(snapshot, key, role);
        const cmds =
          commandsFilter !== undefined ? allCmds.filter((c) => commandsFilter.has(c)) : allCmds;
        for (const cmd of cmds) {
          const covering = pols.filter(
            (p) =>
              !p.permissive &&
              (p.roles.includes(role) || p.roles.includes("public")) &&
              (p.command === "ALL" || p.command === cmd),
          );
          if (covering.length === 0) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "MISSING_SCOPE_CEILING",
              object: `table:${key}:${role}:${cmd}`,
              message: `${label} ${key} lacks an AS RESTRICTIVE scope ceiling policy covering role "${role}" for ${cmd}`,
              remediationSql: `-- Add an AS RESTRICTIVE FOR ${cmd} policy TO ${quoteIdent(role)} keyed on app.scope_kind() on ${qt}`,
            });
          } else if (covering.every((p) => p.referencedFunctions !== undefined)) {
            const requiredProof = requiredCeilingProofForScope(
              tblSpec.scope,
              role,
              hasWebProofFn,
              hasSystemProofFn,
            );
            if (
              requiredProof !== undefined &&
              !covering.some(
                (p) =>
                  policyDeniesCmd(p, cmd) ||
                  (p.referencedFunctions?.includes(requiredProof) ?? false),
              )
            ) {
              diagnostics.push({
                severity: "error",
                category: "security",
                code: "UNPROVEN_SCOPE_CEILING",
                object: `table:${key}:${role}:${cmd}`,
                message: `${label} ${key} AS RESTRICTIVE ceiling for role "${role}" (${cmd}) does not depend on ${requiredProof}() in pg_depend`,
                remediationSql: `-- Require (SELECT ${requiredProof}()) in the AS RESTRICTIVE ceiling for ${quoteIdent(role)} on ${qt}`,
              });
            }
          }
        }
      }
    };

    if (tblSpec.scope.kind === "tenant") {
      checkedForceRls = true;
      checkedPermissive = true;
      checkedRestrictive = true;
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Tenant table ${key} must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      const hasPermissive = pols.some((p) => p.permissive);
      const hasRestrictive = pols.some((p) => !p.permissive);
      if (!hasPermissive) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: hasRestrictive ? "RESTRICTIVE_ONLY_RLS" : "MISSING_POLICY",
          object: `table:${key}`,
          message: hasRestrictive
            ? `Tenant table ${key} has restrictive policies only (zero permissive access paths)`
            : `Tenant table ${key} has no permissive RLS policies`,
          remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
        });
      }
      checkRuntimeScopeCeilings("Tenant table", true);
      const tenantKey = tblSpec.scope.tenantKey ?? "tenant_id";
      if (tblSpec.companionOf === undefined) {
        const pk = cons.find((c) => c.type === "p");
        if (pk === undefined || pk.columns[0] !== tenantKey) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "TENANT_PK_MISSING_TENANT_KEY",
            object: `table:${key}`,
            message: `Tenant table ${key} primary key must start with "${tenantKey}" (got [${pk?.columns.join(", ") ?? "<none>"}])`,
            remediationSql: `-- Align primary key on ${qt} so ${quoteIdent(tenantKey)} is the leading column`,
          });
        }
      }
      for (const fk of cons) {
        if (fk.type !== "f" || fk.refSchema === null || fk.refTable === null) continue;
        const refKey = qualifiedName(fk.refSchema, fk.refTable);
        const refSpec = overlay.tables.get(refKey);
        if (refSpec?.scope.kind !== "tenant") continue;
        const refTenantKey = refSpec.scope.tenantKey ?? "tenant_id";
        const localPos = fk.columns.indexOf(tenantKey);
        const refColAtPos = localPos >= 0 ? fk.refColumns[localPos] : undefined;
        if (localPos === -1 || (fk.refColumns.length > 0 && refColAtPos !== refTenantKey)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "NON_TENANT_COMPOSITE_FK",
            object: `constraint:${key}.${fk.name}`,
            message: `Foreign key ${fk.name} from tenant table ${key} to tenant table ${refKey} must map "${tenantKey}" -> "${refTenantKey}" (got [${fk.columns.join(", ")}] -> [${fk.refColumns.join(", ")}])`,
            remediationSql: `-- Make FK ${quoteIdent(fk.name)} on ${qt} tenant-composite mapping ${quoteIdent(tenantKey)} to ${quoteIdent(refTenantKey)}`,
          });
        }
      }
      for (const idx of snapshot.indexes) {
        if (!idx.unique || qualifiedName(idx.schema, idx.table) !== key) continue;
        if (idx.columns.length > 0 && !idx.columns.includes(tenantKey)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "CROSS_TENANT_UNIQUE_INDEX",
            object: `index:${key}.${idx.name}`,
            message: `Unique index ${idx.name} on tenant table ${key} does not include "${tenantKey}" (got [${idx.columns.join(", ")}])`,
            remediationSql: `-- Prefix unique index ${quoteIdent(idx.name)} on ${qt} with ${quoteIdent(tenantKey)}`,
          });
        }
      }
    } else if (
      tblSpec.scope.kind === "principal" ||
      tblSpec.scope.kind === "system" ||
      tblSpec.scope.kind === "sink" ||
      (tblSpec.scope.kind === "global" && !tblSpec.scope.public) ||
      (tblSpec.scope.kind === "world" && tblSpec.scope.readPolicy === "custom")
    ) {
      checkedForceRls = true;
      checkedPermissive = true;
      checkedRestrictive = true;
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      if (pols.length === 0) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_POLICY",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) has no RLS policies`,
          remediationSql: `-- Add RLS policies for ${qt}`,
        });
      } else if (!pols.some((p) => p.permissive)) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "RESTRICTIVE_ONLY_RLS",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) has restrictive policies only (zero permissive access paths)`,
          remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
        });
      }
      checkRuntimeScopeCeilings(`Scoped table (${tblSpec.scope.kind})`, false);
      if (tblSpec.scope.kind === "sink") {
        for (const role of snapshot.runtimeRoles) {
          if (role === "app_worker") continue;
          const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
          const anyCol = snapshot.privileges.anyColumnPrivs[key]?.[role];
          const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
          const canSelect =
            tblPriv?.["SELECT"] === true ||
            anyCol?.["SELECT"] === true ||
            (colPriv?.SELECT.length ?? 0) > 0;
          if (canSelect) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "SINK_SELECT_GRANT",
              object: `table:${key}:${role}`,
              message: `Sink table ${key} must not grant SELECT to non-worker role "${role}"`,
              remediationSql: `REVOKE SELECT ON TABLE ${qt} FROM ${quoteIdent(role)};`,
            });
          }
          const mutates =
            tblPriv?.["UPDATE"] === true ||
            tblPriv?.["DELETE"] === true ||
            tblPriv?.["TRUNCATE"] === true ||
            anyCol?.["UPDATE"] === true ||
            (colPriv?.UPDATE.length ?? 0) > 0;
          if (mutates) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "SINK_MUTATION_GRANT",
              object: `table:${key}:${role}`,
              message: `Sink table ${key} must not grant UPDATE, DELETE, or TRUNCATE to "${role}"`,
              remediationSql: `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE ${qt} FROM ${quoteIdent(role)};`,
            });
          }
        }
      }
    } else if (tblSpec.scope.kind === "world" && tblSpec.scope.readPolicy === "public") {
      checkRuntimeScopeCeilings("Public world table", false, new Set(WRITE_DML_COMMANDS));
    }

    if (tblSpec.companionOf !== undefined) {
      const parentKey = qualifyTableKey(
        tblSpec.companionOf,
        defaultSchema,
        `tables[${key}].companionOf`,
      );
      if (!checkedForceRls && (!live.rlsEnabled || !live.rlsForced)) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Companion table ${key} (of ${parentKey}) must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      const pk = cons.find((c) => c.type === "p");
      const hasOneToOneFk =
        pk !== undefined &&
        cons.some(
          (c) =>
            c.type === "f" &&
            c.enforced &&
            c.validated &&
            c.refSchema !== null &&
            c.refTable !== null &&
            qualifiedName(c.refSchema, c.refTable) === parentKey &&
            sameColumnSet(c.columns, pk.columns),
        );
      if (!hasOneToOneFk) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "COMPANION_MISSING_1TO1_FK",
          object: `table:${key}`,
          message: `Companion table ${key} must define an enforced, validated 1:1 PK=FK constraint referencing ${parentKey}`,
          remediationSql: `-- Add a PK=FK foreign key constraint from ${qt} referencing ${qTableKey(parentKey)}`,
        });
      }
      if (pols.length === 0) {
        for (const role of snapshot.runtimeRoles) {
          if (roleHoldsAnyPrivilege(snapshot, key, role)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "COMPANION_SECRET_LEAK",
              object: `table:${key}:${role}`,
              message: `Definer-only companion secret table ${key} (of ${parentKey}) grants privileges to runtime role "${role}"`,
              remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${quoteIdent(role)};`,
            });
          }
        }
      } else {
        const hasPermissive = pols.some((p) => p.permissive);
        const hasRestrictive = pols.some((p) => !p.permissive);
        if (!checkedPermissive && !hasPermissive) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: hasRestrictive ? "RESTRICTIVE_ONLY_RLS" : "MISSING_POLICY",
            object: `table:${key}`,
            message: `RLS-guarded companion table ${key} has restrictive policies only (zero permissive access paths)`,
            remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
          });
        }
        if (!checkedRestrictive && !hasRestrictive) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "MISSING_SCOPE_CEILING",
            object: `table:${key}`,
            message: `RLS-guarded companion table ${key} is missing an AS RESTRICTIVE scope ceiling policy`,
            remediationSql: `-- Add an AS RESTRICTIVE scope ceiling policy on ${qt}`,
          });
        }
      }
    }

    const requiredAppendOnlyEvents =
      tblSpec.lifecycle?.kind === "appendOnly"
        ? (["UPDATE", "DELETE", "TRUNCATE"] as const)
        : tblSpec.lifecycle?.kind === "appendOnlyWithRetention"
          ? (["UPDATE", "DELETE", "TRUNCATE"] as const)
          : [];
    for (const event of requiredAppendOnlyEvents) {
      const matching = trigs.filter(
        (t) =>
          (t.enabled === "O" || t.enabled === "A") &&
          t.timing === "BEFORE" &&
          t.events.includes(event),
      );
      const guarded = matching.some((t) => !isNeuteredTrigger(t));
      if (!guarded) {
        for (const neutered of matching) {
          if (isNeuteredTrigger(neutered)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "NEUTERED_TRIGGER",
              object: `trigger:${key}.${neutered.name}`,
              message: `Append-only trigger "${neutered.name}" on ${key} has a neutered WHEN (false) predicate`,
              remediationSql: `-- Recreate trigger ${quoteIdent(neutered.name)} on ${qt} without WHEN (false)`,
            });
          }
        }
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_APPEND_ONLY_TRIGGER",
          object: `table:${key}`,
          message:
            tblSpec.lifecycle?.kind === "appendOnlyWithRetention" && event === "DELETE"
              ? `Retention table ${key} has no enabled BEFORE DELETE retention-guard trigger`
              : `Append-only table ${key} has no enabled BEFORE ${event} mutation-blocking trigger`,
          remediationSql: `-- Add an enabled BEFORE ${event} trigger on ${qt}`,
        });
      }
    }

    if (
      tblSpec.lifecycle?.kind === "appendOnly" ||
      tblSpec.lifecycle?.kind === "appendOnlyWithRetention"
    ) {
      for (const fk of cons) {
        if (fk.type !== "f") continue;
        const delMutates = !NON_MUTATING_FK_ACTIONS.has(fk.deleteAction);
        const updMutates = !NON_MUTATING_FK_ACTIONS.has(fk.updateAction ?? " ");
        if (delMutates || updMutates) {
          const actionParts: string[] = [];
          if (delMutates) actionParts.push(`ON DELETE ${formatFkActionName(fk.deleteAction)}`);
          if (updMutates) actionParts.push(`ON UPDATE ${formatFkActionName(fk.updateAction)}`);
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "APPEND_ONLY_CASCADE_FK",
            object: `constraint:${key}.${fk.name}`,
            message: `Append-only table ${key} FK ${fk.name} uses ${actionParts.join(" / ")}, which mutates/deletes immutable rows`,
            remediationSql: `-- Change FK ${quoteIdent(fk.name)} on ${qt} to ON DELETE RESTRICT ON UPDATE RESTRICT`,
          });
        }
      }
    }

    const tableCols = columnsByTable.get(key);
    const checkOverlayColumnExists = (
      colName: string,
      roleLabel: string,
      opts?: {
        readonly requireNotNull?: boolean;
        readonly requireInteger?: boolean;
        readonly requireLeaseTimestamp?: boolean;
        readonly requireWritable?: boolean;
      },
    ): void => {
      const colInfo = tableCols?.get(colName);
      if (colInfo === undefined) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_OVERLAY_COLUMN",
          object: `column:${key}.${colName}`,
          message: `Overlay ${roleLabel} column ${key}.${colName} does not exist in catalog`,
          remediationSql: `-- Fix overlay declaration or add column ${quoteIdent(colName)} to ${qt}`,
        });
        return;
      }
      if (opts?.requireNotNull === true && !colInfo.notNull) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_QUEUE_COLUMN",
          object: `column:${key}.${colName}`,
          message: `Queue ${roleLabel} column ${key}.${colName} must be NOT NULL`,
          remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} SET NOT NULL;`,
        });
      }
      if (
        opts?.requireInteger === true &&
        !QUEUE_INTEGER_PG_TYPES.has(colInfo.pgType.toLowerCase())
      ) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_QUEUE_COLUMN",
          object: `column:${key}.${colName}`,
          message: `Queue ${roleLabel} column ${key}.${colName} must have an integer/bigint type (found "${colInfo.pgType}")`,
          remediationSql: `-- Change ${qt}.${quoteIdent(colName)} to bigint (or integer) matching queue lease/CAS semantics`,
        });
      }
      if (
        opts?.requireLeaseTimestamp === true &&
        !isValidQueueLeaseTimestampPgType(colInfo.pgType)
      ) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_QUEUE_COLUMN",
          object: `column:${key}.${colName}`,
          message: `Queue ${roleLabel} column ${key}.${colName} has incompatible lease-deadline type "${colInfo.pgType}" (expected timestamptz / timestamp with time zone with >= 3 fractional digits so lease durations are never truncated)`,
          remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} TYPE timestamptz;`,
        });
      }
      if (opts?.requireWritable === true) {
        if (
          colInfo.generated === true ||
          colInfo.generatedKind === "s" ||
          colInfo.generatedKind === "v"
        ) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "INVALID_QUEUE_COLUMN",
            object: `column:${key}.${colName}`,
            message: `Queue ${roleLabel} column ${key}.${colName} is a generated column and cannot be updated by queue executors`,
            remediationSql: `-- Replace generated column ${qt}.${quoteIdent(colName)} with a regular writable column`,
          });
        } else if (colInfo.identity === "a") {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "INVALID_QUEUE_COLUMN",
            object: `column:${key}.${colName}`,
            message: `Queue ${roleLabel} column ${key}.${colName} is GENERATED ALWAYS AS IDENTITY and cannot be directly updated by queue executors`,
            remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(colName)} SET GENERATED BY DEFAULT;`,
          });
        }
      }
    };

    if (tblSpec.primaryKey !== undefined) {
      const pkCols = tblSpec.primaryKey;
      const seenPkCols = new Set<string>();
      let hasDuplicatePkCol = false;
      let allPkColsExistAndNotNull = pkCols.length > 0;
      for (const pkCol of pkCols) {
        if (seenPkCols.has(pkCol)) {
          hasDuplicatePkCol = true;
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "INVALID_OVERLAY_PRIMARY_KEY",
            object: `table:${key}`,
            message: `Overlay primaryKey on ${key} contains duplicate column "${pkCol}"`,
            remediationSql: `-- Remove duplicate column ${quoteIdent(pkCol)} from overlay tables[${JSON.stringify(key)}].primaryKey`,
          });
          continue;
        }
        seenPkCols.add(pkCol);
        const colInfo = tableCols?.get(pkCol);
        if (colInfo === undefined) {
          allPkColsExistAndNotNull = false;
          checkOverlayColumnExists(pkCol, "table.primaryKey");
        } else {
          if (!colInfo.notNull) {
            allPkColsExistAndNotNull = false;
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code: "INVALID_OVERLAY_PRIMARY_KEY",
              object: `column:${key}.${pkCol}`,
              message: `Overlay primaryKey column ${key}.${pkCol} must be NOT NULL`,
              remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(pkCol)} SET NOT NULL;`,
            });
          }
          if (isNonOrderablePgType(colInfo.pgType)) {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code: "INVALID_OVERLAY_PRIMARY_KEY",
              object: `column:${key}.${pkCol}`,
              message: `Overlay primaryKey column ${key}.${pkCol} has non-orderable PostgreSQL type "${colInfo.pgType}" (no B-tree ordering operator)`,
              remediationSql: `-- Use an orderable PRIMARY KEY / UNIQUE index on ${qt} for canonical lock ordering`,
            });
          }
          const declaredCodec = tblSpec.primaryKeyCodecs?.[pkCol];
          if (declaredCodec !== undefined) {
            const declaredNorm = normalizePgTypeAliasForPrimaryKey(declaredCodec.pgType);
            const liveNorm = normalizePgTypeAliasForPrimaryKey(colInfo.pgType);
            const bothTextLike =
              isPgTextCollateType(declaredCodec.pgType) && isPgTextCollateType(colInfo.pgType);
            if (declaredNorm !== liveNorm && !bothTextLike) {
              diagnostics.push({
                severity: "error",
                category: "integrity",
                code: "INVALID_OVERLAY_PRIMARY_KEY",
                object: `column:${key}.${pkCol}`,
                message: `Overlay primaryKeyCodecs["${pkCol}"] on ${key} declares PostgreSQL type "${declaredCodec.pgType}", but catalog column type is "${colInfo.pgType}"`,
                remediationSql: `-- Update overlay tables[${JSON.stringify(key)}].primaryKeyCodecs[${JSON.stringify(pkCol)}] to match "${colInfo.pgType}"`,
              });
            }
          } else if (isPgTextCollateType(colInfo.pgType)) {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code: "INVALID_OVERLAY_PRIMARY_KEY",
              object: `column:${key}.${pkCol}`,
              message: `Overlay primaryKey column ${key}.${pkCol} has text/varchar type "${colInfo.pgType}" without primaryKeyCodecs["${pkCol}"] (required so all lock selectors emit identical COLLATE "C" ordering)`,
              remediationSql: `-- Add primaryKeyCodecs: { ${pkCol}: codecs.text } to overlay tables[${JSON.stringify(key)}]`,
            });
          }
        }
      }
      if (!hasDuplicatePkCol && allPkColsExistAndNotNull) {
        const sameColumnSet = (cols: readonly string[]): boolean => {
          if (cols.length !== seenPkCols.size) return false;
          const u = new Set(cols);
          if (u.size !== seenPkCols.size) return false;
          for (const col of seenPkCols) {
            if (!u.has(col)) return false;
          }
          return true;
        };
        const backedByConstraint = cons.some(
          (c) =>
            (c.type === "p" || (c.type === "u" && c.validated && c.enforced)) &&
            sameColumnSet(c.columns),
        );
        const backedByUniqueIndex = idxs.some(
          (i) =>
            i.unique &&
            i.valid &&
            i.ready &&
            i.predicate === null &&
            i.hasExpressions !== true &&
            i.columns.length > 0 &&
            i.columns.every((c) => c !== "") &&
            sameColumnSet(i.columns),
        );
        if (!backedByConstraint && !backedByUniqueIndex) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "INVALID_OVERLAY_PRIMARY_KEY",
            object: `table:${key}`,
            message: `Overlay primaryKey (${pkCols.join(", ")}) on ${key} does not match the table's PRIMARY KEY or a valid non-partial UNIQUE index`,
            remediationSql: `-- Align overlay tables[${JSON.stringify(key)}].primaryKey with ${qt}'s PRIMARY KEY or add a UNIQUE index on (${pkCols.map(quoteIdent).join(", ")})`,
          });
        }
      }
    }
    if (
      tblSpec.lifecycle?.kind === "appendOnlyWithRetention" &&
      tblSpec.lifecycle.ageColumn !== undefined
    ) {
      checkOverlayColumnExists(tblSpec.lifecycle.ageColumn, "appendOnlyWithRetention.ageColumn");
    }
    if (
      tblSpec.lifecycle?.kind === "softArchivable" &&
      tblSpec.lifecycle.archivedAtColumn !== undefined
    ) {
      checkOverlayColumnExists(
        tblSpec.lifecycle.archivedAtColumn,
        "softArchivable.archivedAtColumn",
      );
    }

    if (tblSpec.lifecycle?.kind === "queue") {
      let normalizedQueueMode: "standard" | "coalescing" = "standard";
      const rawQueueRev = (tblSpec.lifecycle as { readonly revColumn?: unknown }).revColumn;
      const rawQueueAttemptedRev = (tblSpec.lifecycle as { readonly attemptedRevColumn?: unknown })
        .attemptedRevColumn;
      try {
        normalizedQueueMode = validateQueueLifecycleFieldCompatibility(key, {
          mode: tblSpec.lifecycle.mode,
          revColumn: rawQueueRev,
          attemptedRevColumn: rawQueueAttemptedRev,
        });
      } catch (err) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_QUEUE_MODE",
          object: `table:${key}`,
          message: err instanceof Error ? err.message : String(err),
          remediationSql: `-- Fix queue lifecycle mode/columns on ${qt} ("standard" omits revColumn/attemptedRevColumn; "coalescing" requires revColumn)`,
        });
        try {
          normalizedQueueMode = normalizeQueueMode(tblSpec.lifecycle.mode, key);
        } catch {
          normalizedQueueMode = "standard";
        }
      }
      const livePkCols = cons.find((c) => c.type === "p")?.columns ?? [];
      const queueIdentityCols = [...new Set([...(tblSpec.primaryKey ?? []), ...livePkCols])];
      const resolvedQueueRoles = {
        primaryKey: queueIdentityCols,
        statusColumn: tableCols?.has("status") ? "status" : undefined,
        availableAtColumn: tableCols?.has("available_at") ? "available_at" : undefined,
        attemptsColumn: tableCols?.has("attempts") ? "attempts" : undefined,
        deliveredAtColumn: tableCols?.has("delivered_at") ? "delivered_at" : undefined,
        updatedAtColumn: tableCols?.has("updated_at") ? "updated_at" : undefined,
        revColumn: normalizedQueueMode === "coalescing" ? tblSpec.lifecycle.revColumn : undefined,
        attemptedRevColumn:
          normalizedQueueMode === "coalescing"
            ? ((tblSpec.lifecycle.mode === "coalescing"
                ? tblSpec.lifecycle.attemptedRevColumn
                : undefined) ?? (tableCols?.has("attempted_rev") ? "attempted_rev" : undefined))
            : undefined,
        leaseEpochColumn:
          tblSpec.lifecycle.leaseEpochColumn ??
          (tableCols?.has("lease_epoch") ? "lease_epoch" : undefined),
      };
      try {
        validateQueueColumnRoleDisjointness(key, resolvedQueueRoles);
      } catch (err) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_QUEUE_COLUMN",
          object: `table:${key}`,
          message: err instanceof Error ? err.message : String(err),
          remediationSql: `-- Assign distinct column names for revColumn, leaseEpochColumn, and standard queue delivery columns on ${qt}`,
        });
      }
      if (tblSpec.lifecycle.mode === "coalescing" && tblSpec.lifecycle.revColumn !== undefined) {
        const revCol = tblSpec.lifecycle.revColumn;
        checkOverlayColumnExists(revCol, "queue.revColumn", {
          requireNotNull: true,
          requireInteger: true,
        });
        for (const role of snapshot.runtimeRoles) {
          const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
          const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
          if (tblPriv?.["UPDATE"] === true || (colPriv?.UPDATE ?? []).includes(revCol)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "COALESCING_REV_COLUMN_GRANT",
              object: `column:${key}.${revCol}:${role}`,
              message: `Coalescing queue ${key} grants UPDATE on revColumn "${revCol}" to runtime role "${role}"`,
              remediationSql: `REVOKE UPDATE ON TABLE ${qt} FROM ${quoteIdent(role)}; -- grant UPDATE only on mutable delivery columns`,
            });
          }
        }
      }
      // `claimQueueBatch` reads scheduling/status columns AND PostgreSQL system columns
      // `(tableoid, ctid)` to guarantee exact physical-tuple updates; PostgreSQL requires
      // table-level `SELECT` (neither zero SELECT nor column-level SELECT can cover system
      // columns). Flag queue-consumer / claiming roles (`app_worker` or any runtime role
      // holding UPDATE on the queue table), while leaving read-only least-privilege web
      // viewers (e.g. `GRANT SELECT (id, status) ON jobs TO app_web`) unaffected.
      for (const role of snapshot.runtimeRoles) {
        const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
        const anyColPriv = snapshot.privileges.anyColumnPrivs[key]?.[role];
        const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
        const canUpdate =
          tblPriv?.["UPDATE"] === true ||
          anyColPriv?.["UPDATE"] === true ||
          (colPriv?.UPDATE.length ?? 0) > 0;
        const hasColSelect = anyColPriv?.["SELECT"] === true || (colPriv?.SELECT.length ?? 0) > 0;
        const isQueueClaimRole = role === "app_worker" || canUpdate;
        if (isQueueClaimRole && tblPriv?.["SELECT"] !== true) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_QUEUE_TABLE_SELECT",
            object: `table:${key}:${role}`,
            message: hasColSelect
              ? `Queue ${key} grants only column-level SELECT to claiming role "${role}", but claimQueueBatch reads system columns (tableoid, ctid) which require table-level SELECT`
              : `Queue ${key} grants no table-level SELECT to claiming role "${role}", but claimQueueBatch reads queue columns and system columns (tableoid, ctid) which require table-level SELECT`,
            remediationSql: `GRANT SELECT ON TABLE ${qt} TO ${quoteIdent(role)};`,
          });
        }
      }
      if (resolvedQueueRoles.statusColumn !== undefined) {
        checkOverlayColumnExists(resolvedQueueRoles.statusColumn, "queue.statusColumn", {
          requireWritable: true,
        });
      }
      if (resolvedQueueRoles.availableAtColumn !== undefined) {
        checkOverlayColumnExists(resolvedQueueRoles.availableAtColumn, "queue.availableAtColumn", {
          requireLeaseTimestamp: true,
          requireWritable: true,
        });
      }
      if (resolvedQueueRoles.deliveredAtColumn !== undefined) {
        checkOverlayColumnExists(resolvedQueueRoles.deliveredAtColumn, "queue.deliveredAtColumn", {
          requireWritable: true,
        });
      }
      if (resolvedQueueRoles.updatedAtColumn !== undefined) {
        checkOverlayColumnExists(resolvedQueueRoles.updatedAtColumn, "queue.updatedAtColumn", {
          requireWritable: true,
        });
      }
      if (resolvedQueueRoles.leaseEpochColumn !== undefined) {
        const leaseColInfo = tableCols?.get(resolvedQueueRoles.leaseEpochColumn);
        const isUuidLeaseToken =
          leaseColInfo !== undefined &&
          normalizePgTypeAliasForPrimaryKey(leaseColInfo.pgType) === "uuid";
        if (isUuidLeaseToken) {
          checkOverlayColumnExists(resolvedQueueRoles.leaseEpochColumn, "queue.leaseEpochColumn", {
            requireWritable: true,
          });
        } else {
          checkOverlayColumnExists(resolvedQueueRoles.leaseEpochColumn, "queue.leaseEpochColumn", {
            requireNotNull: true,
            requireInteger: true,
            requireWritable: true,
          });
        }
      }
      // Row-local `attempts` and integer `lease_epoch` counters reset whenever a queue row
      // is deleted/pruned or its primary key is moved via cascading/SET DEFAULT/SET NULL FKs
      // or explicit PK UPDATE grants, allowing a delayed stale completion to clobber or
      // falsely deliver newly enqueued work.
      // - Hard error (`UNSAFE_QUEUE_PRUNING` / `UNSAFE_COALESCING_QUEUE_PRUNING`):
      //   retention/pruneFunction, DELETE grants, ON DELETE CASCADE, PK-mutating ON DELETE
      //   SET DEFAULT/SET NULL (respecting PG 15+ `confdelsetcols`), PK-mutating ON UPDATE
      //   actions, explicit column-level PK UPDATE grants, or coalescing queues with broad
      //   table-level UPDATE.
      // - Actionable warning (`BROAD_QUEUE_UPDATE_GRANT`):
      //   table-level `GRANT UPDATE ON <table>` on an otherwise unpruned, immutable-FK standard
      //   queue without `uuid` `lease_epoch` (encouraging either column-level UPDATE grants or
      //   a `uuid` `lease_epoch` column without breaking standard Postgres schemas on day 1).
      {
        const explicitOverlayLeaseCol = tblSpec.lifecycle.leaseEpochColumn;
        const leaseColInfo =
          resolvedQueueRoles.leaseEpochColumn !== undefined
            ? tableCols?.get(resolvedQueueRoles.leaseEpochColumn)
            : undefined;
        const hasUuidLeaseToken =
          leaseColInfo !== undefined &&
          normalizePgTypeAliasForPrimaryKey(leaseColInfo.pgType) === "uuid";
        const hasRetentionConfig =
          tblSpec.lifecycle.retentionDays !== undefined ||
          tblSpec.lifecycle.pruneFunction !== undefined;
        const deleteCheckRoles = new Set<string>([
          ...snapshot.runtimeRoles,
          "retention_owner",
          "purge_owner",
        ]);
        const rolesWithDelete = [...deleteCheckRoles].filter(
          (role) => snapshot.privileges.tablePrivs[key]?.[role]?.["DELETE"] === true,
        );
        const pkColSet = new Set(queueIdentityCols);
        const fkIdentityRiskReasons = cons
          .map((c) => classifyQueueFkIdentityRisk(c, pkColSet))
          .filter(
            (r): r is { readonly mutatesRowOrPk: true; readonly reason: string } =>
              r.mutatesRowOrPk,
          );
        const rolesWithExplicitPkColUpdate =
          pkColSet.size > 0
            ? snapshot.runtimeRoles.filter((role) => {
                const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
                const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
                return (
                  tblPriv?.["UPDATE"] !== true &&
                  (colPriv?.UPDATE ?? []).some((col) => pkColSet.has(col))
                );
              })
            : [];
        const rolesWithTableUpdate =
          pkColSet.size > 0
            ? snapshot.runtimeRoles.filter(
                (role) => snapshot.privileges.tablePrivs[key]?.[role]?.["UPDATE"] === true,
              )
            : [];
        const isCoalescing = normalizedQueueMode === "coalescing";
        const hasHardIdentityRisk =
          hasRetentionConfig ||
          rolesWithDelete.length > 0 ||
          fkIdentityRiskReasons.length > 0 ||
          rolesWithExplicitPkColUpdate.length > 0 ||
          (isCoalescing && rolesWithTableUpdate.length > 0);
        if (hasHardIdentityRisk && (!hasUuidLeaseToken || explicitOverlayLeaseCol === undefined)) {
          const reasons: string[] = [];
          if (hasRetentionConfig) reasons.push("declares retentionDays/pruneFunction");
          if (rolesWithDelete.length > 0) {
            reasons.push(`grants DELETE to [${rolesWithDelete.join(", ")}]`);
          }
          if (fkIdentityRiskReasons.length > 0) {
            reasons.push(
              `has identity-mutating FK(s) [${fkIdentityRiskReasons.map((r) => r.reason).join(", ")}]`,
            );
          }
          if (rolesWithExplicitPkColUpdate.length > 0) {
            reasons.push(`grants PK column UPDATE to [${rolesWithExplicitPkColUpdate.join(", ")}]`);
          }
          if (isCoalescing && rolesWithTableUpdate.length > 0) {
            reasons.push(`grants table-level UPDATE to [${rolesWithTableUpdate.join(", ")}]`);
          }
          const code = isCoalescing ? "UNSAFE_COALESCING_QUEUE_PRUNING" : "UNSAFE_QUEUE_PRUNING";
          if (hasUuidLeaseToken && explicitOverlayLeaseCol === undefined) {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code,
              object: `table:${key}`,
              message: `Queue ${key} ${reasons.join("; ")} relies on physical uuid column "${resolvedQueueRoles.leaseEpochColumn}" for claim fencing, but lifecycle.leaseEpochColumn is omitted from the SemanticOverlay so queueFromOverlay would not enforce it at runtime`,
              remediationSql: `-- Explicitly set lifecycle.leaseEpochColumn: ${JSON.stringify(resolvedQueueRoles.leaseEpochColumn)} in overlay tables[${JSON.stringify(key)}]`,
            });
          } else {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code,
              object: `table:${key}`,
              message: isCoalescing
                ? `Coalescing queue ${key} ${reasons.join("; ")} without an explicitly declared uuid (uuidv7()) leaseEpochColumn: pruning, cascading, or updating queue identity rows resets row-local integer lease_epoch counters and lets stale completions clobber newly enqueued work`
                : `Queue ${key} ${reasons.join("; ")} without an explicitly declared uuid (uuidv7()) leaseEpochColumn: pruning, cascading, or updating queue identity rows resets row-local attempts/integer lease counters and lets stale completions mark newly enqueued work delivered`,
              remediationSql: `-- Either add/change ${qt}.lease_epoch to uuid (stamped via pg_catalog.uuidv7() on claim) and set lifecycle.leaseEpochColumn: "lease_epoch" in the overlay, OR keep queue rows and PKs immutable (remove retentionDays/pruneFunction, REVOKE DELETE and PK UPDATE, and use ON DELETE/ON UPDATE RESTRICT)`,
            });
          }
        } else if (
          !isCoalescing &&
          rolesWithTableUpdate.length > 0 &&
          (!hasUuidLeaseToken || explicitOverlayLeaseCol === undefined)
        ) {
          diagnostics.push({
            severity: "warning",
            category: "integrity",
            code: "BROAD_QUEUE_UPDATE_GRANT",
            object: `table:${key}`,
            message: `Standard queue ${key} grants table-level UPDATE to [${rolesWithTableUpdate.join(", ")}] without an explicitly declared uuid leaseEpochColumn; if application SQL updates primary-key columns, stale completions could collide with reused keys`,
            remediationSql: `-- Either restrict runtime UPDATE to mutable delivery columns (REVOKE UPDATE ON TABLE ${qt} FROM ...; GRANT UPDATE (status, attempts, available_at, delivered_at, updated_at) ON TABLE ${qt} TO ...), OR add a uuid lease_epoch column and declare lifecycle.leaseEpochColumn: "lease_epoch" in the overlay`,
          });
        }
      }
      if (resolvedQueueRoles.attemptedRevColumn !== undefined) {
        checkOverlayColumnExists(
          resolvedQueueRoles.attemptedRevColumn,
          "queue.attemptedRevColumn",
          {
            requireInteger: true,
            requireWritable: true,
          },
        );
        if (resolvedQueueRoles.revColumn !== undefined) {
          const revColInfo = tableCols?.get(resolvedQueueRoles.revColumn);
          const attemptedColInfo = tableCols?.get(resolvedQueueRoles.attemptedRevColumn);
          if (revColInfo !== undefined && attemptedColInfo !== undefined) {
            try {
              validateCoalescingAttemptedRevCompatibility(
                key,
                resolvedQueueRoles.revColumn,
                revColInfo.pgType,
                resolvedQueueRoles.attemptedRevColumn,
                attemptedColInfo.pgType,
              );
            } catch (err) {
              diagnostics.push({
                severity: "error",
                category: "integrity",
                code: "INVALID_QUEUE_COLUMN",
                object: `column:${key}.${resolvedQueueRoles.attemptedRevColumn}`,
                message: err instanceof Error ? err.message : String(err),
                remediationSql: `ALTER TABLE ${qt} ALTER COLUMN ${quoteIdent(resolvedQueueRoles.attemptedRevColumn)} TYPE ${revColInfo.pgType};`,
              });
            }
          }
        }
      }
      if (resolvedQueueRoles.attemptsColumn !== undefined) {
        checkOverlayColumnExists(resolvedQueueRoles.attemptsColumn, "queue.attemptsColumn", {
          requireNotNull: true,
          requireInteger: true,
          requireWritable: true,
        });
      }
      if (tblSpec.lifecycle.ageColumn !== undefined) {
        checkOverlayColumnExists(tblSpec.lifecycle.ageColumn, "queue.ageColumn");
      }
      if (
        tblSpec.lifecycle.mutableDeliveryColumns !== undefined &&
        tblSpec.lifecycle.mutableDeliveryColumns.length > 0
      ) {
        for (const col of tblSpec.lifecycle.mutableDeliveryColumns) {
          checkOverlayColumnExists(col, "queue.mutableDeliveryColumns", {
            requireWritable: true,
          });
        }
        const allowedUpdateCols = new Set(tblSpec.lifecycle.mutableDeliveryColumns);
        for (const role of snapshot.runtimeRoles) {
          const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
          const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
          if (tblPriv?.["UPDATE"] === true) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "QUEUE_NON_DELIVERY_UPDATE_GRANT",
              object: `table:${key}:${role}`,
              message: `Queue table ${key} grants table-wide UPDATE to "${role}" instead of restricting UPDATE to [${tblSpec.lifecycle.mutableDeliveryColumns.join(", ")}]`,
              remediationSql: `REVOKE UPDATE ON TABLE ${qt} FROM ${quoteIdent(role)}; GRANT UPDATE (${tblSpec.lifecycle.mutableDeliveryColumns.map(quoteIdent).join(", ")}) ON TABLE ${qt} TO ${quoteIdent(role)};`,
            });
          } else if (colPriv !== undefined) {
            const extraCols = colPriv.UPDATE.filter((c) => !allowedUpdateCols.has(c));
            if (extraCols.length > 0) {
              diagnostics.push({
                severity: "error",
                category: "security",
                code: "QUEUE_NON_DELIVERY_UPDATE_GRANT",
                object: `column:${key}.${extraCols.join(",")}:${role}`,
                message: `Queue table ${key} grants UPDATE on non-delivery column(s) [${extraCols.join(", ")}] to "${role}"`,
                remediationSql: `REVOKE UPDATE (${extraCols.map(quoteIdent).join(", ")}) ON TABLE ${qt} FROM ${quoteIdent(role)};`,
              });
            }
          }
        }
      }
    }

    if (tblSpec.visibleTo !== undefined) {
      for (const [colName, allowedScopes] of Object.entries(tblSpec.visibleTo)) {
        const allowsAnyWeb = allowedScopes.some((sc) => WEB_SCOPE_KINDS.has(sc));
        const allowsAnyWorker = allowedScopes.some((sc) => WORKER_SCOPE_KINDS.has(sc));
        if (!allowsAnyWeb && snapshot.runtimeRoles.includes("app_web")) {
          const tblPriv = snapshot.privileges.tablePrivs[key]?.["app_web"];
          const colPriv = snapshot.privileges.columnPrivs[key]?.["app_web"];
          if (tblPriv?.["SELECT"] === true || (colPriv?.SELECT ?? []).includes(colName)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "VISIBLE_TO_ROLE_EXPOSURE",
              object: `column:${key}.${colName}:app_web`,
              message: `Column ${key}.${colName} declares visibleTo=[${allowedScopes.join(", ")}] (no web scope) yet app_web holds SELECT privilege`,
              remediationSql: `REVOKE SELECT ON TABLE ${qt} FROM app_web; -- grant column-level SELECT excluding ${quoteIdent(colName)} or move to a companionOf table`,
            });
          }
        }
        if (!allowsAnyWorker && snapshot.runtimeRoles.includes("app_worker")) {
          const tblPriv = snapshot.privileges.tablePrivs[key]?.["app_worker"];
          const colPriv = snapshot.privileges.columnPrivs[key]?.["app_worker"];
          if (tblPriv?.["SELECT"] === true || (colPriv?.SELECT ?? []).includes(colName)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "VISIBLE_TO_ROLE_EXPOSURE",
              object: `column:${key}.${colName}:app_worker`,
              message: `Column ${key}.${colName} declares visibleTo=[${allowedScopes.join(", ")}] (no worker/system scope) yet app_worker holds SELECT privilege`,
              remediationSql: `REVOKE SELECT ON TABLE ${qt} FROM app_worker; -- grant column-level SELECT excluding ${quoteIdent(colName)}`,
            });
          }
        }
        const webSubset = allowedScopes.filter((sc) => WEB_SCOPE_KINDS.has(sc));
        if (webSubset.length > 0 && webSubset.length < WEB_SCOPE_KINDS.size) {
          diagnostics.push({
            severity: "warning",
            category: "security",
            code: "OVERLAY_FIELD_UNVERIFIED",
            object: `column:${key}.${colName}`,
            message: `Intra-app_web visibleTo restriction [${webSubset.join(", ")}] on ${key}.${colName} cannot be enforced by PostgreSQL role grants alone; use a companionOf table or security_invoker view (ADR-001)`,
            remediationSql: `-- Enforce intra-web column visibility for ${qt}.${quoteIdent(colName)} via companionOf table with FORCE RLS or a security_invoker view`,
          });
        }
      }
    }
  }

  if (overlay.spec.receipts !== undefined) {
    const { table, uniqueConstraint } = resolveReceiptStoreSpec(overlay.spec.receipts);
    if (!liveTables.has(table)) {
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_RECEIPT_TABLE",
        object: `table:${table}`,
        message: `Declared receipt store table ${table} is missing from database`,
        remediationSql: `-- Apply migration creating receipt table ${qTableKey(table)}`,
      });
    } else {
      const matchedCon = (constraintsByTable.get(table) ?? []).find(
        (c) =>
          (c.type === "u" || c.type === "p") &&
          c.name === uniqueConstraint &&
          c.validated &&
          c.enforced,
      );
      const matchedIdx = snapshot.indexes.find(
        (i) =>
          qualifiedName(i.schema, i.table) === table &&
          i.name === uniqueConstraint &&
          i.unique &&
          i.valid &&
          i.ready,
      );
      if (matchedCon === undefined && matchedIdx === undefined) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_RECEIPT_CONSTRAINT",
          object: `constraint:${table}.${uniqueConstraint}`,
          message: `Declared receipt unique constraint/index "${uniqueConstraint}" is missing, unvalidated, or unenforced on ${table}`,
          remediationSql: `-- Restore validated, enforced unique constraint ${quoteIdent(uniqueConstraint)} on ${qTableKey(table)}`,
        });
      } else {
        const cols = matchedCon?.columns ?? matchedIdx?.columns ?? [];
        const def = matchedCon?.definition ?? matchedIdx?.definition ?? "";
        const hasPredicate = matchedIdx?.predicate !== null && matchedIdx?.predicate !== undefined;
        const missingCols = EXPECTED_RECEIPT_UNIQUE_COLS.filter((c) => !cols.includes(c));
        const wrongCols =
          cols.length > 0 &&
          (cols.length !== EXPECTED_RECEIPT_UNIQUE_COLS.length || missingCols.length > 0);
        const missingNullsNotDistinct = def.length > 0 && !/NULLS\s+NOT\s+DISTINCT/i.test(def);
        if (wrongCols || missingNullsNotDistinct || hasPredicate) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "INVALID_RECEIPT_CONSTRAINT",
            object: `constraint:${table}.${uniqueConstraint}`,
            message: `Receipt unique constraint "${uniqueConstraint}" on ${table} must be a non-partial UNIQUE NULLS NOT DISTINCT over (${EXPECTED_RECEIPT_UNIQUE_COLS.join(", ")}) (got cols=[${cols.join(", ")}], def=${JSON.stringify(def)})`,
            remediationSql: `-- Recreate ${quoteIdent(uniqueConstraint)} on ${qTableKey(table)} as UNIQUE NULLS NOT DISTINCT (${EXPECTED_RECEIPT_UNIQUE_COLS.join(", ")})`,
          });
        }
      }
      // Verify the complete column contract required by `@pgcanon/tx`'s receipt lookup
      // and insert queries (including `outcome_schema_version`, types, nullability, and
      // `id` DEFAULT/IDENTITY) so incomplete receipt tables never pass exact verification.
      const receiptColsMap = columnsByTable.get(table);
      const receiptColIssues = validateReceiptTableColumns(
        receiptColsMap !== undefined ? [...receiptColsMap.values()] : [],
      );
      for (const issue of receiptColIssues) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "INVALID_RECEIPT_COLUMN",
          object: `column:${table}.${issue.column}`,
          message: `Receipt store ${table}: ${issue.reason}`,
          remediationSql: `-- Align ${qTableKey(table)} with the pgcanon command_receipts column contract (see emitKernelBootstrapSql)`,
        });
      }
    }
  }

  for (let invIdx = 0; invIdx < (overlay.spec.invariants ?? []).length; invIdx += 1) {
    const inv = overlay.spec.invariants?.[invIdx];
    if (inv === undefined) continue;
    try {
      validateOverlayInvariant(inv, invIdx, defaultSchema, undefined);
    } catch (err) {
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "INVALID_OVERLAY_INVARIANT",
        object: `invariant:${invIdx}`,
        message: err instanceof Error ? err.message : String(err),
        remediationSql:
          "-- Supply complete, non-empty enforcement identifiers in SemanticOverlay.invariants",
      });
      continue;
    }
    if (inv.kind === "counterOnAnchor") {
      const anchorKey = resolveTableKey(inv.anchorTable, overlay);
      const sourceKey = resolveTableKey(inv.sourceTable, overlay);
      if (!liveTables.has(anchorKey)) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INVARIANT_TABLE",
          object: `table:${anchorKey}`,
          message: `Counter-on-anchor invariant "${inv.name}" references missing anchor table ${anchorKey}`,
          remediationSql: `-- Verify anchorTable "${inv.anchorTable}" exists in catalog`,
        });
      }
      if (!liveTables.has(sourceKey)) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INVARIANT_TABLE",
          object: `table:${sourceKey}`,
          message: `Counter-on-anchor invariant "${inv.name}" references missing source table ${sourceKey}`,
          remediationSql: `-- Verify sourceTable "${inv.sourceTable}" exists in catalog`,
        });
      }
      if (liveTables.has(anchorKey)) {
        const anchorCols = columnsByTable.get(anchorKey);
        if (anchorCols === undefined || !anchorCols.has(inv.counterColumn)) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_OVERLAY_COLUMN",
            object: `column:${anchorKey}.${inv.counterColumn}`,
            message: `Counter-on-anchor invariant "${inv.name}" references nonexistent counterColumn ${anchorKey}.${inv.counterColumn}`,
            remediationSql: `-- Fix overlay counterColumn or add ${quoteIdent(inv.counterColumn)} to ${qTableKey(anchorKey)}`,
          });
        }
      }
      checkInvariantConstraint(
        inv.constraintName,
        anchorKey,
        [sourceKey],
        constraintsByTable,
        triggersByTable,
        "Counter-on-anchor",
        diagnostics,
      );
      checkInvariantTrigger(inv.triggerName, sourceKey, triggersByTable, diagnostics);
      for (const role of snapshot.runtimeRoles) {
        const tblPriv = snapshot.privileges.tablePrivs[anchorKey]?.[role];
        const colPriv = snapshot.privileges.columnPrivs[anchorKey]?.[role];
        if (tblPriv?.["UPDATE"] === true || (colPriv?.UPDATE ?? []).includes(inv.counterColumn)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "COUNTER_COLUMN_MUTABLE",
            object: `column:${anchorKey}.${inv.counterColumn}:${role}`,
            message: `Counter-on-anchor column ${anchorKey}.${inv.counterColumn} is updatable by runtime role "${role}"`,
            remediationSql: `REVOKE UPDATE (${quoteIdent(inv.counterColumn)}) ON TABLE ${qTableKey(anchorKey)} FROM ${quoteIdent(role)};`,
          });
        }
      }
    } else if (inv.kind === "states") {
      const tableKey = resolveTableKey(inv.table, overlay);
      if (!liveTables.has(tableKey)) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INVARIANT_TABLE",
          object: `table:${tableKey}`,
          message: `State-machine invariant on "${inv.table}" references missing table ${tableKey}`,
          remediationSql: `-- Verify table "${inv.table}" exists in catalog`,
        });
      } else {
        const stateCols = columnsByTable.get(tableKey);
        if (stateCols === undefined || !stateCols.has(inv.column)) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_OVERLAY_COLUMN",
            object: `column:${tableKey}.${inv.column}`,
            message: `State-machine invariant references nonexistent column ${tableKey}.${inv.column}`,
            remediationSql: `-- Fix overlay state column or add ${quoteIdent(inv.column)} to ${qTableKey(tableKey)}`,
          });
        }
      }
      checkInvariantConstraint(
        inv.constraintName,
        tableKey,
        [],
        constraintsByTable,
        triggersByTable,
        "State-machine",
        diagnostics,
        { triggerName: inv.triggerName, functionsByName },
      );
      checkInvariantTrigger(inv.triggerName, tableKey, triggersByTable, diagnostics);
    } else if (inv.kind === "setInvariant") {
      const tableKey = resolveTableKey(inv.table, overlay);
      if (!liveTables.has(tableKey)) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INVARIANT_TABLE",
          object: `table:${tableKey}`,
          message: `Set-invariant "${inv.name}" references missing table ${tableKey}`,
          remediationSql: `-- Verify table "${inv.table}" exists in catalog`,
        });
      }
      for (const constraintName of inv.constraintNames) {
        checkInvariantConstraint(
          constraintName,
          tableKey,
          [],
          constraintsByTable,
          triggersByTable,
          "Set-invariant",
          diagnostics,
          { triggerName: inv.triggerName, functionsByName },
        );
      }
      if (inv.triggerName.length > 0) {
        checkInvariantTrigger(
          inv.triggerName,
          tableKey,
          triggersByTable,
          diagnostics,
          inv.deferred,
        );
      }
    } else if (inv.kind === "footprint") {
      // Footprint invariants are enforced by the Transition compiler (not catalog DDL).
    }
  }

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
