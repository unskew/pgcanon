/**
 * Core invariant: Pure, zero-I/O shared contract constants and resolvers used
 * identically by `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/kernel`
 * (canonical `app` schema, bootstrap secret tables, and command receipt store
 * defaults).
 */

import { PgCanonInvariantError } from "./errors.js";
import type {
  OverlayTableSpec,
  ReceiptStoreSpec,
  SemanticOverlaySpec,
  TableScope,
} from "./shared-types.js";
import { assertSqlIdentifier } from "./sql-ident.js";

export const CANONICAL_APP_SCHEMA = "app";

export const BOOTSTRAP_SECRET_TABLES: ReadonlySet<string> = new Set([
  `${CANONICAL_APP_SCHEMA}._scope_secret`,
  `${CANONICAL_APP_SCHEMA}._system_audit_secret`,
]);

export const DEFAULT_RECEIPT_TABLE = "public.command_receipts";
export const DEFAULT_RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_idempotency_unique";

/** PostgreSQL integer types accepted for queue counters (`attempts`, `lease_epoch`, coalescing `revColumn`). */
export const QUEUE_INTEGER_PG_TYPES: ReadonlySet<string> = new Set([
  "smallint",
  "integer",
  "bigint",
  "int2",
  "int4",
  "int8",
]);

/**
 * Returns the signed bit width (16, 32, or 64) for a PostgreSQL integer type
 * name recognized by queue counters, or `undefined` if not a queue integer type.
 */
export function getPgIntegerBitWidth(pgType: string): 16 | 32 | 64 | undefined {
  switch (pgType.trim().toLowerCase()) {
    case "smallint":
    case "int2":
      return 16;
    case "integer":
    case "int":
    case "int4":
      return 32;
    case "bigint":
    case "int8":
      return 64;
    default:
      return undefined;
  }
}

/**
 * Pure shared validator ensuring a coalescing queue's `attemptedRevColumn` can
 * represent the full signed integer domain of `revColumn` (`bitWidth(attemptedRev) >= bitWidth(rev)`),
 * preventing `22003 numeric value out of range` batch failures when `claimQueueBatch`
 * executes `SET attempted_rev = rev`.
 */
export function validateCoalescingAttemptedRevCompatibility(
  tableLabel: string,
  revColumn: string,
  revPgType: string,
  attemptedRevColumn: string,
  attemptedRevPgType: string,
): void {
  const revBits = getPgIntegerBitWidth(revPgType);
  const attemptedBits = getPgIntegerBitWidth(attemptedRevPgType);
  if (revBits === undefined || attemptedBits === undefined) {
    return;
  }
  if (attemptedBits < revBits) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      `Queue "${tableLabel}" attemptedRevColumn "${attemptedRevColumn}" (${attemptedRevPgType}, ${attemptedBits}-bit) cannot represent the full domain of revColumn "${revColumn}" (${revPgType}, ${revBits}-bit); widen "${attemptedRevColumn}" to match or exceed "${revColumn}"`,
    );
  }
}

/**
 * PostgreSQL `GUC_LIST_QUOTE` parameters whose `pg_db_role_setting.setconfig` values
 * are already stored in pre-quoted SQL list syntax (matching `pg_dump` `dumputils.c`).
 */
export const PG_GUC_LIST_QUOTE_PARAMS: ReadonlySet<string> = new Set([
  "local_preload_libraries",
  "search_path",
  "session_preload_libraries",
  "shared_preload_libraries",
  "temp_tablespaces",
]);

/** Quotes a possibly schema/extension-qualified PostgreSQL GUC parameter name (e.g. `app.tenant_id`). */
export function quotePgGucName(paramName: string): string {
  return paramName
    .split(".")
    .map((segment) => `"${segment.replaceAll('"', '""')}"`)
    .join(".");
}

/**
 * Parses a PostgreSQL `GUC_LIST_QUOTE`-formatted string (as stored in
 * `pg_db_role_setting.setconfig`) using PostgreSQL's `SplitGUCList` grammar.
 * Returns `undefined` only if quotes are malformed/unterminated.
 */
function splitPgGucList(raw: string): readonly string[] | undefined {
  const items: string[] = [];
  let i = 0;
  const len = raw.length;
  while (i < len) {
    while (i < len && /\s/.test(raw[i] ?? "")) i += 1;
    if (i >= len) break;
    if (raw[i] === '"') {
      i += 1;
      let buf = "";
      let closed = false;
      while (i < len) {
        const ch = raw[i];
        if (ch === '"') {
          if (raw[i + 1] === '"') {
            buf += '"';
            i += 2;
          } else {
            i += 1;
            closed = true;
            break;
          }
        } else {
          buf += ch;
          i += 1;
        }
      }
      if (!closed) return undefined;
      while (i < len && /\s/.test(raw[i] ?? "")) i += 1;
      if (i < len) {
        if (raw[i] !== ",") return undefined;
        i += 1;
      }
      items.push(buf);
    } else {
      const start = i;
      while (i < len && raw[i] !== ",") {
        if (raw[i] === '"') return undefined;
        i += 1;
      }
      const token = raw.slice(start, i).trim();
      items.push(token);
      if (i < len && raw[i] === ",") {
        i += 1;
      }
    }
  }
  return items;
}

/**
 * Formats a PostgreSQL GUC value for `ALTER ROLE/DATABASE ... SET param = <value>`,
 * splitting `GUC_LIST_QUOTE` list parameters (such as `search_path = ""` or
 * `search_path = "$user", public`) into individually single-quoted SQL string
 * literals joined by `, ` (matching `pg_dump`'s `dumputils.c`), so empty
 * `search_path = ''`, empty elements (`app, '', public`), spaces, and embedded
 * quotes round-trip identically on PostgreSQL 18.
 */
export function formatPgGucSetValue(paramName: string, rawValue: string): string {
  const quoteLit = (val: string): string => `'${val.replaceAll("'", "''")}'`;
  if (PG_GUC_LIST_QUOTE_PARAMS.has(paramName.trim().toLowerCase())) {
    if (rawValue.trim() === "") {
      return "''";
    }
    const parts = splitPgGucList(rawValue);
    if (parts !== undefined && parts.length > 0) {
      return parts.map(quoteLit).join(", ");
    }
  }
  return quoteLit(rawValue);
}

/**
 * Single canonical tenant-key resolver shared across overlay verification,
 * policy-stub emission, and row-lock planning/compilation.
 *
 * - `tenant` tables always have a tenant key (defaulting to `"tenant_id"`).
 * - `sink` tables have a tenant key ONLY when explicitly declared via `scope.tenantKey`.
 * - `principal`, `system`, `global`, and `world` tables have no tenant key.
 */
export function resolveOverlayTenantColumn(scope: TableScope): string | undefined {
  if (scope.kind === "tenant") {
    return scope.tenantKey ?? "tenant_id";
  }
  if (scope.kind === "sink") {
    return scope.tenantKey;
  }
  return undefined;
}

export interface ReceiptColumnContract {
  readonly name: string;
  readonly allowedPgTypes: ReadonlySet<string>;
  readonly expectedTypeLabel: string;
  readonly mustBeNotNull: boolean;
  /** True when the column MUST accept SQL NULL (e.g. `principal_key` for shared-scope receipts). */
  readonly mustAllowNull?: boolean | undefined;
  /** True when omitted from `INSERT` and therefore must have a `DEFAULT` or `IDENTITY`. */
  readonly requiresDefaultOrIdentity?: boolean | undefined;
}

const PG_TEXT_COMPAT_TYPES: ReadonlySet<string> = new Set(["text", "character varying", "varchar"]);
const PG_UUID_COMPAT_TYPES: ReadonlySet<string> = new Set(["uuid"]);
const PG_JSONB_COMPAT_TYPES: ReadonlySet<string> = new Set(["jsonb"]);

/**
 * Complete pure column contract required by `@pgcanon/tx`'s receipt lookup and
 * insert queries (`exec-receipts.ts`), shared identically by `verifyOverlay`,
 * `verifyRuntimeContract`, and `verifyAgainstReference` provenance checks.
 */
export const RECEIPT_TABLE_REQUIRED_COLUMNS: readonly ReceiptColumnContract[] = Object.freeze([
  {
    name: "id",
    allowedPgTypes: PG_UUID_COMPAT_TYPES,
    expectedTypeLabel: "uuid",
    mustBeNotNull: true,
    requiresDefaultOrIdentity: true,
  },
  {
    name: "tenant_id",
    allowedPgTypes: PG_UUID_COMPAT_TYPES,
    expectedTypeLabel: "uuid",
    mustBeNotNull: true,
  },
  {
    name: "scope_kind",
    allowedPgTypes: PG_TEXT_COMPAT_TYPES,
    expectedTypeLabel: "text",
    mustBeNotNull: true,
  },
  {
    name: "principal_key",
    allowedPgTypes: PG_TEXT_COMPAT_TYPES,
    expectedTypeLabel: "text",
    mustBeNotNull: false,
    mustAllowNull: true,
  },
  {
    name: "operation",
    allowedPgTypes: PG_TEXT_COMPAT_TYPES,
    expectedTypeLabel: "text",
    mustBeNotNull: true,
  },
  {
    name: "idempotency_key",
    allowedPgTypes: PG_TEXT_COMPAT_TYPES,
    expectedTypeLabel: "text",
    mustBeNotNull: true,
  },
  {
    name: "command_fingerprint",
    allowedPgTypes: PG_TEXT_COMPAT_TYPES,
    expectedTypeLabel: "text",
    mustBeNotNull: true,
  },
  {
    name: "fingerprint_version",
    allowedPgTypes: QUEUE_INTEGER_PG_TYPES,
    expectedTypeLabel: "integer",
    mustBeNotNull: true,
  },
  {
    name: "outcome_schema_version",
    allowedPgTypes: QUEUE_INTEGER_PG_TYPES,
    expectedTypeLabel: "integer",
    mustBeNotNull: true,
  },
  {
    name: "outcome_json",
    allowedPgTypes: PG_JSONB_COMPAT_TYPES,
    expectedTypeLabel: "jsonb",
    mustBeNotNull: true,
  },
]);

/** Columns explicitly populated by `exec-receipts.ts` `INSERT INTO command_receipts (...)`. */
export const RECEIPT_TABLE_INSERTED_COLUMNS: ReadonlySet<string> = new Set([
  "tenant_id",
  "scope_kind",
  "principal_key",
  "operation",
  "idempotency_key",
  "command_fingerprint",
  "fingerprint_version",
  "outcome_schema_version",
  "outcome_json",
]);

export interface ReceiptColumnInfoLike {
  readonly name: string;
  readonly pgType: string;
  readonly notNull: boolean;
  readonly hasDefault: boolean;
  readonly generated?: boolean | undefined;
  readonly identity?: "" | "a" | "d" | undefined;
}

export interface ReceiptColumnIssue {
  readonly column: string;
  readonly reason: string;
}

function normalizeReceiptPgType(pgType: string): string {
  return pgType.trim().toLowerCase().replace(/\s+/g, " ");
}

/**
 * Validates that a catalog table's columns satisfy every write/read requirement of
 * `@pgcanon/tx`'s receipt lookup and insert SQL (`exec-receipts.ts`):
 * - Preserves typmods (rejecting length-bounded `varchar(32)` / `character(N)` that
 *   would truncate 64-hex SHA-256 fingerprints or unbounded keys/names).
 * - Rejects both generated expression columns AND `GENERATED ALWAYS AS IDENTITY`
 *   on explicitly inserted columns.
 * - Rejects extra `NOT NULL` columns lacking a default/identity/generated expression.
 */
export function validateReceiptTableColumns(
  columns: readonly ReceiptColumnInfoLike[],
): readonly ReceiptColumnIssue[] {
  const issues: ReceiptColumnIssue[] = [];
  const byName = new Map<string, ReceiptColumnInfoLike>();
  for (const col of columns) {
    byName.set(col.name, col);
  }
  for (const req of RECEIPT_TABLE_REQUIRED_COLUMNS) {
    const col = byName.get(req.name);
    if (col === undefined) {
      issues.push({
        column: req.name,
        reason: `missing required receipt column "${req.name}" (${req.expectedTypeLabel})`,
      });
      continue;
    }
    const normType = normalizeReceiptPgType(col.pgType);
    if (!req.allowedPgTypes.has(normType)) {
      issues.push({
        column: req.name,
        reason: `receipt column "${req.name}" has incompatible type "${col.pgType}" (expected unbounded ${req.expectedTypeLabel})`,
      });
    }
    if (req.mustBeNotNull && !col.notNull) {
      issues.push({
        column: req.name,
        reason: `receipt column "${req.name}" must be NOT NULL`,
      });
    }
    if (req.mustAllowNull === true && col.notNull) {
      issues.push({
        column: req.name,
        reason: `receipt column "${req.name}" must allow NULL for shared-scope receipts`,
      });
    }
    const hasAutoValue = col.hasDefault || col.identity === "a" || col.identity === "d";
    if (req.requiresDefaultOrIdentity === true && (!hasAutoValue || col.generated === true)) {
      issues.push({
        column: req.name,
        reason: `receipt column "${req.name}" is omitted on INSERT and must declare a non-generated DEFAULT (e.g. pg_catalog.gen_random_uuid()) or IDENTITY`,
      });
    }
    if (RECEIPT_TABLE_INSERTED_COLUMNS.has(req.name)) {
      if (col.generated === true) {
        issues.push({
          column: req.name,
          reason: `receipt column "${req.name}" is written on INSERT and cannot be a generated column`,
        });
      } else if (col.identity === "a") {
        issues.push({
          column: req.name,
          reason: `receipt column "${req.name}" is written on INSERT and cannot be GENERATED ALWAYS AS IDENTITY`,
        });
      }
    }
  }
  for (const col of columns) {
    if (RECEIPT_TABLE_INSERTED_COLUMNS.has(col.name)) continue;
    if (col.name === "id") continue;
    const hasAutoValue =
      col.hasDefault || col.generated === true || col.identity === "a" || col.identity === "d";
    if (col.notNull && !hasAutoValue) {
      issues.push({
        column: col.name,
        reason: `extra NOT NULL column "${col.name}" on receipt table lacks a DEFAULT/IDENTITY/GENERATED value and will reject receipt inserts`,
      });
    }
  }
  return issues;
}

export interface ResolvedReceiptStore {
  readonly table: string;
  readonly uniqueConstraint: string;
}

function validateQualifiedReceiptTable(table: unknown): string {
  if (typeof table !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt table must be a schema-qualified PostgreSQL identifier, got ${JSON.stringify(table)}`,
    );
  }
  const parts = table.split(".");
  if (parts.length !== 2 || parts[0] === undefined || parts[1] === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt table must be a schema-qualified PostgreSQL identifier ("schema.table"), got ${JSON.stringify(table)}`,
    );
  }
  try {
    const schema = assertSqlIdentifier(parts[0], "receiptStore.schema");
    const name = assertSqlIdentifier(parts[1], "receiptStore.table");
    return `${schema}.${name}`;
  } catch (cause) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt table must be a valid schema-qualified PostgreSQL identifier, got ${JSON.stringify(table)}`,
      { cause },
    );
  }
}

/**
 * Canonical `system_access_log` column names required for bootstrap provenance
 * detection, shared identically across `verifyAgainstReference` and `verifyOverlay`.
 */
export const SYSTEM_ACCESS_LOG_REQUIRED_COLUMNS: readonly string[] = Object.freeze([
  "id",
  "tenant_id",
  "actor",
  "reason",
  "xid",
  "entered_at",
]);

/** Canonical default tracked PostgreSQL roles across bootstrap, introspection, and diffing. */
export const DEFAULT_TRACKED_ROLES: readonly string[] = Object.freeze([
  "migrator",
  "app_web",
  "app_worker",
  "invariant_owner",
  "audit_writer",
  "retention_owner",
  "purge_owner",
  "search_owner",
]);

/** Canonical default runtime PostgreSQL roles (`LOGIN NOBYPASSRLS`). */
export const DEFAULT_RUNTIME_ROLES: readonly string[] = Object.freeze(["app_web", "app_worker"]);

/**
 * Defines an own enumerable data property safely even when `key === "__proto__"`,
 * avoiding prototype mutation.
 */
export function defineOwnDataProp(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * Pure shared resolver for `ReceiptStoreSpec` ensuring execution (`withScope`,
 * `createTxRunner`) and verification (`verifyOverlay`) enforce identical
 * default table names, constraint names, and identifier rules (including
 * mixed-case and reserved-keyword schema/table identifiers supported by
 * `emitBootstrapSql({ tableSchema })`).
 */
export function resolveReceiptStoreSpec(
  declared: ReceiptStoreSpec | undefined,
): ResolvedReceiptStore {
  if (declared === undefined) {
    return {
      table: DEFAULT_RECEIPT_TABLE,
      uniqueConstraint: DEFAULT_RECEIPT_UNIQUE_CONSTRAINT,
    };
  }
  const rawTable = declared.table ?? DEFAULT_RECEIPT_TABLE;
  const rawConstraint = declared.uniqueConstraint ?? DEFAULT_RECEIPT_UNIQUE_CONSTRAINT;
  const table = validateQualifiedReceiptTable(rawTable);
  if (typeof rawConstraint !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt uniqueConstraint must be a valid PostgreSQL identifier, got ${JSON.stringify(rawConstraint)}`,
    );
  }
  let uniqueConstraint: string;
  try {
    uniqueConstraint = assertSqlIdentifier(rawConstraint, "receiptStore.uniqueConstraint");
  } catch (cause) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt uniqueConstraint must be a valid PostgreSQL identifier, got ${JSON.stringify(rawConstraint)}`,
      { cause },
    );
  }
  return { table, uniqueConstraint };
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Pure shared table-identity resolver used identically by `defineOverlay`,
 * `verifyOverlay`, `validateOverlayLockOrder`, `planOverlayLockOrder`,
 * `compileOverlayLock`, and `queueFromOverlay`.
 *
 * Resolution rules (strict, never fuzzy-matching across schemas):
 * 1. Qualified `"schema.table"` validates both identifiers and returns `"schema.table"`.
 * 2. Unqualified `"table"` always qualifies strictly against `defaultSchema` (`"<defaultSchema>.<table>"`).
 */
export function resolveOverlayTableKey(
  rawTable: string,
  defaultSchema = "public",
  label = "table",
): string {
  if (rawTable.includes(".")) {
    const parts = rawTable.split(".");
    if (parts.length !== 2 || parts[0] === undefined || parts[1] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_IDENTIFIER",
        `Invalid qualified table identifier for ${label}: ${JSON.stringify(rawTable)}`,
      );
    }
    const schema = assertSqlIdentifier(parts[0], `${label}.schema`);
    const table = assertSqlIdentifier(parts[1], `${label}.table`);
    return `${schema}.${table}`;
  }
  const schema = assertSqlIdentifier(defaultSchema, `${label}.schema`);
  const table = assertSqlIdentifier(rawTable, `${label}.table`);
  return `${schema}.${table}`;
}

function formatUndeclaredTableHint(
  rawTable: string,
  resolved: string,
  declaredKeys: ReadonlySet<string>,
): string {
  if (rawTable.includes(".")) return "";
  const suffixMatches = [...declaredKeys]
    .filter((k) => {
      const dot = k.indexOf(".");
      return dot !== -1 && k.slice(dot + 1) === rawTable;
    })
    .sort(compareCodeUnits);
  if (suffixMatches.length === 0) return "";
  return ` (resolved "${rawTable}" to "${resolved}"; did you mean ${suffixMatches.map((m) => JSON.stringify(m)).join(" / ")} or setting defaultSchema?)`;
}

/**
 * Validates `SemanticOverlaySpec.lockOrder` and `counterOnAnchor` invariant
 * ordering edges as a strict DAG and returns deterministic Kahn topological
 * ranks (breaking ties by locale-independent UTF-16 code units).
 *
 * Shared by `defineOverlay` (definition-time validation), `verifyOverlay`, and
 * `planOverlayLockOrder` (execution-time lock ordering). Throws
 * `PGCANON_UNKNOWN_TABLE` when an overlay with declared tables references an
 * undeclared table in `lockOrder` or `counterOnAnchor`, `PGCANON_LOCK_ORDER_CYCLE`
 * on explicit `lockOrder` self-loops/cycles, and `PGCANON_LOCK_ORDER_CONFLICT`
 * when `counterOnAnchor` edges contradict `lockOrder` or form a cycle.
 */
export function validateOverlayLockOrder(
  spec: SemanticOverlaySpec,
  knownTables?: ReadonlyMap<string, OverlayTableSpec>,
): ReadonlyMap<string, number> {
  const defaultSchema = spec.defaultSchema ?? "public";
  const adj = new Map<string, Set<string>>();
  const indegree = new Map<string, number>();

  const ensureNode = (name: string): void => {
    if (!adj.has(name)) {
      adj.set(name, new Set());
      indegree.set(name, 0);
    }
  };

  const declaredKeys = new Set<string>();
  if (knownTables !== undefined) {
    for (const key of knownTables.keys()) {
      declaredKeys.add(key);
      ensureNode(key);
    }
  } else {
    for (const rawKey of Object.keys(spec.tables)) {
      const qualified = resolveOverlayTableKey(rawKey, defaultSchema, "overlay.tables");
      declaredKeys.add(qualified);
      ensureNode(qualified);
    }
  }

  const resolveDeclared = (rawTable: string, label: string): string => {
    const resolved = resolveOverlayTableKey(rawTable, defaultSchema, label);
    if (declaredKeys.size > 0 && !declaredKeys.has(resolved)) {
      const hint = formatUndeclaredTableHint(rawTable, resolved, declaredKeys);
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Overlay ${label} references undeclared table "${resolved}"${hint}`,
      );
    }
    return resolved;
  };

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

  const addEdge = (from: string, to: string, conflictCode: string): void => {
    ensureNode(from);
    ensureNode(to);
    if (from === to) {
      throw new PgCanonInvariantError(
        conflictCode,
        `Cycle detected in overlay lock order: "${from}" precedes itself`,
      );
    }
    const fromSet = adj.get(from);
    if (fromSet === undefined || fromSet.has(to)) return;
    if (canReach(to, from)) {
      throw new PgCanonInvariantError(
        conflictCode,
        `Lock order conflict involving "${from}" -> "${to}" (contradicts existing lock order)`,
      );
    }
    fromSet.add(to);
    indegree.set(to, (indegree.get(to) ?? 0) + 1);
  };

  // Priority 1: Explicit overlay.spec.lockOrder [before, after] pairs (fail closed on cycle).
  for (const [before, after] of spec.lockOrder ?? []) {
    const from = resolveDeclared(before, "lockOrder");
    const to = resolveDeclared(after, "lockOrder");
    addEdge(from, to, "PGCANON_LOCK_ORDER_CYCLE");
  }

  // Priority 2: counterOnAnchor edges (anchorTable -> sourceTable); fail closed if explicit lockOrder contradicts anchor ordering.
  const anchorEdges: { readonly from: string; readonly to: string }[] = [];
  for (const inv of spec.invariants ?? []) {
    if (inv.kind !== "counterOnAnchor") continue;
    const from = resolveDeclared(inv.anchorTable, `invariants[${inv.name}].anchorTable`);
    const to = resolveDeclared(inv.sourceTable, `invariants[${inv.name}].sourceTable`);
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

export interface QueueColumnRoles {
  readonly primaryKey?: readonly string[] | undefined;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly revColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly lastErrorColumn?: string | undefined;
}

/**
 * Pure shared validator ensuring every declared queue state/lease/revision column
 * role resolves to a distinct column name and never overlaps with the queue's
 * primary-key identity columns (which must remain immutable across claim/complete).
 * Shared identically by `defineOverlay`, `verifyOverlay`, `defineQueue`,
 * `queueFromOverlay`, and queue runtime operations.
 */
export function validateQueueColumnRoleDisjointness(
  tableLabel: string,
  roles: QueueColumnRoles,
): void {
  const pkSet = new Set<string>(roles.primaryKey ?? []);
  const seen = new Map<string, string>();
  const roleEntries: ReadonlyArray<readonly [string, string | undefined]> = [
    ["statusColumn", roles.statusColumn],
    ["availableAtColumn", roles.availableAtColumn],
    ["attemptsColumn", roles.attemptsColumn],
    ["leaseEpochColumn", roles.leaseEpochColumn],
    ["revColumn", roles.revColumn],
    ["attemptedRevColumn", roles.attemptedRevColumn],
    ["deliveredAtColumn", roles.deliveredAtColumn],
    ["updatedAtColumn", roles.updatedAtColumn],
    ["lastErrorColumn", roles.lastErrorColumn],
  ];
  for (const [role, col] of roleEntries) {
    if (col === undefined) continue;
    if (pkSet.has(col)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_SPEC",
        `Queue "${tableLabel}" column "${col}" cannot be both a primaryKey identity column and mutated lifecycle role ${role}`,
      );
    }
    const prevRole = seen.get(col);
    if (prevRole !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_SPEC",
        `Queue "${tableLabel}" column "${col}" cannot be assigned to both ${prevRole} and ${role}`,
      );
    }
    seen.set(col, role);
  }
}

/**
 * Pure shared exhaustive queue delivery-mode validator used identically by
 * `defineOverlay`, `verifyOverlay`, `defineQueue`, and `queueFromOverlay`.
 *
 * Accepts `"standard"` (default) and `"coalescing"`. Rejects every unknown or
 * misspelled mode with `PGCANON_INVALID_QUEUE_SPEC`.
 */
export function normalizeQueueMode(mode: unknown, tableLabel: string): "standard" | "coalescing" {
  if (mode === undefined || mode === "standard") return "standard";
  if (mode === "coalescing") return "coalescing";
  throw new PgCanonInvariantError(
    "PGCANON_INVALID_QUEUE_SPEC",
    `Queue "${tableLabel}" has invalid mode: ${JSON.stringify(mode)} (expected "standard" or "coalescing")`,
  );
}

/**
 * Shared validator enforcing queue lifecycle mode/field compatibility across
 * `defineOverlay`, `verifyOverlay`, `defineQueue`, and `queueFromOverlay`
 * (rejecting coalescing-only `revColumn` and `attemptedRevColumn` on standard queues).
 */
export function validateQueueLifecycleFieldCompatibility(
  tableLabel: string,
  lifecycle: {
    readonly mode?: unknown;
    readonly revColumn?: unknown;
    readonly attemptedRevColumn?: unknown;
  },
  options?: {
    readonly fieldErrorCode?: string;
  },
): "standard" | "coalescing" {
  const normalizedMode = normalizeQueueMode(lifecycle.mode, tableLabel);
  const code = options?.fieldErrorCode ?? "PGCANON_INVALID_QUEUE_SPEC";
  if (normalizedMode === "coalescing") {
    if (typeof lifecycle.revColumn !== "string" || lifecycle.revColumn.trim() === "") {
      throw new PgCanonInvariantError(
        code,
        `Queue "${tableLabel}" coalescing mode requires a non-empty revColumn`,
      );
    }
  } else {
    if (lifecycle.revColumn !== undefined) {
      throw new PgCanonInvariantError(
        code,
        `Queue "${tableLabel}" non-coalescing mode cannot specify revColumn`,
      );
    }
    if (lifecycle.attemptedRevColumn !== undefined) {
      throw new PgCanonInvariantError(
        code,
        `Queue "${tableLabel}" non-coalescing mode cannot specify attemptedRevColumn`,
      );
    }
  }
  return normalizedMode;
}

const PG_LEASE_TIMESTAMPTZ_PREC_RE = /^(?:timestamp\((\d+)\) with time zone|timestamptz\((\d+)\))$/;

/**
 * Returns `true` when `pgType` is a timezone-aware PostgreSQL timestamp type with
 * millisecond-or-finer precision (`timestamptz`, `timestamp with time zone`, or
 * `timestamp(3..6) with time zone`) capable of preserving queue lease durations
 * computed from `clock_timestamp() + make_interval(secs => ...)`.
 * Rejects `date` (truncates to midnight), `timestamp without time zone` (session
 * `TimeZone`-dependent), and coarse `timestamptz(0..2)` precisions.
 */
export function isValidQueueLeaseTimestampPgType(pgType: string): boolean {
  const norm = pgType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "")
    .replace(/\s*\(\s*/g, "(")
    .replace(/\s*\)/g, ")");
  if (norm === "timestamptz" || norm === "timestamp with time zone") {
    return true;
  }
  const m = PG_LEASE_TIMESTAMPTZ_PREC_RE.exec(norm);
  if (m === null) return false;
  const prec = Number.parseInt(m[1] ?? m[2] ?? "-1", 10);
  return Number.isInteger(prec) && prec >= 3 && prec <= 6;
}

/**
 * Validates that a queue's lease-deadline column (`available_at` / `availableAtColumn`)
 * uses a timezone-aware timestamp type that preserves sub-second lease durations.
 */
export function validateQueueLeaseTimestampColumn(
  tableLabel: string,
  columnName: string,
  pgType: string | null | undefined,
): void {
  if (typeof pgType !== "string" || !isValidQueueLeaseTimestampPgType(pgType)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_COLUMN_TYPE",
      `Queue "${tableLabel}" lease column "${columnName}" has incompatible PostgreSQL type ${JSON.stringify(pgType ?? null)} (expected timestamptz / timestamp with time zone with >= 3 fractional digits so leases are never truncated)`,
    );
  }
}

const NON_ORDERABLE_PG_TYPES = new Set<string>([
  "box",
  "point",
  "line",
  "lseg",
  "path",
  "polygon",
  "circle",
  "json",
  "xml",
]);

/**
 * Returns `true` when `pgType` is a built-in PostgreSQL type lacking a default
 * B-tree `<` ordering operator (`box`, `point`, `line`, `lseg`, `path`, `polygon`,
 * `circle`, `json`, `xml`). Shared across `@pgcanon/verify` and `@pgcanon/tx`.
 */
export function isNonOrderablePgType(pgType: string | undefined): boolean {
  if (pgType === undefined) return false;
  const base = pgType
    .trim()
    .toLowerCase()
    .replace(/^pg_catalog\./, "");
  return NON_ORDERABLE_PG_TYPES.has(base);
}

/**
 * Returns `true` when `pgType` is a `text` / `varchar` / `character varying`
 * column type requiring `COLLATE "C"` for deterministic lock `ORDER BY` sorting.
 * Shared across `@pgcanon/verify` and `@pgcanon/tx`.
 */
export function isPgTextCollateType(pgType: string | undefined): boolean {
  if (pgType === undefined) return false;
  const lower = pgType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "");
  return (
    lower === "text" ||
    lower === "varchar" ||
    lower === "character varying" ||
    lower.startsWith("varchar(") ||
    lower.startsWith("character varying(")
  );
}

/**
 * Single shared pure resolver for queue worker `UPDATE` column contracts across
 * `defineOverlay`, `emitOverlayPolicyStubs`, and `verifyOverlay`.
 *
 * - When `mutableDeliveryColumns` is explicitly declared, it defines the EXACT
 *   allowed worker `UPDATE` surface (no physical columns outside it are inferred
 *   as mandatory, eliminating contradictory grant diagnostics on trigger-maintained
 *   timestamps), and all declared columns present on the table (plus declared
 *   `leaseEpochColumn`/`attemptedRevColumn`) are required.
 * - When `mutableDeliveryColumns` is omitted, defaults to standard scheduling +
 *   delivery columns (including `last_error`, and omitting `delivered_at` for
 *   coalescing queues which never stamp `delivered_at`).
 */
export interface OverlayQueueGrantPlan {
  readonly requiredWorkerUpdateColumns: readonly string[];
  readonly allowedWorkerUpdateColumns: ReadonlySet<string>;
}

export function resolveOverlayQueueGrantPlan(
  lifecycle: {
    readonly mode?: "standard" | "coalescing" | undefined;
    readonly leaseEpochColumn?: string | undefined;
    readonly attemptedRevColumn?: string | undefined;
    readonly mutableDeliveryColumns?: readonly string[] | undefined;
  },
  tableColumns?: ReadonlySet<string>,
): OverlayQueueGrantPlan {
  const mode = lifecycle.mode ?? "standard";
  const leaseCol = lifecycle.leaseEpochColumn ?? "lease_epoch";
  const attemptedRevCol =
    mode === "coalescing" ? (lifecycle.attemptedRevColumn ?? "attempted_rev") : undefined;

  if (lifecycle.mutableDeliveryColumns !== undefined) {
    const allowed = new Set<string>(lifecycle.mutableDeliveryColumns);
    const requiredSet = new Set<string>();
    for (const col of lifecycle.mutableDeliveryColumns) {
      if (tableColumns === undefined || tableColumns.has(col)) {
        requiredSet.add(col);
      }
    }
    if (
      lifecycle.leaseEpochColumn !== undefined &&
      (tableColumns === undefined || tableColumns.has(lifecycle.leaseEpochColumn))
    ) {
      requiredSet.add(lifecycle.leaseEpochColumn);
    }
    if (
      mode === "coalescing" &&
      lifecycle.attemptedRevColumn !== undefined &&
      (tableColumns === undefined || tableColumns.has(lifecycle.attemptedRevColumn))
    ) {
      requiredSet.add(lifecycle.attemptedRevColumn);
    }
    return {
      requiredWorkerUpdateColumns: [...requiredSet],
      allowedWorkerUpdateColumns: allowed,
    };
  }

  const defaultCandidates: readonly string[] =
    mode === "coalescing"
      ? [
          "status",
          "available_at",
          "attempts",
          leaseCol,
          ...(attemptedRevCol ? [attemptedRevCol] : []),
          "updated_at",
          "last_error",
        ]
      : [
          "status",
          "available_at",
          "attempts",
          leaseCol,
          "delivered_at",
          "updated_at",
          "last_error",
        ];

  const allowed = new Set<string>();
  const required: string[] = [];
  for (const col of defaultCandidates) {
    if (tableColumns === undefined || tableColumns.has(col)) {
      if (!allowed.has(col)) {
        allowed.add(col);
        required.push(col);
      }
    }
  }
  return {
    requiredWorkerUpdateColumns: required,
    allowedWorkerUpdateColumns: allowed,
  };
}

/**
 * Returns `false` for composite, container, or lossy PostgreSQL types (`json`,
 * `jsonb`, arrays `...[]`, `xml`, geometric types) that cannot safely serve as
 * reversible scalar queue primary-key identity columns.
 */
export function isReversibleQueuePkPgType(pgType: string): boolean {
  const norm = pgType
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .replace(/^pg_catalog\./, "");
  if (norm.length === 0 || norm.endsWith("[]") || norm.startsWith("_")) {
    return false;
  }
  const base = norm.replace(/\(.*$/, "").trim();
  if (
    base === "json" ||
    base === "jsonb" ||
    base === "xml" ||
    base === "record" ||
    base === "anyelement" ||
    NON_ORDERABLE_PG_TYPES.has(base)
  ) {
    return false;
  }
  return true;
}
