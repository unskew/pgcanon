/**
 * Core invariant: Lease-fenced queue claiming (`FOR NO KEY UPDATE SKIP LOCKED`,
 * committing the `available_at` lease BEFORE any external delivery I/O,
 * reclaiming expired `processing` leases) and unified fenced completion
 * (`completeQueueItem`) for both standard outbox queues and coalescing
 * dirty-set queues (`dirty_rev` CAS without ever writing `revColumn`, resetting
 * `attempts = 0` on completion, and re-queueing immediately if a newer revision
 * arrived during delivery).
 */

import {
  type AnyPgCodec,
  type AnyScope,
  assertCanonicalPgInstant,
  assertValidCodec,
  assertValidScope,
  canonicalJsonStringify,
  classifyInsufficientPrivilege,
  codecs,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgDatabaseError,
  type OutputShapeField,
  type OutputShapeSpec,
  type OutputValueOf,
  type OverlayTableSpec,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  type PgDriver,
  type PgInstant,
  type PgLeasedConnection,
  type PgQueryResult,
  type RoundTripMetrics,
  type SemanticOverlay,
} from "@pgcanon/core";
import {
  assertPgTypeName,
  assertSqlIdentifier,
  extractStrictPlainEntries,
  normalizeQueueMode,
  opComment,
  ParamCollector,
  parsePgBigInt,
  QUEUE_INTEGER_PG_TYPES,
  quoteDoubleIdent,
  resolveOverlayTableKey,
  safeReleaseConnection,
  type TableLifecycle,
  validateCoalescingAttemptedRevCompatibility,
  validateQueueColumnRoleDisjointness,
  validateQueueLeaseTimestampColumn,
  validateQueueLifecycleFieldCompatibility,
} from "@pgcanon/core/internal";
import {
  enterScopeOnConn,
  FATAL_TIMEOUT_CODES,
  prepareScopedTransaction,
  type SystemAuditTicket,
  securityBreachToThrow,
  type TraceEvent,
  wrapTraceObserver,
} from "./exec-scope.js";
import { classifyDispatchedCommitError, TxLeaseController } from "./tx-lifecycle.js";

const MAX_QUEUE_RETRY_BACKOFF_MS = 50;

export type QueueMode = "standard" | "coalescing";

export interface QueueColumnDef {
  readonly codec: AnyPgCodec;
  readonly isNullable?: boolean | undefined;
  readonly isSensitive: boolean;
}

/** Optional lifecycle status string mapping declared once on a queue descriptor. */
export interface QueueStatusConfig {
  readonly pending?: string | undefined;
  readonly processing?: string | undefined;
  readonly done?: string | undefined;
  readonly failed?: string | undefined;
}

export interface QueueTableSpecBase<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly (keyof TCols & string)[] = readonly (keyof TCols & string)[],
> {
  /** Table name (`"outbox_messages"` or `"schema.outbox_messages"`). */
  readonly table: string;
  /** Optional explicit schema (default `"public"` unless `table` is schema-qualified). */
  readonly schema?: string | undefined;
  /** Primary key columns in canonical order (e.g. `["tenant_id", "id"]` or `["id"]`). */
  readonly primaryKey: TPk;
  /**
   * Column codecs or `nullableField(codec)` specs (must include every `primaryKey`
   * column and any `selectColumns` / lifecycle columns). Nullable SQL columns
   * MUST use `nullableField(codec)` so SQL `NULL` decoding stays type-sound.
   */
  readonly columns: TCols;
  /** Optional columns marked sensitive for trace redaction. */
  readonly sensitive?: readonly (keyof TCols & string)[] | undefined;
  /** Optional status column name (defaults to `"status"`). */
  readonly statusColumn?: (keyof TCols & string) | undefined;
  /** Optional lease/schedule timestamp column name (defaults to `"available_at"`). */
  readonly availableAtColumn?: (keyof TCols & string) | undefined;
  /** Optional attempt counter column name (auto-detected if `"attempts"` is declared). */
  readonly attemptsColumn?: (keyof TCols & string) | undefined;
  /**
   * Optional monotonic bigint or PG 18 `uuid` (`uuidv7()`) lease-generation column
   * incremented/stamped on every claim and NEVER reset on completion. Auto-detected
   * if `"lease_epoch"` is declared in `columns`.
   */
  readonly leaseEpochColumn?: (keyof TCols & string) | undefined;
  /** Optional delivery timestamp column (auto-detected if `"delivered_at"` is declared). */
  readonly deliveredAtColumn?: (keyof TCols & string) | undefined;
  /** Optional update timestamp column (auto-detected if `"updated_at"` is declared). */
  readonly updatedAtColumn?: (keyof TCols & string) | undefined;
  /** Optional failure diagnostic column (auto-detected if `"last_error"` is declared). */
  readonly lastErrorColumn?: (keyof TCols & string) | undefined;
  /** Optional lifecycle status string mapping inherited by `claimQueueBatch` and `completeQueueItem`. */
  readonly statuses?: QueueStatusConfig | undefined;
}

export type QueueTableSpec<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly (keyof TCols & string)[] = readonly (keyof TCols & string)[],
> =
  | (QueueTableSpecBase<TCols, TPk> & {
      /** Standard queue mode (default). */
      readonly mode?: "standard" | undefined;
      readonly revColumn?: undefined;
      readonly attemptedRevColumn?: undefined;
    })
  | (QueueTableSpecBase<TCols, TPk> & {
      /** Coalescing dirty-set mode requiring a monotonic integer/bigint `revColumn`. */
      readonly mode: "coalescing";
      readonly revColumn: keyof TCols & string;
      /**
       * Optional integer column tracking which revision of `revColumn` the current
       * `attempts` count belongs to (auto-detected if `"attempted_rev"` is declared
       * in `columns` on a coalescing queue).
       */
      readonly attemptedRevColumn?: (keyof TCols & string) | undefined;
    });

export type QueueDescriptorLifecycle<TMode extends QueueMode = QueueMode> =
  | (TMode extends "coalescing"
      ? { readonly kind: "queue"; readonly mode: "coalescing"; readonly revColumn: string }
      : never)
  | (TMode extends "standard" ? { readonly kind: "queue"; readonly mode: "standard" } : never);

export interface QueueTableDescriptor<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TMode extends QueueMode = QueueMode,
> {
  readonly kind: "pgcanon.queue";
  readonly schema: string;
  readonly name: string;
  readonly primaryKey: TPk;
  readonly columns: Readonly<Record<string, QueueColumnDef>>;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly statuses?: QueueStatusConfig | undefined;
  readonly lifecycle: QueueDescriptorLifecycle<TMode>;
  /** Phantom type carriers preserving column and mode types (absent at runtime). */
  readonly _columnTypes?: TCols | undefined;
  readonly _mode?: TMode | undefined;
}

type IsUnion<T, U = T> = T extends unknown ? ([U] extends [T] ? false : true) : never;

type ExactSelectedKeys<TSelect extends readonly string[]> = TSelect extends readonly [
  infer Head extends string,
  ...infer Tail extends readonly string[],
]
  ? (IsUnion<Head> extends true ? never : Head) | ExactSelectedKeys<Tail>
  : never;

type MaybeSelectedKeys<TSelect extends readonly string[]> = TSelect extends readonly [
  infer Head extends string,
  ...infer Tail extends readonly string[],
]
  ? (IsUnion<Head> extends true ? Head : never) | MaybeSelectedKeys<Tail>
  : TSelect[number];

/** Decoded row type projected into `item.row` by `claimQueueBatch`. */
export type ClaimedQueueRowOf<
  TCols extends OutputShapeSpec,
  TSelect extends readonly string[] | undefined = undefined,
> = TSelect extends readonly (infer K extends keyof TCols & string)[]
  ? number extends TSelect["length"]
    ? Partial<Pick<OutputValueOf<TCols>, K>>
    : string extends K
      ? Partial<OutputValueOf<TCols>> & Readonly<Record<string, unknown>>
      : [Exclude<MaybeSelectedKeys<TSelect>, ExactSelectedKeys<TSelect>>] extends [never]
        ? Pick<OutputValueOf<TCols>, ExactSelectedKeys<TSelect> & keyof OutputValueOf<TCols>>
        : [ExactSelectedKeys<TSelect>] extends [never]
          ? Partial<
              Pick<OutputValueOf<TCols>, MaybeSelectedKeys<TSelect> & keyof OutputValueOf<TCols>>
            >
          : Pick<OutputValueOf<TCols>, ExactSelectedKeys<TSelect> & keyof OutputValueOf<TCols>> &
              Partial<
                Pick<
                  OutputValueOf<TCols>,
                  Exclude<MaybeSelectedKeys<TSelect>, ExactSelectedKeys<TSelect>> &
                    keyof OutputValueOf<TCols>
                >
              >
  : OutputValueOf<TCols>;

/** Typed primary-key map expected by `completeQueueItem`. */
export type QueueKeyOf<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
> = string extends TPk[number]
  ? Readonly<Record<string, unknown>>
  : Pick<OutputValueOf<TCols>, TPk[number] & keyof OutputValueOf<TCols>>;

/**
 * Self-contained lease claim handle returned alongside `row` by `claimQueueBatch`.
 * Always carries the primary key, lease fence (`leaseEpoch` / `attempts`), and
 * coalescing `rev` even when `selectColumns` only selects payload columns.
 */
export interface QueueClaim<
  TKey extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TMode extends QueueMode = QueueMode,
> {
  readonly key: TKey;
  readonly leaseEpoch?: bigint | number | string | undefined;
  readonly attempts?: bigint | number | undefined;
  readonly rev?: TMode extends "coalescing" ? bigint : undefined;
}

/** Completion-ready batch entry returned by `claimQueueBatch`. */
export interface ClaimedQueueItem<
  TRow extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TKey extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TMode extends QueueMode = QueueMode,
> {
  readonly row: TRow;
  readonly claim: QueueClaim<TKey, TMode>;
}

/** @internal Graph-compatible queue table shape retained for `@pgcanon/kernel`. */
export interface QueueTableLike {
  readonly schema: string;
  readonly name: string;
  readonly primaryKey: readonly string[];
  readonly columns: Readonly<Record<string, QueueColumnDef>>;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly statuses?: QueueStatusConfig | undefined;
  readonly lifecycle: TableLifecycle | QueueDescriptorLifecycle;
}

/** @internal Graph-compatible target retained for `@pgcanon/kernel`. */
export interface QueueGraphLike {
  readonly tables: Readonly<Record<string, QueueTableLike>>;
}

/** @internal Union target retained for `@pgcanon/kernel`. */
export type QueueTarget = QueueTableDescriptor | QueueGraphLike;

export function isQueueTableDescriptor(target: unknown): target is QueueTableDescriptor {
  return (
    typeof target === "object" &&
    target !== null &&
    "kind" in target &&
    (target as { readonly kind?: unknown }).kind === "pgcanon.queue"
  );
}

const PG_INT2_MIN = -32_768n;
const PG_INT2_MAX = 32_767n;
const PG_INT4_MIN = -2_147_483_648n;
const PG_INT4_MAX = 2_147_483_647n;
const PG_INT8_MIN = -9_223_372_036_854_775_808n;
const PG_INT8_MAX = 9_223_372_036_854_775_807n;

function isColumnSensitive(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string | undefined,
): boolean {
  if (colName === undefined || !Object.hasOwn(columns, colName)) return false;
  return columns[colName]?.isSensitive === true;
}

function assertIntegerQueueColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string,
  roleLabel: string,
  schema: string,
  name: string,
  missingCode: string,
  allowNullable = false,
): void {
  const def = Object.hasOwn(columns, colName) ? columns[colName] : undefined;
  if (def === undefined) {
    throw new PgCanonInvariantError(
      missingCode,
      `Queue "${schema}.${name}" ${roleLabel} "${colName}" must be declared in columns`,
    );
  }
  if (!allowNullable && def.isNullable === true) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      `Queue "${schema}.${name}" ${roleLabel} "${colName}" cannot be nullable`,
    );
  }
  const pgType = def.codec.pgType.toLowerCase();
  if (!QUEUE_INTEGER_PG_TYPES.has(pgType)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      `Queue "${schema}.${name}" ${roleLabel} "${colName}" must use an integer/bigint codec, got "${def.codec.pgType}"`,
    );
  }
}

function assertNonNullIntegerQueueColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string,
  roleLabel: string,
  schema: string,
  name: string,
  missingCode: string,
): void {
  assertIntegerQueueColumn(columns, colName, roleLabel, schema, name, missingCode, false);
}

function isUuidLeaseEpochColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string,
): boolean {
  const def = Object.hasOwn(columns, colName) ? columns[colName] : undefined;
  if (def === undefined) return false;
  return (
    def.codec.pgType
      .trim()
      .toLowerCase()
      .replace(/^pg_catalog\./, "") === "uuid"
  );
}

function assertLeaseEpochQueueColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string,
  schema: string,
  name: string,
  missingCode: string,
): void {
  const def = Object.hasOwn(columns, colName) ? columns[colName] : undefined;
  if (def === undefined) {
    throw new PgCanonInvariantError(
      missingCode,
      `Queue "${schema}.${name}" leaseEpochColumn "${colName}" must be declared in columns`,
    );
  }
  const pgType = def.codec.pgType
    .trim()
    .toLowerCase()
    .replace(/^pg_catalog\./, "");
  if (pgType === "uuid") {
    return;
  }
  assertNonNullIntegerQueueColumn(columns, colName, "leaseEpochColumn", schema, name, missingCode);
}

function normalizeExpectedLeaseEpochParam(
  value: bigint | number | string,
  isUuid: boolean,
  columns?: Readonly<Record<string, QueueColumnDef>>,
  leaseEpochCol?: string,
): { readonly paramValue: string; readonly pgType: "uuid" | "smallint" | "integer" | "bigint" } {
  if (isUuid) {
    if (typeof value !== "string") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        "expectedLeaseEpoch must be a canonical UUID string for uuid leaseEpochColumn",
      );
    }
    try {
      return { paramValue: String(codecs.uuid.encode(value)), pgType: "uuid" };
    } catch (err) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `expectedLeaseEpoch must be a valid UUID string for uuid leaseEpochColumn: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }
  let intVal: bigint;
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        "expectedLeaseEpoch must be a non-negative integer",
      );
    }
    intVal = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    intVal = BigInt(value);
  } else {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LEASE_FENCE",
      "expectedLeaseEpoch must be a non-negative safe integer or bigint",
    );
  }
  const colType =
    columns !== undefined && leaseEpochCol !== undefined && Object.hasOwn(columns, leaseEpochCol)
      ? columns[leaseEpochCol]?.codec.pgType.toLowerCase()
      : undefined;
  if (colType === "smallint" || colType === "int2") {
    if (intVal > PG_INT2_MAX) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `expectedLeaseEpoch (${intVal.toString()}) exceeds PostgreSQL smallint range`,
      );
    }
    return { paramValue: intVal.toString(), pgType: "smallint" };
  }
  if (colType === "integer" || colType === "int4" || colType === "int") {
    if (intVal > PG_INT4_MAX) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `expectedLeaseEpoch (${intVal.toString()}) exceeds PostgreSQL integer range`,
      );
    }
    return { paramValue: intVal.toString(), pgType: "integer" };
  }
  if (intVal > PG_INT8_MAX) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LEASE_FENCE",
      `expectedLeaseEpoch (${intVal.toString()}) exceeds PostgreSQL bigint range`,
    );
  }
  return { paramValue: intVal.toString(), pgType: "bigint" };
}

function defineOwnDataProp(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function resolveBoundQueueColumn(
  tableLabel: string,
  roleName: string,
  descriptorCol: string | undefined,
  callCol: string | undefined,
  implicitCol: string | undefined,
  identLabel: string,
): string | undefined {
  const normalizedDesc =
    descriptorCol !== undefined ? assertSqlIdentifier(descriptorCol, identLabel) : undefined;
  const normalizedCall =
    callCol !== undefined ? assertSqlIdentifier(callCol, identLabel) : undefined;
  if (normalizedDesc !== undefined) {
    if (normalizedCall !== undefined && normalizedCall !== normalizedDesc) {
      throw new PgCanonInvariantError(
        "PGCANON_QUEUE_OPTION_CONFLICT",
        `Queue "${tableLabel}" descriptor binds ${roleName} to "${normalizedDesc}", conflicting with per-call override "${normalizedCall}"`,
        {
          remediation: `Omit per-call ${roleName} (or pass "${normalizedDesc}") so all workers consistently fence on the descriptor's column.`,
        },
      );
    }
    return normalizedDesc;
  }
  return normalizedCall ?? implicitCol;
}

function resolveOptionalDescriptorColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string | undefined,
  roleLabel: string,
  schema: string,
  name: string,
): string | undefined {
  if (colName === undefined) return undefined;
  const safe = assertSqlIdentifier(colName, `queue.${roleLabel}`);
  if (!Object.hasOwn(columns, safe)) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_COLUMN",
      `Queue "${schema}.${name}" ${roleLabel} "${safe}" is not declared in columns`,
    );
  }
  return safe;
}

function validateResolvedQueueRoles(
  tableLabel: string,
  columns: Readonly<Record<string, QueueColumnDef>>,
  roles: {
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
  },
): void {
  validateQueueColumnRoleDisjointness(tableLabel, roles);
  const dot = tableLabel.indexOf(".");
  const schema = dot === -1 ? "public" : tableLabel.slice(0, dot);
  const name = dot === -1 ? tableLabel : tableLabel.slice(dot + 1);
  if (roles.availableAtColumn !== undefined && Object.hasOwn(columns, roles.availableAtColumn)) {
    const availDef = columns[roles.availableAtColumn];
    if (availDef !== undefined) {
      validateQueueLeaseTimestampColumn(tableLabel, roles.availableAtColumn, availDef.codec.pgType);
    }
  }
  if (roles.attemptsColumn !== undefined) {
    assertNonNullIntegerQueueColumn(
      columns,
      roles.attemptsColumn,
      "attemptsColumn",
      schema,
      name,
      "PGCANON_UNKNOWN_COLUMN",
    );
  }
  if (roles.leaseEpochColumn !== undefined) {
    assertLeaseEpochQueueColumn(
      columns,
      roles.leaseEpochColumn,
      schema,
      name,
      "PGCANON_UNKNOWN_COLUMN",
    );
  }
  if (roles.revColumn !== undefined) {
    assertNonNullIntegerQueueColumn(
      columns,
      roles.revColumn,
      "revColumn",
      schema,
      name,
      "PGCANON_NOT_COALESCING_QUEUE",
    );
  }
  if (roles.attemptedRevColumn !== undefined) {
    assertIntegerQueueColumn(
      columns,
      roles.attemptedRevColumn,
      "attemptedRevColumn",
      schema,
      name,
      "PGCANON_UNKNOWN_COLUMN",
      true,
    );
  }
  if (roles.revColumn !== undefined && roles.attemptedRevColumn !== undefined) {
    const revDef = Object.hasOwn(columns, roles.revColumn) ? columns[roles.revColumn] : undefined;
    const attemptedDef = Object.hasOwn(columns, roles.attemptedRevColumn)
      ? columns[roles.attemptedRevColumn]
      : undefined;
    if (revDef !== undefined && attemptedDef !== undefined) {
      validateCoalescingAttemptedRevCompatibility(
        tableLabel,
        roles.revColumn,
        revDef.codec.pgType,
        roles.attemptedRevColumn,
        attemptedDef.codec.pgType,
      );
    }
  }
}

function addClaimedRevParam(
  params: ParamCollector,
  columns: Readonly<Record<string, QueueColumnDef>>,
  revCol: string,
  claimedRev: unknown,
): string {
  const pgType = Object.hasOwn(columns, revCol)
    ? columns[revCol]?.codec.pgType.toLowerCase()
    : undefined;
  const sensitive = isColumnSensitive(columns, revCol);
  const isSmallOrInt =
    pgType === "smallint" ||
    pgType === "int2" ||
    pgType === "integer" ||
    pgType === "int4" ||
    pgType === "int";
  let revBigInt: bigint;
  if (typeof claimedRev === "bigint") {
    revBigInt = claimedRev;
  } else if (isSmallOrInt && typeof claimedRev === "number" && Number.isSafeInteger(claimedRev)) {
    revBigInt = BigInt(claimedRev);
  } else {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CLAIMED_REV",
      isSmallOrInt
        ? `claimedRev must be a bigint or safe integer for ${pgType} column "${revCol}" (got ${typeof claimedRev})`
        : `claimedRev must be a bigint (got ${typeof claimedRev}); JavaScript numbers lose precision above Number.MAX_SAFE_INTEGER`,
    );
  }
  if (pgType === "smallint" || pgType === "int2") {
    if (revBigInt < PG_INT2_MIN || revBigInt > PG_INT2_MAX) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CLAIMED_REV",
        `claimedRev (${revBigInt.toString()}) is outside PostgreSQL smallint range`,
      );
    }
    return params.add(Number(revBigInt), "smallint", sensitive);
  }
  if (pgType === "integer" || pgType === "int4" || pgType === "int") {
    if (revBigInt < PG_INT4_MIN || revBigInt > PG_INT4_MAX) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CLAIMED_REV",
        `claimedRev (${revBigInt.toString()}) is outside PostgreSQL integer range`,
      );
    }
    return params.add(Number(revBigInt), "integer", sensitive);
  }
  if (revBigInt < PG_INT8_MIN || revBigInt > PG_INT8_MAX) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CLAIMED_REV",
      `claimedRev (${revBigInt.toString()}) is outside PostgreSQL bigint range`,
    );
  }
  return params.add(revBigInt.toString(), "bigint", sensitive);
}

function normalizeQueueIntegerParam(
  value: bigint | number,
  label: string,
  minValue: 0n | 1n,
  errorCode: string,
): bigint {
  if (typeof value === "bigint") {
    if (value < minValue) {
      throw new PgCanonInvariantError(
        errorCode,
        `${label} must be ${minValue === 1n ? "a positive" : "a non-negative"} integer`,
      );
    }
    return value;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && BigInt(value) >= minValue) {
    return BigInt(value);
  }
  throw new PgCanonInvariantError(
    errorCode,
    `${label} must be ${minValue === 1n ? "a positive" : "a non-negative"} safe integer or bigint`,
  );
}

function addAttemptsParam(
  params: ParamCollector,
  columns: Readonly<Record<string, QueueColumnDef>>,
  attemptsCol: string,
  value: bigint,
  label: string,
  errorCode: string,
): string {
  const pgType = Object.hasOwn(columns, attemptsCol)
    ? columns[attemptsCol]?.codec.pgType.toLowerCase()
    : undefined;
  const sensitive = isColumnSensitive(columns, attemptsCol);
  if (pgType === "bigint" || pgType === "int8") {
    if (value > PG_INT8_MAX) {
      throw new PgCanonInvariantError(
        errorCode,
        `${label} (${value.toString()}) exceeds PostgreSQL bigint range`,
      );
    }
    return params.add(value.toString(), "bigint", sensitive);
  }
  if (pgType === "smallint" || pgType === "int2") {
    if (value > PG_INT2_MAX) {
      throw new PgCanonInvariantError(
        errorCode,
        `${label} (${value.toString()}) exceeds PostgreSQL smallint range`,
      );
    }
    return params.add(Number(value), "smallint", sensitive);
  }
  if (value > PG_INT4_MAX) {
    throw new PgCanonInvariantError(
      errorCode,
      `${label} (${value.toString()}) exceeds PostgreSQL integer range`,
    );
  }
  return params.add(Number(value), "integer", sensitive);
}

function unwrapQueueColumnField(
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

function assertNonEmptyQueueStatus(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      `Queue ${label} must be a non-empty string, got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

/** Validates and freezes a graph-free queue table descriptor for `@pgcanon/tx`. */
export function defineQueue<
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[],
>(
  spec: QueueTableSpecBase<TCols, TPk> & {
    readonly mode: "coalescing";
    readonly revColumn: keyof TCols & string;
    readonly attemptedRevColumn?: (keyof TCols & string) | undefined;
  },
): QueueTableDescriptor<TCols, TPk, "coalescing">;
export function defineQueue<
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[],
>(
  spec: QueueTableSpecBase<TCols, TPk> & {
    readonly mode?: "standard" | undefined;
    readonly revColumn?: undefined;
    readonly attemptedRevColumn?: undefined;
  },
): QueueTableDescriptor<TCols, TPk, "standard">;
export function defineQueue<
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[],
  TMode extends QueueMode = QueueMode,
>(spec: QueueTableSpec<TCols, TPk>): QueueTableDescriptor<TCols, TPk, TMode>;
export function defineQueue<
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[],
>(spec: QueueTableSpec<TCols, TPk>): QueueTableDescriptor<TCols, TPk, QueueMode> {
  const dot = spec.table.indexOf(".");
  let rawSchema: string;
  let rawName: string;
  if (dot !== -1) {
    if (spec.table.indexOf(".", dot + 1) !== -1) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_IDENTIFIER",
        `Invalid qualified queue table name: ${JSON.stringify(spec.table)}`,
      );
    }
    const parsedSchema = spec.table.slice(0, dot);
    const parsedName = spec.table.slice(dot + 1);
    if (spec.schema !== undefined && spec.schema !== parsedSchema) {
      throw new PgCanonInvariantError(
        "PGCANON_QUEUE_SCHEMA_CONFLICT",
        `Queue table "${spec.table}" conflicts with explicit schema "${spec.schema}"`,
      );
    }
    rawSchema = parsedSchema;
    rawName = parsedName;
  } else {
    rawSchema = spec.schema ?? "public";
    rawName = spec.table;
  }
  const schema = assertSqlIdentifier(rawSchema, "queue.schema");
  const name = assertSqlIdentifier(rawName, "queue.table");

  if (spec.primaryKey.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_PK",
      `Queue "${schema}.${name}" must declare at least one primary key column`,
    );
  }

  const columnEntries = extractStrictPlainEntries(
    spec.columns,
    `defineQueue("${schema}.${name}").columns`,
    "PGCANON_INVALID_QUEUE_SPEC",
  );
  const sensitiveSet = new Set<string>();
  for (const colName of spec.sensitive ?? []) {
    if (!Object.hasOwn(spec.columns, colName)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Sensitive column "${schema}.${name}.${colName}" is not declared in columns`,
      );
    }
    sensitiveSet.add(colName);
  }

  const columns: Record<string, QueueColumnDef> = {};
  for (const [colName, field] of columnEntries) {
    assertSqlIdentifier(colName, "queue.column");
    const { codec, nullable } = unwrapQueueColumnField(field, `queue.${schema}.${name}.${colName}`);
    defineOwnDataProp(
      columns,
      colName,
      Object.freeze({
        codec,
        isNullable: nullable,
        isSensitive: sensitiveSet.has(colName),
      }),
    );
  }

  const seenPk = new Set<string>();
  for (const pkCol of spec.primaryKey) {
    assertSqlIdentifier(pkCol, "queue.primaryKey");
    if (seenPk.has(pkCol)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_PK",
        `Queue "${schema}.${name}" declares duplicate primary key column "${pkCol}"`,
      );
    }
    seenPk.add(pkCol);
    if (!Object.hasOwn(columns, pkCol)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Primary key column "${schema}.${name}.${pkCol}" is not declared in columns`,
      );
    }
  }

  const mode = normalizeQueueMode(spec.mode, `${schema}.${name}`);
  let lifecycle: QueueDescriptorLifecycle;
  let revCol: string | undefined;
  if (mode === "coalescing") {
    if (spec.revColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_NOT_COALESCING_QUEUE",
        `Coalescing queue "${schema}.${name}" requires revColumn`,
      );
    }
    revCol = assertSqlIdentifier(spec.revColumn, "queue.revColumn");
    assertNonNullIntegerQueueColumn(
      columns,
      revCol,
      "revColumn",
      schema,
      name,
      "PGCANON_NOT_COALESCING_QUEUE",
    );
    lifecycle = Object.freeze({ kind: "queue", mode: "coalescing", revColumn: revCol });
  } else {
    if (spec.revColumn !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_SPEC",
        `Queue "${schema}.${name}" cannot specify revColumn when mode is "standard"`,
      );
    }
    lifecycle = Object.freeze({ kind: "queue", mode: "standard" });
  }

  const statusColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.statusColumn,
    "statusColumn",
    schema,
    name,
  );
  const availableAtColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.availableAtColumn,
    "availableAtColumn",
    schema,
    name,
  );
  const attemptsColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.attemptsColumn,
    "attemptsColumn",
    schema,
    name,
  );
  const deliveredAtColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.deliveredAtColumn,
    "deliveredAtColumn",
    schema,
    name,
  );
  const updatedAtColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.updatedAtColumn,
    "updatedAtColumn",
    schema,
    name,
  );
  const lastErrorColumn = resolveOptionalDescriptorColumn(
    columns,
    spec.lastErrorColumn,
    "lastErrorColumn",
    schema,
    name,
  );

  let leaseEpochColumn: string | undefined;
  if (spec.leaseEpochColumn !== undefined) {
    leaseEpochColumn = assertSqlIdentifier(spec.leaseEpochColumn, "queue.leaseEpochColumn");
    assertLeaseEpochQueueColumn(columns, leaseEpochColumn, schema, name, "PGCANON_UNKNOWN_COLUMN");
  } else if (Object.hasOwn(columns, "lease_epoch")) {
    leaseEpochColumn = "lease_epoch";
    assertLeaseEpochQueueColumn(columns, leaseEpochColumn, schema, name, "PGCANON_UNKNOWN_COLUMN");
  }

  let attemptedRevColumn: string | undefined;
  if (spec.attemptedRevColumn !== undefined) {
    if (mode !== "coalescing") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_SPEC",
        `Queue "${schema}.${name}" cannot specify attemptedRevColumn when mode is "standard"`,
      );
    }
    attemptedRevColumn = assertSqlIdentifier(spec.attemptedRevColumn, "queue.attemptedRevColumn");
    assertIntegerQueueColumn(
      columns,
      attemptedRevColumn,
      "attemptedRevColumn",
      schema,
      name,
      "PGCANON_UNKNOWN_COLUMN",
      true,
    );
  } else if (mode === "coalescing" && Object.hasOwn(columns, "attempted_rev")) {
    attemptedRevColumn = "attempted_rev";
    assertIntegerQueueColumn(
      columns,
      attemptedRevColumn,
      "attemptedRevColumn",
      schema,
      name,
      "PGCANON_UNKNOWN_COLUMN",
      true,
    );
  }

  let frozenStatuses: QueueStatusConfig | undefined;
  if (spec.statuses !== undefined) {
    const pending =
      spec.statuses.pending !== undefined
        ? assertNonEmptyQueueStatus(spec.statuses.pending, "statuses.pending")
        : undefined;
    const processing =
      spec.statuses.processing !== undefined
        ? assertNonEmptyQueueStatus(spec.statuses.processing, "statuses.processing")
        : undefined;
    const done =
      spec.statuses.done !== undefined
        ? assertNonEmptyQueueStatus(spec.statuses.done, "statuses.done")
        : undefined;
    const failed =
      spec.statuses.failed !== undefined
        ? assertNonEmptyQueueStatus(spec.statuses.failed, "statuses.failed")
        : undefined;
    frozenStatuses = Object.freeze({
      ...(pending !== undefined ? { pending } : {}),
      ...(processing !== undefined ? { processing } : {}),
      ...(done !== undefined ? { done } : {}),
      ...(failed !== undefined ? { failed } : {}),
    });
  }

  validateResolvedQueueRoles(`${schema}.${name}`, columns, {
    primaryKey: spec.primaryKey,
    statusColumn: statusColumn ?? (Object.hasOwn(columns, "status") ? "status" : undefined),
    availableAtColumn:
      availableAtColumn ?? (Object.hasOwn(columns, "available_at") ? "available_at" : undefined),
    attemptsColumn: attemptsColumn ?? (Object.hasOwn(columns, "attempts") ? "attempts" : undefined),
    leaseEpochColumn,
    revColumn: revCol,
    attemptedRevColumn,
    updatedAtColumn:
      updatedAtColumn ?? (Object.hasOwn(columns, "updated_at") ? "updated_at" : undefined),
    deliveredAtColumn:
      deliveredAtColumn ?? (Object.hasOwn(columns, "delivered_at") ? "delivered_at" : undefined),
    lastErrorColumn:
      lastErrorColumn ?? (Object.hasOwn(columns, "last_error") ? "last_error" : undefined),
  });

  return Object.freeze({
    kind: "pgcanon.queue",
    schema,
    name,
    primaryKey: Object.freeze([...spec.primaryKey]) as unknown as TPk,
    columns: Object.freeze(columns),
    ...(statusColumn !== undefined ? { statusColumn } : {}),
    ...(availableAtColumn !== undefined ? { availableAtColumn } : {}),
    ...(attemptsColumn !== undefined ? { attemptsColumn } : {}),
    ...(leaseEpochColumn !== undefined ? { leaseEpochColumn } : {}),
    ...(attemptedRevColumn !== undefined ? { attemptedRevColumn } : {}),
    ...(deliveredAtColumn !== undefined ? { deliveredAtColumn } : {}),
    ...(updatedAtColumn !== undefined ? { updatedAtColumn } : {}),
    ...(lastErrorColumn !== undefined ? { lastErrorColumn } : {}),
    ...(frozenStatuses !== undefined ? { statuses: frozenStatuses } : {}),
    lifecycle,
  }) as QueueTableDescriptor<TCols, TPk, QueueMode>;
}

type OverlayQueueTableNames<TTables extends Readonly<Record<string, OverlayTableSpec>>> =
  string extends keyof TTables
    ? string
    : {
        [K in keyof TTables & string]: TTables[K]["lifecycle"] extends {
          readonly kind: "queue";
        }
          ? K
          : never;
      }[keyof TTables & string];

type OverlayTableEntryFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
> = TName extends keyof TTables
  ? TTables[TName]
  : TName extends `${string}.${infer Unqual}`
    ? Unqual extends keyof TTables
      ? TTables[Unqual]
      : never
    : never;

type OverlayQueueModeFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
> =
  OverlayTableEntryFor<TTables, TName> extends {
    readonly lifecycle: { readonly kind: "queue"; readonly mode: "coalescing" };
  }
    ? "coalescing"
    : OverlayTableEntryFor<TTables, TName> extends {
          readonly lifecycle: { readonly kind: "queue" };
        }
      ? "standard"
      : QueueMode;

type OverlayQueuePkFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
> =
  OverlayTableEntryFor<TTables, TName> extends {
    readonly primaryKey: infer TPk extends readonly string[];
  }
    ? TPk
    : readonly string[];

export interface QueueFromOverlaySpec<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly (keyof TCols & string)[] | undefined =
    | readonly (keyof TCols & string)[]
    | undefined,
> {
  /** Primary key columns (optional when `overlay.tables[table].primaryKey` is declared). */
  readonly primaryKey?: TPk;
  readonly columns: TCols;
  readonly statusColumn?: (keyof TCols & string) | undefined;
  readonly availableAtColumn?: (keyof TCols & string) | undefined;
  readonly attemptsColumn?: (keyof TCols & string) | undefined;
  readonly deliveredAtColumn?: (keyof TCols & string) | undefined;
  readonly updatedAtColumn?: (keyof TCols & string) | undefined;
  readonly lastErrorColumn?: (keyof TCols & string) | undefined;
  readonly statuses?: QueueStatusConfig | undefined;
}

/**
 * Derives a graph-free `QueueTableDescriptor` from a `SemanticOverlay` entry,
 * reading schema, table name, primary key (if omitted), queue mode, `revColumn`,
 * `leaseEpochColumn`, `attemptedRevColumn`, and sensitive columns from the overlay.
 */
export function queueFromOverlay<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  const TName extends
    | OverlayQueueTableNames<TTables>
    | `${string}.${OverlayQueueTableNames<TTables>}`
    | (string & {}),
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[] | undefined = undefined,
>(
  overlay: SemanticOverlay<TTables>,
  tableName: TName,
  spec: QueueFromOverlaySpec<TCols, TPk>,
): QueueTableDescriptor<
  TCols,
  TPk extends readonly (keyof TCols & string)[] ? TPk : OverlayQueuePkFor<TTables, TName>,
  OverlayQueueModeFor<TTables, TName>
> {
  const defaultSchema = overlay.spec.defaultSchema ?? "public";
  const qualifiedKey = resolveOverlayTableKey(tableName, defaultSchema, "queueFromOverlay.table");
  const entry = overlay.tables.get(qualifiedKey);
  if (entry === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_TABLE",
      `Unknown queue table "${qualifiedKey}" in SemanticOverlay`,
    );
  }
  if (entry.lifecycle?.kind !== "queue") {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_QUEUE_TABLE",
      `Table "${qualifiedKey}" has lifecycle "${entry.lifecycle?.kind ?? "mutable"}", expected "queue"`,
    );
  }

  const effectivePrimaryKey = spec.primaryKey ?? entry.primaryKey;
  if (effectivePrimaryKey === undefined || effectivePrimaryKey.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_PK",
      `Queue "${qualifiedKey}" requires primaryKey either in overlay.tables["${qualifiedKey}"].primaryKey or in queueFromOverlay(..., { primaryKey })`,
    );
  }

  if (spec.primaryKey !== undefined && entry.primaryKey !== undefined) {
    const overlayPkSet = new Set(entry.primaryKey);
    const specPkSet = new Set(spec.primaryKey);
    const samePkSet =
      overlayPkSet.size === specPkSet.size && [...overlayPkSet].every((col) => specPkSet.has(col));
    if (!samePkSet) {
      throw new PgCanonInvariantError(
        "PGCANON_QUEUE_PRIMARY_KEY_MISMATCH",
        `Queue "${qualifiedKey}" primaryKey [${spec.primaryKey.join(", ")}] does not match overlay.tables["${qualifiedKey}"].primaryKey [${entry.primaryKey.join(", ")}]`,
        {
          remediation: `Align queueFromOverlay("${tableName}", { primaryKey: [...] }) with overlay.tables["${qualifiedKey}"].primaryKey (or omit primaryKey to inherit it from the overlay).`,
        },
      );
    }
  }

  const dot = qualifiedKey.indexOf(".");
  const schema = dot === -1 ? defaultSchema : qualifiedKey.slice(0, dot);
  const name = dot === -1 ? qualifiedKey : qualifiedKey.slice(dot + 1);
  const sensitive = entry.sensitive?.filter((colName) => Object.hasOwn(spec.columns, colName));

  const overlayLeaseEpoch =
    "leaseEpochColumn" in entry.lifecycle ? entry.lifecycle.leaseEpochColumn : undefined;
  const overlayAttemptedRev =
    "attemptedRevColumn" in entry.lifecycle
      ? (entry.lifecycle as { readonly attemptedRevColumn?: unknown }).attemptedRevColumn
      : undefined;
  const overlayRevColumn =
    "revColumn" in entry.lifecycle
      ? (entry.lifecycle as { readonly revColumn?: unknown }).revColumn
      : undefined;
  const normalizedMode = validateQueueLifecycleFieldCompatibility(qualifiedKey, {
    mode: entry.lifecycle.mode,
    revColumn: overlayRevColumn,
    attemptedRevColumn: overlayAttemptedRev,
  });

  const sharedSpec = {
    schema,
    table: name,
    primaryKey: effectivePrimaryKey as readonly (keyof TCols & string)[],
    columns: spec.columns,
    ...(sensitive !== undefined && sensitive.length > 0
      ? { sensitive: sensitive as readonly (keyof TCols & string)[] }
      : {}),
    ...(spec.statusColumn !== undefined ? { statusColumn: spec.statusColumn } : {}),
    ...(spec.availableAtColumn !== undefined ? { availableAtColumn: spec.availableAtColumn } : {}),
    ...(spec.attemptsColumn !== undefined ? { attemptsColumn: spec.attemptsColumn } : {}),
    ...(spec.deliveredAtColumn !== undefined ? { deliveredAtColumn: spec.deliveredAtColumn } : {}),
    ...(spec.updatedAtColumn !== undefined ? { updatedAtColumn: spec.updatedAtColumn } : {}),
    ...(spec.lastErrorColumn !== undefined ? { lastErrorColumn: spec.lastErrorColumn } : {}),
    ...(spec.statuses !== undefined ? { statuses: spec.statuses } : {}),
    ...(overlayLeaseEpoch !== undefined
      ? { leaseEpochColumn: overlayLeaseEpoch as keyof TCols & string }
      : {}),
  };

  const descriptor =
    normalizedMode === "coalescing"
      ? defineQueue({
          ...sharedSpec,
          mode: "coalescing",
          revColumn: overlayRevColumn as keyof TCols & string,
          ...(typeof overlayAttemptedRev === "string"
            ? { attemptedRevColumn: overlayAttemptedRev as keyof TCols & string }
            : {}),
        })
      : defineQueue({
          ...sharedSpec,
          mode: "standard",
        });

  const isPrunableQueue =
    entry.lifecycle.retentionDays !== undefined || entry.lifecycle.pruneFunction !== undefined;
  if (isPrunableQueue) {
    const resolvedLeaseCol = descriptor.leaseEpochColumn;
    const hasUuidLease =
      resolvedLeaseCol !== undefined &&
      isUuidLeaseEpochColumn(descriptor.columns, resolvedLeaseCol);
    if (!hasUuidLease) {
      throw new PgCanonInvariantError(
        "PGCANON_UNSAFE_PRUNABLE_QUEUE_LEASE",
        `Prunable queue "${qualifiedKey}" (retentionDays/pruneFunction declared) requires a non-repeating uuid (pg_catalog.uuidv7()) leaseEpochColumn; row-local attempts or integer lease_epoch counters reset if pruned keys are reused`,
        {
          remediation: `Add a uuid lease_epoch column (nullableField(codecs.uuid)) to "${qualifiedKey}" so claimQueueBatch stamps pg_catalog.uuidv7() and completeQueueItem fences on expectedLeaseEpoch.`,
        },
      );
    }
  }

  return descriptor as unknown as QueueTableDescriptor<
    TCols,
    TPk extends readonly (keyof TCols & string)[] ? TPk : OverlayQueuePkFor<TTables, TName>,
    OverlayQueueModeFor<TTables, TName>
  >;
}

function canonicalQueueStatusKey(pgType: string, encoded: unknown): string {
  const normType = pgType.trim().toLowerCase();
  if (typeof encoded === "string") {
    if (normType === "citext") {
      return `s:${encoded.toLowerCase()}`;
    }
    if (
      normType === "bpchar" ||
      normType === "char" ||
      normType === "character" ||
      /^character\(\d+\)$/.test(normType) ||
      /^char\(\d+\)$/.test(normType)
    ) {
      return `s:${encoded.replace(/ +$/u, "")}`;
    }
    return `s:${encoded}`;
  }
  return `v:${canonicalJsonStringify(encoded)}`;
}

function assertDistinctEncodedQueueStatuses(
  caller: string,
  statusBinding: ReturnType<typeof resolveStatusBinding>,
  entries: ReadonlyArray<readonly [label: string, raw: string]>,
): ReadonlyMap<string, unknown> {
  const encodedByLabel = new Map<string, unknown>();
  const seenKeyToLabel = new Map<string, readonly [string, string]>();
  for (const [label, raw] of entries) {
    const encoded = statusBinding.encode(raw);
    const key = canonicalQueueStatusKey(statusBinding.pgType, encoded);
    const prev = seenKeyToLabel.get(key);
    if (prev !== undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_OPTIONS",
        `${caller} requires distinct encoded lifecycle status values, but ${prev[0]} (${JSON.stringify(prev[1])}) and ${label} (${JSON.stringify(raw)}) encode to the same "${statusBinding.pgType}" value (${JSON.stringify(encoded)})`,
      );
    }
    seenKeyToLabel.set(key, [label, raw]);
    encodedByLabel.set(label, encoded);
  }
  return encodedByLabel;
}

function resolveStatusBinding(
  tbl: QueueTableLike,
  statusCol: string,
): {
  readonly pgType: string;
  readonly isSensitive: boolean;
  readonly encode: (val: string) => unknown;
  readonly sqlExpr: (colRef: string) => string;
  readonly decode: (raw: string) => string;
} {
  const colDef = Object.hasOwn(tbl.columns, statusCol) ? tbl.columns[statusCol] : undefined;
  if (colDef === undefined) {
    return {
      pgType: "text",
      isSensitive: false,
      encode: (v) => v,
      sqlExpr: (c) => `${c}::text`,
      decode: (raw) => raw,
    };
  }
  const pgType = assertPgTypeName(colDef.codec.pgType, `queue.${tbl.name}.${statusCol}`);
  return {
    pgType,
    isSensitive: colDef.isSensitive,
    encode: (v) => colDef.codec.encode(v),
    sqlExpr: (c) => colDef.codec.sqlExpr(c),
    decode: (raw) => String(colDef.codec.decode(raw)),
  };
}

function assertQueueTable(
  target: QueueTarget,
  tableName: string | undefined,
  requireCoalescing: boolean,
): QueueTableLike {
  let tbl: QueueTableLike;
  if (isQueueTableDescriptor(target)) {
    if (
      tableName !== undefined &&
      tableName !== target.name &&
      tableName !== `${target.schema}.${target.name}`
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_QUEUE_TABLE_MISMATCH",
        `Queue table "${tableName}" does not match descriptor "${target.schema}.${target.name}"`,
      );
    }
    tbl = target;
  } else {
    if (tableName === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        "Queue table name is required when targeting a Graph",
      );
    }
    const graphTbl = target.tables[tableName];
    if (graphTbl === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_TABLE",
        `Unknown queue table "${tableName}"`,
      );
    }
    tbl = graphTbl;
  }
  if (tbl.lifecycle.kind !== "queue") {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_QUEUE_TABLE",
      `Table "${tbl.name}" has lifecycle "${tbl.lifecycle.kind}", expected "queue"`,
    );
  }
  if (requireCoalescing) {
    const revColumn = "revColumn" in tbl.lifecycle ? tbl.lifecycle.revColumn : undefined;
    if (tbl.lifecycle.mode !== "coalescing" || revColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_NOT_COALESCING_QUEUE",
        `Table "${tbl.name}" is not declared as lifecycle: { kind: "queue", mode: "coalescing", revColumn }`,
      );
    }
  }
  return tbl;
}

async function sleepQueueRetryBackoff(attempt: number): Promise<void> {
  const capMs = Math.min(MAX_QUEUE_RETRY_BACKOFF_MS, 10 * (attempt + 1));
  const delayMs = Math.floor(Math.random() * capMs) + 1;
  await new Promise((resolve) => setTimeout(resolve, delayMs));
}

interface QueueExecEnvelopeOptions {
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

/**
 * Runs ONE queue statement inside an operation-owned `READ COMMITTED READ WRITE`
 * transaction: verified scope entry (folding optional `lock_timeout` and
 * `application_name` into 3 envelope RTTs), bounded pre-COMMIT retry on
 * `40001`/`40P01`/`55P03`/connection-loss releasing the connection before sleep,
 * `COMMIT` tag verification, and connection poisoning rules (`PGCxx`, fatal
 * timeouts and connection loss always destroy the connection).
 */
async function runQueueStatement<TRow, TOut = PgQueryResult<TRow>>(
  driver: PgDriver,
  scope: AnyScope,
  op: string,
  sql: string,
  params: readonly unknown[],
  redactedParams: readonly unknown[],
  decodeBeforeCommit: ((res: PgQueryResult<TRow>) => TOut) | undefined,
  envOptions: QueueExecEnvelopeOptions,
): Promise<{ readonly res: TOut; readonly metrics: RoundTripMetrics }> {
  const maxRetries = envOptions.maxRetries ?? 2;
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_MAX_RETRIES",
      `Queue operation "${op}" maxRetries must be a non-negative integer, got ${String(maxRetries)}`,
    );
  }
  const lockTimeoutMs = envOptions.lockTimeoutMs;
  if (lockTimeoutMs !== undefined && (!Number.isInteger(lockTimeoutMs) || lockTimeoutMs <= 0)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `Queue operation "${op}" lockTimeoutMs must be a positive integer, got ${String(lockTimeoutMs)}`,
    );
  }
  const applicationName = envOptions.applicationName;
  const onTrace = wrapTraceObserver(envOptions.onTrace);
  const onReleaseError = envOptions.onReleaseError;

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const RETRY_ATTEMPT = Symbol("pgcanon.queueRetry");

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let conn: PgLeasedConnection | undefined;
    const lease = new TxLeaseController();

    const attemptOutcome:
      | { readonly res: TOut; readonly metrics: RoundTripMetrics }
      | typeof RETRY_ATTEMPT = await (async () => {
      try {
        conn = await driver.connect();
        const plan = await prepareScopedTransaction(conn, scope, op, {
          readOnly: false,
          ticket: systemTicket,
          onEnvelopeQuery: onEnvelope,
          onTrace,
        });
        systemTicket = plan.ticket;

        onEnvelope();
        lease.markBeginDispatched();
        await conn.query(`${opComment(op)} BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE`);
        lease.markBeginConfirmed();

        onEnvelope();
        const entry = await enterScopeOnConn(conn, scope, op, onTrace, plan.ticket, {
          lockTimeoutMs,
          applicationName,
        });
        if (entry === null) {
          throw new PgCanonInvariantError(
            "PGCANON_SCOPE_ENTRY_FAILED",
            `Scope entry returned zero rows for queue operation "${op}"`,
          );
        }

        bodyRoundTrips += 1;
        onTrace?.({ operation: op, label: op, sql, redactedParams, phase: "body" });
        const rawRes = await conn.query<TRow>(sql, params);
        // Decode and validate returned rows BEFORE committing so codec or nullability
        // errors roll back the lease cleanly instead of stranding rows in `processing`.
        const decoded =
          decodeBeforeCommit !== undefined
            ? decodeBeforeCommit(rawRes)
            : (rawRes as unknown as TOut);

        onEnvelope();
        lease.markCommitDispatched();
        const commitRes = await conn.query("COMMIT");
        const commitOutcome = lease.reconcileCommitResult(commitRes.command);
        if (commitOutcome === "rolled_back") {
          throw new PgCanonInvariantError(
            "PGCANON_UNEXPECTED_COMMIT_TAG",
            `COMMIT for "${op}" answered command tag "ROLLBACK" (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
          );
        }
        if (commitOutcome === "unknown") {
          throw new PgCanonCommitUnknownError(
            op,
            `COMMIT for "${op}" returned missing or inconclusive command tag ${JSON.stringify(commitRes.command ?? null)} (expected "COMMIT"); durable outcome is unknown and the connection was destroyed`,
            { commandTag: commitRes.command },
          );
        }
        return { res: decoded, metrics: { envelopeRoundTrips, bodyRoundTrips } };
      } catch (error) {
        if (isPgCanonCommitUnknownError(error)) {
          lease.markPoisoned();
          throw error;
        }
        const breach = securityBreachToThrow(error);
        if (breach !== undefined) {
          lease.markPoisoned();
          throw breach;
        }
        let retryable = false;
        if (lease.isCommitDispatched) {
          const classification = classifyDispatchedCommitError(error);
          if (classification === "commit_unknown") {
            lease.markPoisoned();
            throw new PgCanonCommitUnknownError(
              op,
              `COMMIT for "${op}" failed after dispatch without a definitive PostgreSQL rollback response; durable outcome is unknown and the connection was destroyed: ${error instanceof Error ? error.message : String(error)}`,
              { cause: error },
            );
          }
          if (classification === "aborted_fatal") {
            lease.markPoisoned();
          } else {
            lease.markEnded();
          }
        } else if (isConnectionLossError(error)) {
          lease.markPoisoned();
          retryable = conn !== undefined;
        } else if (lease.isOpen && conn !== undefined) {
          if (isPgDatabaseError(error) && FATAL_TIMEOUT_CODES.has(error.code ?? "")) {
            lease.markPoisoned();
          } else {
            const activeConn = conn;
            await lease.rollbackSafe(async () => {
              await activeConn.query("ROLLBACK");
            });
          }
          if (
            isPgDatabaseError(error) &&
            (error.code === "40001" || error.code === "40P01" || error.code === "55P03")
          ) {
            retryable = true;
          }
        } else if (lease.phase !== "clean" && lease.phase !== "ended") {
          lease.markPoisoned();
        }
        if (retryable && attempt < maxRetries) {
          return RETRY_ATTEMPT;
        }
        if (
          op.startsWith("queue.claim.") &&
          isPgDatabaseError(error) &&
          error.code === "42501" &&
          classifyInsufficientPrivilege(error) === "misconfig"
        ) {
          const isTablePerm = /\bpermission denied for (?:table|relation)\b/i.test(error.message);
          throw new PgCanonInvariantError(
            "PGCANON_PRIVILEGE_MISCONFIG",
            isTablePerm
              ? `Queue claim "${op}" failed with PostgreSQL 42501 (${error.message}); claimQueueBatch binds system columns (tableoid, ctid) and requires table-level SELECT plus UPDATE on mutable delivery columns`
              : `Queue claim "${op}" failed with PostgreSQL 42501 privilege misconfiguration: ${error.message}`,
            {
              cause: error,
              remediation: isTablePerm
                ? "Grant table-level SELECT (not column-only SELECT) plus UPDATE on mutable delivery columns to the queue worker role."
                : "Verify table, column, and function EXECUTE grants for the queue worker role.",
            },
          );
        }
        throw error;
      } finally {
        safeReleaseConnection(conn, lease.shouldDestroy(), onReleaseError);
      }
    })();

    if (attemptOutcome !== RETRY_ATTEMPT) {
      return attemptOutcome;
    }
    await sleepQueueRetryBackoff(attempt);
  }

  throw new PgCanonInvariantError(
    "PGCANON_QUEUE_RETRY_EXHAUSTED",
    `Queue operation "${op}" exhausted retries`,
  );
}

export interface ClaimQueueBatchOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TSelect extends readonly (keyof TCols & string)[] | undefined =
    | readonly (keyof TCols & string)[]
    | undefined,
> {
  readonly scope: AnyScope;
  readonly limit: number;
  readonly leaseSeconds: number;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly unsafeAllowRevisionBlindMaxAttempts?: boolean | undefined;
  readonly maxAttempts?: bigint | number | undefined;
  readonly pendingStatus?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly selectColumns?: TSelect;
  readonly orderByColumns?: readonly (keyof TCols & string)[] | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

/** @internal Graph-target claim options retained for `@pgcanon/kernel`. */
export interface ClaimGraphQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly limit: number;
  readonly leaseSeconds: number;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly unsafeAllowRevisionBlindMaxAttempts?: boolean | undefined;
  readonly maxAttempts?: bigint | number | undefined;
  readonly pendingStatus?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly selectColumns?: readonly string[] | undefined;
  readonly orderByColumns?: readonly string[] | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

interface InternalClaimedEntry {
  readonly row: Readonly<Record<string, unknown>>;
  readonly claim: QueueClaim;
}

async function claimQueueBatchInternal(
  driver: PgDriver,
  target: QueueTarget,
  options: Omit<ClaimGraphQueueOptions, "table"> & { readonly table?: string | undefined },
): Promise<{
  readonly items: readonly InternalClaimedEntry[];
  readonly metrics: RoundTripMetrics;
}> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(target, options.table, false);
  const limit = options.limit;
  if (!Number.isInteger(limit) || limit < 1) {
    throw new PgCanonInvariantError("PGCANON_INVALID_LIMIT", `Queue limit must be >= 1`);
  }
  const MIN_QUEUE_LEASE_SECONDS = 0.001;
  const leaseSeconds = options.leaseSeconds;
  if (!Number.isFinite(leaseSeconds) || leaseSeconds < MIN_QUEUE_LEASE_SECONDS) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LEASE",
      `leaseSeconds must be a finite number >= ${MIN_QUEUE_LEASE_SECONDS} (1ms minimum so millisecond/microsecond timestamptz leases never round to zero), got ${String(leaseSeconds)}`,
    );
  }

  const statusCol = assertSqlIdentifier(
    options.statusColumn ?? tbl.statusColumn ?? "status",
    "statusCol",
  );
  const availCol = assertSqlIdentifier(
    options.availableAtColumn ?? tbl.availableAtColumn ?? "available_at",
    "availCol",
  );
  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.attemptsColumn !== undefined
        ? assertSqlIdentifier(tbl.attemptsColumn, "attemptsCol")
        : tbl.columns["attempts"] !== undefined
          ? "attempts"
          : undefined;
  const leaseEpochCol = resolveBoundQueueColumn(
    `${tbl.schema}.${tbl.name}`,
    "leaseEpochColumn",
    tbl.leaseEpochColumn,
    options.leaseEpochColumn,
    tbl.columns["lease_epoch"] !== undefined ? "lease_epoch" : undefined,
    "leaseEpochCol",
  );
  let maxAttemptsBigInt: bigint | undefined;
  if (options.maxAttempts !== undefined) {
    maxAttemptsBigInt = normalizeQueueIntegerParam(
      options.maxAttempts,
      "maxAttempts",
      1n,
      "PGCANON_INVALID_MAX_ATTEMPTS",
    );
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_MAX_ATTEMPTS",
        `Queue table "${tbl.name}" has no attempts column to enforce maxAttempts`,
      );
    }
  }
  const deliveredAtCol =
    options.deliveredAtColumn !== undefined
      ? assertSqlIdentifier(options.deliveredAtColumn, "deliveredAtCol")
      : tbl.deliveredAtColumn !== undefined
        ? assertSqlIdentifier(tbl.deliveredAtColumn, "deliveredAtCol")
        : tbl.columns["delivered_at"] !== undefined
          ? "delivered_at"
          : undefined;
  const coalescingRevCol =
    tbl.lifecycle.kind === "queue" &&
    tbl.lifecycle.mode === "coalescing" &&
    "revColumn" in tbl.lifecycle
      ? tbl.lifecycle.revColumn
      : undefined;
  const attemptedRevCol = resolveBoundQueueColumn(
    `${tbl.schema}.${tbl.name}`,
    "attemptedRevColumn",
    tbl.attemptedRevColumn,
    options.attemptedRevColumn,
    coalescingRevCol !== undefined && tbl.columns["attempted_rev"] !== undefined
      ? "attempted_rev"
      : undefined,
    "attemptedRevCol",
  );
  if (attemptedRevCol !== undefined && coalescingRevCol === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      `claimQueueBatch("${tbl.name}") cannot specify attemptedRevColumn on a non-coalescing queue`,
    );
  }
  if (
    coalescingRevCol !== undefined &&
    maxAttemptsBigInt !== undefined &&
    attemptedRevCol === undefined &&
    options.unsafeAllowRevisionBlindMaxAttempts !== true
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_COALESCING_REQUIRES_ATTEMPTED_REV",
      `claimQueueBatch("${tbl.name}") combines coalescing mode with maxAttempts without an attempted_rev / attemptedRevColumn; a worker crashing after exhausting attempts on an older revision would strand newer revisions (add attempted_rev, or pass unsafeAllowRevisionBlindMaxAttempts: true if every enqueue resets attempts = 0)`,
    );
  }
  validateResolvedQueueRoles(`${tbl.schema}.${tbl.name}`, tbl.columns, {
    primaryKey: tbl.primaryKey,
    statusColumn: statusCol,
    availableAtColumn: availCol,
    attemptsColumn: attemptsCol,
    leaseEpochColumn: leaseEpochCol,
    revColumn: coalescingRevCol,
    attemptedRevColumn: attemptedRevCol,
    deliveredAtColumn: deliveredAtCol,
  });
  const pendingStatus = assertNonEmptyQueueStatus(
    options.pendingStatus ?? tbl.statuses?.pending ?? "pending",
    "pendingStatus",
  );
  const processingStatus = assertNonEmptyQueueStatus(
    options.processingStatus ?? tbl.statuses?.processing ?? "processing",
    "processingStatus",
  );
  const statusBinding = resolveStatusBinding(tbl, statusCol);
  const encodedStatuses = assertDistinctEncodedQueueStatuses(
    `claimQueueBatch("${tbl.name}")`,
    statusBinding,
    [
      ["pendingStatus", pendingStatus],
      ["processingStatus", processingStatus],
    ],
  );
  const pkCols = tbl.primaryKey.map((c) => assertSqlIdentifier(c, "pkCol"));
  if (options.orderByColumns !== undefined && options.orderByColumns.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${tbl.name}") orderByColumns must not be empty`,
    );
  }
  const orderCols = (options.orderByColumns ?? [availCol, ...pkCols]).map((c) =>
    assertSqlIdentifier(c, "orderCol"),
  );
  const onTrace = options.onTrace !== undefined ? options.onTrace.bind(options) : undefined;
  const onReleaseError =
    options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined;
  if (options.selectColumns !== undefined && options.selectColumns.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${tbl.name}") selectColumns must not be empty`,
    );
  }
  const rawSelectCols =
    options.selectColumns !== undefined ? [...options.selectColumns] : Object.keys(tbl.columns);
  if (rawSelectCols.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${tbl.name}") requires at least one selectable column`,
    );
  }
  const resolvedSelectCols = Object.freeze(
    rawSelectCols.map((c) => {
      const colDef = Object.hasOwn(tbl.columns, c) ? tbl.columns[c] : undefined;
      if (colDef === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_COLUMN",
          `Unknown column "${tbl.name}.${c}"`,
        );
      }
      const quoted = quoteDoubleIdent(assertSqlIdentifier(c, "retCol"));
      return Object.freeze({
        name: c,
        quoted,
        codec: colDef.codec,
        isNullable: colDef.isNullable === true,
      });
    }),
  );

  const qSchema = quoteDoubleIdent(assertSqlIdentifier(tbl.schema, "queueSchema"));
  const qTable = quoteDoubleIdent(assertSqlIdentifier(tbl.name, "queueTable"));
  const qStatusCol = quoteDoubleIdent(statusCol);
  const qAvailCol = quoteDoubleIdent(availCol);
  const qAttemptsCol = attemptsCol !== undefined ? quoteDoubleIdent(attemptsCol) : undefined;
  const qLeaseEpochCol = leaseEpochCol !== undefined ? quoteDoubleIdent(leaseEpochCol) : undefined;
  const qRevCol =
    coalescingRevCol !== undefined
      ? quoteDoubleIdent(assertSqlIdentifier(coalescingRevCol, "revCol"))
      : undefined;
  const qAttemptedRevCol =
    attemptedRevCol !== undefined ? quoteDoubleIdent(attemptedRevCol) : undefined;
  const qDeliveredAtCol =
    deliveredAtCol !== undefined ? quoteDoubleIdent(deliveredAtCol) : undefined;
  const qOrderCols = orderCols.map((c) => quoteDoubleIdent(c));

  const usedAliases = new Set(resolvedSelectCols.map((c) => c.name));
  const reserveAlias = (base: string): string => {
    let alias = base;
    while (usedAliases.has(alias)) {
      alias += "_";
    }
    usedAliases.add(alias);
    return alias;
  };
  const availTypeAlias = reserveAlias("__pgcanon_avail_pg_type");
  const inhCheckAlias = reserveAlias("__pgcanon_has_inh_children");
  const leaseColCheckAlias = reserveAlias("__pgcanon_has_phys_lease_epoch");

  // Always fetch internal claim-handle columns (PK + leaseEpoch + attempts + rev)
  // even when caller's `selectColumns` only projects payload columns.
  const claimRequiredNames: string[] = [...pkCols];
  if (leaseEpochCol !== undefined && !claimRequiredNames.includes(leaseEpochCol)) {
    claimRequiredNames.push(leaseEpochCol);
  }
  if (attemptsCol !== undefined && !claimRequiredNames.includes(attemptsCol)) {
    claimRequiredNames.push(attemptsCol);
  }
  if (coalescingRevCol !== undefined && !claimRequiredNames.includes(coalescingRevCol)) {
    claimRequiredNames.push(coalescingRevCol);
  }
  const selectedNameSet = new Set(resolvedSelectCols.map((c) => c.name));
  const extraClaimCols: readonly {
    readonly colName: string;
    readonly alias: string;
    readonly quotedCol: string;
    readonly quotedAlias: string;
    readonly codec: AnyPgCodec;
    readonly isNullable: boolean;
  }[] = claimRequiredNames
    .filter((colName) => !selectedNameSet.has(colName))
    .map((colName, idx) => {
      const colDef = Object.hasOwn(tbl.columns, colName) ? tbl.columns[colName] : undefined;
      if (colDef === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_COLUMN",
          `Queue "${tbl.schema}.${tbl.name}" claim column "${colName}" is not declared in columns`,
        );
      }
      const alias = reserveAlias(`__pgcanon_claim_${idx}`);
      return Object.freeze({
        colName,
        alias,
        quotedCol: quoteDoubleIdent(assertSqlIdentifier(colName, "claimCol")),
        quotedAlias: quoteDoubleIdent(alias),
        codec: colDef.codec,
        isNullable: colDef.isNullable === true,
      });
    });

  const returningParts = [
    `(SELECT pg_type FROM _pgcanon_avail_col) AS ${quoteDoubleIdent(availTypeAlias)}`,
    `(SELECT has_non_partition_children FROM _pgcanon_avail_col) AS ${quoteDoubleIdent(inhCheckAlias)}`,
    ...(leaseEpochCol === undefined
      ? [
          `(SELECT has_physical_lease_epoch FROM _pgcanon_avail_col) AS ${quoteDoubleIdent(leaseColCheckAlias)}`,
        ]
      : []),
    ...resolvedSelectCols.map((col) => `${col.codec.sqlExpr(`t.${col.quoted}`)} AS ${col.quoted}`),
    ...extraClaimCols.map(
      (col) => `${col.codec.sqlExpr(`t.${col.quotedCol}`)} AS ${col.quotedAlias}`,
    ),
  ];

  const params = new ParamCollector();
  const pSchemaName = params.add(tbl.schema, "text", false);
  const pTableName = params.add(tbl.name, "text", false);
  const pAvailColName = params.add(availCol, "text", false);
  const pPending = params.add(
    encodedStatuses.get("pendingStatus"),
    statusBinding.pgType,
    statusBinding.isSensitive,
  );
  const pProcessing = params.add(
    encodedStatuses.get("processingStatus"),
    statusBinding.pgType,
    statusBinding.isSensitive,
  );
  const pMaxAttempts =
    maxAttemptsBigInt !== undefined && attemptsCol !== undefined
      ? addAttemptsParam(
          params,
          tbl.columns,
          attemptsCol,
          maxAttemptsBigInt,
          "maxAttempts",
          "PGCANON_INVALID_MAX_ATTEMPTS",
        )
      : undefined;
  const pLease = params.add(leaseSeconds, "double precision", false);
  const pLimit = params.add(limit, "integer", false);

  const hasRevisionAwareAttempts =
    qAttemptsCol !== undefined && qAttemptedRevCol !== undefined && qRevCol !== undefined;
  const leaseEpochIsUuid =
    leaseEpochCol !== undefined && isUuidLeaseEpochColumn(tbl.columns, leaseEpochCol);
  const setParts = [
    `${qStatusCol} = ${pProcessing}`,
    `${qAvailCol} = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ${pLease})`,
    ...(hasRevisionAwareAttempts
      ? [
          `${qAttemptsCol} = CASE WHEN ${qAttemptedRevCol} IS DISTINCT FROM ${qRevCol} THEN 1 ELSE ${qAttemptsCol} + 1 END`,
          `${qAttemptedRevCol} = ${qRevCol}`,
        ]
      : [
          ...(qAttemptsCol !== undefined ? [`${qAttemptsCol} = ${qAttemptsCol} + 1`] : []),
          ...(qAttemptedRevCol !== undefined && qRevCol !== undefined
            ? [`${qAttemptedRevCol} = ${qRevCol}`]
            : []),
        ]),
    ...(qLeaseEpochCol !== undefined
      ? [
          leaseEpochIsUuid
            ? `${qLeaseEpochCol} = pg_catalog.uuidv7()`
            : `${qLeaseEpochCol} = ${qLeaseEpochCol} + 1`,
        ]
      : []),
  ];

  const op = `queue.claim.${tbl.name}`;
  const sql = [
    opComment(op),
    `WITH _pgcanon_avail_col AS (`,
    `  SELECT pg_catalog.format_type(a.atttypid, a.atttypmod) AS pg_type,`,
    `         EXISTS (`,
    `           SELECT 1`,
    `             FROM pg_catalog.pg_inherits i`,
    `             JOIN pg_catalog.pg_class ch ON ch.oid = i.inhrelid`,
    `            WHERE i.inhparent = c.oid`,
    `              AND NOT ch.relispartition`,
    `         )::text AS has_non_partition_children,`,
    `         EXISTS (`,
    `           SELECT 1`,
    `             FROM pg_catalog.pg_attribute la`,
    `            WHERE la.attrelid = c.oid`,
    `              AND la.attname = 'lease_epoch'`,
    `              AND la.attnum > 0`,
    `              AND NOT la.attisdropped`,
    `         )::text AS has_physical_lease_epoch`,
    `    FROM pg_catalog.pg_namespace n`,
    `    JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid`,
    `    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid`,
    `   WHERE n.nspname = ${pSchemaName}`,
    `     AND c.relname = ${pTableName}`,
    `     AND a.attname = ${pAvailColName}`,
    `     AND a.attnum > 0`,
    `     AND NOT a.attisdropped`,
    `),`,
    `claimed AS (`,
    `  SELECT tableoid AS _pgcanon_tableoid, ctid AS _pgcanon_ctid`,
    `    FROM ${qSchema}.${qTable}`,
    `   WHERE ${qStatusCol} IN (${pPending}, ${pProcessing})`,
    `     AND ${qAvailCol} <= pg_catalog.clock_timestamp()`,
    ...(qDeliveredAtCol !== undefined ? [`     AND ${qDeliveredAtCol} IS NULL`] : []),
    ...(pMaxAttempts !== undefined && qAttemptsCol !== undefined
      ? hasRevisionAwareAttempts
        ? [
            `     AND (${qAttemptsCol} < ${pMaxAttempts} OR ${qAttemptedRevCol} IS DISTINCT FROM ${qRevCol})`,
          ]
        : [`     AND ${qAttemptsCol} < ${pMaxAttempts}`]
      : []),
    `   ORDER BY ${qOrderCols.map((c) => `${c} ASC`).join(", ")}`,
    `   LIMIT ${pLimit}`,
    `     FOR NO KEY UPDATE SKIP LOCKED`,
    `)`,
    `UPDATE ${qSchema}.${qTable} t`,
    `   SET ${setParts.join(", ")}`,
    `  FROM claimed c`,
    ` WHERE t.tableoid = c._pgcanon_tableoid`,
    `   AND t.ctid = c._pgcanon_ctid`,
    `RETURNING ${returningParts.join(", ")}`,
  ].join("\n");

  const enforceDescriptorNullability = isQueueTableDescriptor(target);
  const { res: items, metrics } = await runQueueStatement<
    Readonly<Record<string, string | null>>,
    readonly InternalClaimedEntry[]
  >(
    driver,
    validScope,
    op,
    sql,
    params.params,
    params.redactedParams,
    (res) => {
      if (res.rows.length > limit) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `claimQueueBatch("${tbl.schema}.${tbl.name}") updated ${res.rows.length} rows exceeding limit=${limit}; rolling back lease`,
        );
      }
      return res.rows.map((raw) => {
        if (Object.hasOwn(raw, inhCheckAlias)) {
          const hasInh = raw[inhCheckAlias];
          if (hasInh === "t" || hasInh === "true") {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED",
              `Queue "${tbl.schema}.${tbl.name}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back lease`,
            );
          }
        }
        if (leaseEpochCol === undefined && Object.hasOwn(raw, leaseColCheckAlias)) {
          const hasPhysLease = raw[leaseColCheckAlias];
          if (hasPhysLease === "t" || hasPhysLease === "true") {
            throw new PgCanonInvariantError(
              "PGCANON_UNBOUND_LEASE_EPOCH_COLUMN",
              `Queue "${tbl.schema}.${tbl.name}" has a physical "lease_epoch" column in PostgreSQL that was omitted from the queue descriptor; rolling back lease so claim fencing cannot be silently bypassed`,
              {
                remediation: `Include lease_epoch in defineQueue / queueFromOverlay columns (and declare leaseEpochColumn in SemanticOverlay) so claimQueueBatch stamps and completes with expectedLeaseEpoch.`,
              },
            );
          }
        }
        if (Object.hasOwn(raw, availTypeAlias)) {
          validateQueueLeaseTimestampColumn(
            `${tbl.schema}.${tbl.name}`,
            availCol,
            raw[availTypeAlias],
          );
        }
        const decoded: Record<string, unknown> = {};
        for (const col of resolvedSelectCols) {
          const v = Object.hasOwn(raw, col.name) ? raw[col.name] : undefined;
          if (v === null || v === undefined) {
            if (enforceDescriptorNullability && !col.isNullable) {
              throw new PgCanonInvariantError(
                "PGCANON_QUEUE_NULL_COLUMN",
                `Queue column "${tbl.schema}.${tbl.name}.${col.name}" returned SQL NULL but was not declared with nullableField(...)`,
                {
                  remediation: `Wrap "${col.name}" in nullableField(...) inside defineQueue / queueFromOverlay if SQL NULL is valid.`,
                },
              );
            }
            defineOwnDataProp(decoded, col.name, null);
          } else {
            defineOwnDataProp(decoded, col.name, col.codec.decode(v));
          }
        }

        const extraDecoded = new Map<string, unknown>();
        for (const extra of extraClaimCols) {
          const v = Object.hasOwn(raw, extra.alias) ? raw[extra.alias] : undefined;
          if (v === null || v === undefined) {
            if (!extra.isNullable) {
              throw new PgCanonInvariantError(
                "PGCANON_QUEUE_NULL_COLUMN",
                `Queue claim column "${tbl.schema}.${tbl.name}.${extra.colName}" returned SQL NULL`,
              );
            }
            extraDecoded.set(extra.colName, null);
          } else {
            extraDecoded.set(extra.colName, extra.codec.decode(v));
          }
        }

        const readClaimCol = (colName: string): unknown =>
          Object.hasOwn(decoded, colName) ? decoded[colName] : extraDecoded.get(colName);

        const claimKey: Record<string, unknown> = {};
        for (const pkCol of pkCols) {
          const pkVal = readClaimCol(pkCol);
          if (pkVal === null || pkVal === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue primary key column "${tbl.schema}.${tbl.name}.${pkCol}" returned SQL NULL`,
            );
          }
          defineOwnDataProp(claimKey, pkCol, pkVal);
        }

        let claimLeaseEpoch: bigint | number | string | undefined;
        if (leaseEpochCol !== undefined) {
          const val = readClaimCol(leaseEpochCol);
          if (typeof val === "bigint" || typeof val === "number" || typeof val === "string") {
            claimLeaseEpoch = val;
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue leaseEpochColumn "${tbl.schema}.${tbl.name}.${leaseEpochCol}" returned non-scalar or NULL value after claim`,
            );
          }
        }

        let claimAttempts: bigint | number | undefined;
        if (attemptsCol !== undefined) {
          const val = readClaimCol(attemptsCol);
          if (typeof val === "bigint" || typeof val === "number") {
            claimAttempts = val;
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue attemptsColumn "${tbl.schema}.${tbl.name}.${attemptsCol}" returned non-integer or NULL value after claim`,
            );
          }
        }

        let claimRev: bigint | undefined;
        if (coalescingRevCol !== undefined) {
          const val = readClaimCol(coalescingRevCol);
          if (typeof val === "bigint") {
            claimRev = val;
          } else if (typeof val === "number" && Number.isSafeInteger(val)) {
            claimRev = BigInt(val);
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Coalescing queue revColumn "${tbl.schema}.${tbl.name}.${coalescingRevCol}" returned invalid or NULL value after claim`,
            );
          }
        }

        const claim: QueueClaim = Object.freeze({
          key: Object.freeze(claimKey),
          ...(claimLeaseEpoch !== undefined ? { leaseEpoch: claimLeaseEpoch } : {}),
          ...(claimAttempts !== undefined ? { attempts: claimAttempts } : {}),
          ...(claimRev !== undefined ? { rev: claimRev } : {}),
        });

        return Object.freeze({ row: decoded, claim });
      });
    },
    {
      maxRetries: options.maxRetries,
      lockTimeoutMs: options.lockTimeoutMs,
      applicationName: options.applicationName,
      onTrace,
      onReleaseError,
    },
  );
  return { items, metrics };
}

/**
 * Claims up to `limit` claimable queue items using `FOR NO KEY UPDATE SKIP LOCKED`:
 * `pending` rows that are due AND `processing` rows whose lease expired
 * (`available_at <= now()`, i.e. a crashed/stalled worker), excluding delivered
 * rows (`delivered_at IS NULL` when declared). Advances `available_at` by
 * `leaseSeconds`, stamps/increments the lease fence, and **commits** the lease
 * before returning `{ row, claim }` items so external I/O never holds open
 * transactions.
 */
export async function claimQueueBatch<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
  const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: ClaimQueueBatchOptions<TCols, TSelect>,
): Promise<{
  readonly items: readonly ClaimedQueueItem<
    ClaimedQueueRowOf<TCols, TSelect>,
    QueueKeyOf<TCols, TPk>,
    TMode
  >[];
  readonly metrics: RoundTripMetrics;
}> {
  const result = await claimQueueBatchInternal(driver, queue, options);
  return result as unknown as {
    readonly items: readonly ClaimedQueueItem<
      ClaimedQueueRowOf<TCols, TSelect>,
      QueueKeyOf<TCols, TPk>,
      TMode
    >[];
    readonly metrics: RoundTripMetrics;
  };
}

/** @internal Graph-target claim adapter retained for private `@pgcanon/kernel`. */
export async function claimGraphQueueBatch(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: ClaimGraphQueueOptions,
): Promise<{
  readonly items: readonly Readonly<Record<string, unknown>>[];
  readonly metrics: RoundTripMetrics;
}> {
  const { items, metrics } = await claimQueueBatchInternal(driver, graph, options);
  return { items: items.map((entry) => entry.row), metrics };
}

export interface CompleteCoalescingResult {
  readonly updated: boolean;
  readonly statusAfter?: string;
  readonly revAfter?: bigint;
  readonly requeued: boolean;
  readonly metrics: RoundTripMetrics;
}

export interface CompleteQueueResult {
  readonly updated: boolean;
  readonly statusAfter?: string;
  readonly deliveredAt?: PgInstant | null;
  readonly updatedAt?: PgInstant | null;
  readonly metrics: RoundTripMetrics;
}

export interface CompleteStandardQueueCommonOptions {
  readonly scope: AnyScope;
  readonly outcome: "delivered" | "failed" | "retry";
  readonly retryDelaySeconds?: number | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly lastError?: string | null | undefined;
  readonly doneStatus?: string | undefined;
  readonly failedStatus?: string | undefined;
  readonly pendingStatus?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly unsafeAllowUnfenced?: boolean | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export type CompleteStandardQueueOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> =
  | (CompleteStandardQueueCommonOptions & {
      readonly claim: QueueClaim<QueueKeyOf<TCols, TPk>, "standard">;
      readonly key?: undefined;
      readonly expectedLeaseEpoch?: undefined;
      readonly expectedAttempts?: undefined;
    })
  | (CompleteStandardQueueCommonOptions & {
      readonly claim?: undefined;
      readonly key: QueueKeyOf<TCols, TPk>;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
    });

export interface CompleteCoalescingQueueCommonOptions {
  readonly scope: AnyScope;
  readonly doneStatus?: string | undefined;
  readonly pendingStatus?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly unsafeAllowUnfenced?: boolean | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export type CompleteCoalescingQueueOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> =
  | (CompleteCoalescingQueueCommonOptions & {
      readonly claim: QueueClaim<QueueKeyOf<TCols, TPk>, "coalescing">;
      readonly key?: undefined;
      readonly claimedRev?: undefined;
      readonly expectedLeaseEpoch?: undefined;
      readonly expectedAttempts?: undefined;
    })
  | (CompleteCoalescingQueueCommonOptions & {
      readonly claim?: undefined;
      readonly key: QueueKeyOf<TCols, TPk>;
      readonly claimedRev: bigint | number;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
    });

export type CompleteQueueItemOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TMode extends QueueMode = QueueMode,
> = TMode extends "coalescing"
  ? CompleteCoalescingQueueOptions<TCols, TPk>
  : CompleteStandardQueueOptions<TCols, TPk>;

export type CompleteQueueItemResult<TMode extends QueueMode = QueueMode> =
  TMode extends "coalescing" ? CompleteCoalescingResult : CompleteQueueResult;

/** @internal Graph-target standard completion options retained for `@pgcanon/kernel`. */
export interface CompleteGraphQueueOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly key: Readonly<Record<string, unknown>>;
  readonly status?: "delivered" | "failed" | "pending" | (string & {}) | undefined;
  readonly outcome?: "delivered" | "failed" | "retry" | undefined;
  readonly doneStatus?: string | undefined;
  readonly failedStatus?: string | undefined;
  readonly pendingStatus?: string | undefined;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly expectedLeaseEpoch?: bigint | number | string | undefined;
  readonly expectedAttempts?: bigint | number | undefined;
  readonly unsafeAllowUnfenced?: boolean | undefined;
  readonly retryDelaySeconds?: number | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly lastError?: string | null | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

/** @internal Graph-target coalescing completion options retained for `@pgcanon/kernel`. */
export interface CompleteGraphCoalescingOptions {
  readonly table: string;
  readonly scope: AnyScope;
  readonly key: Readonly<Record<string, unknown>>;
  readonly claimedRev: bigint | number;
  readonly statusColumn?: string | undefined;
  readonly availableAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly doneStatus?: string | undefined;
  readonly pendingStatus?: string | undefined;
  readonly processingStatus?: string | undefined;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly expectedLeaseEpoch?: bigint | number | string | undefined;
  readonly expectedAttempts?: bigint | number | undefined;
  readonly unsafeAllowUnfenced?: boolean | undefined;
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

/** @internal Graph-target coalescing result preserving legacy `found` for `@pgcanon/kernel`. */
export interface CompleteGraphCoalescingResult extends CompleteCoalescingResult {
  readonly found: boolean;
}

function unpackClaimHandle(
  options: {
    readonly claim?: QueueClaim | undefined;
    readonly key?: Readonly<Record<string, unknown>> | undefined;
    readonly claimedRev?: bigint | number | undefined;
    readonly expectedLeaseEpoch?: bigint | number | string | undefined;
    readonly expectedAttempts?: bigint | number | undefined;
  },
  hasLeaseEpochCol: boolean,
  isCoalescing: boolean,
): {
  readonly key: Readonly<Record<string, unknown>>;
  readonly claimedRev?: bigint | number | undefined;
  readonly expectedLeaseEpoch?: bigint | number | string | undefined;
  readonly expectedAttempts?: bigint | number | undefined;
} {
  if (options.claim === undefined) {
    if (options.key === undefined || typeof options.key !== "object" || options.key === null) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        "completeQueueItem requires either `claim` (from claimQueueBatch) or `key`",
      );
    }
    return {
      key: options.key,
      claimedRev: options.claimedRev,
      expectedLeaseEpoch: options.expectedLeaseEpoch,
      expectedAttempts: options.expectedAttempts,
    };
  }

  if (
    options.key !== undefined ||
    options.claimedRev !== undefined ||
    options.expectedLeaseEpoch !== undefined ||
    options.expectedAttempts !== undefined
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      "completeQueueItem cannot combine `claim` with manual `key`, `claimedRev`, `expectedLeaseEpoch`, or `expectedAttempts`",
    );
  }
  const claim = options.claim;
  if (
    typeof claim !== "object" ||
    claim === null ||
    typeof claim.key !== "object" ||
    claim.key === null
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      "completeQueueItem received an invalid `claim` object",
    );
  }
  if (isCoalescing && claim.rev === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CLAIMED_REV",
      "Coalescing completeQueueItem requires `claim.rev` (pass the claim returned by claimQueueBatch on this coalescing queue)",
    );
  }
  return {
    key: claim.key,
    claimedRev: isCoalescing ? claim.rev : undefined,
    expectedLeaseEpoch: hasLeaseEpochCol ? claim.leaseEpoch : undefined,
    expectedAttempts: !hasLeaseEpochCol ? claim.attempts : undefined,
  };
}

async function completeCoalescingInternal(
  driver: PgDriver,
  target: QueueTarget,
  options:
    | CompleteGraphCoalescingOptions
    | (CompleteCoalescingQueueOptions & { readonly table?: string | undefined }),
): Promise<CompleteCoalescingResult> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(target, options.table, true);
  if ("outcome" in options && (options as { readonly outcome?: unknown }).outcome !== undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `Coalescing queue "${tbl.name}" does not accept \`outcome\`; completion deterministically marks done when rev matches or requeues when newer revisions arrived`,
    );
  }
  const revColName =
    tbl.lifecycle.kind === "queue" && "revColumn" in tbl.lifecycle
      ? tbl.lifecycle.revColumn
      : undefined;
  if (revColName === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_COALESCING_QUEUE",
      `Missing revColumn on "${tbl.name}"`,
    );
  }

  const revCol = assertSqlIdentifier(revColName, "revCol");
  const statusCol = assertSqlIdentifier(
    options.statusColumn ?? tbl.statusColumn ?? "status",
    "statusCol",
  );
  const availCol = assertSqlIdentifier(
    options.availableAtColumn ?? tbl.availableAtColumn ?? "available_at",
    "availCol",
  );
  const updatedAtCol =
    options.updatedAtColumn !== undefined
      ? assertSqlIdentifier(options.updatedAtColumn, "updatedAtCol")
      : tbl.updatedAtColumn !== undefined
        ? assertSqlIdentifier(tbl.updatedAtColumn, "updatedAtCol")
        : tbl.columns["updated_at"] !== undefined
          ? "updated_at"
          : undefined;

  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.attemptsColumn !== undefined
        ? assertSqlIdentifier(tbl.attemptsColumn, "attemptsCol")
        : tbl.columns["attempts"] !== undefined
          ? "attempts"
          : undefined;
  const leaseEpochCol = resolveBoundQueueColumn(
    `${tbl.schema}.${tbl.name}`,
    "leaseEpochColumn",
    tbl.leaseEpochColumn,
    options.leaseEpochColumn,
    tbl.columns["lease_epoch"] !== undefined ? "lease_epoch" : undefined,
    "leaseEpochCol",
  );
  const unpacked = unpackClaimHandle(
    options as {
      readonly claim?: QueueClaim | undefined;
      readonly key?: Readonly<Record<string, unknown>> | undefined;
      readonly claimedRev?: bigint | number | undefined;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
    },
    leaseEpochCol !== undefined,
    true,
  );
  const leaseEpochIsUuid =
    leaseEpochCol !== undefined && isUuidLeaseEpochColumn(tbl.columns, leaseEpochCol);
  let expectedLeaseEpochParam:
    | { readonly paramValue: string; readonly pgType: "uuid" | "smallint" | "integer" | "bigint" }
    | undefined;
  if (unpacked.expectedLeaseEpoch !== undefined) {
    if (leaseEpochCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no leaseEpochColumn to fence completion on`,
      );
    }
    expectedLeaseEpochParam = normalizeExpectedLeaseEpochParam(
      unpacked.expectedLeaseEpoch,
      leaseEpochIsUuid,
      tbl.columns,
      leaseEpochCol,
    );
  } else if (leaseEpochCol !== undefined && options.unsafeAllowUnfenced !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on coalescing queue "${tbl.name}" requires expectedLeaseEpoch (or a claim handle from claimQueueBatch) because column "${leaseEpochCol}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  } else if (leaseEpochCol === undefined && options.unsafeAllowUnfenced !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on coalescing queue "${tbl.name}" requires a monotonic lease_epoch column (leaseEpochColumn) because attempts resets to 0 on done and can collide across claim cycles (add lease_epoch + pass claim/expectedLeaseEpoch, or pass unsafeAllowUnfenced: true explicitly)`,
    );
  }
  let expectedAttemptsBigInt: bigint | undefined;
  if (unpacked.expectedAttempts !== undefined) {
    expectedAttemptsBigInt = normalizeQueueIntegerParam(
      unpacked.expectedAttempts,
      "expectedAttempts",
      0n,
      "PGCANON_INVALID_LEASE_FENCE",
    );
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no attempts column to fence completion on`,
      );
    }
  }

  const attemptedRevCol =
    tbl.attemptedRevColumn !== undefined
      ? assertSqlIdentifier(tbl.attemptedRevColumn, "attemptedRevCol")
      : tbl.columns["attempted_rev"] !== undefined
        ? "attempted_rev"
        : undefined;

  validateResolvedQueueRoles(`${tbl.schema}.${tbl.name}`, tbl.columns, {
    primaryKey: tbl.primaryKey,
    statusColumn: statusCol,
    availableAtColumn: availCol,
    attemptsColumn: attemptsCol,
    leaseEpochColumn: leaseEpochCol,
    revColumn: revCol,
    attemptedRevColumn: attemptedRevCol,
    updatedAtColumn: updatedAtCol,
  });

  const doneStatus = assertNonEmptyQueueStatus(
    options.doneStatus ?? tbl.statuses?.done ?? "done",
    "doneStatus",
  );
  const pendingStatus = assertNonEmptyQueueStatus(
    options.pendingStatus ?? tbl.statuses?.pending ?? "pending",
    "pendingStatus",
  );
  const processingStatus = assertNonEmptyQueueStatus(
    options.processingStatus ?? tbl.statuses?.processing ?? "processing",
    "processingStatus",
  );
  const statusBinding = resolveStatusBinding(tbl, statusCol);
  const encodedStatuses = assertDistinctEncodedQueueStatuses(
    `completeQueueItem("${tbl.name}")`,
    statusBinding,
    [
      ["doneStatus", doneStatus],
      ["pendingStatus", pendingStatus],
      ["processingStatus", processingStatus],
    ],
  );

  const qSchema = quoteDoubleIdent(assertSqlIdentifier(tbl.schema, "queueSchema"));
  const qTable = quoteDoubleIdent(assertSqlIdentifier(tbl.name, "queueTable"));
  const qRevCol = quoteDoubleIdent(revCol);
  const qStatusCol = quoteDoubleIdent(statusCol);
  const qAvailCol = quoteDoubleIdent(availCol);
  const qUpdatedAtCol = updatedAtCol !== undefined ? quoteDoubleIdent(updatedAtCol) : undefined;
  const qAttemptsCol = attemptsCol !== undefined ? quoteDoubleIdent(attemptsCol) : undefined;
  const qLeaseEpochCol = leaseEpochCol !== undefined ? quoteDoubleIdent(leaseEpochCol) : undefined;

  const onTrace = options.onTrace !== undefined ? options.onTrace.bind(options) : undefined;
  const onReleaseError =
    options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined;
  const params = new ParamCollector();
  const pClaimedRev = addClaimedRevParam(params, tbl.columns, revCol, unpacked.claimedRev);
  const pDone = params.add(
    encodedStatuses.get("doneStatus"),
    statusBinding.pgType,
    statusBinding.isSensitive,
  );
  const pPending = params.add(
    encodedStatuses.get("pendingStatus"),
    statusBinding.pgType,
    statusBinding.isSensitive,
  );

  const whereParts: string[] = [];
  for (const pkCol of tbl.primaryKey) {
    const val = Object.hasOwn(unpacked.key, pkCol) ? unpacked.key[pkCol] : undefined;
    const colDef = Object.hasOwn(tbl.columns, pkCol) ? tbl.columns[pkCol] : undefined;
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeQueueItem requires primary key column "${tbl.name}.${pkCol}"`,
      );
    }
    const pKey = params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive);
    whereParts.push(`${quoteDoubleIdent(assertSqlIdentifier(pkCol, "pkKey"))} = ${pKey}`);
  }
  whereParts.push(
    `${qStatusCol} = ${params.add(encodedStatuses.get("processingStatus"), statusBinding.pgType, statusBinding.isSensitive)}`,
  );
  if (expectedLeaseEpochParam !== undefined && qLeaseEpochCol !== undefined) {
    whereParts.push(
      `${qLeaseEpochCol} = ${params.add(expectedLeaseEpochParam.paramValue, expectedLeaseEpochParam.pgType, isColumnSensitive(tbl.columns, leaseEpochCol))}`,
    );
  }
  if (
    expectedAttemptsBigInt !== undefined &&
    qAttemptsCol !== undefined &&
    attemptsCol !== undefined
  ) {
    whereParts.push(
      `${qAttemptsCol} = ${addAttemptsParam(params, tbl.columns, attemptsCol, expectedAttemptsBigInt, "expectedAttempts", "PGCANON_INVALID_LEASE_FENCE")}`,
    );
  }

  const setParts = [
    `${qStatusCol} = CASE WHEN ${qRevCol} = ${pClaimedRev} THEN ${pDone} ELSE ${pPending} END`,
    ...(qAttemptsCol !== undefined ? [`${qAttemptsCol} = 0`] : []),
    `${qAvailCol} = CASE WHEN ${qRevCol} = ${pClaimedRev} THEN ${qAvailCol} ELSE pg_catalog.clock_timestamp() END`,
    ...(qUpdatedAtCol !== undefined ? [`${qUpdatedAtCol} = pg_catalog.now()`] : []),
  ];

  const pInhSchemaCoal = params.add(tbl.schema, "text", false);
  const pInhTableCoal = params.add(tbl.name, "text", false);
  const op = `queue.complete_coalescing.${tbl.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${qSchema}.${qTable}`,
    `   SET ${setParts.join(",\n       ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${statusBinding.sqlExpr(qStatusCol)} AS status_after, ${qRevCol}::text AS rev_after, (${qRevCol} <> ${pClaimedRev})::text AS was_requeued, (SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid JOIN pg_catalog.pg_inherits i ON i.inhparent = c.oid JOIN pg_catalog.pg_class ch ON ch.oid = i.inhrelid WHERE n.nspname = ${pInhSchemaCoal} AND c.relname = ${pInhTableCoal} AND NOT ch.relispartition)::text) AS "__pgcanon_has_inh_children"`,
  ].join("\n");

  type DecodedCoalescing =
    | { readonly updated: false; readonly requeued: false }
    | {
        readonly updated: true;
        readonly statusAfter: string;
        readonly revAfter: bigint;
        readonly requeued: boolean;
      };
  const { res, metrics } = await runQueueStatement<
    {
      readonly status_after: string | null;
      readonly rev_after: string | null;
      readonly was_requeued?: string | null;
      readonly __pgcanon_has_inh_children?: string | null;
    },
    DecodedCoalescing
  >(
    driver,
    validScope,
    op,
    sql,
    params.params,
    params.redactedParams,
    (raw) => {
      if (raw.rows.length > 1) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `completeQueueItem("${tbl.schema}.${tbl.name}") matched ${raw.rows.length} rows for a single logical key (expected at most 1); rolling back completion`,
        );
      }
      const row = raw.rows[0];
      if (row === undefined) {
        return { updated: false, requeued: false };
      }
      if (
        Object.hasOwn(row, "__pgcanon_has_inh_children") &&
        (row.__pgcanon_has_inh_children === "t" || row.__pgcanon_has_inh_children === "true")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED",
          `Queue "${tbl.schema}.${tbl.name}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back completion`,
        );
      }
      if (typeof row.status_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Coalescing queue "${tbl.schema}.${tbl.name}.${statusCol}" returned SQL NULL on completion`,
        );
      }
      if (typeof row.rev_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Coalescing queue "${tbl.schema}.${tbl.name}.${revCol}" returned SQL NULL on completion`,
        );
      }
      const revAfter = parsePgBigInt(row.rev_after, "rev_after");
      const statusAfter = statusBinding.decode(row.status_after);
      const requeued =
        row.was_requeued !== undefined && row.was_requeued !== null
          ? row.was_requeued === "t" || row.was_requeued === "true"
          : statusAfter === pendingStatus;
      return {
        updated: true,
        statusAfter,
        revAfter,
        requeued,
      };
    },
    {
      maxRetries: options.maxRetries,
      lockTimeoutMs: options.lockTimeoutMs,
      applicationName: options.applicationName,
      onTrace,
      onReleaseError,
    },
  );
  return { ...res, metrics };
}

async function completeStandardInternal(
  driver: PgDriver,
  target: QueueTarget,
  options:
    | CompleteGraphQueueOptions
    | (CompleteStandardQueueOptions & { readonly table?: string | undefined }),
  allowLegacyStatusOption: boolean,
): Promise<CompleteQueueResult> {
  const validScope = assertValidScope(options.scope);
  const tbl = assertQueueTable(target, options.table, false);
  if (tbl.lifecycle.kind === "queue" && tbl.lifecycle.mode === "coalescing") {
    throw new PgCanonInvariantError(
      "PGCANON_USE_COMPLETE_COALESCING",
      `Queue table "${tbl.name}" uses mode: "coalescing"; complete with coalescing options (claim or key + claimedRev).`,
    );
  }

  const doneStatus = assertNonEmptyQueueStatus(
    options.doneStatus ?? tbl.statuses?.done ?? "delivered",
    "doneStatus",
  );
  const failedStatus = assertNonEmptyQueueStatus(
    options.failedStatus ?? tbl.statuses?.failed ?? "failed",
    "failedStatus",
  );
  const pendingStatus = assertNonEmptyQueueStatus(
    options.pendingStatus ?? tbl.statuses?.pending ?? "pending",
    "pendingStatus",
  );
  const processingStatus = assertNonEmptyQueueStatus(
    options.processingStatus ?? tbl.statuses?.processing ?? "processing",
    "processingStatus",
  );
  if (
    doneStatus === pendingStatus ||
    doneStatus === failedStatus ||
    doneStatus === processingStatus ||
    failedStatus === pendingStatus ||
    failedStatus === processingStatus ||
    pendingStatus === processingStatus
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `completeQueueItem("${tbl.name}") requires distinct lifecycle status values (got done=${JSON.stringify(doneStatus)}, failed=${JSON.stringify(failedStatus)}, pending=${JSON.stringify(pendingStatus)}, processing=${JSON.stringify(processingStatus)})`,
    );
  }

  const legacyStatus = allowLegacyStatusOption && "status" in options ? options.status : undefined;
  if (
    !allowLegacyStatusOption &&
    "status" in options &&
    (options as { readonly status?: unknown }).status !== undefined
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      `completeQueueItem on descriptor "${tbl.name}" uses \`outcome: "delivered" | "failed" | "retry"\` (configure custom status strings via defineQueue({ statuses: { done, failed, pending, processing } }) or doneStatus/failedStatus/pendingStatus)`,
    );
  }
  if (
    (legacyStatus === undefined && options.outcome === undefined) ||
    (legacyStatus !== undefined && options.outcome !== undefined)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      allowLegacyStatusOption
        ? "completeQueueItem requires exactly one of `status` or `outcome`"
        : 'completeQueueItem requires `outcome` ("delivered" | "failed" | "retry")',
    );
  }
  let nextStatus: string;
  let isDone: boolean;
  if (options.outcome !== undefined) {
    switch (options.outcome) {
      case "delivered":
        nextStatus = doneStatus;
        isDone = true;
        break;
      case "failed":
        nextStatus = failedStatus;
        isDone = false;
        break;
      case "retry":
        nextStatus = pendingStatus;
        isDone = false;
        break;
      default:
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_QUEUE_OUTCOME",
          `Invalid queue completion outcome ${JSON.stringify(options.outcome)}; expected "delivered", "failed", or "retry"`,
        );
    }
  } else {
    const rawStatus = assertNonEmptyQueueStatus(legacyStatus, "status");
    nextStatus =
      rawStatus === "delivered"
        ? doneStatus
        : rawStatus === "failed"
          ? failedStatus
          : rawStatus === "pending"
            ? pendingStatus
            : rawStatus;
    isDone = rawStatus === "delivered" || nextStatus === doneStatus;
  }

  const statusCol = assertSqlIdentifier(
    options.statusColumn ?? tbl.statusColumn ?? "status",
    "statusCol",
  );
  const availCol =
    options.availableAtColumn !== undefined
      ? assertSqlIdentifier(options.availableAtColumn, "availCol")
      : tbl.availableAtColumn !== undefined
        ? assertSqlIdentifier(tbl.availableAtColumn, "availCol")
        : tbl.columns["available_at"] !== undefined || options.retryDelaySeconds !== undefined
          ? "available_at"
          : undefined;
  const deliveredAtCol =
    options.deliveredAtColumn !== undefined
      ? assertSqlIdentifier(options.deliveredAtColumn, "deliveredAtCol")
      : tbl.deliveredAtColumn !== undefined
        ? assertSqlIdentifier(tbl.deliveredAtColumn, "deliveredAtCol")
        : tbl.columns["delivered_at"] !== undefined
          ? "delivered_at"
          : undefined;
  const updatedAtCol =
    options.updatedAtColumn !== undefined
      ? assertSqlIdentifier(options.updatedAtColumn, "updatedAtCol")
      : tbl.updatedAtColumn !== undefined
        ? assertSqlIdentifier(tbl.updatedAtColumn, "updatedAtCol")
        : tbl.columns["updated_at"] !== undefined
          ? "updated_at"
          : undefined;
  const attemptsCol =
    options.attemptsColumn !== undefined
      ? assertSqlIdentifier(options.attemptsColumn, "attemptsCol")
      : tbl.attemptsColumn !== undefined
        ? assertSqlIdentifier(tbl.attemptsColumn, "attemptsCol")
        : tbl.columns["attempts"] !== undefined
          ? "attempts"
          : undefined;
  const leaseEpochCol = resolveBoundQueueColumn(
    `${tbl.schema}.${tbl.name}`,
    "leaseEpochColumn",
    tbl.leaseEpochColumn,
    options.leaseEpochColumn,
    tbl.columns["lease_epoch"] !== undefined ? "lease_epoch" : undefined,
    "leaseEpochCol",
  );
  const lastErrorCol =
    options.lastErrorColumn !== undefined
      ? assertSqlIdentifier(options.lastErrorColumn, "lastErrorCol")
      : tbl.lastErrorColumn !== undefined
        ? assertSqlIdentifier(tbl.lastErrorColumn, "lastErrorCol")
        : options.lastError !== undefined && tbl.columns["last_error"] !== undefined
          ? "last_error"
          : undefined;
  if (options.lastError !== undefined && lastErrorCol === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_COLUMN",
      `completeQueueItem("${tbl.name}") received \`lastError\` but no \`lastErrorColumn\` (or "last_error" column) is declared`,
      {
        remediation:
          'Declare a "last_error" column (or `lastErrorColumn`) on the queue descriptor, or pass `lastErrorColumn` explicitly.',
      },
    );
  }
  validateResolvedQueueRoles(`${tbl.schema}.${tbl.name}`, tbl.columns, {
    primaryKey: tbl.primaryKey,
    statusColumn: statusCol,
    availableAtColumn: availCol,
    attemptsColumn: attemptsCol,
    leaseEpochColumn: leaseEpochCol,
    deliveredAtColumn: deliveredAtCol,
    updatedAtColumn: updatedAtCol,
    lastErrorColumn: lastErrorCol,
  });

  const unpacked = unpackClaimHandle(
    options as {
      readonly claim?: QueueClaim | undefined;
      readonly key?: Readonly<Record<string, unknown>> | undefined;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
    },
    leaseEpochCol !== undefined,
    false,
  );
  const leaseEpochIsUuid =
    leaseEpochCol !== undefined && isUuidLeaseEpochColumn(tbl.columns, leaseEpochCol);
  let expectedLeaseEpochParam:
    | { readonly paramValue: string; readonly pgType: "uuid" | "smallint" | "integer" | "bigint" }
    | undefined;
  if (unpacked.expectedLeaseEpoch !== undefined) {
    if (leaseEpochCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no leaseEpochColumn to fence completion on`,
      );
    }
    expectedLeaseEpochParam = normalizeExpectedLeaseEpochParam(
      unpacked.expectedLeaseEpoch,
      leaseEpochIsUuid,
      tbl.columns,
      leaseEpochCol,
    );
  } else if (leaseEpochCol !== undefined && options.unsafeAllowUnfenced !== true) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${tbl.name}" requires expectedLeaseEpoch (or a claim handle from claimQueueBatch) because column "${leaseEpochCol}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  }
  let expectedAttemptsBigInt: bigint | undefined;
  if (unpacked.expectedAttempts !== undefined) {
    expectedAttemptsBigInt = normalizeQueueIntegerParam(
      unpacked.expectedAttempts,
      "expectedAttempts",
      0n,
      "PGCANON_INVALID_LEASE_FENCE",
    );
    if (attemptsCol === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${tbl.name}" has no attempts column to fence completion on`,
      );
    }
  } else if (
    attemptsCol !== undefined &&
    expectedLeaseEpochParam === undefined &&
    options.unsafeAllowUnfenced !== true
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${tbl.name}" requires expectedAttempts (or a claim handle from claimQueueBatch) because column "${attemptsCol}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  } else if (
    leaseEpochCol === undefined &&
    attemptsCol === undefined &&
    options.unsafeAllowUnfenced !== true
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${tbl.name}" cannot fence completion because neither lease_epoch nor attempts is declared (add a fence column or pass unsafeAllowUnfenced: true explicitly)`,
    );
  }
  const retryDelaySeconds = options.retryDelaySeconds;
  const lastError = options.lastError;
  const onTrace = options.onTrace !== undefined ? options.onTrace.bind(options) : undefined;
  const onReleaseError =
    options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined;
  if (
    retryDelaySeconds !== undefined &&
    (!Number.isFinite(retryDelaySeconds) ||
      retryDelaySeconds < 0 ||
      (retryDelaySeconds > 0 && retryDelaySeconds < 0.001))
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RETRY_DELAY",
      `retryDelaySeconds must be 0 or a finite number >= 0.001 (1ms minimum so positive delays never round to zero), got ${String(retryDelaySeconds)}`,
    );
  }

  const qSchema = quoteDoubleIdent(assertSqlIdentifier(tbl.schema, "queueSchema"));
  const qTable = quoteDoubleIdent(assertSqlIdentifier(tbl.name, "queueTable"));
  const qStatusCol = quoteDoubleIdent(statusCol);
  const qAvailCol = availCol !== undefined ? quoteDoubleIdent(availCol) : undefined;
  const qDeliveredAtCol =
    deliveredAtCol !== undefined ? quoteDoubleIdent(deliveredAtCol) : undefined;
  const qUpdatedAtCol = updatedAtCol !== undefined ? quoteDoubleIdent(updatedAtCol) : undefined;
  const qAttemptsCol = attemptsCol !== undefined ? quoteDoubleIdent(attemptsCol) : undefined;
  const qLeaseEpochCol = leaseEpochCol !== undefined ? quoteDoubleIdent(leaseEpochCol) : undefined;

  const statusBinding = resolveStatusBinding(tbl, statusCol);
  const activeRoleLabel =
    options.outcome === "delivered"
      ? "doneStatus"
      : options.outcome === "failed"
        ? "failedStatus"
        : options.outcome === "retry"
          ? "pendingStatus"
          : legacyStatus === "delivered"
            ? "doneStatus"
            : legacyStatus === "failed"
              ? "failedStatus"
              : legacyStatus === "pending"
                ? "pendingStatus"
                : undefined;
  const strictStatusEntries: [string, string][] = [["processingStatus", processingStatus]];
  const optionalDefaultEntries: [string, string][] = [];
  const registerRole = (label: string, raw: string, explicit: boolean): void => {
    if (explicit || activeRoleLabel === label) {
      strictStatusEntries.push([label, raw]);
    } else {
      optionalDefaultEntries.push([label, raw]);
    }
  };
  registerRole(
    "doneStatus",
    doneStatus,
    options.doneStatus !== undefined || tbl.statuses?.done !== undefined,
  );
  registerRole(
    "failedStatus",
    failedStatus,
    options.failedStatus !== undefined || tbl.statuses?.failed !== undefined,
  );
  registerRole(
    "pendingStatus",
    pendingStatus,
    options.pendingStatus !== undefined || tbl.statuses?.pending !== undefined,
  );
  for (const [label, raw] of optionalDefaultEntries) {
    try {
      statusBinding.encode(raw);
      strictStatusEntries.push([label, raw]);
    } catch {
      // Unused omitted default outside this custom enum/codec domain; skip safely.
    }
  }
  const encodedStatuses = assertDistinctEncodedQueueStatuses(
    `completeQueueItem("${tbl.name}")`,
    statusBinding,
    strictStatusEntries,
  );
  const encodedProcessingStatus = encodedStatuses.get("processingStatus");
  const encodedNextStatus =
    activeRoleLabel !== undefined && encodedStatuses.has(activeRoleLabel)
      ? encodedStatuses.get(activeRoleLabel)
      : statusBinding.encode(nextStatus);
  if (
    canonicalQueueStatusKey(statusBinding.pgType, encodedNextStatus) ===
    canonicalQueueStatusKey(statusBinding.pgType, encodedProcessingStatus)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `completeQueueItem("${tbl.name}") target status ${JSON.stringify(nextStatus)} encodes identically to processingStatus ${JSON.stringify(processingStatus)}`,
    );
  }
  const params = new ParamCollector();
  const setParts = [
    `${qStatusCol} = ${params.add(encodedNextStatus, statusBinding.pgType, statusBinding.isSensitive)}`,
  ];
  if (isDone && qDeliveredAtCol !== undefined) {
    setParts.push(`${qDeliveredAtCol} = pg_catalog.now()`);
  }
  if (qUpdatedAtCol !== undefined) {
    setParts.push(`${qUpdatedAtCol} = pg_catalog.now()`);
  }
  if (retryDelaySeconds !== undefined && qAvailCol !== undefined) {
    const pDelay = params.add(retryDelaySeconds, "double precision", false);
    setParts.push(
      `${qAvailCol} = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ${pDelay})`,
    );
  }
  if (lastErrorCol !== undefined && lastError !== undefined) {
    // Always redact lastError in trace events: delivery failure strings frequently
    // contain downstream response bodies, tokens, PII, or connection strings.
    const errCol = quoteDoubleIdent(lastErrorCol);
    setParts.push(`${errCol} = ${params.add(lastError, "text", true)}`);
  }

  const whereParts: string[] = [];
  for (const pkCol of tbl.primaryKey) {
    const val = Object.hasOwn(unpacked.key, pkCol) ? unpacked.key[pkCol] : undefined;
    const colDef = Object.hasOwn(tbl.columns, pkCol) ? tbl.columns[pkCol] : undefined;
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeQueueItem requires primary key column "${tbl.name}.${pkCol}"`,
      );
    }
    whereParts.push(
      `${quoteDoubleIdent(assertSqlIdentifier(pkCol, "pkKey"))} = ${params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive)}`,
    );
  }
  whereParts.push(
    `${qStatusCol} = ${params.add(encodedProcessingStatus, statusBinding.pgType, statusBinding.isSensitive)}`,
  );
  if (expectedLeaseEpochParam !== undefined && qLeaseEpochCol !== undefined) {
    whereParts.push(
      `${qLeaseEpochCol} = ${params.add(expectedLeaseEpochParam.paramValue, expectedLeaseEpochParam.pgType, isColumnSensitive(tbl.columns, leaseEpochCol))}`,
    );
  }
  if (
    expectedAttemptsBigInt !== undefined &&
    qAttemptsCol !== undefined &&
    attemptsCol !== undefined
  ) {
    whereParts.push(
      `${qAttemptsCol} = ${addAttemptsParam(params, tbl.columns, attemptsCol, expectedAttemptsBigInt, "expectedAttempts", "PGCANON_INVALID_LEASE_FENCE")}`,
    );
  }

  const checkAvailTypeOnRetry =
    retryDelaySeconds !== undefined && availCol !== undefined && qAvailCol !== undefined;
  const pMetaSchema = params.add(tbl.schema, "text", false);
  const pMetaTable = params.add(tbl.name, "text", false);
  const pRetryAvailCol = checkAvailTypeOnRetry ? params.add(availCol, "text", false) : undefined;
  const returningParts = [
    `${statusBinding.sqlExpr(qStatusCol)} AS status_after`,
    ...(qDeliveredAtCol !== undefined
      ? [`app.canonical_instant(${qDeliveredAtCol}) AS delivered_at`]
      : []),
    ...(qUpdatedAtCol !== undefined
      ? [`app.canonical_instant(${qUpdatedAtCol}) AS updated_at`]
      : []),
    `(SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid JOIN pg_catalog.pg_inherits i ON i.inhparent = c.oid JOIN pg_catalog.pg_class ch ON ch.oid = i.inhrelid WHERE n.nspname = ${pMetaSchema} AND c.relname = ${pMetaTable} AND NOT ch.relispartition)::text) AS "__pgcanon_has_inh_children"`,
    ...(checkAvailTypeOnRetry && pRetryAvailCol !== undefined
      ? [
          `(SELECT pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid WHERE n.nspname = ${pMetaSchema} AND c.relname = ${pMetaTable} AND a.attname = ${pRetryAvailCol} AND a.attnum > 0 AND NOT a.attisdropped) AS "__pgcanon_avail_pg_type"`,
        ]
      : []),
  ];

  const op = `queue.complete.${tbl.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${qSchema}.${qTable}`,
    `   SET ${setParts.join(", ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${returningParts.join(", ")}`,
  ].join("\n");

  type DecodedComplete =
    | { readonly updated: false }
    | {
        readonly updated: true;
        readonly statusAfter: string;
        readonly deliveredAt?: PgInstant | null;
        readonly updatedAt?: PgInstant | null;
      };
  const { res, metrics } = await runQueueStatement<
    {
      readonly status_after: string | null;
      readonly delivered_at?: string | null;
      readonly updated_at?: string | null;
      readonly __pgcanon_avail_pg_type?: string | null;
      readonly __pgcanon_has_inh_children?: string | null;
    },
    DecodedComplete
  >(
    driver,
    validScope,
    op,
    sql,
    params.params,
    params.redactedParams,
    (raw) => {
      if (raw.rows.length > 1) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `completeQueueItem("${tbl.schema}.${tbl.name}") matched ${raw.rows.length} rows for a single logical key (expected at most 1); rolling back completion`,
        );
      }
      const row = raw.rows[0];
      if (row === undefined) {
        return { updated: false };
      }
      if (
        Object.hasOwn(row, "__pgcanon_has_inh_children") &&
        (row.__pgcanon_has_inh_children === "t" || row.__pgcanon_has_inh_children === "true")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED",
          `Queue "${tbl.schema}.${tbl.name}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back completion`,
        );
      }
      if (
        checkAvailTypeOnRetry &&
        availCol !== undefined &&
        Object.hasOwn(row, "__pgcanon_avail_pg_type")
      ) {
        validateQueueLeaseTimestampColumn(
          `${tbl.schema}.${tbl.name}`,
          availCol,
          row.__pgcanon_avail_pg_type,
        );
      }
      if (typeof row.status_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Queue "${tbl.schema}.${tbl.name}.${statusCol}" returned SQL NULL on completion`,
        );
      }
      return {
        updated: true,
        statusAfter: statusBinding.decode(row.status_after),
        ...(deliveredAtCol !== undefined
          ? {
              deliveredAt:
                row.delivered_at === null || row.delivered_at === undefined
                  ? null
                  : assertCanonicalPgInstant(row.delivered_at, deliveredAtCol),
            }
          : {}),
        ...(updatedAtCol !== undefined
          ? {
              updatedAt:
                row.updated_at === null || row.updated_at === undefined
                  ? null
                  : assertCanonicalPgInstant(row.updated_at, updatedAtCol),
            }
          : {}),
      };
    },
    {
      maxRetries: options.maxRetries,
      lockTimeoutMs: options.lockTimeoutMs,
      applicationName: options.applicationName,
      onTrace,
      onReleaseError,
    },
  );
  return { ...res, metrics };
}

/**
 * Completes or requeues a LEASED queue item after external delivery I/O finishes.
 * Handles both `"standard"` queues (requiring `outcome: "delivered" | "failed" | "retry"`)
 * and `"coalescing"` queues (revision-checked CAS on `revColumn`). Pass `claim`
 * directly from `claimQueueBatch`, or pass manual `key` + fence for cross-process
 * completion. Returns `updated: false` for stale workers.
 */
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, "coalescing">,
  options: CompleteCoalescingQueueOptions<TCols, TPk>,
): Promise<CompleteCoalescingResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, "standard">,
  options: CompleteStandardQueueOptions<TCols, TPk>,
): Promise<CompleteQueueResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: CompleteQueueItemOptions<TCols, TPk, TMode>,
): Promise<CompleteQueueItemResult<TMode>>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  driver: PgDriver,
  queue: QueueTableDescriptor<TCols, TPk, QueueMode>,
  options: CompleteStandardQueueOptions<TCols, TPk> | CompleteCoalescingQueueOptions<TCols, TPk>,
): Promise<CompleteQueueResult | CompleteCoalescingResult> {
  if (queue.lifecycle.mode === "coalescing") {
    return await completeCoalescingInternal(
      driver,
      queue,
      options as CompleteCoalescingQueueOptions<TCols, TPk>,
    );
  }
  return await completeStandardInternal(
    driver,
    queue,
    options as CompleteStandardQueueOptions<TCols, TPk>,
    false,
  );
}

/** @internal Graph-target standard completion adapter retained for private `@pgcanon/kernel`. */
export async function completeGraphQueueItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphQueueOptions,
): Promise<CompleteQueueResult> {
  return await completeStandardInternal(driver, graph, options, true);
}

/** @internal Graph-target coalescing completion adapter retained for private `@pgcanon/kernel`. */
export async function completeGraphCoalescingItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphCoalescingOptions,
): Promise<CompleteGraphCoalescingResult> {
  const res = await completeCoalescingInternal(driver, graph, options);
  return { ...res, found: res.updated };
}
