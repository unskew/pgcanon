/**
 * Core invariant: Pure, zero-I/O queue descriptor definitions (`defineQueue`,
 * `queueFromOverlay`) validating the complete physical column layout, fencing
 * contract, and distinct encoded lifecycle status values upfront so a queue
 * descriptor can never commit a claim that fails on completion.
 */

import {
  type AnyPgCodec,
  assertValidCodec,
  canonicalJsonStringify,
  type OutputShapeField,
  type OutputShapeSpec,
  type OutputValueOf,
  type OverlayTableSpec,
  PgCanonInvariantError,
  type SemanticOverlay,
} from "@pgcanon/core";
import {
  assertPgTypeName,
  assertSqlIdentifier,
  defineOwnDataProp,
  extractStrictPlainEntries,
  isReversibleQueuePkPgType,
  normalizeQueueMode,
  QUEUE_INTEGER_PG_TYPES,
  resolveOverlayTableKey,
  validateCoalescingAttemptedRevCompatibility,
  validateQueueColumnRoleDisjointness,
  validateQueueLeaseTimestampColumn,
  validateQueueLifecycleFieldCompatibility,
} from "@pgcanon/core/internal";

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
   * Optional monotonic bigint or non-repeating `uuid` (`gen_random_uuid()`) lease-generation column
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
  /**
   * Explicitly opt into an unfenced queue descriptor without `lease_epoch` (or
   * `attempts` on standard queues). Disabled by default so a misconfigured queue
   * fails fast at `defineQueue` time instead of committing uncompletable leases.
   */
  readonly unsafeAllowUnfenced?: boolean | undefined;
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
  readonly unsafeAllowUnfenced?: boolean | undefined;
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

type SelectedColumnsOf<
  TCols extends OutputShapeSpec,
  TSelect extends readonly string[],
> = number extends TSelect["length"]
  ? Partial<Pick<OutputValueOf<TCols>, TSelect[number] & keyof OutputValueOf<TCols>>>
  : string extends TSelect[number]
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
            >;

/** Decoded row type projected into `item.row` by `claimQueueBatch`. */
export type ClaimedQueueRowOf<
  TCols extends OutputShapeSpec,
  TSelect extends readonly string[] | undefined = undefined,
> = TSelect extends readonly string[] ? SelectedColumnsOf<TCols, TSelect> : OutputValueOf<TCols>;

/** Typed primary-key map expected by `completeQueueItem` (distributes across unions and dynamic arrays). */
export type QueueKeyOf<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
> = TPk extends readonly string[]
  ? string extends TPk[number]
    ? Readonly<Record<string, unknown>>
    : SelectedColumnsOf<TCols, TPk>
  : never;

export type QueueFenceKind = "lease_epoch" | "attempts" | "unfenced";

/** Canonical queue identity stamped on every `QueueClaim` to prevent cross-queue completion bugs. */
export interface QueueClaimIdentity<TMode extends QueueMode = QueueMode> {
  readonly schema: string;
  readonly table: string;
  readonly mode: TMode;
  readonly fence: QueueFenceKind;
  readonly primaryKey: readonly string[];
  readonly statusColumn: string;
  readonly processingStatus: string;
  readonly fenceColumn?: string | undefined;
  readonly revColumn?: string | undefined;
}

/**
 * Self-contained lease claim handle returned alongside `row` by `claimQueueBatch`.
 * Always carries queue identity, primary key, lease fence (`leaseEpoch` / `attempts`),
 * and coalescing `rev` even when `selectColumns` only selects payload columns.
 */
export type QueueClaim<
  TKey extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TMode extends QueueMode = QueueMode,
> = TMode extends "coalescing"
  ? {
      readonly queue: QueueClaimIdentity<"coalescing">;
      readonly key: TKey;
      readonly leaseEpoch?: bigint | number | string | undefined;
      readonly attempts?: bigint | number | undefined;
      readonly rev: bigint;
    }
  : {
      readonly queue: QueueClaimIdentity<"standard">;
      readonly key: TKey;
      readonly leaseEpoch?: bigint | number | string | undefined;
      readonly attempts?: bigint | number | undefined;
      readonly rev?: undefined;
    };

/** Completion-ready batch entry returned by `claimQueueBatch`. */
export interface ClaimedQueueItem<
  TRow extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TKey extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
  TMode extends QueueMode = QueueMode,
> {
  readonly row: TRow;
  readonly claim: QueueClaim<TKey, TMode>;
}

export function isQueueTableDescriptor(target: unknown): target is QueueTableDescriptor {
  return (
    typeof target === "object" &&
    target !== null &&
    "kind" in target &&
    (target as { readonly kind?: unknown }).kind === "pgcanon.queue"
  );
}

export interface QueueStatusBinding {
  readonly pgType: string;
  readonly isSensitive: boolean;
  readonly encode: (val: string) => unknown;
  readonly sqlExpr: (colRef: string) => string;
  readonly decode: (raw: string) => string;
}

export interface ResolvedQueueContract {
  readonly schema: string;
  readonly name: string;
  readonly qualified: string;
  readonly mode: QueueMode;
  readonly primaryKey: readonly string[];
  readonly statusColumn: string;
  readonly availableAtColumn: string;
  readonly attemptsColumn?: string | undefined;
  readonly leaseEpochColumn?: string | undefined;
  readonly leaseEpochIsUuid: boolean;
  readonly revColumn?: string | undefined;
  readonly attemptedRevColumn?: string | undefined;
  readonly deliveredAtColumn?: string | undefined;
  readonly updatedAtColumn?: string | undefined;
  readonly lastErrorColumn?: string | undefined;
  readonly fence: QueueFenceKind;
  readonly unsafeAllowUnfenced: boolean;
  readonly pendingStatus: string;
  readonly processingStatus: string;
  readonly doneStatus: string;
  readonly failedStatus: string;
  readonly statusBinding: QueueStatusBinding;
  readonly encodedPending: unknown;
  readonly encodedProcessing: unknown;
  readonly encodedDone: unknown;
  readonly hasEncodedFailed: boolean;
  readonly encodedFailed?: unknown;
}

export function isColumnSensitive(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string | undefined,
): boolean {
  if (colName === undefined || !Object.hasOwn(columns, colName)) return false;
  return columns[colName]?.isSensitive === true;
}

export function assertIntegerQueueColumn(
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

export function assertNonNullIntegerQueueColumn(
  columns: Readonly<Record<string, QueueColumnDef>>,
  colName: string,
  roleLabel: string,
  schema: string,
  name: string,
  missingCode: string,
): void {
  assertIntegerQueueColumn(columns, colName, roleLabel, schema, name, missingCode, false);
}

export function isUuidLeaseEpochColumn(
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

export function assertLeaseEpochQueueColumn(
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

export function validateResolvedQueueRoles(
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

export function canonicalQueueStatusKey(pgType: string, encoded: unknown): string {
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

export function assertDistinctEncodedQueueStatuses(
  caller: string,
  statusBinding: QueueStatusBinding,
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

export function resolveStatusBinding(
  columns: Readonly<Record<string, QueueColumnDef>>,
  tableName: string,
  statusCol: string,
): QueueStatusBinding {
  const colDef = Object.hasOwn(columns, statusCol) ? columns[statusCol] : undefined;
  if (colDef === undefined) {
    return {
      pgType: "text",
      isSensitive: false,
      encode: (v) => v,
      sqlExpr: (c) => `${c}::text`,
      decode: (raw) => raw,
    };
  }
  const pgType = assertPgTypeName(colDef.codec.pgType, `queue.${tableName}.${statusCol}`);
  return {
    pgType,
    isSensitive: colDef.isSensitive,
    encode: (v) => colDef.codec.encode(v),
    sqlExpr: (c) => colDef.codec.sqlExpr(c),
    decode: (raw) => String(colDef.codec.decode(raw)),
  };
}

export function assertNonEmptyQueueStatus(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      `Queue ${label} must be a non-empty string, got ${JSON.stringify(value)}`,
    );
  }
  return value;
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

/**
 * Resolves and validates the complete claim + completion contract for a queue
 * descriptor (column layout, lease fencing requirement, and distinct encoded
 * lifecycle statuses). Called both inside `defineQueue` and before any claim or
 * completion statement so uncompletable leases can never be committed.
 */
export function resolveQueueContract(
  tbl: QueueTableDescriptor,
  options?: { readonly skipDoneStatusValidation?: boolean | undefined },
): ResolvedQueueContract {
  const schema = assertSqlIdentifier(tbl.schema, "queue.schema");
  const name = assertSqlIdentifier(tbl.name, "queue.table");
  const qualified = `${schema}.${name}`;
  if (tbl.lifecycle.kind !== "queue") {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_QUEUE_TABLE",
      `Table "${qualified}" has lifecycle "${String((tbl.lifecycle as { kind?: unknown }).kind)}", expected "queue"`,
    );
  }

  const mode = normalizeQueueMode(tbl.lifecycle.mode, qualified);
  const revColumn =
    mode === "coalescing" && "revColumn" in tbl.lifecycle
      ? assertSqlIdentifier(tbl.lifecycle.revColumn, "queue.revColumn")
      : undefined;
  if (mode === "coalescing" && revColumn === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_COALESCING_QUEUE",
      `Coalescing queue "${qualified}" requires revColumn`,
    );
  }

  const statusColumn = assertSqlIdentifier(tbl.statusColumn ?? "status", "queue.statusColumn");
  const availableAtColumn = assertSqlIdentifier(
    tbl.availableAtColumn ?? "available_at",
    "queue.availableAtColumn",
  );
  const attemptsColumn =
    tbl.attemptsColumn !== undefined
      ? assertSqlIdentifier(tbl.attemptsColumn, "queue.attemptsColumn")
      : Object.hasOwn(tbl.columns, "attempts")
        ? "attempts"
        : undefined;
  const leaseEpochColumn =
    tbl.leaseEpochColumn !== undefined
      ? assertSqlIdentifier(tbl.leaseEpochColumn, "queue.leaseEpochColumn")
      : Object.hasOwn(tbl.columns, "lease_epoch")
        ? "lease_epoch"
        : undefined;
  const attemptedRevColumn =
    tbl.attemptedRevColumn !== undefined
      ? assertSqlIdentifier(tbl.attemptedRevColumn, "queue.attemptedRevColumn")
      : mode === "coalescing" && Object.hasOwn(tbl.columns, "attempted_rev")
        ? "attempted_rev"
        : undefined;
  const deliveredAtColumn =
    tbl.deliveredAtColumn !== undefined
      ? assertSqlIdentifier(tbl.deliveredAtColumn, "queue.deliveredAtColumn")
      : Object.hasOwn(tbl.columns, "delivered_at")
        ? "delivered_at"
        : undefined;
  const updatedAtColumn =
    tbl.updatedAtColumn !== undefined
      ? assertSqlIdentifier(tbl.updatedAtColumn, "queue.updatedAtColumn")
      : Object.hasOwn(tbl.columns, "updated_at")
        ? "updated_at"
        : undefined;
  const lastErrorColumn =
    tbl.lastErrorColumn !== undefined
      ? assertSqlIdentifier(tbl.lastErrorColumn, "queue.lastErrorColumn")
      : Object.hasOwn(tbl.columns, "last_error")
        ? "last_error"
        : undefined;

  if (attemptedRevColumn !== undefined && mode !== "coalescing") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_SPEC",
      `Queue "${qualified}" cannot specify attemptedRevColumn when mode is "standard"`,
    );
  }

  const primaryKey = tbl.primaryKey.map((c) => assertSqlIdentifier(c, "queue.primaryKey"));
  if (primaryKey.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_PK",
      `Queue "${qualified}" must declare at least one primary key column`,
    );
  }
  for (const pkCol of primaryKey) {
    const pkDef = Object.hasOwn(tbl.columns, pkCol) ? tbl.columns[pkCol] : undefined;
    if (pkDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNKNOWN_COLUMN",
        `Primary key column "${qualified}.${pkCol}" is not declared in columns`,
      );
    }
    if (!isReversibleQueuePkPgType(pkDef.codec.pgType)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_PK",
        `Queue "${qualified}" primary key column "${pkCol}" uses unsupported PostgreSQL type "${pkDef.codec.pgType}"; queue primary keys must use reversible scalar equality types (uuid, integer/bigint/smallint, text/varchar, bytea, numeric, date/timestamp, etc.)`,
        {
          remediation: `Use a scalar primary key column (such as uuid, bigint, integer, or text) for queue "${qualified}" instead of "${pkDef.codec.pgType}".`,
        },
      );
    }
  }

  validateResolvedQueueRoles(qualified, tbl.columns, {
    primaryKey,
    statusColumn,
    availableAtColumn,
    attemptsColumn,
    leaseEpochColumn,
    revColumn,
    attemptedRevColumn,
    deliveredAtColumn,
    updatedAtColumn,
    lastErrorColumn,
  });

  const unsafeAllowUnfenced = tbl.unsafeAllowUnfenced === true;
  if (mode === "coalescing") {
    if (leaseEpochColumn === undefined && !unsafeAllowUnfenced) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_LEASE_FENCE",
        `Coalescing queue "${qualified}" requires a monotonic lease_epoch column (leaseEpochColumn) because attempts resets to 0 on done and can collide across claim cycles (add lease_epoch, or set unsafeAllowUnfenced: true on defineQueue / queueFromOverlay explicitly)`,
        {
          remediation: `Add a uuid (nullableField(codecs.uuid)) or bigint lease_epoch column to "${qualified}", or pass unsafeAllowUnfenced: true explicitly if unfenced completion is intended.`,
        },
      );
    }
  } else if (
    leaseEpochColumn === undefined &&
    attemptsColumn === undefined &&
    !unsafeAllowUnfenced
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `Standard queue "${qualified}" requires a lease_epoch or attempts column to fence completion (add lease_epoch/attempts, or set unsafeAllowUnfenced: true on defineQueue / queueFromOverlay explicitly)`,
      {
        remediation: `Declare a lease_epoch (recommended) or attempts column in "${qualified}", or pass unsafeAllowUnfenced: true explicitly if unfenced completion is intended.`,
      },
    );
  }

  const fence: QueueFenceKind =
    leaseEpochColumn !== undefined
      ? "lease_epoch"
      : mode === "standard" && attemptsColumn !== undefined
        ? "attempts"
        : "unfenced";
  const leaseEpochIsUuid =
    leaseEpochColumn !== undefined && isUuidLeaseEpochColumn(tbl.columns, leaseEpochColumn);

  const pendingStatus = assertNonEmptyQueueStatus(
    tbl.statuses?.pending ?? "pending",
    "statuses.pending",
  );
  const processingStatus = assertNonEmptyQueueStatus(
    tbl.statuses?.processing ?? "processing",
    "statuses.processing",
  );
  const doneStatus = assertNonEmptyQueueStatus(
    tbl.statuses?.done ?? (mode === "coalescing" ? "done" : "delivered"),
    "statuses.done",
  );
  const failedStatus = assertNonEmptyQueueStatus(
    tbl.statuses?.failed ?? "failed",
    "statuses.failed",
  );

  const statusBinding = resolveStatusBinding(tbl.columns, name, statusColumn);
  const statusEntries: [string, string][] = [
    ["pendingStatus", pendingStatus],
    ["processingStatus", processingStatus],
  ];
  if (options?.skipDoneStatusValidation !== true) {
    statusEntries.push(["doneStatus", doneStatus]);
  }

  let includeFailed = false;
  if (mode === "standard" && options?.skipDoneStatusValidation !== true) {
    if (tbl.statuses?.failed !== undefined) {
      statusEntries.push(["failedStatus", failedStatus]);
      includeFailed = true;
    } else {
      // If a custom enum omits the default "failed" literal, allow delivery/retry
      // descriptors while still failing if the default "failed" collides with another state.
      try {
        statusBinding.encode(failedStatus);
        statusEntries.push(["failedStatus", failedStatus]);
        includeFailed = true;
      } catch {
        includeFailed = false;
      }
    }
  }

  const encodedStatuses = assertDistinctEncodedQueueStatuses(
    `Queue "${qualified}"`,
    statusBinding,
    statusEntries,
  );

  return {
    schema,
    name,
    qualified,
    mode,
    primaryKey,
    statusColumn,
    availableAtColumn,
    attemptsColumn,
    leaseEpochColumn,
    leaseEpochIsUuid,
    revColumn,
    attemptedRevColumn,
    deliveredAtColumn,
    updatedAtColumn,
    lastErrorColumn,
    fence,
    unsafeAllowUnfenced,
    pendingStatus,
    processingStatus,
    doneStatus,
    failedStatus,
    statusBinding,
    encodedPending: encodedStatuses.get("pendingStatus"),
    encodedProcessing: encodedStatuses.get("processingStatus"),
    encodedDone: encodedStatuses.get("doneStatus"),
    hasEncodedFailed: includeFailed,
    ...(includeFailed ? { encodedFailed: encodedStatuses.get("failedStatus") } : {}),
  };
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
>(spec: QueueTableSpec<TCols, TPk>): QueueTableDescriptor<TCols, TPk, QueueMode>;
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
  if (mode === "coalescing") {
    if (spec.revColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_NOT_COALESCING_QUEUE",
        `Coalescing queue "${schema}.${name}" requires revColumn`,
      );
    }
    const revCol = assertSqlIdentifier(spec.revColumn, "queue.revColumn");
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

  const descriptor = Object.freeze({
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
    ...(spec.unsafeAllowUnfenced === true ? { unsafeAllowUnfenced: true } : {}),
    lifecycle,
  }) as QueueTableDescriptor<TCols, TPk, QueueMode>;

  // Validate full claim + completion contract (fencing + encoded lifecycle statuses) upfront.
  resolveQueueContract(descriptor);
  return descriptor;
}

type OverlayQueueNameVariant<
  K extends string,
  TDefaultSchema extends string,
> = K extends `${TDefaultSchema}.${infer Unqual}`
  ? K | Unqual
  : K extends `${string}.${string}`
    ? K
    : K | `${TDefaultSchema}.${K}`;

type OverlayQueueTableNames<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TDefaultSchema extends string,
> = string extends keyof TTables
  ? string
  : OverlayQueueNameVariant<
      {
        [K in keyof TTables & string]: TTables[K]["lifecycle"] extends {
          readonly kind: "queue";
        }
          ? K
          : never;
      }[keyof TTables & string],
      TDefaultSchema
    >;

type OverlayTableEntryFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
  TDefaultSchema extends string,
> = TName extends keyof TTables
  ? TTables[TName]
  : TName extends `${TDefaultSchema}.${infer Unqual}`
    ? Unqual extends keyof TTables
      ? TTables[Unqual]
      : never
    : `${TDefaultSchema}.${TName}` extends keyof TTables
      ? TTables[`${TDefaultSchema}.${TName}`]
      : never;

type QueueModeOfModeField<TMode> = TMode extends "coalescing"
  ? "coalescing"
  : TMode extends "standard" | undefined
    ? "standard"
    : QueueMode;

type QueueModeOfLifecycle<TLifecycle> = TLifecycle extends { readonly kind: "queue" }
  ? "mode" extends keyof TLifecycle
    ? QueueModeOfModeField<TLifecycle["mode"]>
    : "standard"
  : QueueMode;

type OverlayQueueModeOfEntry<TEntry> = TEntry extends {
  readonly lifecycle?: infer TLifecycle;
}
  ? [NonNullable<TLifecycle>] extends [never]
    ? QueueMode
    : QueueModeOfLifecycle<NonNullable<TLifecycle>>
  : QueueMode;

type OverlayQueueModeFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
  TDefaultSchema extends string,
> = [OverlayTableEntryFor<TTables, TName, TDefaultSchema>] extends [never]
  ? QueueMode
  : OverlayQueueModeOfEntry<OverlayTableEntryFor<TTables, TName, TDefaultSchema>>;

type OverlayQueuePkOfEntry<TEntry> = TEntry extends {
  readonly primaryKey: infer TPk extends readonly string[];
}
  ? TPk
  : readonly string[];

type OverlayQueuePkFor<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TName extends string,
  TDefaultSchema extends string,
> = [OverlayTableEntryFor<TTables, TName, TDefaultSchema>] extends [never]
  ? readonly string[]
  : OverlayQueuePkOfEntry<OverlayTableEntryFor<TTables, TName, TDefaultSchema>>;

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
  readonly unsafeAllowUnfenced?: boolean | undefined;
}

/**
 * Derives a graph-free `QueueTableDescriptor` from a `SemanticOverlay` entry,
 * reading schema, table name, primary key (if omitted), queue mode, `revColumn`,
 * `leaseEpochColumn`, `attemptedRevColumn`, and sensitive columns from the overlay.
 */
export function queueFromOverlay<
  TTables extends Readonly<Record<string, OverlayTableSpec>>,
  TDefaultSchema extends string,
  const TName extends OverlayQueueTableNames<TTables, TDefaultSchema>,
  const TCols extends OutputShapeSpec,
  const TPk extends readonly (keyof TCols & string)[] | undefined = undefined,
>(
  overlay: SemanticOverlay<TTables, TDefaultSchema>,
  tableName: TName,
  spec: QueueFromOverlaySpec<TCols, TPk>,
): QueueTableDescriptor<
  TCols,
  TPk extends readonly (keyof TCols & string)[]
    ? TPk
    : OverlayQueuePkFor<TTables, TName, TDefaultSchema>,
  OverlayQueueModeFor<TTables, TName, TDefaultSchema>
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
    ...(spec.unsafeAllowUnfenced === true ? { unsafeAllowUnfenced: true } : {}),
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
        `Prunable queue "${qualifiedKey}" (retentionDays/pruneFunction declared) requires a non-repeating uuid (pg_catalog.gen_random_uuid()) leaseEpochColumn; row-local attempts or integer lease_epoch counters reset if pruned keys are reused`,
        {
          remediation: `Add a uuid lease_epoch column (nullableField(codecs.uuid)) to "${qualifiedKey}" so claimQueueBatch stamps pg_catalog.gen_random_uuid() and completeQueueItem fences on expectedLeaseEpoch.`,
        },
      );
    }
  }

  return descriptor as unknown as QueueTableDescriptor<
    TCols,
    TPk extends readonly (keyof TCols & string)[]
      ? TPk
      : OverlayQueuePkFor<TTables, TName, TDefaultSchema>,
    OverlayQueueModeFor<TTables, TName, TDefaultSchema>
  >;
}
