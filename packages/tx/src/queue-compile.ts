/**
 * Core invariant: Pure, zero-I/O SQL compilation and row decoding for
 * lease-fenced queue claiming (`FOR NO KEY UPDATE SKIP LOCKED`), standard
 * completion (`outcome: "delivered" | "failed" | "retry"`), and coalescing
 * dirty-set CAS completion (`revColumn` equality without ever mutating `revColumn`).
 */

import {
  type AnyPgCodec,
  type AnyScope,
  assertCanonicalPgInstant,
  codecs,
  type OutputShapeSpec,
  PgCanonInvariantError,
  type PgInstant,
  type PgQueryResult,
  type RoundTripMetrics,
} from "@pgcanon/core";
import {
  assertSqlIdentifier,
  defineOwnDataProp,
  opComment,
  ParamCollector,
  parsePgBigInt,
  quoteDoubleIdent,
  validateQueueLeaseTimestampColumn,
} from "@pgcanon/core/internal";
import type { TraceEvent } from "./exec-scope.js";
import {
  canonicalQueueStatusKey,
  isColumnSensitive,
  type QueueClaim,
  type QueueClaimIdentity,
  type QueueColumnDef,
  type QueueKeyOf,
  type QueueMode,
  type QueueTableDescriptor,
  type ResolvedQueueContract,
  resolveQueueContract,
} from "./queue-descriptor.js";

const PG_INT2_MIN = -32_768n;
const PG_INT2_MAX = 32_767n;
const PG_INT4_MIN = -2_147_483_648n;
const PG_INT4_MAX = 2_147_483_647n;
const PG_INT8_MIN = -9_223_372_036_854_775_808n;
const PG_INT8_MAX = 9_223_372_036_854_775_807n;

export interface QueueEnvelopeOptions {
  readonly maxRetries?: number | undefined;
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
  /**
   * Allows this standalone queue transaction inside a `withScope` callback (default: `false`,
   * which fails with `PGCANON_NESTED_TRANSACTION`). It commits even if the outer operation rolls back.
   */
  readonly independentTransaction?: boolean | undefined;
}

export interface ClaimQueueBatchOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TSelect extends readonly (keyof TCols & string)[] | undefined =
    | readonly (keyof TCols & string)[]
    | undefined,
> extends QueueEnvelopeOptions {
  readonly scope: AnyScope;
  readonly limit: number;
  readonly leaseSeconds: number;
  readonly maxAttempts?: bigint | number | undefined;
  readonly unsafeAllowRevisionBlindMaxAttempts?: boolean | undefined;
  readonly selectColumns?: TSelect;
  readonly orderByColumns?: readonly (keyof TCols & string)[] | undefined;
}

/** Discriminated completion outcome for standard queues. */
export type QueueCompletionOutcome =
  | {
      readonly outcome: "delivered";
      readonly retryDelaySeconds?: undefined;
      readonly lastError?: undefined;
    }
  | {
      readonly outcome: "failed";
      readonly lastError?: string | null | undefined;
      readonly retryDelaySeconds?: undefined;
    }
  | {
      readonly outcome: "retry";
      /** Delay in seconds (`0` for immediate retry, or `>= 0.001`). */
      readonly retryDelaySeconds: number;
      readonly lastError?: string | null | undefined;
    };

type StandardClaimOrKey<TCols extends OutputShapeSpec, TPk extends readonly string[]> =
  | {
      readonly claim: QueueClaim<QueueKeyOf<TCols, TPk>, "standard">;
      readonly key?: undefined;
      readonly expectedLeaseEpoch?: undefined;
      readonly expectedAttempts?: undefined;
      readonly unsafeAllowUnfenced?: undefined;
    }
  | {
      readonly claim?: undefined;
      readonly key: QueueKeyOf<TCols, TPk>;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
      readonly unsafeAllowUnfenced?: boolean | undefined;
    };

/**
 * Behavior when an in-transaction `completeQueueItem(tx, ...)` matches 0 rows
 * (lease expired or already completed by another worker).
 * - `"abort"` (default): latches `LeaseLost` on the enclosing `withScope` transaction
 *   so domain writes roll back atomically and `withScope` returns
 *   `{ status: "rejected", reason: { kind: "LeaseLost", queue } }`.
 * - `"return"`: returns `{ updated: false, metrics }` without rolling back the transaction.
 */
export type InTxStaleLeasePolicy = "abort" | "return";

type ForbiddenInTxEnvelopeOptions = {
  readonly scope?: never;
  readonly maxRetries?: never;
  readonly lockTimeoutMs?: never;
  readonly applicationName?: never;
  readonly onTrace?: never;
  readonly onReleaseError?: never;
};

type CompleteStandardQueueCoreOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> = QueueCompletionOutcome & StandardClaimOrKey<TCols, TPk>;

export type CompleteStandardQueueInTxOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TOnStale extends InTxStaleLeasePolicy = "abort",
> = CompleteStandardQueueCoreOptions<TCols, TPk> &
  ForbiddenInTxEnvelopeOptions & {
    readonly onStale?: TOnStale | undefined;
  };

export type CompleteStandardQueueOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> = { readonly scope: AnyScope; readonly onStale?: never } & QueueEnvelopeOptions &
  CompleteStandardQueueCoreOptions<TCols, TPk>;

type CompleteCoalescingQueueCoreOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> =
  | {
      readonly claim: QueueClaim<QueueKeyOf<TCols, TPk>, "coalescing">;
      readonly key?: undefined;
      readonly claimedRev?: undefined;
      readonly expectedLeaseEpoch?: undefined;
      readonly expectedAttempts?: undefined;
      readonly unsafeAllowUnfenced?: undefined;
    }
  | {
      readonly claim?: undefined;
      readonly key: QueueKeyOf<TCols, TPk>;
      readonly claimedRev: bigint | number;
      readonly expectedLeaseEpoch?: bigint | number | string | undefined;
      readonly expectedAttempts?: bigint | number | undefined;
      readonly unsafeAllowUnfenced?: boolean | undefined;
    };

export type CompleteCoalescingQueueInTxOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TOnStale extends InTxStaleLeasePolicy = "abort",
> = CompleteCoalescingQueueCoreOptions<TCols, TPk> &
  ForbiddenInTxEnvelopeOptions & {
    readonly onStale?: TOnStale | undefined;
  };

export type CompleteCoalescingQueueOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
> = { readonly scope: AnyScope; readonly onStale?: never } & QueueEnvelopeOptions &
  CompleteCoalescingQueueCoreOptions<TCols, TPk>;

export type CompleteQueueItemOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TMode extends QueueMode = QueueMode,
> = TMode extends "coalescing"
  ? CompleteCoalescingQueueOptions<TCols, TPk>
  : CompleteStandardQueueOptions<TCols, TPk>;

export type CompleteQueueItemInTxOptions<
  TCols extends OutputShapeSpec = OutputShapeSpec,
  TPk extends readonly string[] = readonly string[],
  TMode extends QueueMode = QueueMode,
  TOnStale extends InTxStaleLeasePolicy = "abort",
> = TMode extends "coalescing"
  ? CompleteCoalescingQueueInTxOptions<TCols, TPk, TOnStale>
  : CompleteStandardQueueInTxOptions<TCols, TPk, TOnStale>;

/** Discriminated completion result for coalescing queues (`updated: true` guarantees `statusAfter` & `revAfter`). */
export type CompleteCoalescingResult =
  | {
      readonly updated: true;
      readonly statusAfter: string;
      readonly revAfter: bigint;
      readonly requeued: boolean;
      readonly metrics: RoundTripMetrics;
    }
  | {
      readonly updated: false;
      readonly requeued: false;
      readonly metrics: RoundTripMetrics;
    };

/** Discriminated completion result for standard queues (`updated: true` guarantees `statusAfter`). */
export type CompleteQueueResult =
  | {
      readonly updated: true;
      readonly statusAfter: string;
      readonly deliveredAt?: PgInstant | null;
      readonly updatedAt?: PgInstant | null;
      readonly metrics: RoundTripMetrics;
    }
  | {
      readonly updated: false;
      readonly metrics: RoundTripMetrics;
    };

export type CompleteQueueItemResult<TMode extends QueueMode = QueueMode> =
  TMode extends "coalescing" ? CompleteCoalescingResult : CompleteQueueResult;

export type CompleteQueueItemInTxResult<
  TMode extends QueueMode = QueueMode,
  TOnStale extends InTxStaleLeasePolicy = "abort",
> = TOnStale extends "return"
  ? CompleteQueueItemResult<TMode>
  : Extract<CompleteQueueItemResult<TMode>, { readonly updated: true }>;

export interface CompiledQueueStatement<TRow, TDecoded> {
  readonly op: string;
  readonly sql: string;
  readonly params: readonly unknown[];
  readonly redactedParams: readonly unknown[];
  readonly decode: (res: PgQueryResult<TRow>) => TDecoded;
}

export interface InternalClaimedEntry {
  readonly row: Readonly<Record<string, unknown>>;
  readonly claim: QueueClaim;
}

export type DecodedCoalescingCompletion =
  | { readonly updated: false; readonly requeued: false }
  | {
      readonly updated: true;
      readonly statusAfter: string;
      readonly revAfter: bigint;
      readonly requeued: boolean;
    };

export type DecodedStandardCompletion =
  | { readonly updated: false }
  | {
      readonly updated: true;
      readonly statusAfter: string;
      readonly deliveredAt?: PgInstant | null;
      readonly updatedAt?: PgInstant | null;
    };

function normalizeExpectedLeaseEpochParam(
  value: bigint | number | string,
  isUuid: boolean,
  columns: Readonly<Record<string, QueueColumnDef>>,
  leaseEpochCol: string,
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
  const colType = Object.hasOwn(columns, leaseEpochCol)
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

function buildClaimQueueIdentity(contract: ResolvedQueueContract): QueueClaimIdentity {
  const fenceColumn =
    contract.fence === "lease_epoch"
      ? contract.leaseEpochColumn
      : contract.fence === "attempts"
        ? contract.attemptsColumn
        : undefined;
  return Object.freeze({
    schema: contract.schema,
    table: contract.name,
    mode: contract.mode,
    fence: contract.fence,
    primaryKey: Object.freeze([...contract.primaryKey]),
    statusColumn: contract.statusColumn,
    processingStatus: contract.processingStatus,
    ...(fenceColumn !== undefined ? { fenceColumn } : {}),
    ...(contract.revColumn !== undefined ? { revColumn: contract.revColumn } : {}),
  });
}

function claimQueueIdentityMatches(expected: QueueClaimIdentity, got: unknown): boolean {
  if (typeof got !== "object" || got === null) return false;
  const g = got as Record<string, unknown>;
  if (
    g["schema"] !== expected.schema ||
    g["table"] !== expected.table ||
    g["mode"] !== expected.mode ||
    g["fence"] !== expected.fence ||
    g["statusColumn"] !== expected.statusColumn ||
    g["processingStatus"] !== expected.processingStatus ||
    g["fenceColumn"] !== expected.fenceColumn ||
    g["revColumn"] !== expected.revColumn
  ) {
    return false;
  }
  const gotPk = g["primaryKey"];
  if (!Array.isArray(gotPk) || gotPk.length !== expected.primaryKey.length) {
    return false;
  }
  for (let i = 0; i < expected.primaryKey.length; i += 1) {
    if (gotPk[i] !== expected.primaryKey[i]) {
      return false;
    }
  }
  return true;
}

function unpackClaimHandle(
  contract: ResolvedQueueContract,
  options: {
    readonly claim?: QueueClaim | undefined;
    readonly key?: Readonly<Record<string, unknown>> | undefined;
    readonly claimedRev?: bigint | number | undefined;
    readonly expectedLeaseEpoch?: bigint | number | string | undefined;
    readonly expectedAttempts?: bigint | number | undefined;
  },
): {
  readonly key: Readonly<Record<string, unknown>>;
  readonly claimedRev?: bigint | number | undefined;
  readonly expectedLeaseEpoch?: bigint | number | string | undefined;
  readonly expectedAttempts?: bigint | number | undefined;
} {
  const isCoalescing = contract.mode === "coalescing";
  const hasLeaseEpochCol = contract.leaseEpochColumn !== undefined;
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
  const expectedIdentity = buildClaimQueueIdentity(contract);
  const claimQueue = (claim as { readonly queue?: unknown }).queue;
  if (!claimQueueIdentityMatches(expectedIdentity, claimQueue)) {
    const gotDesc =
      typeof claimQueue === "object" && claimQueue !== null
        ? `${String((claimQueue as { schema?: unknown }).schema)}.${String((claimQueue as { table?: unknown }).table)} (${String((claimQueue as { mode?: unknown }).mode)}/${String((claimQueue as { fence?: unknown }).fence)})`
        : "missing queue identity";
    throw new PgCanonInvariantError(
      "PGCANON_QUEUE_CLAIM_MISMATCH",
      `completeQueueItem on "${contract.qualified}" (${contract.mode}/${contract.fence}) rejected a claim belonging to ${gotDesc} or a mismatched descriptor contract`,
      {
        remediation:
          "Pass the exact `item.claim` returned by `claimQueueBatch` on the same queue table, primary key, status column, and fencing configuration.",
      },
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

export function compileClaimQueueBatch(
  tbl: QueueTableDescriptor,
  options: Omit<ClaimQueueBatchOptions, "scope"> & {
    readonly enforceNullability?: boolean;
    readonly skipDoneStatusValidation?: boolean;
  },
): CompiledQueueStatement<
  Readonly<Record<string, string | null>>,
  readonly InternalClaimedEntry[]
> {
  const contract = resolveQueueContract(tbl, {
    skipDoneStatusValidation: options.skipDoneStatusValidation,
  });
  const limit = options.limit;
  if (!Number.isInteger(limit) || limit < 1) {
    throw new PgCanonInvariantError("PGCANON_INVALID_LIMIT", "Queue limit must be >= 1");
  }
  const MIN_QUEUE_LEASE_SECONDS = 0.001;
  const leaseSeconds = options.leaseSeconds;
  if (!Number.isFinite(leaseSeconds) || leaseSeconds < MIN_QUEUE_LEASE_SECONDS) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LEASE",
      `leaseSeconds must be a finite number >= ${MIN_QUEUE_LEASE_SECONDS} (1ms minimum so millisecond/microsecond timestamptz leases never round to zero), got ${String(leaseSeconds)}`,
    );
  }

  let maxAttemptsBigInt: bigint | undefined;
  if (options.maxAttempts !== undefined) {
    maxAttemptsBigInt = normalizeQueueIntegerParam(
      options.maxAttempts,
      "maxAttempts",
      1n,
      "PGCANON_INVALID_MAX_ATTEMPTS",
    );
    if (contract.attemptsColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_MAX_ATTEMPTS",
        `Queue table "${contract.name}" has no attempts column to enforce maxAttempts`,
      );
    }
  }

  if (
    contract.revColumn !== undefined &&
    maxAttemptsBigInt !== undefined &&
    contract.attemptedRevColumn === undefined &&
    options.unsafeAllowRevisionBlindMaxAttempts !== true
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_COALESCING_REQUIRES_ATTEMPTED_REV",
      `claimQueueBatch("${contract.name}") combines coalescing mode with maxAttempts without an attempted_rev / attemptedRevColumn; a worker crashing after exhausting attempts on an older revision would strand newer revisions (add attempted_rev, or pass unsafeAllowRevisionBlindMaxAttempts: true if every enqueue resets attempts = 0)`,
    );
  }

  if (options.orderByColumns !== undefined && options.orderByColumns.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${contract.name}") orderByColumns must not be empty`,
    );
  }
  const orderCols = (
    options.orderByColumns ?? [contract.availableAtColumn, ...contract.primaryKey]
  ).map((c) => assertSqlIdentifier(c, "orderCol"));
  if (options.selectColumns !== undefined && options.selectColumns.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${contract.name}") selectColumns must not be empty`,
    );
  }
  const rawSelectCols =
    options.selectColumns !== undefined ? [...options.selectColumns] : Object.keys(tbl.columns);
  if (rawSelectCols.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `claimQueueBatch("${contract.name}") requires at least one selectable column`,
    );
  }
  const resolvedSelectCols = Object.freeze(
    rawSelectCols.map((c) => {
      const colDef = Object.hasOwn(tbl.columns, c) ? tbl.columns[c] : undefined;
      if (colDef === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNKNOWN_COLUMN",
          `Unknown column "${contract.name}.${c}"`,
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

  const qSchema = quoteDoubleIdent(contract.schema);
  const qTable = quoteDoubleIdent(contract.name);
  const qStatusCol = quoteDoubleIdent(contract.statusColumn);
  const qAvailCol = quoteDoubleIdent(contract.availableAtColumn);
  const qAttemptsCol =
    contract.attemptsColumn !== undefined ? quoteDoubleIdent(contract.attemptsColumn) : undefined;
  const qLeaseEpochCol =
    contract.leaseEpochColumn !== undefined
      ? quoteDoubleIdent(contract.leaseEpochColumn)
      : undefined;
  const qRevCol =
    contract.revColumn !== undefined ? quoteDoubleIdent(contract.revColumn) : undefined;
  const qAttemptedRevCol =
    contract.attemptedRevColumn !== undefined
      ? quoteDoubleIdent(contract.attemptedRevColumn)
      : undefined;
  const qDeliveredAtCol =
    contract.deliveredAtColumn !== undefined
      ? quoteDoubleIdent(contract.deliveredAtColumn)
      : undefined;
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

  const claimRequiredNames: string[] = [...contract.primaryKey];
  if (
    contract.leaseEpochColumn !== undefined &&
    !claimRequiredNames.includes(contract.leaseEpochColumn)
  ) {
    claimRequiredNames.push(contract.leaseEpochColumn);
  }
  if (
    contract.attemptsColumn !== undefined &&
    !claimRequiredNames.includes(contract.attemptsColumn)
  ) {
    claimRequiredNames.push(contract.attemptsColumn);
  }
  if (contract.revColumn !== undefined && !claimRequiredNames.includes(contract.revColumn)) {
    claimRequiredNames.push(contract.revColumn);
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
          `Queue "${contract.qualified}" claim column "${colName}" is not declared in columns`,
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
    ...(contract.leaseEpochColumn === undefined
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
  const pSchemaName = params.add(contract.schema, "text", false);
  const pTableName = params.add(contract.name, "text", false);
  const pAvailColName = params.add(contract.availableAtColumn, "text", false);
  const pPending = params.add(
    contract.encodedPending,
    contract.statusBinding.pgType,
    contract.statusBinding.isSensitive,
  );
  const pProcessing = params.add(
    contract.encodedProcessing,
    contract.statusBinding.pgType,
    contract.statusBinding.isSensitive,
  );
  const pMaxAttempts =
    maxAttemptsBigInt !== undefined && contract.attemptsColumn !== undefined
      ? addAttemptsParam(
          params,
          tbl.columns,
          contract.attemptsColumn,
          maxAttemptsBigInt,
          "maxAttempts",
          "PGCANON_INVALID_MAX_ATTEMPTS",
        )
      : undefined;
  const pLease = params.add(leaseSeconds, "double precision", false);
  const pLimit = params.add(limit, "integer", false);

  const hasRevisionAwareAttempts =
    qAttemptsCol !== undefined && qAttemptedRevCol !== undefined && qRevCol !== undefined;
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
          contract.leaseEpochIsUuid
            ? `${qLeaseEpochCol} = pg_catalog.gen_random_uuid()`
            : `${qLeaseEpochCol} = ${qLeaseEpochCol} + 1`,
        ]
      : []),
  ];

  const op = `queue.claim.${contract.name}`;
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

  const enforceNullability = options.enforceNullability !== false;
  const claimQueueIdentity = buildClaimQueueIdentity(contract);

  return {
    op,
    sql,
    params: params.params,
    redactedParams: params.redactedParams,
    decode(res): readonly InternalClaimedEntry[] {
      if (res.rows.length > limit) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `claimQueueBatch("${contract.qualified}") updated ${res.rows.length} rows exceeding limit=${limit}; rolling back lease`,
        );
      }
      return res.rows.map((raw) => {
        if (Object.hasOwn(raw, inhCheckAlias)) {
          const hasInh = raw[inhCheckAlias];
          if (hasInh === "t" || hasInh === "true") {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED",
              `Queue "${contract.qualified}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back lease`,
            );
          }
        }
        if (contract.leaseEpochColumn === undefined && Object.hasOwn(raw, leaseColCheckAlias)) {
          const hasPhysLease = raw[leaseColCheckAlias];
          if (hasPhysLease === "t" || hasPhysLease === "true") {
            throw new PgCanonInvariantError(
              "PGCANON_UNBOUND_LEASE_EPOCH_COLUMN",
              `Queue "${contract.qualified}" has a physical "lease_epoch" column in PostgreSQL that was omitted from the queue descriptor; rolling back lease so claim fencing cannot be silently bypassed`,
              {
                remediation: `Include lease_epoch in defineQueue / queueFromOverlay columns (and declare leaseEpochColumn in SemanticOverlay) so claimQueueBatch stamps and completes with expectedLeaseEpoch.`,
              },
            );
          }
        }
        if (Object.hasOwn(raw, availTypeAlias)) {
          validateQueueLeaseTimestampColumn(
            contract.qualified,
            contract.availableAtColumn,
            raw[availTypeAlias],
          );
        }
        const decoded: Record<string, unknown> = {};
        for (const col of resolvedSelectCols) {
          const v = Object.hasOwn(raw, col.name) ? raw[col.name] : undefined;
          if (v === null || v === undefined) {
            if (enforceNullability && !col.isNullable) {
              throw new PgCanonInvariantError(
                "PGCANON_QUEUE_NULL_COLUMN",
                `Queue column "${contract.qualified}.${col.name}" returned SQL NULL but was not declared with nullableField(...)`,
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
                `Queue claim column "${contract.qualified}.${extra.colName}" returned SQL NULL`,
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
        for (const pkCol of contract.primaryKey) {
          const pkVal = readClaimCol(pkCol);
          if (pkVal === null || pkVal === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue primary key column "${contract.qualified}.${pkCol}" returned SQL NULL`,
            );
          }
          defineOwnDataProp(claimKey, pkCol, pkVal);
        }

        let claimLeaseEpoch: bigint | number | string | undefined;
        if (contract.leaseEpochColumn !== undefined) {
          const val = readClaimCol(contract.leaseEpochColumn);
          if (typeof val === "bigint" || typeof val === "number" || typeof val === "string") {
            claimLeaseEpoch = val;
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue leaseEpochColumn "${contract.qualified}.${contract.leaseEpochColumn}" returned non-scalar or NULL value after claim`,
            );
          }
        }

        let claimAttempts: bigint | number | undefined;
        if (contract.attemptsColumn !== undefined) {
          const val = readClaimCol(contract.attemptsColumn);
          if (typeof val === "bigint" || typeof val === "number") {
            claimAttempts = val;
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Queue attemptsColumn "${contract.qualified}.${contract.attemptsColumn}" returned non-integer or NULL value after claim`,
            );
          }
        }

        let claimRev: bigint | undefined;
        if (contract.revColumn !== undefined) {
          const val = readClaimCol(contract.revColumn);
          if (typeof val === "bigint") {
            claimRev = val;
          } else if (typeof val === "number" && Number.isSafeInteger(val)) {
            claimRev = BigInt(val);
          } else {
            throw new PgCanonInvariantError(
              "PGCANON_QUEUE_NULL_COLUMN",
              `Coalescing queue revColumn "${contract.qualified}.${contract.revColumn}" returned invalid or NULL value after claim`,
            );
          }
        }

        const claim: QueueClaim =
          contract.mode === "coalescing"
            ? Object.freeze({
                queue: claimQueueIdentity as QueueClaimIdentity<"coalescing">,
                key: Object.freeze(claimKey),
                ...(claimLeaseEpoch !== undefined ? { leaseEpoch: claimLeaseEpoch } : {}),
                ...(claimAttempts !== undefined ? { attempts: claimAttempts } : {}),
                rev: claimRev as bigint,
              })
            : Object.freeze({
                queue: claimQueueIdentity as QueueClaimIdentity<"standard">,
                key: Object.freeze(claimKey),
                ...(claimLeaseEpoch !== undefined ? { leaseEpoch: claimLeaseEpoch } : {}),
                ...(claimAttempts !== undefined ? { attempts: claimAttempts } : {}),
              });

        return Object.freeze({ row: decoded, claim });
      });
    },
  };
}

export function compileCompleteCoalescing(
  tbl: QueueTableDescriptor,
  options: CompleteCoalescingQueueInTxOptions<
    OutputShapeSpec,
    readonly string[],
    InTxStaleLeasePolicy
  >,
): CompiledQueueStatement<
  {
    readonly status_after: string | null;
    readonly rev_after: string | null;
    readonly was_requeued?: string | null;
    readonly __pgcanon_has_inh_children?: string | null;
  },
  DecodedCoalescingCompletion
> {
  const contract = resolveQueueContract(tbl);
  if (contract.mode !== "coalescing" || contract.revColumn === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_COALESCING_QUEUE",
      `Table "${contract.qualified}" is not declared as mode: "coalescing"`,
    );
  }
  if ("outcome" in options && (options as { readonly outcome?: unknown }).outcome !== undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `Coalescing queue "${contract.name}" does not accept \`outcome\`; completion deterministically marks done when rev matches or requeues when newer revisions arrived`,
    );
  }

  const allowUnfenced = contract.unsafeAllowUnfenced || options.unsafeAllowUnfenced === true;
  const unpacked = unpackClaimHandle(contract, options);

  let expectedLeaseEpochParam:
    | { readonly paramValue: string; readonly pgType: "uuid" | "smallint" | "integer" | "bigint" }
    | undefined;
  if (unpacked.expectedLeaseEpoch !== undefined) {
    if (contract.leaseEpochColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${contract.name}" has no leaseEpochColumn to fence completion on`,
      );
    }
    expectedLeaseEpochParam = normalizeExpectedLeaseEpochParam(
      unpacked.expectedLeaseEpoch,
      contract.leaseEpochIsUuid,
      tbl.columns,
      contract.leaseEpochColumn,
    );
  } else if (contract.leaseEpochColumn !== undefined && !allowUnfenced) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on coalescing queue "${contract.name}" requires expectedLeaseEpoch (or a claim handle from claimQueueBatch) because column "${contract.leaseEpochColumn}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  } else if (contract.leaseEpochColumn === undefined && !allowUnfenced) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on coalescing queue "${contract.name}" requires a monotonic lease_epoch column (leaseEpochColumn) because attempts resets to 0 on done and can collide across claim cycles`,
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
    if (contract.attemptsColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${contract.name}" has no attempts column to fence completion on`,
      );
    }
  }

  const qSchema = quoteDoubleIdent(contract.schema);
  const qTable = quoteDoubleIdent(contract.name);
  const qRevCol = quoteDoubleIdent(contract.revColumn);
  const qStatusCol = quoteDoubleIdent(contract.statusColumn);
  const qAvailCol = quoteDoubleIdent(contract.availableAtColumn);
  const qUpdatedAtCol =
    contract.updatedAtColumn !== undefined ? quoteDoubleIdent(contract.updatedAtColumn) : undefined;
  const qAttemptsCol =
    contract.attemptsColumn !== undefined ? quoteDoubleIdent(contract.attemptsColumn) : undefined;
  const qLeaseEpochCol =
    contract.leaseEpochColumn !== undefined
      ? quoteDoubleIdent(contract.leaseEpochColumn)
      : undefined;

  const params = new ParamCollector();
  const pClaimedRev = addClaimedRevParam(
    params,
    tbl.columns,
    contract.revColumn,
    unpacked.claimedRev,
  );
  const pDone = params.add(
    contract.encodedDone,
    contract.statusBinding.pgType,
    contract.statusBinding.isSensitive,
  );
  const pPending = params.add(
    contract.encodedPending,
    contract.statusBinding.pgType,
    contract.statusBinding.isSensitive,
  );

  const whereParts: string[] = [];
  for (const pkCol of contract.primaryKey) {
    const val = Object.hasOwn(unpacked.key, pkCol) ? unpacked.key[pkCol] : undefined;
    const colDef = Object.hasOwn(tbl.columns, pkCol) ? tbl.columns[pkCol] : undefined;
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeQueueItem requires primary key column "${contract.name}.${pkCol}"`,
      );
    }
    const pKey = params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive);
    whereParts.push(`${quoteDoubleIdent(pkCol)} = ${pKey}`);
  }
  whereParts.push(
    `${qStatusCol} = ${params.add(contract.encodedProcessing, contract.statusBinding.pgType, contract.statusBinding.isSensitive)}`,
  );
  if (
    expectedLeaseEpochParam !== undefined &&
    qLeaseEpochCol !== undefined &&
    contract.leaseEpochColumn !== undefined
  ) {
    whereParts.push(
      `${qLeaseEpochCol} = ${params.add(expectedLeaseEpochParam.paramValue, expectedLeaseEpochParam.pgType, isColumnSensitive(tbl.columns, contract.leaseEpochColumn))}`,
    );
  }
  if (
    expectedAttemptsBigInt !== undefined &&
    qAttemptsCol !== undefined &&
    contract.attemptsColumn !== undefined
  ) {
    whereParts.push(
      `${qAttemptsCol} = ${addAttemptsParam(params, tbl.columns, contract.attemptsColumn, expectedAttemptsBigInt, "expectedAttempts", "PGCANON_INVALID_LEASE_FENCE")}`,
    );
  }

  const setParts = [
    `${qStatusCol} = CASE WHEN ${qRevCol} = ${pClaimedRev} THEN ${pDone} ELSE ${pPending} END`,
    ...(qAttemptsCol !== undefined ? [`${qAttemptsCol} = 0`] : []),
    `${qAvailCol} = CASE WHEN ${qRevCol} = ${pClaimedRev} THEN ${qAvailCol} ELSE pg_catalog.clock_timestamp() END`,
    ...(qUpdatedAtCol !== undefined ? [`${qUpdatedAtCol} = pg_catalog.now()`] : []),
  ];

  const pInhSchemaCoal = params.add(contract.schema, "text", false);
  const pInhTableCoal = params.add(contract.name, "text", false);
  const op = `queue.complete_coalescing.${contract.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${qSchema}.${qTable}`,
    `   SET ${setParts.join(",\n       ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${contract.statusBinding.sqlExpr(qStatusCol)} AS status_after, ${qRevCol}::text AS rev_after, (${qRevCol} <> ${pClaimedRev})::text AS was_requeued, (SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid JOIN pg_catalog.pg_inherits i ON i.inhparent = c.oid JOIN pg_catalog.pg_class ch ON ch.oid = i.inhrelid WHERE n.nspname = ${pInhSchemaCoal} AND c.relname = ${pInhTableCoal} AND NOT ch.relispartition)::text) AS "__pgcanon_has_inh_children"`,
  ].join("\n");

  const revColName = contract.revColumn;
  return {
    op,
    sql,
    params: params.params,
    redactedParams: params.redactedParams,
    decode(raw): DecodedCoalescingCompletion {
      if (raw.rows.length > 1) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `completeQueueItem("${contract.qualified}") matched ${raw.rows.length} rows for a single logical key (expected at most 1); rolling back completion`,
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
          `Queue "${contract.qualified}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back completion`,
        );
      }
      if (typeof row.status_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Coalescing queue "${contract.qualified}.${contract.statusColumn}" returned SQL NULL on completion`,
        );
      }
      if (typeof row.rev_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Coalescing queue "${contract.qualified}.${revColName}" returned SQL NULL on completion`,
        );
      }
      const revAfter = parsePgBigInt(row.rev_after, "rev_after");
      const statusAfter = contract.statusBinding.decode(row.status_after);
      const requeued =
        row.was_requeued !== undefined && row.was_requeued !== null
          ? row.was_requeued === "t" || row.was_requeued === "true"
          : statusAfter === contract.pendingStatus;
      return {
        updated: true,
        statusAfter,
        revAfter,
        requeued,
      };
    },
  };
}

export function compileCompleteStandard(
  tbl: QueueTableDescriptor,
  options: CompleteStandardQueueInTxOptions<
    OutputShapeSpec,
    readonly string[],
    InTxStaleLeasePolicy
  > & { readonly skipDoneStatusValidation?: boolean },
): CompiledQueueStatement<
  {
    readonly status_after: string | null;
    readonly delivered_at?: string | null;
    readonly updated_at?: string | null;
    readonly __pgcanon_avail_pg_type?: string | null;
    readonly __pgcanon_has_inh_children?: string | null;
  },
  DecodedStandardCompletion
> {
  const contract = resolveQueueContract(tbl, {
    skipDoneStatusValidation: options.skipDoneStatusValidation,
  });
  if (contract.mode === "coalescing") {
    throw new PgCanonInvariantError(
      "PGCANON_USE_COMPLETE_COALESCING",
      `Queue table "${contract.name}" uses mode: "coalescing"; complete with coalescing options (claim or key + claimedRev).`,
    );
  }
  if (
    "claimedRev" in options &&
    (options as { readonly claimedRev?: unknown }).claimedRev !== undefined
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `completeQueueItem("${contract.name}") received claimedRev, which is only valid for mode: "coalescing" queues`,
    );
  }
  if ("status" in options && (options as { readonly status?: unknown }).status !== undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      `completeQueueItem on descriptor "${contract.name}" uses \`outcome: "delivered" | "failed" | "retry"\` (configure custom status strings via defineQueue({ statuses: { done, failed, pending, processing } }))`,
    );
  }

  let encodedNextStatus: unknown;
  let isDone = false;
  let retryDelaySeconds: number | undefined;
  let lastError: string | null | undefined;

  switch (options.outcome) {
    case "delivered":
      if (options.retryDelaySeconds !== undefined || options.lastError !== undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_QUEUE_OPTIONS",
          `completeQueueItem("${contract.name}") with outcome: "delivered" does not accept retryDelaySeconds or lastError`,
        );
      }
      encodedNextStatus = contract.encodedDone;
      isDone = true;
      break;
    case "failed":
      if (options.retryDelaySeconds !== undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_QUEUE_OPTIONS",
          `completeQueueItem("${contract.name}") with outcome: "failed" does not accept retryDelaySeconds`,
        );
      }
      if (contract.hasEncodedFailed) {
        encodedNextStatus = contract.encodedFailed;
      } else {
        // Re-encode to raise the exact codec error if custom enum excludes failedStatus.
        encodedNextStatus = contract.statusBinding.encode(contract.failedStatus);
      }
      lastError = options.lastError;
      break;
    case "retry":
      if (options.retryDelaySeconds === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_RETRY_DELAY",
          `completeQueueItem("${contract.name}") with outcome: "retry" requires retryDelaySeconds (0 for immediate retry, or >= 0.001)`,
        );
      }
      retryDelaySeconds = options.retryDelaySeconds;
      lastError = options.lastError;
      encodedNextStatus = contract.encodedPending;
      break;
    default:
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_QUEUE_OUTCOME",
        `Invalid queue completion outcome ${JSON.stringify((options as { outcome?: unknown }).outcome)}; expected "delivered", "failed", or "retry"`,
      );
  }

  if (
    canonicalQueueStatusKey(contract.statusBinding.pgType, encodedNextStatus) ===
    canonicalQueueStatusKey(contract.statusBinding.pgType, contract.encodedProcessing)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_OPTIONS",
      `completeQueueItem("${contract.name}") target status encodes identically to processingStatus ${JSON.stringify(contract.processingStatus)}`,
    );
  }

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

  if (lastError !== undefined && contract.lastErrorColumn === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_UNKNOWN_COLUMN",
      `completeQueueItem("${contract.name}") received \`lastError\` but no \`lastErrorColumn\` (or "last_error" column) is declared on the queue descriptor`,
      {
        remediation:
          'Declare a "last_error" column (or `lastErrorColumn`) on `defineQueue` / `queueFromOverlay`.',
      },
    );
  }

  const allowUnfenced = contract.unsafeAllowUnfenced || options.unsafeAllowUnfenced === true;
  const unpacked = unpackClaimHandle(contract, options);

  let expectedLeaseEpochParam:
    | { readonly paramValue: string; readonly pgType: "uuid" | "smallint" | "integer" | "bigint" }
    | undefined;
  if (unpacked.expectedLeaseEpoch !== undefined) {
    if (contract.leaseEpochColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${contract.name}" has no leaseEpochColumn to fence completion on`,
      );
    }
    expectedLeaseEpochParam = normalizeExpectedLeaseEpochParam(
      unpacked.expectedLeaseEpoch,
      contract.leaseEpochIsUuid,
      tbl.columns,
      contract.leaseEpochColumn,
    );
  } else if (contract.leaseEpochColumn !== undefined && !allowUnfenced) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${contract.name}" requires expectedLeaseEpoch (or a claim handle from claimQueueBatch) because column "${contract.leaseEpochColumn}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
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
    if (contract.attemptsColumn === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_LEASE_FENCE",
        `Queue table "${contract.name}" has no attempts column to fence completion on`,
      );
    }
  } else if (
    contract.attemptsColumn !== undefined &&
    expectedLeaseEpochParam === undefined &&
    !allowUnfenced
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${contract.name}" requires expectedAttempts (or a claim handle from claimQueueBatch) because column "${contract.attemptsColumn}" is declared (pass unsafeAllowUnfenced: true to opt out)`,
    );
  } else if (
    contract.leaseEpochColumn === undefined &&
    contract.attemptsColumn === undefined &&
    !allowUnfenced
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_MISSING_LEASE_FENCE",
      `completeQueueItem on "${contract.name}" cannot fence completion because neither lease_epoch nor attempts is declared`,
    );
  }

  const qSchema = quoteDoubleIdent(contract.schema);
  const qTable = quoteDoubleIdent(contract.name);
  const qStatusCol = quoteDoubleIdent(contract.statusColumn);
  const qAvailCol = quoteDoubleIdent(contract.availableAtColumn);
  const qDeliveredAtCol =
    contract.deliveredAtColumn !== undefined
      ? quoteDoubleIdent(contract.deliveredAtColumn)
      : undefined;
  const qUpdatedAtCol =
    contract.updatedAtColumn !== undefined ? quoteDoubleIdent(contract.updatedAtColumn) : undefined;
  const qAttemptsCol =
    contract.attemptsColumn !== undefined ? quoteDoubleIdent(contract.attemptsColumn) : undefined;
  const qLeaseEpochCol =
    contract.leaseEpochColumn !== undefined
      ? quoteDoubleIdent(contract.leaseEpochColumn)
      : undefined;

  const params = new ParamCollector();
  const setParts = [
    `${qStatusCol} = ${params.add(encodedNextStatus, contract.statusBinding.pgType, contract.statusBinding.isSensitive)}`,
  ];
  if (isDone && qDeliveredAtCol !== undefined) {
    setParts.push(`${qDeliveredAtCol} = pg_catalog.now()`);
  }
  if (qUpdatedAtCol !== undefined) {
    setParts.push(`${qUpdatedAtCol} = pg_catalog.now()`);
  }
  if (retryDelaySeconds !== undefined) {
    const pDelay = params.add(retryDelaySeconds, "double precision", false);
    setParts.push(
      `${qAvailCol} = pg_catalog.clock_timestamp() + pg_catalog.make_interval(secs => ${pDelay})`,
    );
  }
  if (contract.lastErrorColumn !== undefined && lastError !== undefined) {
    // Always redact lastError in trace events: failure strings often carry PII or tokens.
    const errCol = quoteDoubleIdent(contract.lastErrorColumn);
    setParts.push(`${errCol} = ${params.add(lastError, "text", true)}`);
  }

  const whereParts: string[] = [];
  for (const pkCol of contract.primaryKey) {
    const val = Object.hasOwn(unpacked.key, pkCol) ? unpacked.key[pkCol] : undefined;
    const colDef = Object.hasOwn(tbl.columns, pkCol) ? tbl.columns[pkCol] : undefined;
    if (val === undefined || colDef === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_MISSING_QUEUE_KEY",
        `completeQueueItem requires primary key column "${contract.name}.${pkCol}"`,
      );
    }
    whereParts.push(
      `${quoteDoubleIdent(pkCol)} = ${params.add(colDef.codec.encode(val), colDef.codec.pgType, colDef.isSensitive)}`,
    );
  }
  whereParts.push(
    `${qStatusCol} = ${params.add(contract.encodedProcessing, contract.statusBinding.pgType, contract.statusBinding.isSensitive)}`,
  );
  if (
    expectedLeaseEpochParam !== undefined &&
    qLeaseEpochCol !== undefined &&
    contract.leaseEpochColumn !== undefined
  ) {
    whereParts.push(
      `${qLeaseEpochCol} = ${params.add(expectedLeaseEpochParam.paramValue, expectedLeaseEpochParam.pgType, isColumnSensitive(tbl.columns, contract.leaseEpochColumn))}`,
    );
  }
  if (
    expectedAttemptsBigInt !== undefined &&
    qAttemptsCol !== undefined &&
    contract.attemptsColumn !== undefined
  ) {
    whereParts.push(
      `${qAttemptsCol} = ${addAttemptsParam(params, tbl.columns, contract.attemptsColumn, expectedAttemptsBigInt, "expectedAttempts", "PGCANON_INVALID_LEASE_FENCE")}`,
    );
  }

  const checkAvailTypeOnRetry = retryDelaySeconds !== undefined;
  const pMetaSchema = params.add(contract.schema, "text", false);
  const pMetaTable = params.add(contract.name, "text", false);
  const pRetryAvailCol = checkAvailTypeOnRetry
    ? params.add(contract.availableAtColumn, "text", false)
    : undefined;
  const returningParts = [
    `${contract.statusBinding.sqlExpr(qStatusCol)} AS status_after`,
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

  const op = `queue.complete.${contract.name}`;
  const sql = [
    opComment(op),
    `UPDATE ${qSchema}.${qTable}`,
    `   SET ${setParts.join(", ")}`,
    ` WHERE ${whereParts.join(" AND ")}`,
    `RETURNING ${returningParts.join(", ")}`,
  ].join("\n");

  const deliveredAtCol = contract.deliveredAtColumn;
  const updatedAtCol = contract.updatedAtColumn;
  return {
    op,
    sql,
    params: params.params,
    redactedParams: params.redactedParams,
    decode(raw): DecodedStandardCompletion {
      if (raw.rows.length > 1) {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_CARDINALITY_VIOLATION",
          `completeQueueItem("${contract.qualified}") matched ${raw.rows.length} rows for a single logical key (expected at most 1); rolling back completion`,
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
          `Queue "${contract.qualified}" has non-partition PostgreSQL INHERITS child table(s), which do not enforce relation-wide primary-key uniqueness; rolling back completion`,
        );
      }
      if (checkAvailTypeOnRetry && Object.hasOwn(row, "__pgcanon_avail_pg_type")) {
        validateQueueLeaseTimestampColumn(
          contract.qualified,
          contract.availableAtColumn,
          row.__pgcanon_avail_pg_type,
        );
      }
      if (typeof row.status_after !== "string") {
        throw new PgCanonInvariantError(
          "PGCANON_QUEUE_NULL_COLUMN",
          `Queue "${contract.qualified}.${contract.statusColumn}" returned SQL NULL on completion`,
        );
      }
      return {
        updated: true,
        statusAfter: contract.statusBinding.decode(row.status_after),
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
  };
}
