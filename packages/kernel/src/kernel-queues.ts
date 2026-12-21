/**
 * Private `@pgcanon/kernel` queue wrapper bridging both the public `@pgcanon/tx`
 * `QueueTableDescriptor` API (`{ row, claim }` + unified `completeQueueItem`,
 * including atomic in-transaction completion on `tx`) and legacy `Graph`-target
 * queue callers (`examples/anti-todo`, `rosetta/`).
 */

import {
  type AnyScope,
  assertValidScope,
  type OutputShapeSpec,
  PgCanonInvariantError,
  type PgDriver,
  type RoundTripMetrics,
} from "@pgcanon/core";
import type { TableLifecycle } from "@pgcanon/core/internal";
import {
  type ClaimedQueueItem,
  type ClaimedQueueRowOf,
  type ClaimQueueBatchOptions,
  type CompleteCoalescingQueueInTxOptions,
  type CompleteCoalescingQueueOptions,
  type CompleteCoalescingResult,
  type CompleteQueueItemInTxOptions,
  type CompleteQueueItemOptions,
  type CompleteQueueItemResult,
  type CompleteQueueResult,
  type CompleteStandardQueueInTxOptions,
  type CompleteStandardQueueOptions,
  claimQueueBatch as claimDescriptorQueueBatch,
  completeQueueItem as completeDescriptorQueueItem,
  type QueueColumnDef,
  type QueueDescriptorLifecycle,
  type QueueKeyOf,
  type QueueMode,
  type QueueStatusConfig,
  type QueueTableDescriptor,
  type ScopedTxQueryContext,
  type TraceEvent,
} from "@pgcanon/tx";
import {
  assertNonEmptyQueueStatus,
  compileClaimQueueBatch,
  compileCompleteCoalescing,
  compileCompleteStandard,
  isQueueTableDescriptor,
  runInternalQueueStatement,
} from "@pgcanon/tx/internal";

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

export interface QueueGraphLike {
  readonly tables: Readonly<Record<string, QueueTableLike>>;
}

export type QueueTarget = QueueTableDescriptor | QueueGraphLike;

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

export type CompleteGraphCoalescingResult = CompleteCoalescingResult & {
  readonly found: boolean;
};

function resolveGraphTableAsDescriptor(
  graph: QueueGraphLike,
  tableName: string,
  requireCoalescing: boolean,
  overrides: {
    readonly statusColumn?: string | undefined;
    readonly availableAtColumn?: string | undefined;
    readonly attemptsColumn?: string | undefined;
    readonly leaseEpochColumn?: string | undefined;
    readonly attemptedRevColumn?: string | undefined;
    readonly deliveredAtColumn?: string | undefined;
    readonly updatedAtColumn?: string | undefined;
    readonly lastErrorColumn?: string | undefined;
    readonly pendingStatus?: string | undefined;
    readonly processingStatus?: string | undefined;
    readonly doneStatus?: string | undefined;
    readonly failedStatus?: string | undefined;
    readonly unsafeAllowUnfenced?: boolean | undefined;
  },
): QueueTableDescriptor {
  const tbl = graph.tables[tableName];
  if (tbl === undefined) {
    throw new PgCanonInvariantError("PGCANON_UNKNOWN_TABLE", `Unknown queue table "${tableName}"`);
  }
  if (tbl.lifecycle.kind !== "queue") {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_QUEUE_TABLE",
      `Table "${tbl.name}" has lifecycle "${tbl.lifecycle.kind}", expected "queue"`,
    );
  }
  const isCoalescing = tbl.lifecycle.mode === "coalescing";
  const revColumn = "revColumn" in tbl.lifecycle ? tbl.lifecycle.revColumn : undefined;
  if (requireCoalescing && (!isCoalescing || revColumn === undefined)) {
    throw new PgCanonInvariantError(
      "PGCANON_NOT_COALESCING_QUEUE",
      `Table "${tbl.name}" is not declared as lifecycle: { kind: "queue", mode: "coalescing", revColumn }`,
    );
  }
  const lifecycle: QueueDescriptorLifecycle =
    isCoalescing && revColumn !== undefined
      ? { kind: "queue", mode: "coalescing", revColumn }
      : { kind: "queue", mode: "standard" };
  const statuses: QueueStatusConfig | undefined =
    overrides.pendingStatus !== undefined ||
    overrides.processingStatus !== undefined ||
    overrides.doneStatus !== undefined ||
    overrides.failedStatus !== undefined ||
    tbl.statuses !== undefined
      ? {
          ...(tbl.statuses ?? {}),
          ...(overrides.pendingStatus !== undefined ? { pending: overrides.pendingStatus } : {}),
          ...(overrides.processingStatus !== undefined
            ? { processing: overrides.processingStatus }
            : {}),
          ...(overrides.doneStatus !== undefined ? { done: overrides.doneStatus } : {}),
          ...(overrides.failedStatus !== undefined ? { failed: overrides.failedStatus } : {}),
        }
      : undefined;

  return {
    kind: "pgcanon.queue",
    schema: tbl.schema,
    name: tbl.name,
    primaryKey: tbl.primaryKey,
    columns: tbl.columns,
    statusColumn: overrides.statusColumn ?? tbl.statusColumn,
    availableAtColumn: overrides.availableAtColumn ?? tbl.availableAtColumn,
    attemptsColumn: overrides.attemptsColumn ?? tbl.attemptsColumn,
    leaseEpochColumn: overrides.leaseEpochColumn ?? tbl.leaseEpochColumn,
    attemptedRevColumn: overrides.attemptedRevColumn ?? tbl.attemptedRevColumn,
    deliveredAtColumn: overrides.deliveredAtColumn ?? tbl.deliveredAtColumn,
    updatedAtColumn: overrides.updatedAtColumn ?? tbl.updatedAtColumn,
    lastErrorColumn: overrides.lastErrorColumn ?? tbl.lastErrorColumn,
    ...(statuses !== undefined ? { statuses } : {}),
    ...(overrides.unsafeAllowUnfenced === true ? { unsafeAllowUnfenced: true } : {}),
    lifecycle,
  };
}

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
}>;
export async function claimQueueBatch(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: ClaimGraphQueueOptions,
): Promise<{
  readonly items: readonly Readonly<Record<string, unknown>>[];
  readonly metrics: RoundTripMetrics;
}>;
export async function claimQueueBatch(
  driver: PgDriver,
  target: QueueTarget,
  options: ClaimQueueBatchOptions | ClaimGraphQueueOptions,
): Promise<{
  readonly items: readonly unknown[];
  readonly metrics: RoundTripMetrics;
}> {
  if (isQueueTableDescriptor(target)) {
    return await claimDescriptorQueueBatch(driver, target, options as ClaimQueueBatchOptions);
  }
  const graphOpts = options as ClaimGraphQueueOptions;
  const validScope = assertValidScope(graphOpts.scope);
  const desc = resolveGraphTableAsDescriptor(target, graphOpts.table, false, {
    statusColumn: graphOpts.statusColumn,
    availableAtColumn: graphOpts.availableAtColumn,
    attemptsColumn: graphOpts.attemptsColumn,
    leaseEpochColumn: graphOpts.leaseEpochColumn,
    attemptedRevColumn: graphOpts.attemptedRevColumn,
    deliveredAtColumn: graphOpts.deliveredAtColumn,
    pendingStatus: graphOpts.pendingStatus,
    processingStatus: graphOpts.processingStatus,
    // Legacy Graph tables without lease_epoch still allow claim when tests opt into unfenced completion.
    unsafeAllowUnfenced: true,
  });
  const compiled = compileClaimQueueBatch(desc, {
    limit: graphOpts.limit,
    leaseSeconds: graphOpts.leaseSeconds,
    maxAttempts: graphOpts.maxAttempts,
    unsafeAllowRevisionBlindMaxAttempts: graphOpts.unsafeAllowRevisionBlindMaxAttempts,
    selectColumns: graphOpts.selectColumns,
    orderByColumns: graphOpts.orderByColumns,
    enforceNullability: false,
    skipDoneStatusValidation: true,
  });
  const { res, metrics } = await runInternalQueueStatement(driver, validScope, compiled, {
    maxRetries: graphOpts.maxRetries,
    lockTimeoutMs: graphOpts.lockTimeoutMs,
    applicationName: graphOpts.applicationName,
    onTrace: graphOpts.onTrace !== undefined ? graphOpts.onTrace.bind(graphOpts) : undefined,
    onReleaseError:
      graphOpts.onReleaseError !== undefined ? graphOpts.onReleaseError.bind(graphOpts) : undefined,
  });
  return { items: res.map((entry) => entry.row), metrics };
}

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
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, "coalescing">,
  options: CompleteCoalescingQueueInTxOptions<TCols, TPk>,
): Promise<CompleteCoalescingResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
>(
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, "standard">,
  options: CompleteStandardQueueInTxOptions<TCols, TPk>,
): Promise<CompleteQueueResult>;
export async function completeQueueItem<
  TCols extends OutputShapeSpec,
  TPk extends readonly string[],
  TMode extends QueueMode = QueueMode,
>(
  tx: ScopedTxQueryContext,
  queue: QueueTableDescriptor<TCols, TPk, TMode>,
  options: CompleteQueueItemInTxOptions<TCols, TPk, TMode>,
): Promise<CompleteQueueItemResult<TMode>>;
export async function completeQueueItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphQueueOptions,
): Promise<CompleteQueueResult>;
export async function completeQueueItem(
  driverOrTx: PgDriver | ScopedTxQueryContext,
  target: QueueTarget,
  options: CompleteQueueItemOptions | CompleteQueueItemInTxOptions | CompleteGraphQueueOptions,
): Promise<CompleteQueueResult | CompleteCoalescingResult> {
  if (isQueueTableDescriptor(target)) {
    return await completeDescriptorQueueItem(
      driverOrTx as PgDriver,
      target,
      options as CompleteQueueItemOptions,
    );
  }
  const graphOpts = options as CompleteGraphQueueOptions;
  const validScope = assertValidScope(graphOpts.scope);
  if (
    (graphOpts.status === undefined && graphOpts.outcome === undefined) ||
    (graphOpts.status !== undefined && graphOpts.outcome !== undefined)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      "completeQueueItem requires exactly one of `status` or `outcome`",
    );
  }
  let mappedOutcome: "delivered" | "failed" | "retry";
  const overrideDoneStatus = graphOpts.doneStatus;
  let overrideFailedStatus = graphOpts.failedStatus;
  const overridePendingStatus = graphOpts.pendingStatus;
  if (graphOpts.outcome !== undefined) {
    mappedOutcome = graphOpts.outcome;
  } else {
    const raw = assertNonEmptyQueueStatus(graphOpts.status, "status");
    if (raw === "delivered") {
      mappedOutcome = "delivered";
    } else if (raw === "failed") {
      mappedOutcome = "failed";
    } else if (raw === "pending") {
      mappedOutcome = "retry";
    } else {
      mappedOutcome = "failed";
      overrideFailedStatus = raw;
    }
  }
  const desc = resolveGraphTableAsDescriptor(target, graphOpts.table, false, {
    statusColumn: graphOpts.statusColumn,
    availableAtColumn: graphOpts.availableAtColumn,
    attemptsColumn: graphOpts.attemptsColumn,
    leaseEpochColumn: graphOpts.leaseEpochColumn,
    deliveredAtColumn: graphOpts.deliveredAtColumn,
    updatedAtColumn: graphOpts.updatedAtColumn,
    lastErrorColumn: graphOpts.lastErrorColumn,
    pendingStatus: overridePendingStatus,
    processingStatus: graphOpts.processingStatus,
    doneStatus: overrideDoneStatus,
    failedStatus: overrideFailedStatus,
    unsafeAllowUnfenced: graphOpts.unsafeAllowUnfenced,
  });
  const bodyOpts: CompleteStandardQueueInTxOptions =
    mappedOutcome === "retry"
      ? {
          key: graphOpts.key,
          outcome: "retry",
          retryDelaySeconds: graphOpts.retryDelaySeconds ?? 0,
          ...(graphOpts.lastError !== undefined ? { lastError: graphOpts.lastError } : {}),
          ...(graphOpts.expectedLeaseEpoch !== undefined
            ? { expectedLeaseEpoch: graphOpts.expectedLeaseEpoch }
            : {}),
          ...(graphOpts.expectedAttempts !== undefined
            ? { expectedAttempts: graphOpts.expectedAttempts }
            : {}),
          ...(graphOpts.unsafeAllowUnfenced !== undefined
            ? { unsafeAllowUnfenced: graphOpts.unsafeAllowUnfenced }
            : {}),
        }
      : mappedOutcome === "failed"
        ? {
            key: graphOpts.key,
            outcome: "failed",
            ...(graphOpts.lastError !== undefined ? { lastError: graphOpts.lastError } : {}),
            ...(graphOpts.expectedLeaseEpoch !== undefined
              ? { expectedLeaseEpoch: graphOpts.expectedLeaseEpoch }
              : {}),
            ...(graphOpts.expectedAttempts !== undefined
              ? { expectedAttempts: graphOpts.expectedAttempts }
              : {}),
            ...(graphOpts.unsafeAllowUnfenced !== undefined
              ? { unsafeAllowUnfenced: graphOpts.unsafeAllowUnfenced }
              : {}),
          }
        : {
            key: graphOpts.key,
            outcome: "delivered",
            ...(graphOpts.expectedLeaseEpoch !== undefined
              ? { expectedLeaseEpoch: graphOpts.expectedLeaseEpoch }
              : {}),
            ...(graphOpts.expectedAttempts !== undefined
              ? { expectedAttempts: graphOpts.expectedAttempts }
              : {}),
            ...(graphOpts.unsafeAllowUnfenced !== undefined
              ? { unsafeAllowUnfenced: graphOpts.unsafeAllowUnfenced }
              : {}),
          };
  const compiled = compileCompleteStandard(desc, {
    ...bodyOpts,
    skipDoneStatusValidation: mappedOutcome !== "delivered",
  });
  const { res, metrics } = await runInternalQueueStatement(
    driverOrTx as PgDriver,
    validScope,
    compiled,
    {
      maxRetries: graphOpts.maxRetries,
      lockTimeoutMs: graphOpts.lockTimeoutMs,
      applicationName: graphOpts.applicationName,
      onTrace: graphOpts.onTrace !== undefined ? graphOpts.onTrace.bind(graphOpts) : undefined,
      onReleaseError:
        graphOpts.onReleaseError !== undefined
          ? graphOpts.onReleaseError.bind(graphOpts)
          : undefined,
    },
  );
  return { ...res, metrics };
}

/** Private Graph-mode coalescing helper retained for `examples/anti-todo` & `rosetta/pgcanon`. */
export async function completeCoalescingItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphCoalescingOptions,
): Promise<CompleteGraphCoalescingResult> {
  const validScope = assertValidScope(options.scope);
  const desc = resolveGraphTableAsDescriptor(graph, options.table, true, {
    statusColumn: options.statusColumn,
    availableAtColumn: options.availableAtColumn,
    attemptsColumn: options.attemptsColumn,
    leaseEpochColumn: options.leaseEpochColumn,
    updatedAtColumn: options.updatedAtColumn,
    pendingStatus: options.pendingStatus,
    processingStatus: options.processingStatus,
    doneStatus: options.doneStatus,
    unsafeAllowUnfenced: options.unsafeAllowUnfenced,
  });
  const compiled = compileCompleteCoalescing(desc, {
    key: options.key,
    claimedRev: options.claimedRev,
    ...(options.expectedLeaseEpoch !== undefined
      ? { expectedLeaseEpoch: options.expectedLeaseEpoch }
      : {}),
    ...(options.expectedAttempts !== undefined
      ? { expectedAttempts: options.expectedAttempts }
      : {}),
    ...(options.unsafeAllowUnfenced !== undefined
      ? { unsafeAllowUnfenced: options.unsafeAllowUnfenced }
      : {}),
  });
  const { res, metrics } = await runInternalQueueStatement(driver, validScope, compiled, {
    maxRetries: options.maxRetries,
    lockTimeoutMs: options.lockTimeoutMs,
    applicationName: options.applicationName,
    onTrace: options.onTrace !== undefined ? options.onTrace.bind(options) : undefined,
    onReleaseError:
      options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined,
  });
  return { ...res, metrics, found: res.updated };
}
