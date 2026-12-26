/**
 * Private `@pgcanon/kernel` queue wrapper for `Graph`-target queue callers
 * (`examples/anti-todo`, `rosetta/`). Descriptor-based callers use
 * `@pgcanon/tx` or `@pgcanon/kernel/tx`.
 */

import {
  type AnyScope,
  assertValidScope,
  PgCanonInvariantError,
  type PgDriver,
  type RoundTripMetrics,
} from "@pgcanon/core";
import type { TableLifecycle } from "@pgcanon/core/internal";
import type {
  CompleteCoalescingResult,
  CompleteQueueResult,
  CompleteStandardQueueInTxOptions,
  QueueColumnDef,
  QueueDescriptorLifecycle,
  QueueStatusConfig,
  QueueTableDescriptor,
  TraceEvent,
} from "@pgcanon/tx";
import {
  assertNonEmptyQueueStatus,
  compileClaimQueueBatch,
  compileCompleteCoalescing,
  compileCompleteStandard,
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

export async function claimQueueBatch(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: ClaimGraphQueueOptions,
): Promise<{
  readonly items: readonly Readonly<Record<string, unknown>>[];
  readonly metrics: RoundTripMetrics;
}> {
  const validScope = assertValidScope(options.scope);
  const desc = resolveGraphTableAsDescriptor(graph, options.table, false, {
    statusColumn: options.statusColumn,
    availableAtColumn: options.availableAtColumn,
    attemptsColumn: options.attemptsColumn,
    leaseEpochColumn: options.leaseEpochColumn,
    attemptedRevColumn: options.attemptedRevColumn,
    deliveredAtColumn: options.deliveredAtColumn,
    pendingStatus: options.pendingStatus,
    processingStatus: options.processingStatus,
    // Legacy Graph tables without lease_epoch still allow claim when tests opt into unfenced completion.
    unsafeAllowUnfenced: true,
  });
  const compiled = compileClaimQueueBatch(desc, {
    limit: options.limit,
    leaseSeconds: options.leaseSeconds,
    maxAttempts: options.maxAttempts,
    unsafeAllowRevisionBlindMaxAttempts: options.unsafeAllowRevisionBlindMaxAttempts,
    selectColumns: options.selectColumns,
    orderByColumns: options.orderByColumns,
    enforceNullability: false,
    skipDoneStatusValidation: true,
  });
  const { res, metrics } = await runInternalQueueStatement(driver, validScope, compiled, {
    maxRetries: options.maxRetries,
    lockTimeoutMs: options.lockTimeoutMs,
    applicationName: options.applicationName,
    onTrace: options.onTrace !== undefined ? options.onTrace.bind(options) : undefined,
    onReleaseError:
      options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined,
  });
  return { items: res.map((entry) => entry.row), metrics };
}

export async function completeQueueItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphQueueOptions,
): Promise<CompleteQueueResult> {
  const validScope = assertValidScope(options.scope);
  if (
    (options.status === undefined && options.outcome === undefined) ||
    (options.status !== undefined && options.outcome !== undefined)
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_QUEUE_STATUS",
      "completeQueueItem requires exactly one of `status` or `outcome`",
    );
  }
  let mappedOutcome: "delivered" | "failed" | "retry";
  const overrideDoneStatus = options.doneStatus;
  let overrideFailedStatus = options.failedStatus;
  const overridePendingStatus = options.pendingStatus;
  if (options.outcome !== undefined) {
    mappedOutcome = options.outcome;
  } else {
    const raw = assertNonEmptyQueueStatus(options.status, "status");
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
  const desc = resolveGraphTableAsDescriptor(graph, options.table, false, {
    statusColumn: options.statusColumn,
    availableAtColumn: options.availableAtColumn,
    attemptsColumn: options.attemptsColumn,
    leaseEpochColumn: options.leaseEpochColumn,
    deliveredAtColumn: options.deliveredAtColumn,
    updatedAtColumn: options.updatedAtColumn,
    lastErrorColumn: options.lastErrorColumn,
    pendingStatus: overridePendingStatus,
    processingStatus: options.processingStatus,
    doneStatus: overrideDoneStatus,
    failedStatus: overrideFailedStatus,
    unsafeAllowUnfenced: options.unsafeAllowUnfenced,
  });
  const bodyOpts: CompleteStandardQueueInTxOptions =
    mappedOutcome === "retry"
      ? {
          key: options.key,
          outcome: "retry",
          retryDelaySeconds: options.retryDelaySeconds ?? 0,
          ...(options.lastError !== undefined ? { lastError: options.lastError } : {}),
          ...(options.expectedLeaseEpoch !== undefined
            ? { expectedLeaseEpoch: options.expectedLeaseEpoch }
            : {}),
          ...(options.expectedAttempts !== undefined
            ? { expectedAttempts: options.expectedAttempts }
            : {}),
          ...(options.unsafeAllowUnfenced !== undefined
            ? { unsafeAllowUnfenced: options.unsafeAllowUnfenced }
            : {}),
        }
      : mappedOutcome === "failed"
        ? {
            key: options.key,
            outcome: "failed",
            ...(options.lastError !== undefined ? { lastError: options.lastError } : {}),
            ...(options.expectedLeaseEpoch !== undefined
              ? { expectedLeaseEpoch: options.expectedLeaseEpoch }
              : {}),
            ...(options.expectedAttempts !== undefined
              ? { expectedAttempts: options.expectedAttempts }
              : {}),
            ...(options.unsafeAllowUnfenced !== undefined
              ? { unsafeAllowUnfenced: options.unsafeAllowUnfenced }
              : {}),
          }
        : {
            key: options.key,
            outcome: "delivered",
            ...(options.expectedLeaseEpoch !== undefined
              ? { expectedLeaseEpoch: options.expectedLeaseEpoch }
              : {}),
            ...(options.expectedAttempts !== undefined
              ? { expectedAttempts: options.expectedAttempts }
              : {}),
            ...(options.unsafeAllowUnfenced !== undefined
              ? { unsafeAllowUnfenced: options.unsafeAllowUnfenced }
              : {}),
          };
  const compiled = compileCompleteStandard(desc, {
    ...bodyOpts,
    skipDoneStatusValidation: mappedOutcome !== "delivered",
  });
  const { res, metrics } = await runInternalQueueStatement(driver, validScope, compiled, {
    maxRetries: options.maxRetries,
    lockTimeoutMs: options.lockTimeoutMs,
    applicationName: options.applicationName,
    onTrace: options.onTrace !== undefined ? options.onTrace.bind(options) : undefined,
    onReleaseError:
      options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined,
  });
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
