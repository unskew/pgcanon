/**
 * Core invariant: Lightweight, zero-magic bound service runner (`createTxRunner`)
 * pre-binding `driver`, optional `SemanticOverlay`, default `receipts` (falling
 * back to `overlay.spec.receipts`), `applicationName`, `maxRetries`, `isolation`,
 * `lockTimeoutMs`, `onTrace`, and `onReleaseError` while preserving full type
 * inference across `withScope`, `acquireLocks`, and queue operations.
 */

import {
  type AnyScope,
  type OutputShapeSpec,
  PgCanonInvariantError,
  type PgDriver,
  type ReceiptStoreSpec,
  type RoundTripMetrics,
  type SemanticOverlay,
  type TransitionIsolation,
} from "@pgcanon/core";
import { resolveReceiptStoreSpec } from "@pgcanon/core/internal";
import {
  type ClaimedQueueItem,
  type ClaimedQueueRowOf,
  type ClaimQueueBatchOptions,
  type CompleteCoalescingQueueOptions,
  type CompleteCoalescingResult,
  type CompleteQueueItemOptions,
  type CompleteQueueItemResult,
  type CompleteQueueResult,
  type CompleteStandardQueueOptions,
  claimQueueBatch,
  completeQueueItem,
  type QueueKeyOf,
  type QueueMode,
  type QueueTableDescriptor,
} from "./exec-queues.js";
import type { TraceEvent } from "./exec-scope.js";
import {
  type ScopedTxContext,
  type ScopedTxQueryContext,
  type ScopeOutputCodec,
  type WithScopeOptions,
  type WithScopeResult,
  type WithScopeUnkeyedOptions,
  withScope,
} from "./exec-with-scope.js";
import {
  type AcquiredLockResults,
  acquireLocks,
  type OverlayLockRequest,
  type ValidatedOverlayLockRequests,
} from "./overlay-locks.js";

export interface TxRunnerDefaults {
  /** Default `SemanticOverlay` bound to `tx.acquireLocks`, `runner.acquireLocks`, and fallback `receipts`. */
  readonly overlay?: SemanticOverlay | undefined;
  /** Default receipt store (falls back to `overlay.spec.receipts`, then `public.command_receipts`). */
  readonly receipts?: ReceiptStoreSpec | undefined;
  /** Default `SET LOCAL application_name` (`true` -> `pgcanon:<operation>`). */
  readonly applicationName?: string | boolean | undefined;
  /** Default bounded retry count on 40001/40P01/55P03/receipt-23505. */
  readonly maxRetries?: number | undefined;
  /** Default transaction isolation level. */
  readonly isolation?: TransitionIsolation | undefined;
  /** Default `SET LOCAL lock_timeout` in milliseconds. */
  readonly lockTimeoutMs?: number | undefined;
  /** Default SQL trace observer (sensitive tokens redacted; async rejections are safely observed). */
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  /** Default diagnostic callback invoked if connection release throws after an outcome is established. */
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export interface TxRunner {
  readonly driver: PgDriver;
  readonly overlay?: SemanticOverlay | undefined;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
  >(
    scope: TScope,
    options: WithScopeOptions<TValue, TGuard, TConstraint, TScope> & {
      readonly output: ScopeOutputCodec<TValue, unknown>;
    },
    body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<NoInfer<TValue>>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
  >(
    scope: TScope,
    options: WithScopeUnkeyedOptions<TValue, TGuard, TConstraint> & { readonly output?: undefined },
    body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
  >(
    scope: TScope,
    options: WithScopeOptions<TValue, TGuard, TConstraint, TScope>,
    body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
    tx: ScopedTxQueryContext,
    locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
    overlay?: SemanticOverlay | null,
  ): Promise<AcquiredLockResults<TLocks>>;
  claimQueueBatch<
    TCols extends OutputShapeSpec,
    TPk extends readonly string[],
    TMode extends QueueMode = QueueMode,
    const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
  >(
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
  completeQueueItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
    queue: QueueTableDescriptor<TCols, TPk, "coalescing">,
    options: CompleteCoalescingQueueOptions<TCols, TPk>,
  ): Promise<CompleteCoalescingResult>;
  completeQueueItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
    queue: QueueTableDescriptor<TCols, TPk, "standard">,
    options: CompleteStandardQueueOptions<TCols, TPk>,
  ): Promise<CompleteQueueResult>;
  completeQueueItem<
    TCols extends OutputShapeSpec,
    TPk extends readonly string[],
    TMode extends QueueMode = QueueMode,
  >(
    queue: QueueTableDescriptor<TCols, TPk, TMode>,
    options: CompleteQueueItemOptions<TCols, TPk, TMode>,
  ): Promise<CompleteQueueItemResult<TMode>>;
}

// Exhaustive option key lists preserve inherited prototype getters/methods on
// class instances (unlike `Object.entries()`). Adding a new option without
// updating its key map fails compilation.
const WITH_SCOPE_OPTION_KEY_MAP: Record<keyof WithScopeOptions<unknown, string, string>, true> = {
  operation: true,
  allowedScopes: true,
  isolation: true,
  accessMode: true,
  requiredRoles: true,
  guards: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  preview: true,
  onConstraint: true,
  idempotency: true,
  output: true,
  receipts: true,
  overlay: true,
  onTrace: true,
  onReleaseError: true,
};
const WITH_SCOPE_OPTION_KEYS = Object.keys(WITH_SCOPE_OPTION_KEY_MAP);
const WITH_SCOPE_BOUND_METHODS = new Set(["idempotency", "onTrace", "onReleaseError"]);

const CLAIM_QUEUE_KEY_MAP: Record<keyof ClaimQueueBatchOptions, true> = {
  scope: true,
  limit: true,
  leaseSeconds: true,
  statusColumn: true,
  availableAtColumn: true,
  attemptsColumn: true,
  leaseEpochColumn: true,
  attemptedRevColumn: true,
  unsafeAllowRevisionBlindMaxAttempts: true,
  maxAttempts: true,
  pendingStatus: true,
  processingStatus: true,
  deliveredAtColumn: true,
  selectColumns: true,
  orderByColumns: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  onTrace: true,
  onReleaseError: true,
};
const CLAIM_QUEUE_KEYS = Object.keys(CLAIM_QUEUE_KEY_MAP);

const COMPLETE_QUEUE_KEY_MAP: Record<
  keyof CompleteStandardQueueOptions | keyof CompleteCoalescingQueueOptions,
  true
> = {
  scope: true,
  claim: true,
  key: true,
  claimedRev: true,
  outcome: true,
  retryDelaySeconds: true,
  lastErrorColumn: true,
  lastError: true,
  doneStatus: true,
  failedStatus: true,
  pendingStatus: true,
  processingStatus: true,
  statusColumn: true,
  availableAtColumn: true,
  deliveredAtColumn: true,
  updatedAtColumn: true,
  attemptsColumn: true,
  leaseEpochColumn: true,
  expectedLeaseEpoch: true,
  expectedAttempts: true,
  unsafeAllowUnfenced: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  onTrace: true,
  onReleaseError: true,
};
const COMPLETE_QUEUE_KEYS = Object.keys(COMPLETE_QUEUE_KEY_MAP);
const QUEUE_BOUND_METHODS = new Set(["onTrace", "onReleaseError"]);

function snapshotDefinedOptions(
  source: object,
  keys: readonly string[],
  boundMethods: ReadonlySet<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const rec = source as Record<string, unknown>;
  for (const key of keys) {
    const value = rec[key];
    if (value !== undefined) {
      out[key] = boundMethods.has(key) && typeof value === "function" ? value.bind(source) : value;
    }
  }
  return out;
}

/**
 * Creates a frozen, lightweight service runner pre-binding `driver` and common
 * defaults (`overlay`, `receipts`, `applicationName`, `maxRetries`, `isolation`,
 * `lockTimeoutMs`, `onTrace`, `onReleaseError`). Per-call defined options always
 * override runner defaults; explicit `undefined` properties preserve runner defaults.
 */
export function createTxRunner(driver: PgDriver, defaults?: TxRunnerDefaults): TxRunner {
  const defaultOverlay = defaults?.overlay;
  const rawReceipts = defaults?.receipts ?? defaultOverlay?.spec.receipts;
  const defaultReceipts: ReceiptStoreSpec | undefined =
    rawReceipts !== undefined ? Object.freeze(resolveReceiptStoreSpec(rawReceipts)) : undefined;
  const defaultIsolation = defaults?.isolation;
  const defaultMaxRetries = defaults?.maxRetries;
  const defaultLockTimeoutMs = defaults?.lockTimeoutMs;
  const defaultApplicationName = defaults?.applicationName;
  const defaultOnTrace =
    defaults?.onTrace !== undefined ? defaults.onTrace.bind(defaults) : undefined;
  const defaultOnReleaseError =
    defaults?.onReleaseError !== undefined ? defaults.onReleaseError.bind(defaults) : undefined;

  const queueDefaults = {
    ...(defaultMaxRetries !== undefined ? { maxRetries: defaultMaxRetries } : {}),
    ...(defaultLockTimeoutMs !== undefined ? { lockTimeoutMs: defaultLockTimeoutMs } : {}),
    ...(defaultApplicationName !== undefined ? { applicationName: defaultApplicationName } : {}),
    ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
    ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
  };

  return Object.freeze({
    driver,
    ...(defaultOverlay !== undefined ? { overlay: defaultOverlay } : {}),

    withScope<
      TValue,
      const TGuard extends string = string,
      const TConstraint extends string = never,
      TScope extends AnyScope = AnyScope,
    >(
      scope: TScope,
      options: WithScopeOptions<TValue, TGuard, TConstraint, TScope>,
      body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
    ): Promise<WithScopeResult<TValue, TGuard, TConstraint>> {
      const definedOptions = snapshotDefinedOptions(
        options,
        WITH_SCOPE_OPTION_KEYS,
        WITH_SCOPE_BOUND_METHODS,
      );
      const merged = {
        ...(defaultIsolation !== undefined ? { isolation: defaultIsolation } : {}),
        ...(defaultMaxRetries !== undefined ? { maxRetries: defaultMaxRetries } : {}),
        ...(defaultLockTimeoutMs !== undefined ? { lockTimeoutMs: defaultLockTimeoutMs } : {}),
        ...(defaultApplicationName !== undefined
          ? { applicationName: defaultApplicationName }
          : {}),
        ...(defaultReceipts !== undefined ? { receipts: defaultReceipts } : {}),
        ...(defaultOverlay !== undefined ? { overlay: defaultOverlay } : {}),
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...definedOptions,
      } as WithScopeOptions<TValue, TGuard, TConstraint, TScope>;
      return withScope<TValue, TGuard, TConstraint, TScope>(driver, scope, merged, body);
    },

    acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
      tx: ScopedTxQueryContext,
      locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
      overlay?: SemanticOverlay | null,
    ): Promise<AcquiredLockResults<TLocks>> {
      const effectiveOverlay = overlay !== undefined ? overlay : defaultOverlay;
      if (effectiveOverlay === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_MISSING_LOCK_OVERLAY",
          "runner.acquireLocks requires a SemanticOverlay (or explicit null for overlay-less locking)",
          {
            remediation:
              "Pass `overlay` to `createTxRunner(driver, { overlay })`, or pass `overlay` (or `null`) to `runner.acquireLocks(tx, locks, overlay)`.",
          },
        );
      }
      return acquireLocks<TLocks>(tx, locks, effectiveOverlay);
    },

    claimQueueBatch<
      TCols extends OutputShapeSpec,
      TPk extends readonly string[],
      TMode extends QueueMode = QueueMode,
      const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
    >(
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
      const merged = {
        ...queueDefaults,
        ...snapshotDefinedOptions(options, CLAIM_QUEUE_KEYS, QUEUE_BOUND_METHODS),
      } as ClaimQueueBatchOptions<TCols, TSelect>;
      return claimQueueBatch(driver, queue, merged);
    },

    completeQueueItem<
      TCols extends OutputShapeSpec,
      TPk extends readonly string[],
      TMode extends QueueMode = QueueMode,
    >(
      queue: QueueTableDescriptor<TCols, TPk, TMode>,
      options: CompleteQueueItemOptions<TCols, TPk, TMode>,
    ): Promise<CompleteQueueItemResult<TMode>> {
      const merged = {
        ...queueDefaults,
        ...snapshotDefinedOptions(options, COMPLETE_QUEUE_KEYS, QUEUE_BOUND_METHODS),
      } as CompleteQueueItemOptions<TCols, TPk, TMode>;
      return completeQueueItem(driver, queue, merged);
    },
  }) as TxRunner;
}
