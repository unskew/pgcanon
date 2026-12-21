/**
 * Core invariant: Lightweight, zero-magic bound service runner (`createTxRunner`)
 * pre-binding `driver`, optional `SemanticOverlay`, default `receipts` (falling
 * back to `overlay.spec.receipts`), `applicationName`, `maxRetries`, `isolation`,
 * `lockTimeoutMs`, and `onTrace` while preserving full type inference across
 * `withScope`, `acquireLocks`, and queue operations.
 */

import type {
  AnyScope,
  OutputShapeSpec,
  PgDriver,
  ReceiptStoreSpec,
  RoundTripMetrics,
  SemanticOverlay,
  TransitionIsolation,
} from "@pgcanon/core";
import { resolveReceiptStoreSpec } from "@pgcanon/core/internal";
import {
  type ClaimDescriptorQueueOptions,
  type ClaimedQueueRowOf,
  type CompleteCoalescingResult,
  type CompleteDescriptorCoalescingOptions,
  type CompleteDescriptorQueueOptions,
  type CompleteQueueResult,
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
  type QueueTableDescriptor,
} from "./exec-queues.js";
import type { ReadTraceEvent } from "./exec-scope.js";
import {
  type ScopedTxContext,
  type ScopedTxQueryContext,
  type ScopeOutputCodec,
  type WithScopeOptions,
  type WithScopeResult,
  withScope,
} from "./exec-with-scope.js";
import {
  type AcquiredLockResults,
  acquireLocks,
  type OverlayLockRequest,
} from "./overlay-locks.js";

export interface TxRunnerDefaults {
  /** Default `SemanticOverlay` used by `acquireLocks` and fallback `receipts`. */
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
  readonly onTrace?: ((event: ReadTraceEvent) => unknown) | undefined;
  /** Default diagnostic callback invoked if connection release throws after an outcome is established (sync throws and async rejections are safely observed). */
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export interface TxRunner {
  readonly driver: PgDriver;
  readonly overlay?: SemanticOverlay | undefined;
  withScope<TValue, TGuard extends string = string, TConstraint extends string = never>(
    scope: AnyScope,
    options: WithScopeOptions<TValue, TConstraint> & {
      readonly output: ScopeOutputCodec<TValue, unknown>;
    },
    body: (tx: ScopedTxContext<TGuard>) => Promise<NoInfer<TValue>>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<TValue, TGuard extends string = string, TConstraint extends string = never>(
    scope: AnyScope,
    options: WithScopeOptions<TValue, TConstraint> & { readonly output?: undefined },
    body: (tx: ScopedTxContext<TGuard>) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<TValue, TGuard extends string = string, TConstraint extends string = never>(
    scope: AnyScope,
    options: WithScopeOptions<TValue, TConstraint>,
    body: (tx: ScopedTxContext<TGuard>) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
    tx: ScopedTxQueryContext,
    locks: TLocks,
    overlay?: SemanticOverlay,
  ): Promise<AcquiredLockResults<TLocks>>;
  claimQueueBatch<
    TCols extends OutputShapeSpec,
    TPk extends readonly string[],
    const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
  >(
    queue: QueueTableDescriptor<TCols, TPk>,
    options: ClaimDescriptorQueueOptions<TCols, TSelect>,
  ): Promise<{
    readonly items: readonly ClaimedQueueRowOf<TCols, TSelect>[];
    readonly metrics: RoundTripMetrics;
  }>;
  completeQueueItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
    queue: QueueTableDescriptor<TCols, TPk>,
    options: CompleteDescriptorQueueOptions<TCols, TPk>,
  ): Promise<CompleteQueueResult>;
  completeCoalescingItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
    queue: QueueTableDescriptor<TCols, TPk>,
    options: CompleteDescriptorCoalescingOptions<TCols, TPk>,
  ): Promise<CompleteCoalescingResult>;
}

// Compile-time exhaustive key maps ensure `createTxRunner` reads every supported
// option via direct property access (preserving inherited prototype getters and
// methods on class instances, unlike `Object.entries()`). Adding a new option to
// `WithScopeOptions` or queue options without updating these maps fails compilation.
const WITH_SCOPE_OPTION_KEY_MAP: Record<keyof WithScopeOptions<unknown, string>, true> = {
  operation: true,
  allowedScopes: true,
  isolation: true,
  accessMode: true,
  requiredRoles: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  preview: true,
  onConstraint: true,
  idempotency: true,
  output: true,
  receipts: true,
  onTrace: true,
  onReleaseError: true,
};
const WITH_SCOPE_OPTION_KEYS = Object.keys(
  WITH_SCOPE_OPTION_KEY_MAP,
) as readonly (keyof WithScopeOptions<unknown, string>)[];
const WITH_SCOPE_BOUND_METHODS = new Set<string>(["idempotency", "onTrace", "onReleaseError"]);

const CLAIM_QUEUE_OPTION_KEY_MAP: Record<keyof ClaimDescriptorQueueOptions, true> = {
  table: true,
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
  onTrace: true,
  onReleaseError: true,
};
const CLAIM_QUEUE_OPTION_KEYS = Object.keys(
  CLAIM_QUEUE_OPTION_KEY_MAP,
) as readonly (keyof ClaimDescriptorQueueOptions)[];

const COMPLETE_QUEUE_OPTION_KEY_MAP: Record<keyof CompleteDescriptorQueueOptions, true> = {
  table: true,
  scope: true,
  key: true,
  status: true,
  outcome: true,
  doneStatus: true,
  failedStatus: true,
  pendingStatus: true,
  statusColumn: true,
  availableAtColumn: true,
  processingStatus: true,
  deliveredAtColumn: true,
  updatedAtColumn: true,
  attemptsColumn: true,
  leaseEpochColumn: true,
  expectedLeaseEpoch: true,
  expectedAttempts: true,
  unsafeAllowUnfenced: true,
  retryDelaySeconds: true,
  lastErrorColumn: true,
  lastError: true,
  onTrace: true,
  onReleaseError: true,
};
const COMPLETE_QUEUE_OPTION_KEYS = Object.keys(
  COMPLETE_QUEUE_OPTION_KEY_MAP,
) as readonly (keyof CompleteDescriptorQueueOptions)[];

const COMPLETE_COALESCING_OPTION_KEY_MAP: Record<keyof CompleteDescriptorCoalescingOptions, true> =
  {
    table: true,
    scope: true,
    key: true,
    claimedRev: true,
    statusColumn: true,
    availableAtColumn: true,
    updatedAtColumn: true,
    doneStatus: true,
    pendingStatus: true,
    processingStatus: true,
    attemptsColumn: true,
    leaseEpochColumn: true,
    expectedLeaseEpoch: true,
    expectedAttempts: true,
    unsafeAllowUnfenced: true,
    onTrace: true,
    onReleaseError: true,
  };
const COMPLETE_COALESCING_OPTION_KEYS = Object.keys(
  COMPLETE_COALESCING_OPTION_KEY_MAP,
) as readonly (keyof CompleteDescriptorCoalescingOptions)[];

const QUEUE_BOUND_METHODS = new Set<string>(["onTrace", "onReleaseError"]);

function snapshotDefinedOptions<T extends object>(
  source: T,
  keys: readonly (keyof T & string)[],
  boundMethods: ReadonlySet<string>,
): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    const value = source[key];
    if (value !== undefined) {
      out[key] = boundMethods.has(key) && typeof value === "function" ? value.bind(source) : value;
    }
  }
  return out as Partial<T>;
}

/**
 * Creates a frozen, lightweight service runner pre-binding `driver` and common
 * defaults (`overlay`, `receipts`, `applicationName`, `maxRetries`, `isolation`,
 * `lockTimeoutMs`, `onTrace`). Per-call defined options always override runner
 * defaults; explicit `undefined` properties preserve runner defaults.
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

  return Object.freeze({
    driver,
    ...(defaultOverlay !== undefined ? { overlay: defaultOverlay } : {}),

    withScope<TValue, TGuard extends string = string, TConstraint extends string = never>(
      scope: AnyScope,
      options: WithScopeOptions<TValue, TConstraint>,
      body: (tx: ScopedTxContext<TGuard>) => Promise<TValue>,
    ): Promise<WithScopeResult<TValue, TGuard, TConstraint>> {
      const definedOptions = snapshotDefinedOptions(
        options,
        WITH_SCOPE_OPTION_KEYS as readonly (keyof WithScopeOptions<TValue, TConstraint> & string)[],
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
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...definedOptions,
      } as WithScopeOptions<TValue, TConstraint>;
      return withScope<TValue, TGuard, TConstraint>(driver, scope, merged, body);
    },

    acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
      tx: ScopedTxQueryContext,
      locks: TLocks,
      overlay?: SemanticOverlay,
    ): Promise<AcquiredLockResults<TLocks>> {
      return acquireLocks(tx, locks, overlay ?? defaultOverlay);
    },

    claimQueueBatch<
      TCols extends OutputShapeSpec,
      TPk extends readonly string[],
      const TSelect extends readonly (keyof TCols & string)[] | undefined = undefined,
    >(
      queue: QueueTableDescriptor<TCols, TPk>,
      options: ClaimDescriptorQueueOptions<TCols, TSelect>,
    ): Promise<{
      readonly items: readonly ClaimedQueueRowOf<TCols, TSelect>[];
      readonly metrics: RoundTripMetrics;
    }> {
      const definedOptions = snapshotDefinedOptions(
        options,
        CLAIM_QUEUE_OPTION_KEYS as readonly (keyof ClaimDescriptorQueueOptions<TCols, TSelect> &
          string)[],
        QUEUE_BOUND_METHODS,
      );
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...definedOptions,
      } as ClaimDescriptorQueueOptions<TCols, TSelect>;
      return claimQueueBatch(driver, queue, merged);
    },

    completeQueueItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
      queue: QueueTableDescriptor<TCols, TPk>,
      options: CompleteDescriptorQueueOptions<TCols, TPk>,
    ): Promise<CompleteQueueResult> {
      const definedOptions = snapshotDefinedOptions(
        options,
        COMPLETE_QUEUE_OPTION_KEYS as readonly (keyof CompleteDescriptorQueueOptions<TCols, TPk> &
          string)[],
        QUEUE_BOUND_METHODS,
      );
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...definedOptions,
      } as CompleteDescriptorQueueOptions<TCols, TPk>;
      return completeQueueItem(driver, queue, merged);
    },

    completeCoalescingItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
      queue: QueueTableDescriptor<TCols, TPk>,
      options: CompleteDescriptorCoalescingOptions<TCols, TPk>,
    ): Promise<CompleteCoalescingResult> {
      const definedOptions = snapshotDefinedOptions(
        options,
        COMPLETE_COALESCING_OPTION_KEYS as readonly (keyof CompleteDescriptorCoalescingOptions<
          TCols,
          TPk
        > &
          string)[],
        QUEUE_BOUND_METHODS,
      );
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...definedOptions,
      } as CompleteDescriptorCoalescingOptions<TCols, TPk>;
      return completeCoalescingItem(driver, queue, merged);
    },
  });
}
