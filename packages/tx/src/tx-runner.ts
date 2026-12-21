/**
 * Core invariant: Lightweight, zero-magic bound service runner (`createTxRunner`)
 * pre-binding `driver`, optional `SemanticOverlay`, default `receipts` (falling
 * back to `overlay.spec.receipts`), `applicationName`, `maxRetries`, `isolation`,
 * `lockTimeoutMs`, and `onTrace` while preserving full type inference across
 * `withScope`, `acquireLocks`, and queue operations.
 */

import {
  type AnyScope,
  type OutputShapeSpec,
  type PgDriver,
  type ReceiptStoreSpec,
  type RoundTripMetrics,
  resolveReceiptStoreSpec,
  type SemanticOverlay,
  type TransitionIsolation,
} from "@pgcanon/core";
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

function omitUndefinedProps<T extends object>(source: T): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (value !== undefined) {
      out[key] = value;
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
  const defaultOnTrace = defaults?.onTrace;
  const defaultOnReleaseError = defaults?.onReleaseError;

  return Object.freeze({
    driver,
    ...(defaultOverlay !== undefined ? { overlay: defaultOverlay } : {}),

    withScope<TValue, TGuard extends string = string, TConstraint extends string = never>(
      scope: AnyScope,
      options: WithScopeOptions<TValue, TConstraint>,
      body: (tx: ScopedTxContext<TGuard>) => Promise<TValue>,
    ): Promise<WithScopeResult<TValue, TGuard, TConstraint>> {
      const definedOptions = omitUndefinedProps(options);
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
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...omitUndefinedProps(options),
      } as ClaimDescriptorQueueOptions<TCols, TSelect>;
      return claimQueueBatch(driver, queue, merged);
    },

    completeQueueItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
      queue: QueueTableDescriptor<TCols, TPk>,
      options: CompleteDescriptorQueueOptions<TCols, TPk>,
    ): Promise<CompleteQueueResult> {
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...omitUndefinedProps(options),
      } as CompleteDescriptorQueueOptions<TCols, TPk>;
      return completeQueueItem(driver, queue, merged);
    },

    completeCoalescingItem<TCols extends OutputShapeSpec, TPk extends readonly string[]>(
      queue: QueueTableDescriptor<TCols, TPk>,
      options: CompleteDescriptorCoalescingOptions<TCols, TPk>,
    ): Promise<CompleteCoalescingResult> {
      const merged = {
        ...(defaultOnTrace !== undefined ? { onTrace: defaultOnTrace } : {}),
        ...(defaultOnReleaseError !== undefined ? { onReleaseError: defaultOnReleaseError } : {}),
        ...omitUndefinedProps(options),
      } as CompleteDescriptorCoalescingOptions<TCols, TPk>;
      return completeCoalescingItem(driver, queue, merged);
    },
  });
}
