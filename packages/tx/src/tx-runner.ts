/**
 * Core invariant: Lightweight, zero-magic bound service runner (`createTxRunner`)
 * pre-binding `driver`, optional typed `SemanticOverlay`, default `receipts`
 * (without clobbering a per-call overlay's `receipts`), `applicationName`,
 * `maxRetries`, `isolation`, `lockTimeoutMs`, `onTrace`, and `onReleaseError`
 * while preserving full type inference across `withScope` (`tx.acquireLocks`)
 * and queue operations.
 */

import type {
  AnyScope,
  OutputShapeSpec,
  PgDriver,
  ReceiptStoreSpec,
  RoundTripMetrics,
  SemanticOverlay,
  TxIsolation,
} from "@pgcanon/core";
import { resolveReceiptStoreSpec } from "@pgcanon/core/internal";
import type { TraceEvent } from "./exec-scope.js";
import {
  type ScopedTxContext,
  type ScopeOutputCodec,
  type WithScopeOptions,
  type WithScopeResult,
  type WithScopeUnkeyedOptions,
  withScope,
} from "./exec-with-scope.js";
import type {
  ClaimQueueBatchOptions,
  CompleteCoalescingQueueOptions,
  CompleteCoalescingResult,
  CompleteQueueItemOptions,
  CompleteQueueItemResult,
  CompleteQueueResult,
  CompleteStandardQueueOptions,
} from "./queue-compile.js";
import type {
  ClaimedQueueItem,
  ClaimedQueueRowOf,
  QueueKeyOf,
  QueueMode,
  QueueTableDescriptor,
} from "./queue-descriptor.js";
import { claimQueueBatch, completeQueueItem } from "./queue-exec.js";

type EffectiveTxOverlay<
  TRunnerOverlay extends SemanticOverlay | undefined,
  TCallOverlay extends SemanticOverlay | undefined,
> = TCallOverlay extends SemanticOverlay ? TCallOverlay : TRunnerOverlay;

export interface TxRunnerDefaults<
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> {
  /** Default `SemanticOverlay` bound to `tx.acquireLocks` and fallback `receipts`. */
  readonly overlay?: TOverlay;
  /** Default receipt store (explicit override; when omitted, `withScope` falls back to the effective `overlay.spec.receipts`, then `public.command_receipts`). */
  readonly receipts?: ReceiptStoreSpec | undefined;
  /** Default `SET LOCAL application_name` (`true` -> `pgcanon:<operation>`). */
  readonly applicationName?: string | boolean | undefined;
  /** Default `maxRetries` of every operation (see `WithScopeOptions.maxRetries`). */
  readonly maxRetries?: number | undefined;
  /** Default transaction isolation level. */
  readonly isolation?: TxIsolation | undefined;
  /** Default `SET LOCAL lock_timeout` in milliseconds. */
  readonly lockTimeoutMs?: number | undefined;
  /** Default SQL trace observer (sensitive tokens redacted; async rejections are safely observed). */
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  /** Default diagnostic callback invoked if connection release throws after an outcome is established. */
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export interface TxRunner<
  TRunnerOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> {
  readonly driver: PgDriver;
  readonly overlay?: TRunnerOverlay;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
    TCallOverlay extends SemanticOverlay | undefined = undefined,
  >(
    scope: TScope,
    options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TCallOverlay> & {
      readonly output: ScopeOutputCodec<TValue, unknown>;
    },
    body: (
      tx: ScopedTxContext<TGuard, TScope, EffectiveTxOverlay<TRunnerOverlay, TCallOverlay>>,
    ) => Promise<NoInfer<TValue>>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
    TCallOverlay extends SemanticOverlay | undefined = undefined,
  >(
    scope: TScope,
    options: WithScopeUnkeyedOptions<TValue, TGuard, TConstraint, TCallOverlay> & {
      readonly output?: undefined;
    },
    body: (
      tx: ScopedTxContext<TGuard, TScope, EffectiveTxOverlay<TRunnerOverlay, TCallOverlay>>,
    ) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
  withScope<
    TValue,
    const TGuard extends string = string,
    const TConstraint extends string = never,
    TScope extends AnyScope = AnyScope,
    TCallOverlay extends SemanticOverlay | undefined = undefined,
  >(
    scope: TScope,
    options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TCallOverlay>,
    body: (
      tx: ScopedTxContext<TGuard, TScope, EffectiveTxOverlay<TRunnerOverlay, TCallOverlay>>,
    ) => Promise<TValue>,
  ): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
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
  independentTransaction: true,
};
const WITH_SCOPE_OPTION_KEYS = Object.keys(WITH_SCOPE_OPTION_KEY_MAP);
const WITH_SCOPE_BOUND_METHODS = new Set(["idempotency", "onTrace", "onReleaseError"]);

const CLAIM_QUEUE_KEY_MAP: Record<keyof ClaimQueueBatchOptions, true> = {
  scope: true,
  limit: true,
  leaseSeconds: true,
  maxAttempts: true,
  unsafeAllowRevisionBlindMaxAttempts: true,
  selectColumns: true,
  orderByColumns: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  onTrace: true,
  onReleaseError: true,
  independentTransaction: true,
};
const CLAIM_QUEUE_KEYS = Object.keys(CLAIM_QUEUE_KEY_MAP);

type AllCompleteQueueKeys =
  | keyof CompleteStandardQueueOptions
  | keyof CompleteCoalescingQueueOptions
  | "claim"
  | "key"
  | "claimedRev"
  | "outcome"
  | "retryDelaySeconds"
  | "lastError"
  | "expectedLeaseEpoch"
  | "expectedAttempts"
  | "unsafeAllowUnfenced";

const COMPLETE_QUEUE_KEY_MAP: Record<AllCompleteQueueKeys, true> = {
  scope: true,
  claim: true,
  key: true,
  claimedRev: true,
  outcome: true,
  retryDelaySeconds: true,
  lastError: true,
  expectedLeaseEpoch: true,
  expectedAttempts: true,
  unsafeAllowUnfenced: true,
  onStale: true,
  maxRetries: true,
  lockTimeoutMs: true,
  applicationName: true,
  onTrace: true,
  onReleaseError: true,
  independentTransaction: true,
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
 *
 * When `defaults.receipts` is omitted, `withScope` resolves `receipts` from the
 * effective call `overlay.spec.receipts`, so a per-call `overlay` override
 * inherits its own receipt store cleanly.
 */
export function createTxRunner<TOverlay extends SemanticOverlay | undefined = undefined>(
  driver: PgDriver,
  defaults?: TxRunnerDefaults<TOverlay>,
): TxRunner<TOverlay> {
  const defaultOverlay = defaults?.overlay;
  const defaultReceipts: ReceiptStoreSpec | undefined =
    defaults?.receipts !== undefined
      ? Object.freeze(resolveReceiptStoreSpec(defaults.receipts))
      : undefined;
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
      TCallOverlay extends SemanticOverlay | undefined = undefined,
    >(
      scope: TScope,
      options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TCallOverlay>,
      body: (
        tx: ScopedTxContext<TGuard, TScope, EffectiveTxOverlay<TOverlay, TCallOverlay>>,
      ) => Promise<TValue>,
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
      } as WithScopeOptions<
        TValue,
        TGuard,
        TConstraint,
        TScope,
        EffectiveTxOverlay<TOverlay, TCallOverlay>
      >;
      return withScope<
        TValue,
        TGuard,
        TConstraint,
        TScope,
        EffectiveTxOverlay<TOverlay, TCallOverlay>
      >(driver, scope, merged, body);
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
  }) as TxRunner<TOverlay>;
}
