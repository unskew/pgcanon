/**
 * Private `@pgcanon/kernel` queue wrapper bridging both the public `@pgcanon/tx`
 * `QueueTableDescriptor` API (`{ row, claim }` + unified `completeQueueItem`)
 * and legacy `Graph`-target queue callers (`examples/anti-todo`, `rosetta/`).
 */

import type { OutputShapeSpec, PgDriver, RoundTripMetrics } from "@pgcanon/core";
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
  claimQueueBatch as claimDescriptorQueueBatch,
  completeQueueItem as completeDescriptorQueueItem,
  type QueueKeyOf,
  type QueueMode,
  type QueueTableDescriptor,
} from "@pgcanon/tx";
import {
  type ClaimGraphQueueOptions,
  type CompleteGraphCoalescingOptions,
  type CompleteGraphCoalescingResult,
  type CompleteGraphQueueOptions,
  claimGraphQueueBatch,
  completeGraphCoalescingItem,
  completeGraphQueueItem,
  isQueueTableDescriptor,
  type QueueGraphLike,
  type QueueTarget,
} from "@pgcanon/tx/internal";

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
  return await claimGraphQueueBatch(driver, target, options as ClaimGraphQueueOptions);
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
export async function completeQueueItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphQueueOptions,
): Promise<CompleteQueueResult>;
export async function completeQueueItem(
  driver: PgDriver,
  target: QueueTarget,
  options: CompleteQueueItemOptions | CompleteGraphQueueOptions,
): Promise<CompleteQueueResult | CompleteCoalescingResult> {
  if (isQueueTableDescriptor(target)) {
    return await completeDescriptorQueueItem(driver, target, options as CompleteQueueItemOptions);
  }
  return await completeGraphQueueItem(driver, target, options as CompleteGraphQueueOptions);
}

/** Private Graph-mode coalescing helper retained for `examples/anti-todo` & `rosetta/pgcanon`. */
export async function completeCoalescingItem(
  driver: PgDriver,
  graph: QueueGraphLike,
  options: CompleteGraphCoalescingOptions,
): Promise<CompleteGraphCoalescingResult> {
  return await completeGraphCoalescingItem(driver, graph, options);
}
