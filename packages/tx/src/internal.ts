/**
 * `@pgcanon/tx/internal` — Unstable low-level scope-entry, receipt-table, and
 * Graph-target queue plumbing shared with private `@pgcanon/kernel`. Not
 * published in `publishConfig.exports` and not covered by semver guarantees.
 */

export type {
  ClaimGraphQueueOptions,
  CompleteGraphCoalescingOptions,
  CompleteGraphCoalescingResult,
  CompleteGraphQueueOptions,
  QueueGraphLike,
  QueueTableLike,
  QueueTarget,
} from "./exec-queues.js";
export {
  claimGraphQueueBatch,
  completeGraphCoalescingItem,
  completeGraphQueueItem,
  isQueueTableDescriptor,
} from "./exec-queues.js";
export type {
  InsertedCommandReceipt,
  KernelReceiptDescriptor,
  KernelReceiptLookup,
} from "./exec-receipts.js";
export {
  computeCommandFingerprint,
  insertCommandReceipt,
  insertCommandReceiptWithCanonicalJson,
  lockAndLookupReceipt,
  receiptAdvisoryKey,
  serializeReceiptOutcome,
} from "./exec-receipts.js";
export type {
  LocalTxSettings,
  PreparedScopeEntryStatement,
  ReadTraceEvent,
  ScopedTxPlan,
  ScopeEntryResult,
} from "./exec-scope.js";
export {
  applyLocalApplicationName,
  buildApplicationNameStatement,
  buildPreEntryRuntimeContext,
  buildScopeEntryStatement,
  enterScopeOnConn,
  enterSystemScopeWithAudit,
  FATAL_TIMEOUT_CODES,
  issueSystemAuditTicket,
  prepareScopedTransaction,
  securityBreachToThrow,
  wrapTraceObserver,
} from "./exec-scope.js";
