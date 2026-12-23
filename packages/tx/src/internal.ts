/**
 * `@pgcanon/tx/internal` — Unstable low-level scope-entry, receipt-table, and
 * queue compilation plumbing shared with private `@pgcanon/kernel`. Not
 * published in `publishConfig.exports` and not covered by semver guarantees.
 */

export type {
  InsertedCommandReceipt,
  KernelReceiptDescriptor,
  KernelReceiptLookup,
} from "./exec-receipts.js";
export {
  computeCommandFingerprint,
  insertCommandReceiptWithCanonicalJson,
  lockAndLookupReceipt,
  mintUuidV7,
  type ReceiptQueryObserver,
  receiptAdvisoryKey,
  serializeReceiptOutcome,
} from "./exec-receipts.js";
export type {
  LocalTxSettings,
  PreparedScopeEntryStatement,
  ReadTraceEvent,
  ScopedTxPlan,
  ScopeEntryResult,
  SystemAuditTicket,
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
export type { WithScopeBaseOptions } from "./exec-with-scope.js";
export type {
  CompiledQueueStatement,
  DecodedCoalescingCompletion,
  DecodedStandardCompletion,
  InternalClaimedEntry,
} from "./queue-compile.js";
export {
  compileClaimQueueBatch,
  compileCompleteCoalescing,
  compileCompleteStandard,
} from "./queue-compile.js";
export type {
  QueueStatusBinding,
  QueueTableSpecBase,
  ResolvedQueueContract,
} from "./queue-descriptor.js";
export {
  assertDistinctEncodedQueueStatuses,
  assertNonEmptyQueueStatus,
  canonicalQueueStatusKey,
  isQueueTableDescriptor,
  resolveQueueContract,
  resolveStatusBinding,
} from "./queue-descriptor.js";
export { runInternalQueueStatement } from "./queue-exec.js";
export { classifyDispatchedCommitError, isSessionLossBeforeCommit } from "./tx-lifecycle.js";
