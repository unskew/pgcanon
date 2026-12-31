/**
 * `@pgcanon/tx/internal` — Unstable low-level scope-entry, receipt-table, and
 * queue compilation plumbing shared with private `@pgcanon/kernel`. Not
 * published in `publishConfig.exports` and not covered by semver guarantees.
 */

export type { KernelReceiptDescriptor } from "./exec-receipts.js";
export {
  assertReceiptIsolation,
  bindReceiptCodec,
  computeCommandFingerprint,
  insertCommandReceiptWithCanonicalJson,
  isReceiptCollision,
  type LockedIdempotency,
  lockAndLookupReceipt,
  mintUuidV7,
  pinIdempotency,
  type ReceiptQueryObserver,
  receiptAdvisoryKey,
  serializeReceiptOutcome,
} from "./exec-receipts.js";
export type {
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
  issueSystemAuditTicket,
  prepareScopedTransaction,
  securityBreachToThrow,
} from "./exec-scope.js";
export {
  compileClaimQueueBatch,
  compileCompleteCoalescing,
  compileCompleteStandard,
} from "./queue-compile.js";
export { assertNonEmptyQueueStatus } from "./queue-descriptor.js";
export { runInternalQueueStatement } from "./queue-exec.js";
export { validateRetryAndLockTimeout } from "./tx-attempt.js";
export { classifyDispatchedCommitError, isSessionLossBeforeCommit } from "./tx-lifecycle.js";
