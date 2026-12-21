/**
 * `@pgcanon/tx/internal` — Unstable low-level scope-entry and receipt-table
 * plumbing shared with `@pgcanon/kernel`. Not covered by semver guarantees.
 */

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
  PreparedScopeEntryStatement,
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
} from "./exec-scope.js";
