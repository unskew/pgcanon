/**
 * `@pgcanon/core/internal` — Cross-package plumbing shared across
 * `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel`.
 *
 * Stability note: symbols here are intentionally omitted from the top-level
 * public API docs, but patch releases never remove or change them, so a sibling
 * package from an earlier patch (`^0.x.y`) keeps working with a newer core.
 */

export {
  CANONICAL_FINGERPRINT_VERSION,
  compareCodePoints,
  parsePgBigInt,
} from "./canonical-json.js";
export type { CodecShape, CodecShapeValue, CodecShapeWire } from "./codec-shape.js";
export { extractStrictPlainEntries } from "./codec-shape.js";
export { formatPgArrayLiteral, resolveCodecArrayDelimiter } from "./codecs.js";
export type { LibpqPasswordSpan } from "./conn-url.js";
export {
  normalizePgConnectionString,
  rewritePgConnectionString,
  scanLibpqPasswordSpans,
} from "./conn-url.js";
export type { ResolvedReceiptStore } from "./contracts.js";
export {
  BOOTSTRAP_SECRET_TABLES,
  CANONICAL_APP_SCHEMA,
  DEFAULT_RECEIPT_TABLE,
  DEFAULT_RUNTIME_ROLES,
  DEFAULT_TRACKED_ROLES,
  defineOwnDataProp,
  formatPgGucSetValue,
  isNonOrderablePgType,
  isPgTextCollateType,
  isReversibleQueuePkPgType,
  isValidQueueLeaseTimestampPgType,
  normalizeQueueMode,
  QUEUE_INTEGER_PG_TYPES,
  quotePgGucName,
  RECEIPT_TABLE_REQUIRED_COLUMNS,
  resolveOverlayQueueGrantPlan,
  resolveOverlayTableKey,
  resolveOverlayTenantColumn,
  resolveReceiptStoreSpec,
  SYSTEM_ACCESS_LOG_REQUIRED_COLUMNS,
  validateCoalescingAttemptedRevCompatibility,
  validateOverlayLockOrder,
  validateQueueColumnRoleDisjointness,
  validateQueueLeaseTimestampColumn,
  validateQueueLifecycleFieldCompatibility,
  validateReceiptTableColumns,
} from "./contracts.js";
export type { PgReplicaRoutingDriver } from "./driver.js";
export { lastQueryCommandTags, safeReleaseConnection, sessionEndedError } from "./driver.js";
export { dropDatabaseIfExists, terminateDatabaseSessions } from "./drop-database.js";
export {
  assertNever,
  FATAL_TIMEOUT_CODES,
  isCommitOutcomeUnknownSqlState,
  isKnownPgSqlStateClass,
  isSecurityBreachError,
  isSessionEndedError,
  isVerifiedPgServerError,
  mayHaveEndedBackend,
  toSecurityBreachError,
} from "./errors.js";
export { functionBodySha256, sha256Hex } from "./hash.js";
export { executeSqlMigrationStep } from "./migration-exec.js";
export { replayMigrations, snapshotMigrationSteps } from "./migration-replay.js";
export { getCachedOverlayLockOrderRank, validateOverlayInvariant } from "./overlay.js";
export type { PgServerCapabilities } from "./pg-capabilities.js";
export {
  assertSamePgMajor,
  MIN_SUPPORTED_PG_MAJOR,
  readPgCapabilities,
  resolvePgCapabilities,
} from "./pg-capabilities.js";
export { canonicalizeIdentityArg } from "./scopes.js";
export type {
  AggregateFootprintInvariant,
  GraphInvariant,
  KernelCounterAnchorInvariant,
  KernelStateMachineInvariant,
  KernelTableScope,
  TableLifecycle,
} from "./shared-types.js";
export {
  assertOperationLabel,
  assertPgTypeName,
  assertQualifiedFunctionName,
  assertSqlIdentifier,
  MAX_PG_IDENT_BYTES,
  opComment,
  ParamCollector,
  quoteDoubleIdent,
  SAFE_IDENT_RE,
  UTF8,
} from "./sql-ident.js";
export type {
  SqlSegment,
  SqlSegmentKind,
} from "./sql-lex.js";
export {
  containsPreparedTxControl,
  lexSqlSegments,
  planMigrationStatements,
  requiresNonTransactionalExecution,
  splitTopLevelSqlStatements,
} from "./sql-lex.js";
