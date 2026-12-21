/**
 * `@pgcanon/core/internal` — Cross-package plumbing shared across
 * `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel`.
 *
 * Stability note: symbols here are intentionally omitted from the top-level
 * public API docs, but are kept backwards-compatible across `0.1.x` patch
 * releases so caret-ranged sibling packages (`^0.1.0`) never break on upgrades.
 */

export {
  CANONICAL_FINGERPRINT_VERSION,
  compareCodePoints,
  isValidGregorianDate,
  parsePgBigInt,
} from "./canonical-json.js";
export type { CodecShape, CodecShapeValue, CodecShapeWire } from "./codec-shape.js";
export { extractStrictPlainEntries } from "./codec-shape.js";
export { formatPgArrayLiteral, resolveCodecArrayDelimiter } from "./codecs.js";
export type { PgConnectionStringOverrides } from "./conn-url.js";
export { normalizePgConnectionString, rewritePgConnectionString } from "./conn-url.js";
export type {
  QueueColumnRoles,
  ReceiptColumnContract,
  ReceiptColumnInfoLike,
  ReceiptColumnIssue,
  ResolvedReceiptStore,
} from "./contracts.js";
export {
  BOOTSTRAP_SECRET_TABLES,
  CANONICAL_APP_SCHEMA,
  DEFAULT_RECEIPT_TABLE,
  DEFAULT_RECEIPT_UNIQUE_CONSTRAINT,
  DEFAULT_RUNTIME_ROLES,
  DEFAULT_TRACKED_ROLES,
  defineOwnDataProp,
  formatPgGucSetValue,
  getPgIntegerBitWidth,
  isNonOrderablePgType,
  isPgTextCollateType,
  isValidQueueLeaseTimestampPgType,
  normalizeQueueMode,
  PG_GUC_LIST_QUOTE_PARAMS,
  QUEUE_INTEGER_PG_TYPES,
  quotePgGucName,
  RECEIPT_TABLE_INSERTED_COLUMNS,
  RECEIPT_TABLE_REQUIRED_COLUMNS,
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
export { safeReleaseConnection } from "./driver.js";
export {
  assertNever,
  isCommitOutcomeUnknownSqlState,
  isKnownPgSqlStateClass,
  isSecurityBreachError,
  isVerifiedPgServerError,
  toSecurityBreachError,
} from "./errors.js";
export { functionBodySha256, sha256Hex } from "./hash.js";
export type { SqlMigrationExecutionStep } from "./migration-exec.js";
export { executeSqlMigrationStep } from "./migration-exec.js";
export {
  getCachedOverlayLockOrderRank,
  isBrandedOverlay,
  validateOverlayInvariant,
} from "./overlay.js";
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
  CatalogDependentNonTxTarget,
  CreatedPartitionedRelation,
  LexSqlOptions,
  MigrationExecutionPlan,
  ParsedRelationIdentity,
  SqlSegment,
  SqlSegmentKind,
  SqlStatementToken,
  SqlStatementTokenKind,
} from "./sql-lex.js";
export {
  analyzeMigrationRetrySafety,
  containsPreparedTxControl,
  extractCatalogDependentNonTxTargets,
  hasExplicitTransactionControl,
  lexSqlSegments,
  lexSqlStatementTokens,
  parseCanonicalRelationIdentity,
  planMigrationStatements,
  requiresNonTransactionalExecution,
  splitTopLevelSqlStatements,
} from "./sql-lex.js";
export type {
  InferStandardInput,
  InferStandardOutput,
  StandardSchemaIssue,
  StandardSchemaResult,
  StandardSchemaV1,
} from "./standard-schema.js";
export { validateStandardSchema } from "./standard-schema.js";
export type {
  PreviewResult,
  ReadFailure,
  ReadResult,
  TransitionFailure,
  TransitionResult,
  ValidationIssue,
} from "./types.js";
