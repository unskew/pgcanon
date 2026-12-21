/**
 * `@pgcanon/core/internal` — Unstable cross-package plumbing shared across
 * `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel`.
 *
 * Not covered by `@pgcanon/core`'s semver public API guarantee.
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
export { validateOverlayInvariant } from "./overlay.js";
export { canonicalizeIdentityArg } from "./scopes.js";
export type { GraphInvariant, KernelTableScope, TableLifecycle } from "./shared-types.js";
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
