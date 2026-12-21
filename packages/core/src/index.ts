/**
 * `@pgcanon/core` — Shared leaf primitives for `@pgcanon/tx`, `@pgcanon/verify`,
 * `@pgcanon/pgtest`, and `@pgcanon/kernel`.
 */

export {
  assertCanonicalPgInstant,
  CANONICAL_FINGERPRINT_VERSION,
  canonicalJsonStringify,
  compareCodePoints,
  isValidGregorianDate,
  parsePgBigInt,
} from "./canonical-json.js";
export type {
  AnyOutputFieldSpec,
  CodecObjectShape,
  CodecShape,
  CodecShapeValue,
  CodecShapeWire,
  OutputFieldSpec,
  OutputShapeField,
  OutputShapeSpec,
  OutputValueOf,
  OutputWireOf,
  StringKeyedOutputShapeSpec,
} from "./codec-shape.js";
export { extractStrictPlainEntries, nullableField, outputShape, shape } from "./codec-shape.js";
export type { AnyPgCodec, PgCodec, PgCodecName, PgNumeric } from "./codecs.js";
export {
  assertValidCodec,
  codecs,
  defineCodec,
  formatPgArrayLiteral,
  isPgCodec,
  resolveCodecArrayDelimiter,
} from "./codecs.js";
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
export type {
  AsPgClientOptions,
  FromPgPoolOptions,
  PgClientLike,
  PgConnection,
  PgDriver,
  PgDriverConfig,
  PgLeasedConnection,
  PgQueryResult,
  PgRawQueryConfig,
  PgRawQueryResult,
  PgStatement,
  PgTxStatus,
  SqlMigrationExecutionStep,
} from "./driver.js";
export {
  asPgClient,
  createPgDriver,
  executeSqlMigrationStep,
  fromPgPool,
  safeReleaseConnection,
} from "./driver.js";
export type { InsufficientPrivilegeKind, PgDatabaseError } from "./errors.js";
export {
  assertNever,
  classifyInsufficientPrivilege,
  isCommitOutcomeUnknownError,
  isCommitOutcomeUnknownSqlState,
  isConnectionLossError,
  isKnownPgSqlStateClass,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  isSecurityBreachError,
  isVerifiedPgServerError,
  markPgServerError,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
  toSecurityBreachError,
} from "./errors.js";
export { functionBodySha256, sha256Hex } from "./hash.js";
export type {
  ActorScope,
  AnyScope,
  GuestScope,
  InviteScope,
  ShareTokenScope,
  SystemTenantScope,
  TenantScope,
  UserScope,
  WorkerScope,
} from "./scopes.js";
export {
  asActor,
  asGuest,
  asShareToken,
  asSystem,
  assertValidScope,
  asTenant,
  asUser,
  canonicalizeIdentityArg,
  isValidScope,
} from "./scopes.js";
export type {
  AggregateFootprintInvariant,
  CounterAnchorInvariant,
  GraphInvariant,
  IdempotencyDescriptor,
  LockStrength,
  OverlayTableLifecycle,
  OverlayTableSpec,
  PolicyCommand,
  ReceiptStoreSpec,
  RoleName,
  ScopeKind,
  SemanticOverlay,
  SemanticOverlaySpec,
  SetInvariant,
  StateMachineInvariant,
  TableLifecycle,
  TableScope,
  TransitionIsolation,
  VerifyCategory,
  VerifyDiagnostic,
  VerifyMode,
  VerifySeverity,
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
  PgInstant,
  PreviewResult,
  ReadFailure,
  ReadResult,
  RoundTripMetrics,
  ScopeRuntimeContext,
  TransitionFailure,
  TransitionResult,
  ValidationIssue,
} from "./types.js";
