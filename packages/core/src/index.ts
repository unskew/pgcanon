/**
 * `@pgcanon/core` — Shared leaf primitives for `@pgcanon/tx`, `@pgcanon/verify`,
 * and `@pgcanon/pgtest`.
 */

export {
  assertCanonicalPgInstant,
  CANONICAL_FINGERPRINT_VERSION,
  canonicalJsonStringify,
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
export { nullableField, outputShape, shape } from "./codec-shape.js";
export type { AnyPgCodec, PgCodec, PgCodecName, PgNumeric } from "./codecs.js";
export { assertValidCodec, codecs, defineCodec, isPgCodec } from "./codecs.js";
export type { PgConnectionStringOverrides } from "./conn-url.js";
export { normalizePgConnectionString, rewritePgConnectionString } from "./conn-url.js";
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
} from "./driver.js";
export type { InsufficientPrivilegeKind, PgDatabaseError } from "./errors.js";
export {
  assertNever,
  classifyInsufficientPrivilege,
  isCommitOutcomeUnknownError,
  isCommitOutcomeUnknownSqlState,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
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
export { assertSqlIdentifier, ParamCollector, quoteDoubleIdent } from "./sql-ident.js";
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
