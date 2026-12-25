/**
 * `@pgcanon/core` — Shared leaf primitives for `@pgcanon/tx`, `@pgcanon/verify`,
 * and `@pgcanon/pgtest`.
 */

export { assertCanonicalPgInstant, canonicalJsonStringify } from "./canonical-json.js";
export type {
  AnyOutputFieldSpec,
  CodecObjectShape,
  OutputFieldSpec,
  OutputShapeField,
  OutputShapeSpec,
  OutputValueOf,
  OutputWireOf,
} from "./codec-shape.js";
export { nullableField, outputShape, shape } from "./codec-shape.js";
export type { AnyPgCodec, PgCodec, PgCodecName, PgNumeric } from "./codecs.js";
export { assertValidCodec, codecs, defineCodec, isPgCodec } from "./codecs.js";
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
} from "./driver.js";
export { asPgClient, createPgDriver, fromPgPool } from "./driver.js";
export type { InsufficientPrivilegeKind, PgDatabaseError } from "./errors.js";
export {
  classifyInsufficientPrivilege,
  isCommitOutcomeUnknownError,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
} from "./errors.js";
export { defineOverlay } from "./overlay.js";
export type {
  BigintScopeIdOptions,
  ResolvedBigintScopeIdSpec,
  ResolvedScopeIdSpec,
  ResolvedTextScopeIdSpec,
  ResolvedUuidScopeIdSpec,
  ScopeIdKind,
  ScopeIdProfile,
  ScopeIdProfileInput,
  ScopeIdSpec,
  ScopeIdSpecInput,
  TextScopeIdOptions,
} from "./scope-id.js";
export {
  canonicalizeScopeId,
  DEFAULT_MAX_TEXT_SCOPE_ID_BYTES,
  DEFAULT_SCOPE_ID_PROFILE,
  defineScopeIdProfile,
  encodeScopeProofField,
  MAX_ALLOWED_TEXT_SCOPE_ID_BYTES,
  PG_INT8_MAX,
  PG_INT8_MIN,
} from "./scope-id.js";
export type {
  ActorScope,
  AnyScope,
  EffectiveScope,
  GuestScope,
  InviteScope,
  KeyedScope,
  ScopeRuntimeContextFor,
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
  asWorker,
  isValidScope,
} from "./scopes.js";
export type {
  CounterAnchorInvariant,
  IdempotencyDescriptor,
  LockStrength,
  OverlayInvariant,
  OverlayTableLifecycle,
  OverlayTableSpec,
  PolicyCommand,
  ReceiptStoreSpec,
  RoleName,
  ScopeKind,
  SemanticOverlay,
  SemanticOverlaySpec,
  SetInvariant,
  SqlMigrationStep,
  StateMachineInvariant,
  TableScope,
  TxIsolation,
  VerifyCategory,
  VerifyDiagnostic,
  VerifyMode,
  VerifySeverity,
} from "./shared-types.js";
export type { PgInstant, RoundTripMetrics, ScopeRuntimeContext } from "./types.js";
