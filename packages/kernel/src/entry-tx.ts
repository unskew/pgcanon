/**
 * `@pgcanon/tx` (`@pgcanon/kernel/tx`) — Composable PostgreSQL 18+ Custody &
 * Transaction Execution Envelope.
 *
 * Wraps Drizzle, Kysely, `sqlc`, or raw `pg` via `withScope` + `asPgClient`,
 * and also exports the full `Transition` / `atomic` / receipt / lock / queue /
 * canonical-codec runtime. Zero runtime imports of `Projection` / `expr` AST.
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
} from "./codec-shape.js";
export { nullableField, outputShape, shape } from "./codec-shape.js";
export type { AnyPgCodec, PgCodec, PgCodecName, PgNumeric } from "./codecs.js";
export { assertValidCodec, codecs, defineCodec, isPgCodec } from "./codecs.js";
export type {
  CompileCteOptions,
  DeletableTableName,
  DeleteEffectOptions,
  EffectBuilders,
  InsertableTableName,
  ReconcileChildrenEffectOptions,
  UpdatableTableName,
  UpdateEffectOptions,
} from "./compile-write.js";
export {
  compileCteStatement,
  compileEffect,
  compileLockStatement,
  createEffectBuilders,
  deriveLockStrength,
  planLockOrder,
  planLockOrderWithIndices,
} from "./compile-write.js";
export type {
  PgClientLike,
  PgConnection,
  PgDriver,
  PgDriverConfig,
  PgLeasedConnection,
  PgQueryResult,
  PgRawQueryConfig,
  PgRawQueryResult,
  PgStatement,
} from "./driver.js";
export { asPgClient, createPgDriver } from "./driver.js";
export type { InsufficientPrivilegeKind, PgDatabaseError } from "./errors.js";
export {
  assertNever,
  classifyInsufficientPrivilege,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
} from "./errors.js";
export type {
  ClaimDescriptorQueueOptions,
  ClaimedQueueRow,
  ClaimQueueOptions,
  CompleteCoalescingOptions,
  CompleteCoalescingResult,
  CompleteDescriptorCoalescingOptions,
  CompleteDescriptorQueueOptions,
  CompleteQueueOptions,
  CompleteQueueResult,
  QueueTableDescriptor,
  QueueTableSpec,
  QueueTarget,
} from "./exec-queues.js";
export {
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
  defineQueue,
  queueFromOverlay,
} from "./exec-queues.js";
export type { KernelReceiptDescriptor, KernelReceiptLookup } from "./exec-receipts.js";
export {
  computeCommandFingerprint,
  insertCommandReceipt,
  lockAndLookupReceipt,
  mintUuidV7,
  receiptAdvisoryKey,
} from "./exec-receipts.js";
export type {
  ReadTraceEvent,
  ScopedTxPlan,
  ScopeEntryResult,
  SystemAuditTicket,
  TxAccessMode,
} from "./exec-scope.js";
export { enterScopeOnConn, prepareScopedTransaction } from "./exec-scope.js";
export type { AtomicStep } from "./exec-transition.js";
export { apply, atomic, can, canApply, preview, unsafeSql } from "./exec-transition.js";
export type {
  ScopedTxContext,
  ScopeOutputCodec,
  WithScopeFailure,
  WithScopeOptions,
  WithScopeResult,
} from "./exec-with-scope.js";
export { withScope } from "./exec-with-scope.js";
export type {
  AcquiredLockResult,
  CompiledOverlayLock,
  CompileOverlayLockOptions,
  OverlayAdvisoryLockRequest,
  OverlayLockRequest,
  OverlayLockStrength,
  OverlayRowLockRequest,
  PlannedOverlayLock,
} from "./overlay-locks.js";
export { acquireLocks, compileOverlayLock, planOverlayLockOrder } from "./overlay-locks.js";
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
export { definerTransition, lockedTransition, sqlTransition } from "./transition.js";
export type {
  TransitionBuilder,
  TransitionDefinerTerminalSpec,
  TransitionLockedTerminalSpec,
  TransitionSqlTerminalSpec,
} from "./transition-builder.js";
export { transition } from "./transition-builder.js";
export type { ReceiptStoreSpec, ScopeKind } from "./types/graph-types.js";
export type { ScopeRuntimeContext } from "./types/projection-types.js";
export type {
  InferStandardInput,
  InferStandardOutput,
  StandardSchemaIssue,
  StandardSchemaResult,
  StandardSchemaV1,
} from "./types/standard-schema.js";
export { validateStandardSchema } from "./types/standard-schema.js";
export type {
  AdvisoryLockSpec,
  AnyTransition,
  BaseTransitionSpec,
  CanEvaluationResult,
  CanReadExecutor,
  CteStageSpec,
  DecideOutcome,
  DefinerTransitionSpec,
  DeleteEffectNode,
  DerivedCanAnchorSpec,
  EffectNode,
  IdempotencyDescriptor,
  InsertEffectNode,
  InsertManyEffectNode,
  LockedTransitionSpec,
  LockPeersSpec,
  LockSpec,
  LockStrength,
  PreviewRunResult,
  ReconcileChildRow,
  ReconcileChildrenEffectNode,
  ScopeLockSpec,
  SqlTraceEvent,
  SqlTransitionSpec,
  Transition,
  TransitionContext,
  TransitionIsolation,
  TransitionRunOptions,
  TransitionRunResult,
  TransitionTestHookContext,
  TransitionTestHooks,
  UpdateEffectNode,
} from "./types/transition-types.js";
export type {
  PgInstant,
  PreviewResult,
  ReadFailure,
  ReadResult,
  RoundTripMetrics,
  TransitionFailure,
  TransitionResult,
  ValidationIssue,
} from "./types.js";
