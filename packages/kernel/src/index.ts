export type {
  AggregateExprNode,
  AnyArrayExprNode,
  AnyExprNode,
  BinaryExprNode,
  CaseBranch,
  CaseExprNode,
  CoalesceExprNode,
  CollateExprNode,
  ColumnExprNode,
  ExistsExprNode,
  ExprNode,
  InSetFunctionExprNode,
  JsonContainsExprNode,
  JsonPathExprNode,
  LiteralExprNode,
  LogicExprNode,
  NowExprNode,
  OrderBySpec,
  ParamExprNode,
  PatternExprNode,
  RawSqlExprNode,
  ScalarSubqueryExprNode,
  TupleCmpExprNode,
  UnaryExprNode,
} from "./ast.js";
export type {
  KernelBootstrapOptions,
  KernelBootstrapPasswords,
  VerifyKernelContractOptions,
  VerifyKernelContractReport,
} from "./bootstrap-sql.js";
export { emitKernelBootstrapSql, verifyKernelRuntimeContract } from "./bootstrap-sql.js";
export {
  assertCanonicalPgInstant,
  CANONICAL_FINGERPRINT_VERSION,
  canonicalJsonStringify,
  parsePgBigInt,
} from "./canonical-json.js";
export type { CatalogDiffOptions, CatalogDiffReport } from "./catalog-diff.js";
export { diffCatalogSnapshots } from "./catalog-diff.js";
export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogFunctionInfo,
  CatalogIndexInfo,
  CatalogMatviewInfo,
  CatalogPartitionInfo,
  CatalogPolicyInfo,
  CatalogPrivilegeMatrix,
  CatalogRoleInfo,
  CatalogSnapshot,
  CatalogTableInfo,
  CatalogTriggerInfo,
  CatalogViewInfo,
  DeparsedCheckInfo,
  DeparsedDeclaredDefinitions,
  IntrospectCatalogRawOptions,
} from "./catalog-introspect.js";
export { introspectCatalog, introspectCatalogRaw } from "./catalog-introspect.js";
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
  ExtraTablePolicy,
  GuardCheck,
  ScopeCeilingArm,
  StandardPrincipalPoliciesOptions,
  StandardSinkPoliciesOptions,
  StandardSystemPoliciesOptions,
  StandardTenantPoliciesOptions,
  StandardWorldPoliciesOptions,
} from "./combinators.js";
export {
  anyFilter,
  buildBulkInsertEffects,
  chunkRows,
  combineFilters,
  dryRunDecide,
  guardChain,
  inTenant,
  notArchived,
  notFilter,
  requireNonEmpty,
  requirePositiveBigInt,
  standardPrincipalPolicies,
  standardSinkPolicies,
  standardSystemPolicies,
  standardTenantPolicies,
  standardWorldPolicies,
  tenantPermissivePolicy,
  tenantRestrictivePolicy,
  whenFilter,
  worldReadPolicies,
} from "./combinators.js";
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
export type {
  EmitGuardsOptions,
  EmittedCatalogGuards,
  GuardBatch,
} from "./emit-guards.js";
export { emitCatalogGuards, expectedTableComment } from "./emit-guards.js";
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
export type {
  ReadTraceEvent,
  RunAllEntries,
  RunAllEntry,
  RunAllOutput,
  RunProjectionOnConnOptions,
  RunReadOptions,
  RunReadResult,
  ScopeEntryResult,
} from "./exec-read.js";
export { enterScopeOnConn, run, runAll, runProjectionOnConn } from "./exec-read.js";
export type { KernelReceiptDescriptor, KernelReceiptLookup } from "./exec-receipts.js";
export {
  computeCommandFingerprint,
  insertCommandReceipt,
  lockAndLookupReceipt,
  mintUuidV7,
  receiptAdvisoryKey,
} from "./exec-receipts.js";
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
export type { ExplainOptions, ExplainQueryReport, PlanCacheMode } from "./explain.js";
export { explain } from "./explain.js";
export type { KeysetKeySpec, TableColumnRefs } from "./expr.js";
export { expr, makeTableRefs } from "./expr.js";
export {
  AliasRegistry,
  assertSqlIdentifier,
  formatJsonObject,
  WIDE_JSON_OBJECT_THRESHOLD,
} from "./format-sql.js";
export type { ColumnBuilder, DefineTableInput, GraphBuilder } from "./graph.js";
export { col, defineGraph, defineTable, validateGraph } from "./graph.js";
export type {
  OverlayTableSpec,
  SemanticOverlay,
  SemanticOverlaySpec,
} from "./overlay.js";
export { defineOverlay, verifyOverlay } from "./overlay.js";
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
  BranchContext,
  DefineProjectionSpec,
  GroupBuilderFn,
  JoinedColsMap,
  SelectBranchContext,
} from "./projection.js";
export { defineProjection } from "./projection.js";
export type {
  DefineFunctionProjectionSpec,
  DefineViewProjectionSpec,
} from "./projection-sources.js";
export { defineFunctionProjection, defineViewProjection } from "./projection-sources.js";
export type {
  CounterDriftRow,
  CounterInvariantCheckReport,
  CounterInvariantReconcileReport,
  ReconcileCountersOptions,
  ReconcileCountersReport,
  VerifyCountersOptions,
  VerifyCountersReport,
} from "./reconcile-counters.js";
export { reconcileCounters, verifyCounters } from "./reconcile-counters.js";
export type { ScaffoldGraphOptions, ScaffoldGraphResult } from "./scaffold-graph.js";
export { scaffoldGraph } from "./scaffold-graph.js";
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
export type { PgQueryParseResult, PgQueryParserPort } from "./sql-fragment-check.js";
export { assertSafeSqlFragment, validateSqlFragmentWithParser } from "./sql-fragment-check.js";
export { definerTransition, lockedTransition, sqlTransition } from "./transition.js";
export type {
  TransitionBuilder,
  TransitionDefinerTerminalSpec,
  TransitionLockedTerminalSpec,
  TransitionSqlTerminalSpec,
} from "./transition-builder.js";
export { transition } from "./transition-builder.js";
export type {
  AggregateFootprintInvariant,
  AnyColumnDef,
  AnyTableDef,
  CheckConstraintSpec,
  ColumnDef,
  CounterAnchorInvariant,
  ForeignKeyDeleteAction,
  ForeignKeySpec,
  FunctionSpec,
  Graph,
  GraphInvariant,
  GraphRelations,
  GraphSpec,
  GraphTables,
  IndexContractSpec,
  InsertRowOf,
  PolicyCommand,
  PolicyDef,
  PrivilegeAction,
  ReceiptStoreSpec,
  RelationDef,
  RoleName,
  RoleSpec,
  RoleTableGrant,
  RowOf,
  ScopeKind,
  SetInvariant,
  StateMachineInvariant,
  TableDef,
  TableGrantMatrix,
  TableLifecycle,
  TableScope,
  TriggerContractSpec,
  UniqueConstraintSpec,
  UpdateRowOf,
  ViewSpec,
  WriteSurfaceOf,
} from "./types/graph-types.js";
export type {
  AnyProjection,
  CompiledBatchedBranchPlan,
  CompiledBatchedPlan,
  CompiledLateralPlan,
  CompiledProjectionPlan,
  CompiledSqlQuery,
  FieldOutput,
  FieldWire,
  GroupFieldNode,
  JoinSpec,
  ManyFieldNode,
  OneFieldNode,
  Projection,
  ProjectionCardinality,
  ProjectionOutput,
  ProjectionRowOutput,
  ProjectionRowWire,
  ProjectionStrategy,
  ProjectionWire,
  ScopedColumnRefs,
  ScopeRuntimeContext,
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";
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
export type {
  VerifyCategory,
  VerifyDiagnostic,
  VerifySeverity,
} from "./verify-checks-security.js";
export { functionBodySha256 } from "./verify-checks-security.js";
export type {
  ReferenceMigrationStep,
  ReferenceSource,
  VerifyAgainstReferenceOptions,
  VerifyAgainstReferenceReport,
} from "./verify-reference.js";
export { loadSqlMigrationsFromDir, verifyAgainstReference } from "./verify-reference.js";
export type {
  VerifyMode,
  VerifySchemaOptions,
  VerifySchemaReport,
} from "./verify-schema.js";
export { verifySchema } from "./verify-schema.js";
