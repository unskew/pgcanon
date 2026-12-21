/**
 * `@pgcanon/kernel` — Full-kernel umbrella over `@pgcanon/core`, `@pgcanon/tx`,
 * and `@pgcanon/verify` hosting `Graph`, `Transition`, `atomic`, `verifySchema`,
 * `emitCatalogGuards`, and the frozen optional `Projection` companion.
 */

export * from "@pgcanon/core";
export type {
  CodecShape,
  CodecShapeValue,
  CodecShapeWire,
  GraphInvariant,
  PgReplicaRoutingDriver,
  TableLifecycle,
} from "@pgcanon/core/internal";
export {
  assertNever,
  assertSqlIdentifier,
  CANONICAL_FINGERPRINT_VERSION,
  isCommitOutcomeUnknownSqlState,
  normalizePgConnectionString,
  ParamCollector,
  parsePgBigInt,
  quoteDoubleIdent,
  rewritePgConnectionString,
  sha256Hex,
} from "@pgcanon/core/internal";
export * from "@pgcanon/tx";
export * from "@pgcanon/tx/internal";
export * from "@pgcanon/verify";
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
  DeparsedCheckInfo,
  DeparsedDeclaredDefinitions,
} from "./catalog-introspect.js";
export { introspectCatalog } from "./catalog-introspect.js";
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
  EmitGuardsOptions,
  EmittedCatalogGuards,
  GuardBatch,
} from "./emit-guards.js";
export { emitCatalogGuards, expectedTableComment } from "./emit-guards.js";
export type {
  RunAllEntries,
  RunAllEntry,
  RunAllOutput,
  RunProjectionOnConnOptions,
  RunReadOptions,
  RunReadResult,
} from "./exec-read.js";
export { run, runAll, runProjectionOnConn } from "./exec-read.js";
export type { AtomicStep } from "./exec-transition.js";
export { apply, atomic, can, canApply, preview, unsafeSql } from "./exec-transition.js";
export type { ExplainOptions, ExplainQueryReport, PlanCacheMode } from "./explain.js";
export { explain } from "./explain.js";
export type { KeysetKeySpec, TableColumnRefs } from "./expr.js";
export { expr, makeTableRefs } from "./expr.js";
export {
  AliasRegistry,
  formatJsonObject,
  WIDE_JSON_OBJECT_THRESHOLD,
} from "./format-sql.js";
export type { ColumnBuilder, DefineTableInput, GraphBuilder } from "./graph.js";
export { col, defineGraph, defineTable, validateGraph } from "./graph.js";
export {
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
} from "./kernel-queues.js";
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
export type { PgQueryParseResult, PgQueryParserPort } from "./sql-fragment-check.js";
export { assertSafeSqlFragment, validateSqlFragmentWithParser } from "./sql-fragment-check.js";
export type {
  InferStandardInput,
  InferStandardOutput,
  StandardSchemaIssue,
  StandardSchemaResult,
  StandardSchemaV1,
} from "./standard-schema.js";
export { validateStandardSchema } from "./standard-schema.js";
export { definerTransition, lockedTransition, sqlTransition } from "./transition.js";
export type {
  TransitionBuilder,
  TransitionDefinerTerminalSpec,
  TransitionLockedTerminalSpec,
  TransitionSqlTerminalSpec,
} from "./transition-builder.js";
export { transition } from "./transition-builder.js";
export type {
  AnyColumnDef,
  AnyTableDef,
  CheckConstraintSpec,
  ColumnDef,
  ForeignKeyDeleteAction,
  ForeignKeySpec,
  FunctionSpec,
  Graph,
  GraphRelations,
  GraphSpec,
  GraphTables,
  IndexContractSpec,
  InsertRowOf,
  PolicyDef,
  PrivilegeAction,
  RelationDef,
  RoleSpec,
  RoleTableGrant,
  RowOf,
  TableDef,
  TableGrantMatrix,
  TableScope,
  TriggerContractSpec,
  UniqueConstraintSpec,
  UpdateRowOf,
  ViewSpec,
  WriteSurfaceOf,
} from "./types/graph-types.js";
export type {
  PreviewResult,
  ReadFailure,
  ReadResult,
  TransitionFailure,
  TransitionResult,
  ValidationIssue,
} from "./types/kernel-result-types.js";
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
  SelectFieldNode,
  SelectShape,
} from "./types/projection-types.js";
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
  InsertEffectNode,
  InsertManyEffectNode,
  LockedTransitionSpec,
  LockPeersSpec,
  LockSpec,
  PreviewRunResult,
  ReconcileChildRow,
  ReconcileChildrenEffectNode,
  ScopeLockSpec,
  SqlTraceEvent,
  SqlTransitionSpec,
  Transition,
  TransitionContext,
  TransitionRunOptions,
  TransitionRunResult,
  TransitionTestHookContext,
  TransitionTestHooks,
  UpdateEffectNode,
} from "./types/transition-types.js";
export type {
  VerifyCategory,
  VerifyDiagnostic,
  VerifySeverity,
} from "./verify-checks-security.js";
export type {
  VerifySchemaOptions,
  VerifySchemaReport,
} from "./verify-schema.js";
export { verifySchema } from "./verify-schema.js";
