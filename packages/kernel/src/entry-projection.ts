/**
 * `@pgcanon/kernel/projection` — Frozen Optional Read-Projection Companion (ADR-003).
 *
 * Surface is intentionally frozen at its tested algebraic subset. Prefer
 * `@pgcanon/tx` (`withScope` + `asPgClient`) with Drizzle, Kysely, `sqlc`, or
 * raw SQL for general SELECT workloads.
 */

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
export type { ExplainOptions, ExplainQueryReport, PlanCacheMode } from "./explain.js";
export { explain } from "./explain.js";
export type { KeysetKeySpec, TableColumnRefs } from "./expr.js";
export { expr, makeTableRefs } from "./expr.js";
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
