/**
 * `@pgcanon/kernel/verify` — Re-exports standalone `@pgcanon/verify` plus
 * full-kernel `Graph`, `verifySchema`, `emitCatalogGuards`,
 * `reconcileCounters`, `scaffoldGraph`, and `introspectCatalog` exports.
 * Zero runtime imports of `Projection` / `expr` AST.
 */

export * from "@pgcanon/verify";
export type {
  DeparsedCheckInfo,
  DeparsedDeclaredDefinitions,
} from "./catalog-introspect.js";
export { introspectCatalog } from "./catalog-introspect.js";
export type {
  EmitGuardsOptions,
  EmittedCatalogGuards,
  GuardBatch,
} from "./emit-guards.js";
export { emitCatalogGuards, expectedTableComment } from "./emit-guards.js";
export type { ColumnBuilder, DefineTableInput, GraphBuilder } from "./graph.js";
export { col, defineGraph, defineTable, validateGraph } from "./graph.js";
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
  TriggerContractSpec,
  UniqueConstraintSpec,
  UpdateRowOf,
  ViewSpec,
  WriteSurfaceOf,
} from "./types/graph-types.js";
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
