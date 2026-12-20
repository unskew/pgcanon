/**
 * `@pgcanon/verify` (`@pgcanon/kernel/verify`) — PostgreSQL 18+ Reference-DB
 * Catalog Oracle, Compact Semantic Overlay, Bootstrap & Guard Verification.
 *
 * Works standalone on any PostgreSQL 18+ codebase (Drizzle, Kysely, `sqlc`,
 * raw `pg`, or full `Graph`). Zero runtime imports of `Projection` / `expr` AST.
 */

export type {
  KernelBootstrapOptions,
  KernelBootstrapPasswords,
  VerifyKernelContractOptions,
  VerifyKernelContractReport,
} from "./bootstrap-sql.js";
export { emitKernelBootstrapSql, verifyKernelRuntimeContract } from "./bootstrap-sql.js";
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
export type { AnyPgCodec, PgCodec, PgCodecName, PgNumeric } from "./codecs.js";
export { assertValidCodec, codecs, defineCodec, isPgCodec } from "./codecs.js";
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
export type { ColumnBuilder, DefineTableInput, GraphBuilder } from "./graph.js";
export { col, defineGraph, defineTable, validateGraph } from "./graph.js";
export type {
  OverlayTableSpec,
  SemanticOverlay,
  SemanticOverlaySpec,
} from "./overlay.js";
export { defineOverlay, verifyOverlay } from "./overlay.js";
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
