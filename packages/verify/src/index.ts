/**
 * `@pgcanon/verify` — Standalone, Graph-free PostgreSQL 18+ Reference-DB
 * Catalog Oracle, Compact Semantic Overlay, Starter RLS Stubs, Bootstrap SQL &
 * Runtime Contract Verifier, and `pgcanon` CLI (`diff`, `bootstrap`, `stubs`).
 */

export type {
  AnyPgCodec,
  FromPgPoolOptions,
  GraphInvariant,
  InsufficientPrivilegeKind,
  OverlayTableLifecycle,
  PgClientLike,
  PgCodec,
  PgCodecName,
  PgConnection,
  PgDatabaseError,
  PgDriver,
  PgDriverConfig,
  PgLeasedConnection,
  PgNumeric,
  PgQueryResult,
  PgRawQueryConfig,
  PgRawQueryResult,
  PgStatement,
  PgTxStatus,
  PolicyCommand,
  ReceiptStoreSpec,
  RoleName,
  ScopeKind,
  TableLifecycle,
  TableScope,
  VerifyCategory,
  VerifyDiagnostic,
  VerifyMode,
  VerifySeverity,
} from "@pgcanon/core";
export {
  asPgClient,
  assertNever,
  assertSqlIdentifier,
  assertValidCodec,
  classifyInsufficientPrivilege,
  codecs,
  createPgDriver,
  defineCodec,
  fromPgPool,
  functionBodySha256,
  isPgCanonInvariantError,
  isPgCodec,
  isPgDatabaseError,
  PgCanonInvariantError,
  sha256Hex,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
export type {
  KernelBootstrapOptions,
  KernelBootstrapPasswords,
  TenantEntrySqlOptions,
  VerifyKernelContractOptions,
  VerifyKernelContractReport,
} from "./bootstrap-sql.js";
export {
  emitKernelBootstrapSql,
  emitTenantEntrySql,
  verifyKernelRuntimeContract,
} from "./bootstrap-sql.js";
export type { CatalogDiffOptions, CatalogDiffReport } from "./catalog-diff.js";
export { diffCatalogSnapshots } from "./catalog-diff.js";
export type { IntrospectCatalogRawOptions } from "./catalog-introspect-raw.js";
export {
  assertPg18Connection,
  assertPg18Server,
  CATALOG_SESSION_PIN_SQL,
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  introspectCatalogRaw,
  parseRoleSettings,
  runIntrospectionOnConn,
  withCatalogSession,
} from "./catalog-introspect-raw.js";
export type { CatalogObjectsPart } from "./catalog-queries-objects.js";
export { introspectSchemaObjects, userSchemaPredicate } from "./catalog-queries-objects.js";
export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogConstraintTriggerInfo,
  CatalogDatabaseTempPrivs,
  CatalogDefaultAclInfo,
  CatalogEnumInfo,
  CatalogExtensionInfo,
  CatalogForeignChildInfo,
  CatalogFunctionInfo,
  CatalogIdentitySequenceInfo,
  CatalogIndexInfo,
  CatalogMatviewInfo,
  CatalogPartitionInfo,
  CatalogPolicyInfo,
  CatalogPrivilegeMatrix,
  CatalogRoleInfo,
  CatalogRoleMembershipInfo,
  CatalogRuleInfo,
  CatalogSchemaInfo,
  CatalogSnapshot,
  CatalogTableInfo,
  CatalogTriggerInfo,
  CatalogViewInfo,
  ColumnPrivilegeSets,
  TablePrivilegeFlags,
  TriggerEvent,
} from "./catalog-types.js";
export {
  assertVerifyMode,
  decodeTriggerType,
  mapPgPolicyCmd,
  parsePgBool,
  parsePgTextArray,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";
export type { OverlayTableSpec, SemanticOverlay, SemanticOverlaySpec } from "./overlay.js";
export { defineOverlay, verifyOverlay } from "./overlay.js";
export type { OverlayPolicyStubsOptions } from "./overlay-stubs.js";
export { emitOverlayPolicyStubs } from "./overlay-stubs.js";
export type {
  ReferenceMigrationStep,
  ReferenceSource,
  VerifyAgainstReferenceOptions,
  VerifyAgainstReferenceReport,
  VerifyRuntimeContractOption,
} from "./verify-reference.js";
export { loadSqlMigrationsFromDir, verifyAgainstReference } from "./verify-reference.js";
