/**
 * `@pgcanon/verify` — Standalone, Graph-free PostgreSQL 15+ Reference-DB
 * Catalog Oracle, Single-URL Security Auditor, Compact Semantic Overlay,
 * Starter RLS Stubs, Bootstrap SQL & Runtime Contract Verifier, and
 * `pgcanon` CLI (`audit`, `diff`, `bootstrap`, `stubs`).
 */

export type {
  AnyPgCodec,
  CounterAnchorInvariant,
  FromPgPoolOptions,
  OverlayInvariant,
  OverlayTableLifecycle,
  OverlayTableSpec,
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
  SemanticOverlay,
  SemanticOverlaySpec,
  SetInvariant,
  SqlMigrationStep,
  StateMachineInvariant,
  TableScope,
  VerifyCategory,
  VerifyDiagnostic,
  VerifyMode,
  VerifySeverity,
} from "@pgcanon/core";
export {
  codecs,
  createPgDriver,
  defineCodec,
  defineOverlay,
  fromPgPool,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonInvariantError,
} from "@pgcanon/core";
export type { AuditLiveDatabaseOptions } from "./audit.js";
export { auditLiveDatabase } from "./audit.js";
export type { AcceptedAuditFinding, AuditAcceptance } from "./audit-accept.js";
export type {
  AuditCatalogOptions,
  AuditFailOn,
  AuditPreset,
  AuditReport,
  AuditSummary,
} from "./audit-rules.js";
export {
  auditCatalogSnapshot,
  DEFAULT_SENSITIVE_COLUMN_PATTERNS,
} from "./audit-rules.js";
export { formatAuditSarif } from "./audit-sarif.js";
export type {
  BootstrapOptions,
  BootstrapPasswords,
  TenantEntrySqlOptions,
} from "./bootstrap-sql.js";
export { emitBootstrapSql, emitTenantEntrySql } from "./bootstrap-sql.js";
export type { CatalogDiffOptions, CatalogDiffReport } from "./catalog-diff.js";
export { diffCatalogSnapshots } from "./catalog-diff.js";
export type { IntrospectCatalogRawOptions } from "./catalog-introspect-raw.js";
export { assertSupportedPgServer, introspectCatalogRaw } from "./catalog-introspect-raw.js";
export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogConstraintTriggerInfo,
  CatalogDatabaseTempPrivs,
  CatalogDefaultAclInfo,
  CatalogEnumInfo,
  CatalogExtensionInfo,
  CatalogForeignChildInfo,
  CatalogForeignTableInfo,
  CatalogFunctionInfo,
  CatalogGrantInfo,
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
export type { VerifyOverlayOptions } from "./overlay.js";
export { verifyOverlay } from "./overlay.js";
export type { OverlayPolicyStubsOptions } from "./overlay-stubs.js";
export { emitOverlayPolicyStubs } from "./overlay-stubs.js";
export type {
  VerifyRuntimeContractOptions,
  VerifyRuntimeContractReport,
} from "./runtime-contract.js";
export { verifyRuntimeContract } from "./runtime-contract.js";
export type {
  ReferenceSource,
  RuntimeContractMode,
  VerifyAgainstReferenceOptions,
  VerifyAgainstReferenceReport,
  VerifyRuntimeContractOption,
} from "./verify-reference.js";
export { loadSqlMigrationsFromDir, verifyAgainstReference } from "./verify-reference.js";
