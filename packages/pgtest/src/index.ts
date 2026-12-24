/**
 * `@pgcanon/pgtest` — Standalone PostgreSQL 15+ Template Cloning & Deterministic
 * Concurrency Test Harness (ADR-005).
 */

export type {
  FromPgPoolOptions,
  PgConnection,
  PgDriver,
  PgDriverConfig,
  PgLeasedConnection,
  PgQueryResult,
  PgTxStatus,
  SqlMigrationStep,
} from "@pgcanon/core";
export { createPgDriver, fromPgPool } from "@pgcanon/core";
export type { ConnectionUrlOverride, PgClusterHandle } from "./cluster.js";
export {
  buildConnectionUrl,
  ensurePgCluster,
  verifyPgServer,
  withPgCluster,
} from "./cluster.js";
export type {
  ActiveLockRow,
  BackendPidConnection,
  SyncBarrier,
  TwoConnectionsContext,
  WaitBlockedOptions,
  WithTwoConnectionsOptions,
} from "./concurrency.js";
export {
  createBarrier,
  getBackendPid,
  inspectActiveLocks,
  waitUntilBlockedBy,
  withTwoConnections,
} from "./concurrency.js";
export type {
  PgBouncerHandle,
  PgBouncerUserEntry,
  StartPgBouncerOptions,
} from "./pgbouncer.js";
export { findPgBouncerBinary, startPgBouncer } from "./pgbouncer.js";
export type {
  ClonedDatabaseContext,
  ClonedDatabaseHandle,
  PrepareTemplateOptions,
  TemplateDatabaseHandle,
  WithClonedDatabaseOptions,
} from "./template-db.js";
export {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  withClonedDatabase,
  withTemplateDatabase,
} from "./template-db.js";
export type {
  StartWireProxyOptions,
  WireConnectionState,
  WireCutMode,
  WireDirection,
  WireFault,
  WireFaultAction,
  WireInterceptContext,
  WireMessage,
  WireProxyFailure,
  WireProxyHandle,
} from "./wire-proxy.js";
export { startWireProxy } from "./wire-proxy.js";
