/**
 * `@pgcanon/pgtest` — Standalone PostgreSQL 18+ Template Cloning & Deterministic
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
} from "@pgcanon/core";
export { createPgDriver, fromPgPool } from "@pgcanon/core";
export type { ConnectionUrlOverride, PgClusterHandle } from "./cluster.js";
export {
  buildConnectionUrl,
  ensurePg18Cluster,
  verifyPg18Server,
  withPg18Cluster,
} from "./cluster.js";
export type {
  ActiveLockRow,
  SyncBarrier,
  TwoConnectionsContext,
  WaitBlockedOptions,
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
  SqlMigrationStep,
  TemplateDatabaseHandle,
  WithClonedDatabaseOptions,
} from "./template-db.js";
export {
  assertPgIdentifier,
  cloneTemplateDatabase,
  isRecoverableCloneMethodError,
  prepareTemplateDatabase,
  withClonedDatabase,
  withTemplateDatabase,
} from "./template-db.js";
