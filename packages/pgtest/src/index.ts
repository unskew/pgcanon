/**
 * `@pgcanon/pgtest` — Standalone PostgreSQL 18+ Template Cloning & Deterministic
 * Concurrency Test Harness (ADR-005).
 */

export type { ConnectionUrlOverride, PgClusterHandle } from "./cluster.js";
export { buildConnectionUrl, ensurePg18Cluster } from "./cluster.js";
export type { ActiveLockRow, SyncBarrier, WaitBlockedOptions } from "./concurrency.js";
export {
  createBarrier,
  getBackendPid,
  inspectActiveLocks,
  waitUntilBlockedBy,
} from "./concurrency.js";
export type {
  PgBouncerHandle,
  PgBouncerUserEntry,
  StartPgBouncerOptions,
} from "./pgbouncer.js";
export { findPgBouncerBinary, startPgBouncer } from "./pgbouncer.js";
export type {
  ClonedDatabaseHandle,
  PrepareTemplateOptions,
  SqlMigrationStep,
  TemplateDatabaseHandle,
} from "./template-db.js";
export {
  assertPgIdentifier,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
} from "./template-db.js";
