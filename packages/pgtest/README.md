# `@pgcanon/pgtest`

Standalone PostgreSQL 18+ test harness providing fast `STRATEGY FILE_COPY` template cloning, ephemeral PG 18 cluster management, transaction-mode PgBouncer orchestration, and deterministic 2-connection concurrency synchronization via `pg_blocking_pids()` and `pg_locks`.

Depends only on `@pgcanon/core` (plus peer `pg` `>=8.11.0 <9`) — zero custody setup or `@pgcanon/tx`/`@pgcanon/verify` imports required. Requires **PostgreSQL 18+** and **Node.js `>=22.12.0`**.

## Exports

- **Driver (`@pgcanon/core` re-exports):** `createPgDriver`, `fromPgPool`, `PgDriver`, `PgConnection`, `PgDriverConfig`, `FromPgPoolOptions`
- **Cluster (`cluster.ts`):** `ensurePg18Cluster`, `verifyPg18Server`, `buildConnectionUrl`, `PgClusterHandle`, `ConnectionUrlOverride` — connects to `PGCANON_TEST_ADMIN_URL` or boots an isolated local PostgreSQL 18+ cluster (verifying `server_version_num >= 180000`).
- **Template DBs (`template-db.ts`):** `prepareTemplateDatabase`, `cloneTemplateDatabase`, `assertPgIdentifier`, `SqlMigrationStep`, `PrepareTemplateOptions`, `TemplateDatabaseHandle`, `ClonedDatabaseHandle` — migrates one template database per run (failing closed with `PGCANON_TEMPLATE_EXISTS` if an unowned DB exists unless `replaceExisting: true`, and cleaning up on migration failure) and clones isolated databases with `STRATEGY FILE_COPY` (preferring `file_copy_method = 'clone'` with `0A000` fallback to `'copy'`).
- **Concurrency (`concurrency.ts`):** `createBarrier`, `getBackendPid`, `waitUntilBlockedBy`, `inspectActiveLocks`, `SyncBarrier`, `WaitBlockedOptions`, `ActiveLockRow` — synchronizes direct connections via PostgreSQL's lock manager instead of sleeps, failing immediately if a racing query settles early.
- **PgBouncer (`pgbouncer.ts`):** `findPgBouncerBinary`, `startPgBouncer`, `PgBouncerHandle`, `PgBouncerUserEntry`, `StartPgBouncerOptions` — spawns a local `pool_mode = transaction` PgBouncer instance on an ephemeral loopback port.

## Environment Variables

| Variable                 | Purpose                                                                     |
| ------------------------ | --------------------------------------------------------------------------- |
| `PGCANON_TEST_ADMIN_URL` | Use an existing PostgreSQL 18+ cluster instead of booting an ephemeral one. |
| `PGCANON_PG18_BIN`       | Override the directory containing PostgreSQL 18 `initdb` and `pg_ctl`.      |
| `PGCANON_PGBOUNCER_BIN`  | Override the path to the `pgbouncer` executable.                            |
