# `@pgcanon/pgtest`

Test how two PostgreSQL transactions behave when they race, without sleeps or mocks. Each test gets its own copy of a real database, and the harness waits until PostgreSQL reports that one connection is blocked by the other. It can start a temporary PostgreSQL server and PgBouncer for you.

Depends only on `@pgcanon/core` (plus peer `pg` `>=8.13.0 <9`) — it does not need `@pgcanon/tx`, `@pgcanon/verify`, or any database setup. Requires **PostgreSQL 18+** (`initdb`/`pg_ctl` on `PATH` or `PGCANON_TEST_ADMIN_URL`) and **Node.js `>=22.12.0`** (ESM-native; CommonJS consumers can load via Node `>=22.12` `require(esm)` or dynamic `import()`).

## Install

```bash
pnpm add -D @pgcanon/pgtest pg
```

## Quickstart

```ts
import {
  inspectActiveLocks,
  waitUntilBlockedBy,
  withClonedDatabase,
  withPgCluster,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";

// Boots a disposable local PG 18+ cluster (or reuses PGCANON_TEST_ADMIN_URL when set).
await withPgCluster(async (cluster) => {
  await withTemplateDatabase(
    {
      adminUrl: cluster.adminUrl,
      templateName: "pgc_quickstart_tpl",
      migrations: [{ name: "0001_init.sql", sql: "CREATE TABLE items (id integer PRIMARY KEY);" }],
    },
    async (template) => {
      // Omit options to auto-generate a unique clone DB name (or pass `{ name: "..." }`).
      await withClonedDatabase(template, async ({ driver }) => {
        await driver.query("INSERT INTO items (id) VALUES (1)");
        await withTwoConnections(driver, async ({ c1, c2, pid1, pid2, track }) => {
          await c1.query("BEGIN ISOLATION LEVEL READ COMMITTED");
          await c1.query("SELECT 1 FROM items WHERE id = 1 FOR NO KEY UPDATE");
          const racer = track(c2.query("SELECT 1 FROM items WHERE id = 1 FOR NO KEY UPDATE"));
          await waitUntilBlockedBy({
            observer: driver,
            blockedPid: pid2,
            expectedBlockerPid: pid1,
            racingPromise: racer,
          });
          const locks = await inspectActiveLocks(driver, [pid1, pid2]);
          await c1.query("COMMIT");
          await racer;
          console.log("Verified locks:", locks.length);
        });
      });
    },
  );
});
```

## Exports

- **Scoped lifecycle helpers (recommended):** `withPgCluster`, `withTemplateDatabase`, `withClonedDatabase`, `withTwoConnections` (with bounded `acquireTimeoutMs` and unified `teardownTimeoutMs`) — handle setup, rollback of open transactions, settlement of tracked racing queries, and teardown automatically.
- **Driver (`@pgcanon/core` re-exports):** `createPgDriver`, `fromPgPool`, `PgDriver`, `PgConnection`, `PgDriverConfig`, `FromPgPoolOptions`
- **Cluster (`cluster.ts`):** `ensurePgCluster`, `verifyPgServer`, `buildConnectionUrl`, `PgClusterHandle`, `ConnectionUrlOverride` — connects to `PGCANON_TEST_ADMIN_URL` or boots an isolated local PostgreSQL 18+ cluster (dynamically discovering installed PG `>= 18` binaries).
- **Template DBs (`template-db.ts`):** `prepareTemplateDatabase`, `cloneTemplateDatabase`, `SqlMigrationStep`, `PrepareTemplateOptions`, `WithClonedDatabaseOptions`, `TemplateDatabaseHandle`, `ClonedDatabaseHandle` — migrates one template database per run (failing closed with `PGCANON_TEMPLATE_EXISTS` unless `replaceExisting: true`, serializing lifecycle sections via advisory locks on `coordinationDatabase`, and binding teardown to the created database OID) and clones isolated databases with `STRATEGY FILE_COPY` (`file_copy_method = 'clone'` with automatic `'copy'` fallback and full `datacl` / `pg_db_role_setting` parity).
- **Concurrency (`concurrency.ts`):** `createBarrier`, `getBackendPid`, `waitUntilBlockedBy`, `inspectActiveLocks`, `SyncBarrier`, `WaitBlockedOptions`, `ActiveLockRow` — synchronizes direct connections via PostgreSQL's lock manager instead of sleeps.
- **PgBouncer (`pgbouncer.ts`):** `findPgBouncerBinary`, `startPgBouncer`, `PgBouncerHandle`, `PgBouncerUserEntry`, `StartPgBouncerOptions` — spawns a local `pool_mode = transaction` PgBouncer instance on an ephemeral loopback port.

## Environment Variables

| Variable                 | Purpose                                                                                                                           |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `PGCANON_TEST_ADMIN_URL` | Use an existing PostgreSQL 18+ cluster instead of booting an ephemeral one.                                                       |
| `PGCANON_PG_BIN`         | Override the directory containing PostgreSQL `>= 18` `initdb` & `pg_ctl` (fails closed with `PGCANON_PG_BIN_INVALID` if invalid). |
| `PGCANON_PGBOUNCER_BIN`  | Override the path to the `pgbouncer` executable.                                                                                  |
