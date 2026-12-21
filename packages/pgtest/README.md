# `@pgcanon/pgtest`

Standalone PostgreSQL 18+ test harness providing fast `STRATEGY FILE_COPY` template cloning, ephemeral PG 18 cluster management, transaction-mode PgBouncer orchestration, and deterministic 2-connection concurrency synchronization via `pg_blocking_pids()` and `pg_locks`.

Depends only on `@pgcanon/core` (plus peer `pg` `>=8.13.0 <9`) — zero custody setup or `@pgcanon/tx`/`@pgcanon/verify` imports required. Requires **PostgreSQL 18+** (`initdb`/`pg_ctl` on `PATH` or `PGCANON_TEST_ADMIN_URL`) and **Node.js `>=22.12.0`** (ESM-native; CommonJS consumers can load via Node `>=22.12` `require(esm)` or dynamic `import()`).

## Install

```bash
pnpm add -D @pgcanon/pgtest pg
```

## Quickstart

```ts
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  createPgDriver,
  ensurePg18Cluster,
  getBackendPid,
  inspectActiveLocks,
  prepareTemplateDatabase,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";

// Boots a disposable local PG 18 cluster (or reuses PGCANON_TEST_ADMIN_URL when set).
const cluster = await ensurePg18Cluster();
try {
  const template = await prepareTemplateDatabase({
    adminUrl: cluster.adminUrl,
    templateName: "pgc_quickstart_tpl",
    migrations: [{ name: "0001_init.sql", sql: "CREATE TABLE items (id integer PRIMARY KEY);" }],
  });
  try {
    const clone = await cloneTemplateDatabase(template, "pgc_quickstart_run");
    try {
      // Preserve the supplied admin identity/credentials and override only the database name.
      // Use max >= 3 (or a separate observer driver) so waitUntilBlockedBy has an idle connection.
      const driver = createPgDriver({
        connectionString: buildConnectionUrl(cluster.adminUrl, { database: clone.dbName }),
        max: 4,
      });
      try {
        await driver.query("INSERT INTO items (id) VALUES (1)");
        const c1 = await driver.connect();
        let c1Destroy = false;
        let c1TxOpen = false;
        try {
          const c2 = await driver.connect();
          let c2Destroy = false;
          let racer: Promise<unknown> | undefined;
          try {
            const [pid1, pid2] = [await getBackendPid(c1), await getBackendPid(c2)];
            await c1.query("BEGIN ISOLATION LEVEL READ COMMITTED");
            c1TxOpen = true;
            await c1.query("SELECT 1 FROM items WHERE id = 1 FOR NO KEY UPDATE");
            racer = c2.query("SELECT 1 FROM items WHERE id = 1 FOR NO KEY UPDATE");
            await waitUntilBlockedBy({
              observer: driver,
              blockedPid: pid2,
              expectedBlockerPid: pid1,
              racingPromise: racer,
            });
            const locks = await inspectActiveLocks(driver, [pid1, pid2]);
            await c1.query("COMMIT");
            c1TxOpen = false;
            await racer;
            racer = undefined;
            console.log("Verified locks:", locks.length);
          } catch (error) {
            c2Destroy = true;
            if (c1TxOpen) {
              try {
                await c1.query("ROLLBACK");
                c1TxOpen = false;
              } catch {
                c1Destroy = true;
              }
            }
            if (racer !== undefined) {
              await racer.catch(() => {});
            }
            throw error;
          } finally {
            c2.release(c2Destroy);
          }
        } finally {
          c1.release(c1Destroy || c1TxOpen);
        }
      } finally {
        await driver.close();
      }
    } finally {
      await clone.drop();
    }
  } finally {
    await template.drop();
  }
} finally {
  await cluster.stop();
}
```

## Exports

- **Driver (`@pgcanon/core` re-exports):** `createPgDriver`, `fromPgPool`, `PgDriver`, `PgConnection`, `PgDriverConfig`, `FromPgPoolOptions`
- **Cluster (`cluster.ts`):** `ensurePg18Cluster`, `verifyPg18Server`, `buildConnectionUrl`, `PgClusterHandle`, `ConnectionUrlOverride` — connects to `PGCANON_TEST_ADMIN_URL` or boots an isolated local PostgreSQL 18+ cluster (checking `initdb --version` upfront and verifying `server_version_num >= 180000`).
- **Template DBs (`template-db.ts`):** `prepareTemplateDatabase`, `cloneTemplateDatabase`, `assertPgIdentifier`, `SqlMigrationStep`, `PrepareTemplateOptions`, `TemplateDatabaseHandle`, `ClonedDatabaseHandle` — migrates one template database per run (failing closed with `PGCANON_TEMPLATE_EXISTS` if an unowned DB exists unless `replaceExisting: true`, serializing create/terminate/drop critical sections per database name via PostgreSQL advisory locks on one shared `coordinationDatabase` — defaulting to `"postgres"` and failing closed with `PGCANON_COORDINATION_DB_UNAVAILABLE` rather than silently falling back to `template1` or divergent caller databases — cleaning up on failure, binding handle teardown strictly to the created database OID, and working with non-superuser `CREATEDB` admin URLs) and clones isolated databases with `STRATEGY FILE_COPY` (`file_copy_method = 'clone'` with automatic fallback to `'copy'` on unsupported builds/filesystems). External non-`pgtest` tools sharing a cluster should use distinct database names so they do not race with `pgtest` lifecycle locks.
- **Concurrency (`concurrency.ts`):** `createBarrier`, `getBackendPid`, `waitUntilBlockedBy`, `inspectActiveLocks`, `SyncBarrier`, `WaitBlockedOptions`, `ActiveLockRow` — synchronizes direct connections via PostgreSQL's lock manager instead of sleeps, with a bounded observer deadline and immediate failure if a racing query settles early.
- **PgBouncer (`pgbouncer.ts`):** `findPgBouncerBinary`, `startPgBouncer`, `PgBouncerHandle`, `PgBouncerUserEntry`, `StartPgBouncerOptions` — spawns a local `pool_mode = transaction` PgBouncer instance on an ephemeral loopback port.

## Environment Variables

| Variable                 | Purpose                                                                     |
| ------------------------ | --------------------------------------------------------------------------- |
| `PGCANON_TEST_ADMIN_URL` | Use an existing PostgreSQL 18+ cluster instead of booting an ephemeral one. |
| `PGCANON_PG18_BIN`       | Override the directory containing PostgreSQL 18 `initdb` and `pg_ctl`.      |
| `PGCANON_PGBOUNCER_BIN`  | Override the path to the `pgbouncer` executable.                            |
