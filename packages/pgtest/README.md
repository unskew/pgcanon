# `@pgcanon/pgtest`

Test how two PostgreSQL transactions behave when they race, without sleeps or mocks. Each test gets its own copy of a real database, and the harness waits until PostgreSQL reports that one connection is blocked by the other. It can start a temporary PostgreSQL server and PgBouncer for you.

Depends only on `@pgcanon/core` (plus peer `pg` `>=8.13.0 <9`) — it does not need `@pgcanon/tx`, `@pgcanon/verify`, or any database setup. Requires **PostgreSQL 15+** (`initdb`/`pg_ctl` on `PATH` or `PGCANON_TEST_ADMIN_URL`) and **Node.js `>=22.12.0`** (ESM-native; CommonJS consumers can load via Node `>=22.12` `require(esm)` or dynamic `import()`).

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

// Boots a disposable local PG 15+ cluster (or reuses PGCANON_TEST_ADMIN_URL when set).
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
- **Cluster (`cluster.ts`):** `ensurePgCluster`, `verifyPgServer`, `buildConnectionUrl`, `PgClusterHandle`, `ConnectionUrlOverride` — connects to `PGCANON_TEST_ADMIN_URL` or boots an isolated local PostgreSQL 15+ cluster (dynamically discovering installed PG `>= 15` binaries).
- **Template DBs (`template-db.ts`):** `prepareTemplateDatabase`, `cloneTemplateDatabase`, `SqlMigrationStep`, `PrepareTemplateOptions`, `WithClonedDatabaseOptions`, `TemplateDatabaseHandle`, `ClonedDatabaseHandle` — migrates one template database per run (failing closed with `PGCANON_TEMPLATE_EXISTS` unless `replaceExisting: true`, serializing lifecycle sections via advisory locks on `coordinationDatabase`, and binding teardown to the created database OID) and clones isolated databases with `STRATEGY FILE_COPY` (`file_copy_method = 'clone'` with automatic `'copy'` fallback and full `datacl` / `pg_db_role_setting` parity).
- **Concurrency (`concurrency.ts`):** `createBarrier`, `getBackendPid` (takes a `PgConnection`, `pg.PoolClient`, or `pg.Client`), `waitUntilBlockedBy`, `inspectActiveLocks`, `SyncBarrier`, `WaitBlockedOptions`, `ActiveLockRow` — synchronizes direct connections via PostgreSQL's lock manager instead of sleeps.
- **PgBouncer (`pgbouncer.ts`):** `findPgBouncerBinary`, `startPgBouncer`, `PgBouncerHandle`, `PgBouncerUserEntry`, `StartPgBouncerOptions` — spawns a local `pool_mode = transaction` PgBouncer instance (`server_reset_query = DISCARD ALL`, `server_reset_query_always = 1`) on an ephemeral loopback port, probing readiness strictly over a private `0o700` Unix socket and verifying the TCP listener in PgBouncer's log before returning TCP URLs. Production transaction-mode PgBouncer deployments must also set `server_reset_query_always = 1` so session state never leaks between borrowers. Tests that cut PgBouncer's links to PostgreSQL should pass `serverLoginRetrySeconds: 0`, or PgBouncer waits 15 s before reconnecting after a failed login. `adminUsers` plus `adminUrlFor` reach PgBouncer's admin console, for example `KILL db` then `RESUME db` to start a test with no pooled server links.
- **Wire faults (`wire-proxy.ts`):** `startWireProxy`, `WireProxyHandle`, `WireFault`, `WireFaultAction`, `WireMessage`, `WireConnectionState`, `WireDirection`, `WireCutMode`, `WireInterceptContext`, `WireProxyFailure`, `StartWireProxyOptions` — a test-only TCP proxy that reads PostgreSQL protocol messages and breaks the connection at an exact message. See [Cutting a connection at a chosen message](#cutting-a-connection-at-a-chosen-message).

## Cutting a connection at a chosen message

`startWireProxy` sits between your client and PostgreSQL (or PgBouncer) and lets a test break the connection between two protocol messages, so you can check what your code reports when the network fails at that exact point. A fault names the connection (in the order the proxy accepted them, starting at `0`), the direction (`frontend` is client to server, `backend` is server to client), and the message's position in that direction. Faults key on message counts, never on timing, so a failing fault list reproduces the same cut every time. Messages the client sends before the proxy has connected to the server wait for that connection, so a cut after the startup message still delivers it.

```ts
import { startWireProxy } from "@pgcanon/pgtest";

const proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: 5432 });

// 1. Run the operation once without faults and look at the messages.
proxy.reset();
await runOperation(proxy.urlFor(databaseUrl));
const commit = proxy
  .messages()
  .find((m) => m.direction === "frontend" && m.type === "Q" && m.detail === "COMMIT");

// 2. Run it again, closing the connection right after COMMIT reaches the server.
proxy.reset([
  {
    connection: 0,
    direction: "frontend",
    index: commit!.index,
    action: { kind: "cut", when: "after" },
  },
]);
const outcome = await runOperation(proxy.urlFor(databaseUrl));
// 3. Check that the cut happened. A fault whose message never came is not an error by itself.
if (proxy.firedFaults().length !== 1 || proxy.failures().length > 0) {
  throw new Error("the fault did not fire");
}
// PostgreSQL committed, but the client never saw the reply: it must not report a rollback.

await proxy.stop();
```

What a fault can do at its message:

| `action`                                     | Effect                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `{ kind: "cut", when: "before" \| "after" }` | Closes both sockets before forwarding the message, or right after it. The default `mode: "close"` sends FIN, so the server reads everything forwarded before it sees the end; `mode: "reset"` sends RST.                                                                                                                                                                                                               |
| `{ kind: "stall", when }`                    | Stops forwarding in both directions without closing anything, like a network black hole, including messages another fault is still holding. The client only notices through its own timeout (for example `pg`'s `query_timeout`).                                                                                                                                                                                      |
| `{ kind: "intercept", run }`                 | Holds the message and awaits `run({ message, backendPid, upstreamLocalPort })` (for example `pg_terminate_backend(backendPid)`), then forwards it. Before `BackendKeyData`, find the backend by `pg_stat_activity.client_port = upstreamLocalPort`. Behind PgBouncer, `backendPid` is PgBouncer's key, not a PostgreSQL backend. If `run` throws, the proxy cuts the connection and reports the error in `failures()`. |
| `{ kind: "split", at? }`                     | Sends the message in two writes a few milliseconds apart, so the receiver reads it in two pieces. A split point outside the message is reported in `failures()`.                                                                                                                                                                                                                                                       |
| `{ kind: "delay", ms }`                      | Holds the message (and everything after it in that direction) for `ms`.                                                                                                                                                                                                                                                                                                                                                |

`messages()` returns every message since the last `reset()`, with a short `detail` (`user` and `application_name` for the startup message, the SQL for `Query` and `Parse`, the tag for `CommandComplete`, the status for `ReadyForQuery`, the SQLSTATE for `ErrorResponse`). `connections()` and `connectionByClientPort(port)` report what the proxy itself saw on each connection: the backend PID, the last `ReadyForQuery` status, and how many `Sync` or `Query` messages are still unanswered. Use these to check, without trusting the client library, that a connection was idle when it went back to a pool. `failures()` lists faults that could not do what they say (an intercept that threw, an impossible split, a message whose receiver had already closed) and the proxy's own errors (the target refused the connection, or switched to TLS); a test should treat any entry as a broken trial, not as the fault having happened. `firedFaults()` lists the faults that matched a message since the last `reset()`. A fault aimed at a message that never came is in neither list, and the operation simply succeeds, so always check that your fault fired.

Connections that stay open across `reset()` (such as PgBouncer's links to PostgreSQL) take a new number when they are next used. One that only closes, such as a pool from the previous run that ends late, takes no number and does not appear in `messages()`.

The proxy is test tooling only: it cannot read messages inside TLS, so connect with `sslmode=disable`, and none of the runtime packages use it. pgcanon's own fault campaign (`packages/kernel/test/wire-faults-*.test.ts`) uses it to cut every message of `withScope` and the queue functions, directly and on both sides of PgBouncer.

## Environment Variables

| Variable                 | Purpose                                                                                                                           |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `PGCANON_TEST_ADMIN_URL` | Use an existing PostgreSQL 15+ cluster instead of booting an ephemeral one.                                                       |
| `PGCANON_PG_BIN`         | Override the directory containing PostgreSQL `>= 15` `initdb` & `pg_ctl` (fails closed with `PGCANON_PG_BIN_INVALID` if invalid). |
| `PGCANON_PGBOUNCER_BIN`  | Override the path to the `pgbouncer` executable.                                                                                  |
