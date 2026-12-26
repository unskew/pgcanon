# `@pgcanon/tx`

Tenant-scoped transactions, ordered locks, job queues, and idempotent requests for PostgreSQL, around the query layer you already use (Drizzle, Kysely, `sqlc`, or raw `pg`).

Depends only on `@pgcanon/core` and your own `pg` (`>=8.13.0 <9`). Requires **PostgreSQL 15+**, **Node.js `>=22.12.0`**, and **TypeScript `>=5.4`** (for `NoInfer` output-shape checking; ESM-native, loadable from CommonJS on Node `>=22.12` via `require(esm)` or dynamic `import()`).

## Install

```bash
pnpm add @pgcanon/tx pg
pnpm add -D @types/pg
```

## Capabilities

- **`withScope` & `createTxRunner`** — operation-owned `BEGIN ... COMMIT` with `WeakSet`-branded scopes (`asTenant`, `asUser`, `asWorker`, `asSystem`, `asActor`, `asGuest`, `asShareToken`), scope entry that also sets `lockTimeoutMs` and `applicationName` ([one extra round trip](#round-trips)), pre-committed system audit custody, blocked manual tx/role control, leak/unawaited-query guards, optional keyed idempotency receipts (with compile-time keyed-scope & option discrimination and identity locked across retries), `guards` allowlist (compile-time & latched runtime `PGCANON_UNKNOWN_GUARD`), narrowed `tx.runtime`, top-level `status: "commit_unknown"` discriminant carrying a guaranteed `PgCanonCommitUnknownError` (`res.error`), optional `.cause` on DB-caused `WithScopeFailure` variants, actionable `PGCANON_BOOTSTRAP_MISSING` diagnostics, and `createTxRunner(driver, defaults)` to pre-bind `overlay`, `receipts`, `applicationName`, `maxRetries`, `isolation`, `lockTimeoutMs`, and `onTrace`.
- **`defineOverlay` / `fromPgPool` / `createPgDriver` / `tx.pgClient`** — define your `SemanticOverlay` directly from `@pgcanon/tx` (keeping `@pgcanon/verify` as a pure `devDependency`), and wrap an existing `pg.Pool` (TLS/IAM/OTel; must connect as least-privilege `app_web` or `app_worker`, never `SUPERUSER`/`BYPASSRLS`) or create a pool. `tx.pgClient` is a promise-based `pg.PoolClient` query facade using standard `pg` type parsing (live-tested with **Drizzle ORM**, **Kysely**, **`sqlc-gen-ts`**, and **raw `pg`**); `tx.query(...)` returns lossless raw PostgreSQL text for pgcanon codecs.
- **`tx.acquireLocks` / `acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`** — deterministic advisory-before-row lock planning across `SemanticOverlay` lock-order DAGs (with cached topological rank lookup), coalescing compatible same-table requests into a single total-ordered query with `COLLATE "C"` strictly on text/varchar keys and tuple/nullability-aware decoded row inference (`nullableField` for SQL `NULL`). `tx.acquireLocks(locks)` uses the overlay bound to `withScope` / `createTxRunner`, validates table names at compile time against the overlay, and fails closed with `PGCANON_MISSING_LOCK_OVERLAY` unless an overlay or explicit `null` opt-out is supplied. _(Declare `primaryKey` — plus `primaryKeyCodecs` for `text`/`varchar` keys — on the `SemanticOverlay` table entry to enforce one table-wide canonical `ORDER BY` across all selectors regardless of filter `keys` or `returning`; conflicting `orderBy` overrides fail closed with `PGCANON_CONFLICTING_LOCK_ORDER`.)_
- **`defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem`** — upfront descriptor validation (fencing, reversible scalar PK types, and distinct encoded statuses verified in `defineQueue`), `FOR NO KEY UPDATE SKIP LOCKED` lease claiming binding physical `(tableoid, ctid)` tuple identity (decoding/validating returned rows before `COMMIT`; requires table-level `SELECT` plus `UPDATE` on mutable delivery columns for `app_worker`), returning full-contract-branded `{ row, claim }` pairs even when `selectColumns` omits PK or fencing columns, unified `completeQueueItem` supporting BOTH standalone `PgDriver` transactions (`updated: true | false`) AND atomic in-transaction `completeQueueItem(tx, queue, ...)` completion (defaulting stale leases to automatic atomic rollback via `WithScopeFailure` `{ kind: "LeaseLost", queue }` and narrowing return type to `updated: true`, with explicit `onStale: "return"` opt-out), descriptor-level column/status defaults (`statuses`, `lastErrorColumn`, auto-redacted `lastError` in traces), monotonic `lease_epoch` fencing (random `uuid` tokens or non-pruned integer epochs), coalescing `revColumn` CAS completion, bounded pre-COMMIT transient retries releasing connections before sleep (never retrying decoder bugs), full `BEGIN`/`COMMIT` envelope tracing, and `PgCanonCommitUnknownError` on ambiguous `COMMIT` outcomes.

> **Important semantics:**
> - `withScope` defaults to `maxRetries: 2` (re-running the callback on `40001`/`40P01`/`55P03`/receipt-`23505`, on a connection lost before `COMMIT`, and for keyed operations on an unknown `COMMIT`), so keep non-idempotent external side effects outside the callback.
> - A callback that throws while other queries on `tx` are still running fails with `PGCANON_UNAWAITED_EFFECT` and is not retried. `Promise.all` does this when one of its queries fails, so use `Promise.allSettled` and rethrow the first failure if you want those errors retried.
> - Do **not** call manual `BEGIN`/`COMMIT`/`ROLLBACK`, an ORM's `db.transaction()`, or another `withScope` inside a `withScope` callback. They are rejected with `PGCANON_TX_CONTROL_FORBIDDEN` or `PGCANON_NESTED_TRANSACTION`. Pass `tx` to your service functions instead, and use `tx.savepoint(...)` for a step that may fail ([Composing Service Functions](#composing-service-functions)).
> - **Trust boundary:** Scope proof helpers defend against GUC tampering (`set_config`) and forged TypeScript scope objects, and `enter_tenant_user` verifies DB membership (`tenant_members`) plus single-entry `PGC01` re-entry protection. Your application tier remains responsible for authenticating the caller before constructing `asUser(userId)` / `asTenant(tenantId, userId)`.

## Quickstart

```ts
import { drizzle } from "drizzle-orm/node-postgres";
import {
  asTenant,
  asWorker,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  createPgDriver,
  createTxRunner,
  defineOverlay,
  nullableField,
  queueFromOverlay,
} from "@pgcanon/tx";

// Separate least-privilege drivers per trust tier: app_web for web requests, app_worker for background workers.
// Close drivers on process shutdown. If you pass an existing `pg.Pool` to `fromPgPool(pool)`, call `pool.end()` yourself,
// and add `pool.on("error", ...)`: without a listener, an idle connection that drops ends the process.
// pg sets no timeouts by default; see "Timeouts" below.
const timeouts = { connectionTimeoutMillis: 5_000, query_timeout: 30_000 };
const webDriver = createPgDriver({ connectionString: process.env["APP_WEB_URL"], ...timeouts });
const workerDriver = createPgDriver({
  connectionString: process.env["APP_WORKER_URL"],
  ...timeouts,
});

const overlay = defineOverlay({
  tables: {
    wallets: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
    outbox: {
      scope: { kind: "sink" },
      primaryKey: ["tenant_id", "id"],
      lifecycle: { kind: "queue", mode: "standard", leaseEpochColumn: "lease_epoch" },
    },
  },
});

// Inherits primaryKey, mode, and leaseEpochColumn directly from overlay:
const outbox = queueFromOverlay(overlay, "outbox", {
  columns: {
    tenant_id: codecs.uuid,
    id: codecs.uuid,
    topic: codecs.text,
    attempts: codecs.integer,
    lease_epoch: nullableField(codecs.uuid),
    delivered_at: nullableField(codecs.timestamptz),
  },
});

const txRunner = createTxRunner(webDriver, { overlay, applicationName: true });
const workerRunner = createTxRunner(workerDriver, { overlay, applicationName: true });

const res = await txRunner.withScope(
  asTenant(tenantId, userId),
  { operation: "wallet.transfer", guards: ["SELF_TRANSFER", "INSUFFICIENT_FUNDS"] as const },
  async (tx) => {
    if (fromId === toId) return tx.reject("SELF_TRANSFER");
    await tx.acquireLocks([
      {
        kind: "rows",
        table: "wallets",
        keys: [{ id: fromId }, { id: toId }],
        keyCodecs: { id: codecs.uuid },
      },
    ]);
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.PoolClient query facade
    // ...queries run inside the guarded scoped transaction...
    void db;
  },
);
if (res.status === "commit_unknown") {
  throw res.error;
}

// `asWorker(actor)` targets `sink`/`system`-classified cross-tenant queues;
// for `tenant`-classified queues, use `asSystem(actor, tenantId, reason)` (or `asWorker(actor).forTenant(tenantId, reason)`).
const workerScope = asWorker("outbox-worker");
const { items } = await claimQueueBatch(workerDriver, outbox, {
  scope: workerScope,
  limit: 10,
  leaseSeconds: 30,
  selectColumns: ["topic"], // `claim` still carries PK + leaseEpoch + attempts automatically!
});
for (const { row, claim } of items) {
  console.log("Handling:", row.topic);

  // Pattern A: standalone completion after external side effects (e.g. webhook HTTP POST):
  const done = await completeQueueItem(workerDriver, outbox, {
    scope: workerScope,
    claim,
    outcome: "delivered",
  });
  if (done.updated) {
    console.log("Delivered:", done.statusAfter, done.deliveredAt);
  }

  // Pattern B: atomic in-transaction completion with domain writes (omit `scope`;
  // if the lease expired, `withScope` automatically rolls back all domain writes and
  // returns `{ status: "rejected", reason: { kind: "LeaseLost", queue } }` — pass
  // `onStale: "return"` only if you want `{ updated: false }` without rolling back):
  const atomic = await workerRunner.withScope(
    workerScope,
    { operation: "outbox.apply_and_complete" },
    async (tx) => {
      // ...domain SQL inside tx...
      const completed = await completeQueueItem(tx, outbox, { claim, outcome: "delivered" });
      return completed.statusAfter; // `completed.updated` is narrowed to `true`!
    },
  );
  if (atomic.status === "rejected" && atomic.reason.kind === "LeaseLost") {
    console.log("Lost lease for", atomic.reason.queue);
  }
}
```

## Composing Service Functions

Open the transaction once, at the edge (request handler, job, or command), and pass `tx` down. Service functions take a `ScopedTxQueryContext` instead of opening their own transaction:

```ts
import type { ScopedTxQueryContext } from "@pgcanon/tx";
import { drizzle } from "drizzle-orm/node-postgres";

async function createInvoice(tx: ScopedTxQueryContext, invoice: NewInvoice) {
  await drizzle(tx.pgClient).insert(invoices).values(invoice);
}

async function applyPromoCredit(tx: ScopedTxQueryContext, invoiceId: string) {
  // May fail on a constraint.
}

await txRunner.withScope(
  asTenant(tenantId, userId),
  { operation: "billing.checkout" },
  async (tx) => {
    await createInvoice(tx, invoice);
    // If this throws, only its own writes are undone. The invoice is still committed.
    await tx.savepoint(() => applyPromoCredit(tx, invoice.id)).catch(logSkippedCredit);
  },
);
```

**Migrating code that calls `db.transaction()`:** replace the `db` parameter with `tx`. Delete the inner `db.transaction()` if the step should succeed or fail with the whole operation, or replace it with `tx.savepoint(...)` if the caller catches its errors.

**`tx.savepoint(body)`** returns what `body` returns and rethrows what it throws:

- Savepoints nest, but `await` each one, and everything its body starts, before using `tx` again. Using `tx` outside an open savepoint, or starting one while other work on `tx` is running (for example in a `Promise.all`), fails the whole operation with `PGCANON_CONCURRENT_SAVEPOINT`, even if you catch that error. Returning while a savepoint or its queries are still running fails it with `PGCANON_UNAWAITED_EFFECT`.
- `Promise.all` inside a savepoint is fine. When one branch fails, the whole step is undone, and any query the other branches send afterwards is refused.
- `tx.reject(...)` inside a savepoint still rejects the whole operation, and so does a queue lease lost in `completeQueueItem(tx, ...)`.
- An uncaught `40001`, `40P01`, or `55P03` still retries the whole operation from `BEGIN`.
- Each savepoint adds two round trips (`SAVEPOINT` and `RELEASE`), or three when it rolls back.

**Nested transactions are rejected.** Calling `withScope`, `claimQueueBatch`, or `completeQueueItem(driver, ...)` inside a `withScope` callback throws `PGCANON_NESTED_TRANSACTION`. It would open a second transaction that commits even if the outer one rolls back, blocks on rows the outer one has locked, and can hang when the pool has no spare connection.

When work really must commit on its own, such as an audit record that survives a rollback, opt in on the inner call:

```ts
await txRunner.withScope(
  scope,
  { operation: "audit.attempt", independentTransaction: true },
  recordAttempt,
);
```

It needs a spare pool connection, so size the pool for it and set `connectionTimeoutMillis`. It must not touch rows the outer transaction has locked. If the outer operation is retried, its callback runs again and so does this one: give it an idempotency key if it must be recorded only once.

## Timeouts

`withScope` and the queue calls finish only when PostgreSQL or the pool gives them an answer, and `pg` sets no client timeouts by default. Without them, a call can wait indefinitely for a free pool connection, or on a server that has gone silent. Set them on the pool:

- `connectionTimeoutMillis` bounds the wait for a pool connection, including a new login. Behind PgBouncer, `connect()` returns at once and the first statement waits for a server link (up to PgBouncer's `query_wait_timeout`), so only `query_timeout` covers that wait.
- `query_timeout` bounds each statement on the client. Keep it above the role's `statement_timeout`, so that PostgreSQL reports a slow statement as `57014` (`TimedOut`) before the client gives up on it.
- A client timeout on `COMMIT` means the outcome is unknown: `withScope` returns `commit_unknown`, and a queue call throws `PgCanonCommitUnknownError`.

The role settings (`statement_timeout`, `idle_in_transaction_session_timeout`, `transaction_timeout`) end the work on the server, but cannot tell a client whose connection was cut. Queue calls, like `withScope`, retry a connection lost before `COMMIT`.

## PgBouncer Transaction Pooling

When deploying `withScope` behind transaction-mode PgBouncer (`pool_mode = transaction`), configure PgBouncer to reset backend session state between borrowers:

```ini
pool_mode = transaction
server_reset_query = DISCARD ALL
server_reset_query_always = 1
```

By default, PgBouncer skips `server_reset_query` in transaction mode (`server_reset_query_always = 0`). Setting `server_reset_query_always = 1` ensures `WITH HOLD` cursors, SQL `PREPARE`d statements, session GUCs (including `set_config(..., false)`), and advisory locks never cross tenant boundaries across pooled backends.

## Session Settings and Shared Pools

After your callback, `withScope` sends `DISCARD ALL` before the connection goes back to the pool, so nothing one tenant left in the session reaches the next. If you share a `pg.Pool` through `fromPgPool`, this also affects your own queries on it:

- **Settings from `pool.on("connect", ...)` are lost** after the first `withScope` on that connection, for example `SET statement_timeout` or `SET TIME ZONE`. Set them where the server treats them as defaults: `ALTER ROLE app_web SET ...`, or the pool's `options` (`"-c TimeZone=UTC"`) and `statement_timeout`.
- **`LISTEN`, session-level advisory locks, and temporary tables** do not survive either. Keep them on a connection of their own.
- **Named statements** (`pool.query({ name, text })`, Drizzle's `.prepare("name")`) keep working. They are prepared again on their next use.

Inside a callback, `SET`, `RESET`, `PREPARE`, and `DECLARE` are rejected with `PGCANON_TX_CONTROL_FORBIDDEN`. Use `SET LOCAL`, which ends with the transaction.

## Round Trips

A scoped transaction runs scope entry and a post-body `DISCARD ALL` reset on pooled session return (destroying the connection if reset fails):

| Transaction running one query                                                    | Round trips |
| -------------------------------------------------------------------------------- | ----------- |
| Raw `pg`: `BEGIN`, query, `COMMIT`                                               | 3           |
| Raw `pg`: `BEGIN`, `set_config(...)`, query, `COMMIT`                            | 4           |
| `withScope(asTenant(...))`: `BEGIN`, scope entry, query, `COMMIT`, `DISCARD ALL` | 5           |
| `withScope(asSystem(...))`: commits an audit record first, then as above         | 6           |

These were counted on the wire against PostgreSQL 18.7 (`DISCARD ALL` adds one post-body reset round trip so pooled backends cannot bleed session state across tenants). `lockTimeoutMs` and `applicationName` add nothing, because they are sent with the scope entry. An idempotency receipt adds three on first use: a lock, a lookup, and an insert. A replayed request skips your callback and takes five in total (no `DISCARD ALL` is needed because the body never ran). A retry repeats the transaction.

Every result reports its own counts in `metrics`: `envelopeRoundTrips` for the transaction and scope, and `bodyRoundTrips` for your queries, savepoints, and the receipt lookup and insert. `onTrace` receives an event for each statement sent, including the receipt queries, whose parameters are always redacted.

## Scope → PostgreSQL Entrypoint Matrix

Principal, actor, and tenant IDs must be `uuid`.

| Scope Helper                                                           | PostgreSQL Function(s) Called                                                                  | Provisioned By                                                                                             |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `asGuest()`                                                            | `app.enter_guest()`                                                                            | `emitBootstrapSql()` / `pgcanon bootstrap`                                                                 |
| `asActor(actorId)`                                                     | `app.enter_actor(uuid)`                                                                        | `emitBootstrapSql()` / `pgcanon bootstrap`                                                                 |
| `asWorker(actor)`                                                      | `app.enter_worker(text)`                                                                       | `emitBootstrapSql()` / `pgcanon bootstrap`                                                                 |
| `asSystem(actor, tenantId, reason)` / `asWorker(actor).forTenant(...)` | `app.issue_system_audit(uuid, text, text)` + `app.attach_system_audit(uuid, text, uuid, text)` | `emitBootstrapSql()` / `pgcanon bootstrap`                                                                 |
| `asUser(userId)`                                                       | `app.enter_user(uuid)`                                                                         | `emitTenantEntrySql({ usersTable })` / `pgcanon bootstrap --users-table`                                   |
| `asTenant(tenantId, userId)`                                           | `app.enter_tenant_user(uuid, uuid, text[])`                                                    | `emitTenantEntrySql({ tenantsTable, membersTable })` / `pgcanon bootstrap --tenants-table --members-table` |
| `asUser(userId).withInvitation(token)`                                 | `app.enter_invitation(uuid, text)` returning `(now_utc, tenant_id, invitation_id)`             | Application SQL (`invariant_owner` `SECURITY DEFINER`, sets `app.invite_id`)                               |
| `asShareToken(token)`                                                  | `app.enter_share_token(text)` returning `(now_utc, tenant_id, resource_id)`                    | Application SQL (`invariant_owner` `SECURITY DEFINER`, sets `app.share_resource_id`)                       |
