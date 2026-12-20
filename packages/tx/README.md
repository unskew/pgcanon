# `@pgcanon/tx`

Lean, Graph-free PostgreSQL 18+ custody and transaction execution envelope. Depends only on `@pgcanon/core` (plus peer `pg` `>=8.11.0 <9`) — zero imports of `Graph`, `Projection`, or `expr` AST. Requires **PostgreSQL 18+** and **Node.js `>=22.12.0`**.

- **`withScope` & `createTxRunner`** — operation-owned `BEGIN ... COMMIT` with `WeakSet`-branded scopes, pre-committed system audit custody, blocked manual tx/role control, leak/unawaited-query guards, optional keyed idempotency receipts (with identity locked across retries), typed `tx.reject`, `CommitUnknown` preservation, and `createTxRunner(driver, defaults)` to pre-bind `overlay`, `receipts`, `applicationName`, and `onTrace`.
- **`fromPgPool` / `createPgDriver` / `tx.pgClient`** — wrap an existing `pg.Pool` (TLS/IAM/OTel; must connect as `app_web` or `app_worker`, never `SUPERUSER`/`BYPASSRLS`) or create a pool. `tx.pgClient` is a promise-based `pg.PoolClient` query facade using standard `pg` type parsing (live-tested with **Drizzle ORM**, **Kysely**, **`sqlc-gen-ts`**, and **raw `pg`**); `tx.query(...)` returns lossless raw PostgreSQL text for pgcanon codecs.
- **`acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`** — advisory-before-row lock planning across `SemanticOverlay` lock-order DAGs, coalescing compatible same-table requests into a single total-ordered query with `COLLATE "C"` strictly on text/varchar keys and tuple/nullability-aware decoded row inference (`nullableField` for SQL `NULL`).
- **`defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`** — `FOR NO KEY UPDATE SKIP LOCKED` lease claiming with monotonic `lease_epoch` / `attempts` fencing, coalescing `revColumn` CAS completion, and projection/nullability-aware typed rows & primary keys.

> **Important semantics:**
> - `withScope` defaults to `maxRetries: 2` (re-running the callback on `40001`/`40P01`/`55P03`/receipt-`23505`), so keep non-idempotent external side effects outside the callback.
> - Do **not** call manual `BEGIN`/`COMMIT`/`ROLLBACK` or Drizzle's `db.transaction()` inside `withScope` (savepoints are allowed; top-level transaction control is rejected with `PGCANON_TX_CONTROL_FORBIDDEN`).

```ts
import pg from "pg";
import { drizzle } from "drizzle-orm/node-postgres";
import {
  acquireLocks,
  asSystem,
  asTenant,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  defineQueue,
  fromPgPool,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";

const driver = fromPgPool(new pg.Pool({ connectionString: process.env["APP_WEB_URL"] }));
const outbox = defineQueue({
  table: "outbox",
  primaryKey: ["tenant_id", "id"],
  columns: { tenant_id: codecs.uuid, id: codecs.uuid, attempts: codecs.integer },
});
// Or derive from a SemanticOverlay:
const overlayOutbox = queueFromOverlay(overlay, "outbox", {
  primaryKey: ["tenant_id", "id"],
  columns: { tenant_id: codecs.uuid, id: codecs.uuid, attempts: codecs.integer },
});

await withScope(
  driver,
  asTenant(tenantId, userId),
  { operation: "wallet.transfer" },
  async (tx) => {
    await acquireLocks(
      tx,
      [
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromId }, { id: toId }],
          keyCodecs: { id: codecs.uuid },
        },
      ],
      overlay,
    );
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.PoolClient query facade
    // ...queries run inside the guarded scoped transaction...
    void db;
  },
);

const workerScope = asSystem("outbox-worker");
const { items } = await claimQueueBatch(driver, outbox, {
  scope: workerScope,
  limit: 10,
  leaseSeconds: 30,
});
for (const item of items) {
  await completeQueueItem(driver, overlayOutbox, {
    scope: workerScope,
    key: { tenant_id: item.tenant_id, id: item.id },
    outcome: "delivered",
    expectedAttempts: item.attempts,
  });
}
```

## Scope → PostgreSQL Entrypoint Matrix (`0.1.0`)

`0.1.0` assumes `uuid` principal, actor, and tenant IDs.

| Scope Helper                              | PostgreSQL Function(s) Called                                                                           | Provisioned By                                                                                             |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `asGuest()`                               | `app.enter_guest()`                                                                                     | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asActor(actorId)`                        | `app.enter_actor(uuid)`                                                                                 | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asWorker(name)`                          | `app.enter_worker(text)`                                                                                | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asSystem(actor, { tenantId?, reason? })` | `app.enter_worker(text)` or `app.issue_system_audit(uuid, text, text)` + `app.attach_system_audit(...)` | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asUser(userId)`                          | `app.enter_user(uuid)`                                                                                  | `emitTenantEntrySql({ usersTable })` / `pgcanon bootstrap --users-table`                                   |
| `asTenant(tenantId, userId)`              | `app.enter_tenant_user(uuid, uuid, text[])`                                                             | `emitTenantEntrySql({ tenantsTable, membersTable })` / `pgcanon bootstrap --tenants-table --members-table` |
| `asUser(userId).withInviteToken(token)`   | `app.enter_invitation(uuid, text)`                                                                      | Application SQL (`invariant_owner` `SECURITY DEFINER`)                                                     |
| `asShareToken(token)`                     | `app.enter_share_token(text)` returning `(now_utc, tenant_id, resource_id)`                             | Application SQL (`invariant_owner` `SECURITY DEFINER`, sets `app.share_resource_id`)                       |
