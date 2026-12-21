# `@pgcanon/tx`

Standalone PostgreSQL 18+ custody and transaction execution envelope. Depends only on `@pgcanon/core` (plus peer `pg` `>=8.13.0 <9`) — zero ORM dependencies and zero query-builder AST baggage. Requires **PostgreSQL 18+**, **Node.js `>=22.12.0`**, and **TypeScript `>=5.4`** (for `NoInfer` output-shape checking; ESM-native, loadable from CommonJS on Node `>=22.12` via `require(esm)` or dynamic `import()`).

## Install

```bash
pnpm add @pgcanon/tx pg
```

## Capabilities

- **`withScope` & `createTxRunner`** — operation-owned `BEGIN ... COMMIT` with `WeakSet`-branded scopes, pre-committed system audit custody, blocked manual tx/role control, leak/unawaited-query guards, optional keyed idempotency receipts (with identity locked across retries), typed `tx.reject`, `CommitUnknown` preservation, and `createTxRunner(driver, defaults)` to pre-bind `overlay`, `receipts`, `applicationName`, `maxRetries`, `isolation`, `lockTimeoutMs`, and `onTrace`.
- **`fromPgPool` / `createPgDriver` / `tx.pgClient`** — wrap an existing `pg.Pool` (TLS/IAM/OTel; must connect as least-privilege `app_web` or `app_worker`, never `SUPERUSER`/`BYPASSRLS`) or create a pool. `tx.pgClient` is a promise-based `pg.PoolClient` query facade using standard `pg` type parsing (live-tested with **Drizzle ORM**, **Kysely**, **`sqlc-gen-ts`**, and **raw `pg`**); `tx.query(...)` returns lossless raw PostgreSQL text for pgcanon codecs.
- **`acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`** — deterministic advisory-before-row lock planning across `SemanticOverlay` lock-order DAGs, coalescing compatible same-table requests into a single total-ordered query with `COLLATE "C"` strictly on text/varchar keys and tuple/nullability-aware decoded row inference (`nullableField` for SQL `NULL`). _(Declare `primaryKey` — plus `primaryKeyCodecs` for `text`/`varchar` keys — on the `SemanticOverlay` table entry to enforce one table-wide canonical `ORDER BY` across all selectors regardless of filter `keys` or `returning`; conflicting `orderBy` overrides fail closed with `PGCANON_CONFLICTING_LOCK_ORDER`. Without an overlay `primaryKey`, `orderBy` defaults to sorted orderable `keys` columns and accepts explicit tiebreakers via `orderBy` + `orderByCodecs`. Foreign-key triggers or out-of-band locks outside the plan must follow compatible order.)_
- **`defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`** — `FOR NO KEY UPDATE SKIP LOCKED` lease claiming binding physical `(tableoid, ctid)` tuple identity (decoding/validating returned rows before `COMMIT` so malformed rows roll back cleanly; requires table-level `SELECT` plus `UPDATE` on mutable delivery columns for the worker role), monotonic `lease_epoch` fencing (required by default for coalescing queues where `attempts` resets to `0` on `done`; supports both non-pruned integer `lease_epoch` and PG 18 `uuidv7()` `uuid` claim tokens for prunable coalescing queues), coalescing `revColumn` CAS completion, structured `PgCanonCommitUnknownError` on ambiguous post-dispatch `COMMIT` outcomes, and projection/nullability-aware typed rows & primary keys.

> **Important semantics:**
> - `withScope` defaults to `maxRetries: 2` (re-running the callback on `40001`/`40P01`/`55P03`/receipt-`23505`), so keep non-idempotent external side effects outside the callback.
> - Do **not** call manual `BEGIN`/`COMMIT`/`ROLLBACK` or Drizzle's `db.transaction()` inside `withScope` (savepoints are allowed; top-level transaction control is rejected with `PGCANON_TX_CONTROL_FORBIDDEN`).
> - **Trust boundary:** Scope proof helpers defend against GUC tampering (`set_config`) and forged TypeScript scope objects, and `enter_tenant_user` verifies DB membership (`tenant_members`) plus single-entry `PGC01` re-entry protection. Your application tier remains responsible for authenticating the caller before constructing `asUser(userId)` / `asTenant(tenantId, userId)`.

## Quickstart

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
  nullableField,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";

// Separate least-privilege pools per trust tier: app_web for web requests, app_worker for background workers.
const webDriver = fromPgPool(new pg.Pool({ connectionString: process.env["APP_WEB_URL"] }));
const workerDriver = fromPgPool(new pg.Pool({ connectionString: process.env["APP_WORKER_URL"] }));

const outbox = defineQueue({
  table: "outbox",
  primaryKey: ["tenant_id", "id"],
  leaseEpochColumn: "lease_epoch",
  columns: {
    tenant_id: codecs.uuid,
    id: codecs.uuid,
    attempts: codecs.integer,
    lease_epoch: nullableField(codecs.uuid),
  },
});
// Alternatively, derive the descriptor from a SemanticOverlay so schema, lifecycle, and
// revColumn/leaseEpochColumn stay in sync with catalog verification:
// const outbox = queueFromOverlay(overlay, "outbox", {
//   primaryKey: ["tenant_id", "id"],
//   columns: {
//     tenant_id: codecs.uuid,
//     id: codecs.uuid,
//     attempts: codecs.integer,
//     lease_epoch: nullableField(codecs.uuid),
//   },
// });

await withScope(
  webDriver,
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

// Bare `asSystem(actor)` targets `sink`/`system`-classified cross-tenant queues;
// for `tenant`-classified queues, use `asSystem("outbox-worker").forTenant(tenantId, reason)`.
// Recommended default: include a `uuid` `lease_epoch` column stamped via PG 18
// `pg_catalog.uuidv7()` on claim (`leaseEpochColumn: "lease_epoch"`), protecting
// against stale completions across retention pruning, DELETE/CASCADE, and PK-mutating FKs.
// (Immutable non-pruned standard queues without `lease_epoch` fence on `expectedAttempts`.)
const workerScope = asSystem("outbox-worker");
const { items } = await claimQueueBatch(workerDriver, outbox, {
  scope: workerScope,
  limit: 10,
  leaseSeconds: 30,
});
for (const item of items) {
  await completeQueueItem(workerDriver, outbox, {
    scope: workerScope,
    key: { tenant_id: item.tenant_id, id: item.id },
    outcome: "delivered",
    expectedLeaseEpoch: item.lease_epoch!,
    expectedAttempts: item.attempts,
  });
}
```

## Scope → PostgreSQL Entrypoint Matrix (`0.1.0`)

`0.1.0` assumes `uuid` principal, actor, and tenant IDs.

| Scope Helper                                  | PostgreSQL Function(s) Called                                                                  | Provisioned By                                                                                             |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `asGuest()`                                   | `app.enter_guest()`                                                                            | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asActor(actorId)`                            | `app.enter_actor(uuid)`                                                                        | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asSystem(actor)`                             | `app.enter_worker(text)`                                                                       | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asSystem(actor).forTenant(tenantId, reason)` | `app.issue_system_audit(uuid, text, text)` + `app.attach_system_audit(uuid, text, uuid, text)` | `emitKernelBootstrapSql()` / `pgcanon bootstrap`                                                           |
| `asUser(userId)`                              | `app.enter_user(uuid)`                                                                         | `emitTenantEntrySql({ usersTable })` / `pgcanon bootstrap --users-table`                                   |
| `asTenant(tenantId, userId)`                  | `app.enter_tenant_user(uuid, uuid, text[])`                                                    | `emitTenantEntrySql({ tenantsTable, membersTable })` / `pgcanon bootstrap --tenants-table --members-table` |
| `asUser(userId).withInvitation(token)`        | `app.enter_invitation(uuid, text)` returning `(now_utc, tenant_id, invitation_id)`             | Application SQL (`invariant_owner` `SECURITY DEFINER`, sets `app.invite_id`)                               |
| `asShareToken(token)`                         | `app.enter_share_token(text)` returning `(now_utc, tenant_id, resource_id)`                    | Application SQL (`invariant_owner` `SECURITY DEFINER`, sets `app.share_resource_id`)                       |
