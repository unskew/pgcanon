# `@pgcanon/example-drizzle-starter`

Standalone, **Graph-free** Drizzle ORM + plain SQL migrations starter demonstrating `pgcanon`'s composable PostgreSQL 18+ packages (`@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`) with zero imports of `@pgcanon/kernel`, `defineGraph`, or `Projection`/`expr` AST.

## Layout

- [`sql/0001_billing_schema.sql`](sql/0001_billing_schema.sql) — Plain PostgreSQL 18+ DDL defining `tenants`, `tenant_members`, `wallets`, append-only `wallet_events`, and sink queue `webhook_outbox`, with tenant-prefixed PKs, tenant-composite FKs, `FORCE ROW LEVEL SECURITY` (permissive paths + `AS RESTRICTIVE` ceilings), `invariant_owner` triggers (`tenant_members_sync_owner_count`, deferred `tenants_require_initial_owner`, `wallet_events_append_only`), and strict role grants (zero `PUBLIC`); `app.enter_tenant_user` is provisioned via `emitTenantEntrySql(...)`.
- [`src/schema.ts`](src/schema.ts) — Plain Drizzle `pgTable` definitions (`bigint(..., { mode: "bigint" })` for lossless 64-bit balances) and `relations(...)`.
- [`src/overlay.ts`](src/overlay.ts) — Compact `defineOverlay(...)` (`billingOverlay`) and `queueFromOverlay(...)` (`webhookOutboxQueue`) imported purely from `@pgcanon/tx` (keeping `@pgcanon/verify` and `@pgcanon/pgtest` strictly in `devDependencies` with zero boilerplate system-table exclusions).
- [`src/service.ts`](src/service.ts) — Direct `createTxRunner` + `withScope` + Drizzle operations:
  - `transferBetweenWallets`: input snapshotting + UUID canonicalization, overlay-typed `tx.acquireLocks(...)`, `guards` allowlist, narrowed `tx.runtime.tenantId`, single conditional two-row Drizzle balance `UPDATE ... RETURNING` & append-only event inserts, 3-column `tx.query(...)` sink insert into `webhook_outbox`, `onConstraint` mapping (`InsufficientFunds`), `requiredRoles`, keyed idempotency replay/conflict, and `preview` rollback.
  - `getWalletSummary`: `READ ONLY` Drizzle RQB query (`::text` extras for nested `bigint > 2^53 - 1`), supporting `asTenant` and audited `asSystem(actor, tenantId, reason)`.
  - `processOutboxBatch`: Graph-free `claimQueueBatch` (`{ row, claim }`) / unified `completeQueueItem` worker loop using `asWorker(...)`, transitioning terminal retries (`attempts >= 3`) to `"failed"`.

## Run Verification

```bash
pnpm biome check examples/drizzle-starter/
pnpm --filter @pgcanon/example-drizzle-starter typecheck
pnpm vitest run examples/drizzle-starter/test/drizzle-starter.test.ts
```

Note: `examples/drizzle-starter/test/drizzle-starter.test.ts` provisions its own ephemeral PG 18.7 template database via `@pgcanon/pgtest` and clones per test with `STRATEGY FILE_COPY`.
