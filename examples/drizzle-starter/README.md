# `@pgcanon/example-drizzle-starter`

Standalone, **Graph-free** Drizzle ORM + plain SQL migrations starter demonstrating `pgcanon`'s composable PostgreSQL 18+ packages (`@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`) with zero imports of `@pgcanon/kernel`, `defineGraph`, or `Projection`/`expr` AST.

## Layout

- [`sql/0001_billing_schema.sql`](sql/0001_billing_schema.sql) — Plain PostgreSQL 18+ DDL defining `tenants`, `tenant_members`, `wallets`, append-only `wallet_events`, and sink queue `webhook_outbox`, with tenant-prefixed PKs, tenant-composite FKs, `FORCE ROW LEVEL SECURITY` (permissive paths + `AS RESTRICTIVE` ceilings), `invariant_owner` triggers (`tenant_members_sync_owner_count`, `wallet_events_append_only`), `app.enter_tenant_user`, and strict role grants (zero `PUBLIC`).
- [`src/schema.ts`](src/schema.ts) — Plain Drizzle `pgTable` definitions (`bigint(..., { mode: "bigint" })` for lossless 64-bit balances) and `relations(...)`.
- [`src/overlay.ts`](src/overlay.ts) — Compact `defineOverlay(...)` (`billingOverlay`) and `queueFromOverlay(...)` (`webhookOutboxQueue`) imported purely from `@pgcanon/tx` (keeping `@pgcanon/verify` and `@pgcanon/pgtest` strictly in `devDependencies` with zero boilerplate system-table exclusions).
- [`src/service.ts`](src/service.ts) — Direct `createTxRunner` + `withScope` + Drizzle operations:
  - `transferBetweenWallets`: bound `tx.acquireLocks(...)`, `guards` allowlist, narrowed `tx.runtime.tenantId`, Drizzle balance updates & append-only event inserts, 3-column `tx.query(...)` sink insert into `webhook_outbox`, `onConstraint` mapping (`InsufficientFunds`), `requiredRoles`, keyed idempotency replay/conflict, and `preview` rollback.
  - `getWalletSummary`: `READ ONLY` Drizzle RQB query (`::text` extras for nested `bigint > 2^53 - 1`), supporting `asTenant` and audited `asSystem(actor, tenantId, reason)`.
  - `processOutboxBatch`: Graph-free `claimQueueBatch` (`{ row, claim }`) / unified `completeQueueItem` worker loop using `asWorker(...)`.

## Run Verification

```bash
pnpm biome check examples/drizzle-starter/
pnpm --filter @pgcanon/example-drizzle-starter typecheck
pnpm vitest run examples/drizzle-starter/test/drizzle-starter.test.ts
```

Note: `examples/drizzle-starter/test/drizzle-starter.test.ts` provisions its own ephemeral PG 18.7 template database via `@pgcanon/pgtest` and clones per test with `STRATEGY FILE_COPY`.
