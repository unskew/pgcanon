# pgcanon

**Safer PostgreSQL transactions, schema checks, and concurrency tests for TypeScript apps.**

Keep Drizzle, Kysely, `sqlc`, or raw `pg` for your queries. pgcanon handles the parts around them that are easy to get wrong:

```ts
const result = await txRunner.withScope(
  asTenant(tenantId, userId),
  { operation: "wallets.list", requiredRoles: ["owner", "admin"] },
  async (tx) => {
    const db = drizzle(tx.pgClient, { schema });
    return await db.select().from(schema.wallets); // your RLS policies limit this to one tenant
  },
);
```

That call opens the transaction, has PostgreSQL check that the user belongs to the tenant with one of those roles, runs your queries under row-level security, and commits. It retries deadlocks and serialization failures, and tells you when a dropped connection leaves the commit outcome unknown.

## Pick a Package

Each one works on its own, so you can start with whichever problem you have:

| Your problem | Package | What you need first |
|---|---|---|
| You want to test what happens when two transactions race, without sleeps or mocks | `@pgcanon/pgtest` | PostgreSQL installed locally, or a test server URL |
| You want CI to fail when the production schema, policies, or grants differ from your migrations | `@pgcanon/verify` | Your SQL migrations, or a migrated reference database |
| You want to know what is unsafe in a database you already run: missing RLS, open grants, invalid indexes | `@pgcanon/verify` (`pgcanon audit`) | Its connection URL |
| You want tenant-scoped transactions, ordered locks, job queues, and safely repeatable requests | `@pgcanon/tx` | The roles and functions from `pgcanon bootstrap` |

`@pgcanon/core` holds the driver, codecs, and types the other three share. You rarely need to install it yourself.

These terms come up throughout the docs:

| Term | Meaning |
|---|---|
| **Scope** | Who a transaction acts for, such as `asTenant(tenantId, userId)`. PostgreSQL checks it on entry, and your RLS policies read it. |
| **Overlay** | A short TypeScript file with facts PostgreSQL can't work out from your tables, such as which column holds the tenant or which tables are append-only. |
| **Reference database** | A fresh database built from your migrations. `pgcanon diff` compares production against it. |
| **Receipt** | A stored result for an idempotency key, so a repeated request returns the first answer instead of running twice. |
| **Lease** | A worker's temporary claim on a queue item. If it expires and another worker takes over, the first worker can no longer complete the item. |

## Requirements

- **PostgreSQL 15 or newer.** The test suite runs on 15, 16, 17, 18, and 19. On 15 and 16 the server cannot limit how long a whole transaction runs ([details](docs/MANAGED-PG-AND-CLI.md#what-differs-before-postgresql-18)). The [managed PostgreSQL guide](docs/MANAGED-PG-AND-CLI.md#2-managed-postgresql-profiles--constraints-matrix) lists the versions each host offers.
- **Node.js `>=22.12.0`** and **`pg >=8.13.0 <9`**. Passing a `.ts` overlay to the CLI needs Node `>=22.18.0`, or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`.

## Quickstarts

### 1. `@pgcanon/pgtest` — Test Two Transactions Racing

Each test gets its own copy of a real PostgreSQL database. This one makes two connections compete for the same row, and waits until PostgreSQL itself reports that the second is blocked by the first:

```ts
import {
  inspectActiveLocks,
  waitUntilBlockedBy,
  withClonedDatabase,
  withPgCluster,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";

await withPgCluster(async (cluster) => {
  await withTemplateDatabase(
    {
      adminUrl: cluster.adminUrl,
      templateName: "pgc_lock_demo_tpl",
      migrations: [{ name: "0001_init.sql", sql: "CREATE TABLE items (id integer PRIMARY KEY);" }],
    },
    async (template) => {
      await withClonedDatabase(template, async ({ driver }) => {
        await driver.query("INSERT INTO items (id) VALUES (1)");
        await withTwoConnections(driver, async ({ c1, c2, pid1, pid2, track }) => {
          await c1.query("BEGIN");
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
          void locks;
        });
      });
    },
  );
});
```

### 2. `@pgcanon/verify` — Audit a Live Database, Then Catch Drift in CI

`pgcanon audit` needs only a URL. It reads the catalog in one read-only transaction and reports problems such as tables without row-level security, writable tables granted to everyone, and `SECURITY DEFINER` functions anyone can call:

```bash
pnpm add -D @pgcanon/verify
pnpm exec pgcanon audit --url "$DATABASE_URL"                    # or --preset supabase
```

`pgcanon diff` goes further: it compares a live database with a reference database built from your migrations (`--ref-url`, or a folder of ordered `.sql` files). An overlay adds checks for tenant scoping, append-only tables, and queues.

The comparison covers the PostgreSQL catalog (schemas, extensions, tables & partitions, enums, columns, constraints & constraint triggers, indexes, triggers & rewrite rules, views & materialized views, RLS policies + `pg_depend` proof functions, privileges, roles, DB/role settings, default ACLs, and `pg_get_functiondef` SHA-256 digests):

```ts
// src/overlay.ts — pure, side-effect-free (imported safely by both app code and `pgcanon` CLI)
import { defineOverlay } from "@pgcanon/tx"; // runtime-safe; @pgcanon/verify stays a devDependency

export const billingOverlay = defineOverlay({
  tables: {
    tenants: { scope: { kind: "tenant", tenantKey: "id" }, primaryKey: ["id"] },
    wallets: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
    wallet_events: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    webhook_outbox: {
      scope: { kind: "sink", tenantKey: "tenant_id" },
      primaryKey: ["tenant_id", "id"],
      lifecycle: {
        kind: "queue",
        mode: "standard",
        leaseEpochColumn: "lease_epoch",
        mutableDeliveryColumns: [
          "status",
          "attempts",
          "lease_epoch",
          "available_at",
          "delivered_at",
          "updated_at",
        ],
      },
    },
  },
  lockOrder: [["tenants", "wallets"], ["wallets", "wallet_events"]],
  receipts: { table: "public.command_receipts" },
});
```

```ts
// scripts/verify.ts — programmatic Reference-DB verification in CI
import { createPgDriver, verifyAgainstReference } from "@pgcanon/verify";
import { billingOverlay } from "../src/overlay.js";

const liveDriver = createPgDriver({ connectionString: process.env["LIVE_MIGRATOR_URL"], max: 2 });
const referenceDriver = createPgDriver({ connectionString: process.env["REF_MIGRATOR_URL"], max: 2 });
try {
  // Automatically runs verifyRuntimeContract when app._scope_secret is present (report.runtimeContractChecked === true).
  const report = await verifyAgainstReference(
    liveDriver,
    { kind: "driver", driver: referenceDriver },
    { overlay: billingOverlay, mode: "exact" },
  );
  if (!report.ok) throw new Error(JSON.stringify(report.errors, null, 2));
} finally {
  await Promise.all([liveDriver.close(), referenceDriver.close()]);
}
```

Or run the CLI directly in CI (prefer `--ref-url` with Prisma, Flyway, golang-migrate, or dbmate; `--overlay` accepts compiled `.js` on Node `>=22.12.0` or native `.ts` on Node `>=22.18.0`, or `--experimental-strip-types` on `22.12–22.17`):

```bash
# Emit starter FORCE RLS, scope ceiling policy, and appendOnly trigger SQL from your overlay
pnpm exec pgcanon stubs --overlay ./src/overlay.ts --out sql/0003_rls_stubs.sql

# Diff live DB against reference DB in CI
pnpm exec pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --ref-url "$REF_MIGRATOR_URL" \
  --overlay ./src/overlay.ts \
  --mode exact
```

### 3. `@pgcanon/tx` — Scoped Transactions Around Drizzle, Kysely, `sqlc`, or Raw `pg`

`withScope` owns the whole transaction: it sends `BEGIN`, enters the scope, runs your callback, and commits. `createTxRunner(driver, { overlay, applicationName: true })` is the same thing with your defaults already set.

- **Retries:** `40001`, `40P01`, `55P03`, a connection lost before `COMMIT`, and, for keyed operations, an unknown `COMMIT` rerun the callback from `BEGIN` (`maxRetries`, default `2`). Keep emails, HTTP calls, and other side effects outside it. Set `connectionTimeoutMillis` and `query_timeout` on the pool: `pg` has no client timeouts by default ([details](packages/tx/README.md#timeouts)).
- **Outcomes:** rejections and timeouts come back as typed results. If the connection drops after `COMMIT` is sent, you get `status: "commit_unknown"` instead of a guess.
- **Your query layer:** `tx.pgClient` is typed as a `pg.PoolClient` and parses values the way `pg` normally does. Manual `BEGIN`/`COMMIT`/`ROLLBACK` are blocked, and unawaited queries are reported.
- **Cost:** two more round trips than a plain `BEGIN`, query, `COMMIT` ([details](packages/tx/README.md#round-trips)).

```ts
import { drizzle } from "drizzle-orm/node-postgres";
import { asTenant, codecs, createPgDriver, createTxRunner } from "@pgcanon/tx";
import { billingOverlay } from "./overlay.js";
import * as schema from "./schema.js";

// Connect as least-privilege runtime role (`app_web` / `app_worker`, never SUPERUSER/BYPASSRLS).
// Use `fromPgPool(existingPool)` when sharing an existing `pg.Pool` (add a `pool.on("error", ...)` listener and close it yourself).
const driver = createPgDriver({ connectionString: process.env["APP_WEB_URL"] });
const txRunner = createTxRunner(driver, { overlay: billingOverlay, applicationName: true });

const result = await txRunner.withScope(
  asTenant(tenantId, userId),
  {
    operation: "billing.transfer",
    allowedScopes: ["tenant"],
    requiredRoles: ["owner", "admin"],
    guards: ["SELF_TRANSFER", "INSUFFICIENT_FUNDS"] as const,
  },
  async (tx) => {
    if (fromId === toId) return tx.reject("SELF_TRANSFER");
    const [walletLock] = await tx.acquireLocks([
      {
        kind: "rows",
        table: "wallets",
        keys: [{ id: fromId }, { id: toId }],
        keyCodecs: { id: codecs.uuid },
        returning: { id: codecs.uuid, balance_minor: codecs.bigint },
      },
    ]);
    // `walletLock.rows` is typed `{ readonly id: string; readonly balance_minor: bigint }[]`!
    // `tx.runtime.tenantId` is narrowed to `string` for `asTenant(...)`!
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.PoolClient query facade
    return { locked: walletLock.rows.length, rows: await db.select().from(schema.wallets) };
  },
);
if (result.status === "commit_unknown") {
  // Ambiguous post-dispatch COMMIT outcome (`PgCanonCommitUnknownError`) — never confuse with a clean rollback!
  throw result.error;
}
```

**Composing services:** open `withScope` once and pass `tx` to your service functions. Calling an ORM's `db.transaction()` or another `withScope` inside the callback is rejected, because a second transaction would commit even if the first rolled back. Use `tx.savepoint(() => step(tx))` for a step that may fail on its own. See [Composing Service Functions](packages/tx/README.md#composing-service-functions).

## Documentation & Examples

- **[Drizzle Custody Starter](examples/drizzle-starter/README.md)** — Standalone `Graph`-free Drizzle ORM + plain SQL migrations billing example using `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/pgtest`.
- **[Kysely & `sqlc-gen-ts` Recipes](examples/kysely-sqlc/README.md)** — Live-tested copy-paste Kysely `Driver` adapter, zero-cast `sqlc-gen-ts` passthrough, `emitOverlayPolicyStubs` / `pgcanon stubs`, `createTxRunner`, typed locks/queues, and `shareResourceId`.
- **[Changelog](CHANGELOG.md)** — Release notes, upgrade steps, and known limitations.
- **[CLI & Managed PostgreSQL Guide](docs/MANAGED-PG-AND-CLI.md)** — `pgcanon audit` / `diff` / `bootstrap` / `stubs`, managed-host profiles (RDS, Aurora, Cloud SQL, Neon), and incremental adoption.
- **[Releasing](docs/RELEASING.md)** — How the four packages are versioned, checked, and published.
- **[Internal kernel](docs/ARCHITECTURE-DECISIONS.md)** — `@pgcanon/kernel` is a private workspace package used to develop and check the public ones. It will not be published (ADR-007).
- **[Architecture Decisions (ADRs)](docs/ARCHITECTURE-DECISIONS.md)** — Binding ADR-001 through ADR-007.
- **[House Style](docs/HOUSE-STYLE.md)** — Pure core boundaries, physical package constraints, fail-closed assertions, and real-PostgreSQL testing discipline.
- **[North Star](docs/NORTH-STAR.md)**, **[Ontology](docs/ONTOLOGY.md)**, **[Rosetta Report](docs/ROSETTA-REPORT.md)**, **[Iteration Plan](docs/ITERATION-PLAN.md)**, **[Anti-Todo Domain](docs/ITERATION-0-DOMAIN.md)** — Architectural background and historical benchmark records.

## Local Development

```bash
pnpm install
pnpm build
pnpm typecheck
pnpm lint
pnpm test
```

### One-Command Docker Compose (PostgreSQL 18 + PgBouncer + Full Test Suite)

```bash
docker compose up --build --abort-on-container-exit --exit-code-from rosetta
```
