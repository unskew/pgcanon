# pgcanon

**Composable PostgreSQL 18+ Custody, Verification & Execution Toolkit:** keep Drizzle ORM, Kysely, `sqlc`, or raw `pg` for queries — use `pgcanon` for the hard OLTP subsystems query builders leave unsolved: deterministic concurrency testing, Reference-DB catalog verification, proof-verified role/RLS/audit scopes (blocking GUC tampering and forged TypeScript scope objects), operation-owned transactions, lossless scalar wire codecs, idempotency receipts, deterministic lock planning, and lease-fenced queues.

Requires **PostgreSQL 18+** (`server_version_num >= 180000`), **`pg >=8.13.0 <9`**, and **Node.js `>=22.12.0`** (native `.ts` CLI overlays require Node `>=22.18.0` or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`; compiled `.js` works on all `>=22.12.0`).

## Packages (`0.1.0`)

Adopt any of the three user-facing entry points independently—no all-or-nothing migration required:

| Entry Point | Package | What It Owns |
|---|---|---|
| **Testing-first** | `@pgcanon/pgtest` | Standalone `STRATEGY FILE_COPY` template DB cloning + deterministic 2-connection `pg_blocking_pids()` / `pg_locks` concurrency harness + optional PgBouncer helper. Zero custody setup required. |
| **Verification-first** | `@pgcanon/verify` | Reference-DB `pg_catalog` oracle (`verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`), compact `SemanticOverlay` (`defineOverlay`, `verifyOverlay`), PG 18+ bootstrap SQL (`emitBootstrapSql`, `emitTenantEntrySql`, `verifyRuntimeContract`), opt-in RLS/trigger starter stubs (`emitOverlayPolicyStubs`), and the `pgcanon` CLI (`diff`, `bootstrap`, `stubs`). Pure `devDependency`. |
| **Execution-first** | `@pgcanon/tx` | Operation-owned `withScope` transactions (top-level `status: "commit_unknown"` with `PgCanonCommitUnknownError`, `guards` allowlist, narrowed `tx.runtime`, 3-RT folded scope entry), `createTxRunner` bound service runner, zero-cast `tx.pgClient` (`pg.PoolClient` query facade), `defineOverlay` + overlay-typed `tx.acquireLocks` / standalone `acquireLocks`, completion-ready lease-fenced queues (`defineQueue`, `queueFromOverlay`, `claimQueueBatch` returning `{ row, claim }`, unified `completeQueueItem` supporting both standalone `PgDriver` and atomic in-tx `tx` completion for standard & coalescing queues), and keyed idempotency receipts. |
| **Shared leaf** | `@pgcanon/core` | Shared primitives: `PgDriver`, `createPgDriver`, `fromPgPool`, `asPgClient`, `defineOverlay`, single module-private `WeakSet` scope/codec brands (`asTenant`, `asUser`, `asWorker`, `asSystem`, `asActor`, `asGuest`, `asShareToken`), lossless codecs, canonical JSON, error classifiers, and shared types. |

> **Internal workspace package:** `@pgcanon/kernel` (hosting full-`Graph` `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, frozen optional `Projection`, and the workspace-only `pgcanon-kernel` CLI) stays permanently private as an internal reference/verification suite so the public surface stays focused on the composable toolkit ([ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md)).

## Quickstarts

### 1. `@pgcanon/pgtest` — Deterministic Concurrency Testing (Zero Custody Setup)

Clone real PostgreSQL 18 template databases with `STRATEGY FILE_COPY` and synchronize 2-connection races directly on `pg_blocking_pids()` (no sleeps, no mocks, no PGlite):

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

### 2. `@pgcanon/verify` — Reference-DB Catalog Oracle + Compact `SemanticOverlay`

Diff a live PostgreSQL 18 database's catalog (schemas, extensions, tables & partitions, enums, columns, constraints & constraint triggers, indexes, triggers & rewrite rules, views & materialized views, RLS policies + `pg_depend` proof functions, privileges, roles, DB/role settings, default ACLs, and `pg_get_functiondef` SHA-256 digests) against a pre-migrated reference DB (`--ref-url`) or flat ordered `.sql` migrations, optionally paired with a compact `defineOverlay`:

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

### 3. `@pgcanon/tx` — `withScope` / `createTxRunner` Wrapping Drizzle, Kysely, `sqlc`, or Raw `pg`

`withScope` (or a pre-bound `createTxRunner(driver, { overlay, applicationName: true })`) owns `BEGIN ISOLATION LEVEL ...`, DB-verified scope entry (`app.enter_*`, folded into 3 envelope round trips even with `lockTimeoutMs` and `applicationName`), bounded retries (`maxRetries`, default `2` — keep external side effects outside the callback), timeouts (`57014`/`25P03`/`25P04`), and top-level `status: "commit_unknown"` socket-drop preservation while handing Drizzle, Kysely, `sqlc-gen-ts`, or raw `pg` a guarded `tx.pgClient` (`pg.PoolClient` query facade) that parses standard `pg` JS types, blocks manual `BEGIN`/`COMMIT`/`ROLLBACK`, and catches leaked/unawaited queries:

```ts
import { drizzle } from "drizzle-orm/node-postgres";
import { asTenant, codecs, createPgDriver, createTxRunner } from "@pgcanon/tx";
import { billingOverlay } from "./overlay.js";
import * as schema from "./schema.js";

// Connect as least-privilege runtime role (`app_web` / `app_worker`, never SUPERUSER/BYPASSRLS).
// Use `fromPgPool(existingPool)` when sharing an existing `pg.Pool` (close the pool yourself on shutdown).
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
- **[Publishability Checklist](docs/PUBLISH-CHECKLIST.md)** — Tracked `0.1.0` readiness gates and post-`0.1.0` roadmap.
- **[Changelog](CHANGELOG.md)** — Release notes and known `0.1.0` limitations.
- **[CLI & Managed PostgreSQL Guide](docs/MANAGED-PG-AND-CLI.md)** — `pgcanon diff` / `bootstrap` / `stubs`, managed-host profiles (RDS, Cloud SQL, Neon, Supabase), and incremental adoption.
- **[Architecture Decisions (ADRs)](docs/ARCHITECTURE-DECISIONS.md)** — Binding ADR-001 through ADR-007.
- **[House Style](docs/HOUSE-STYLE.md)** — Pure core boundaries, physical package constraints, fail-closed assertions, and real-PG 18 testing discipline.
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
