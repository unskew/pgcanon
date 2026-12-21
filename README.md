# pgcanon

**Composable PostgreSQL 18+ Custody, Verification & Execution Toolkit:** keep Drizzle ORM, Kysely, `sqlc`, or raw `pg` for queries — use `pgcanon` for the hard OLTP subsystems query builders leave unsolved: deterministic concurrency testing, Reference-DB catalog verification, proof-verified role/RLS/audit scopes (blocking GUC tampering and forged TypeScript scope objects), operation-owned transactions, lossless scalar wire codecs, idempotency receipts, deterministic lock planning, and lease-fenced queues.

Requires **PostgreSQL 18+** (`server_version_num >= 180000`), **`pg >=8.13.0 <9`**, and **Node.js `>=22.12.0`** (native `.ts` CLI overlays require Node `>=22.18.0` or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`; compiled `.js` works on all `>=22.12.0`).

## Packages (`0.1.0`)

Adopt any of the three user-facing entry points independently—no all-or-nothing migration required:

| Entry Point | Package | What It Owns |
|---|---|---|
| **Testing-first** | `@pgcanon/pgtest` | Standalone `STRATEGY FILE_COPY` template DB cloning + deterministic 2-connection `pg_blocking_pids()` / `pg_locks` concurrency harness + optional PgBouncer helper. Zero custody setup required. |
| **Verification-first** | `@pgcanon/verify` | Reference-DB `pg_catalog` oracle (`verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`), compact `SemanticOverlay` (`defineOverlay`, `verifyOverlay`), PG 18+ bootstrap SQL (`emitKernelBootstrapSql`, `emitTenantEntrySql`, `verifyKernelRuntimeContract`), opt-in RLS/trigger starter stubs (`emitOverlayPolicyStubs`), and the `pgcanon` CLI (`diff`, `bootstrap`, `stubs`). |
| **Execution-first** | `@pgcanon/tx` | Operation-owned `withScope` transactions, `createTxRunner` bound service runner, zero-cast `tx.pgClient` (`pg.PoolClient` query facade), typed deterministic `acquireLocks`, typed lease-fenced queues (`defineQueue`, `queueFromOverlay`, `claimQueueBatch`, `completeQueueItem`, `completeCoalescingItem`), and keyed idempotency receipts. |
| **Shared leaf** | `@pgcanon/core` | Shared primitives: `PgDriver`, `createPgDriver`, `fromPgPool`, `asPgClient`, single module-private `WeakSet` scope/codec brands, lossless codecs, canonical JSON, error classifiers, and shared types. |

> **Internal workspace package:** `@pgcanon/kernel` (hosting full-`Graph` `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, frozen optional `Projection`, and the workspace-only `pgcanon-kernel` CLI) stays permanently private as an internal reference/verification suite so the public surface stays focused on the composable toolkit ([ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md)).

## Quickstarts

### 1. `@pgcanon/pgtest` — Deterministic Concurrency Testing (Zero Custody Setup)

Clone real PostgreSQL 18 template databases with `STRATEGY FILE_COPY` and synchronize 2-connection races directly on `pg_blocking_pids()` (no sleeps, no mocks, no PGlite):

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

const cluster = await ensurePg18Cluster();
try {
  const template = await prepareTemplateDatabase({
    adminUrl: cluster.adminUrl,
    templateName: "pgc_lock_demo_tpl",
    migrations: [{ name: "0001_init.sql", sql: "CREATE TABLE items (id integer PRIMARY KEY);" }],
  });
  try {
    const clone = await cloneTemplateDatabase(template, "pgc_lock_demo_run");
    try {
      // Preserve the supplied admin identity/credentials and override only the database name.
      // Use max >= 3 (or a separate observer driver) so waitUntilBlockedBy has a free connection while c1 and c2 are leased.
      const driver = createPgDriver({
        connectionString: buildConnectionUrl(cluster.adminUrl, { database: clone.dbName }),
        max: 4,
      });
      try {
        await driver.query("INSERT INTO items (id) VALUES (1)");
        const c1 = await driver.connect();
        let c1Destroy = false;
        let c1InTx = false;
        try {
          const c2 = await driver.connect();
          let c2Destroy = false;
          let racer: Promise<unknown> | undefined;
          try {
            const [pid1, pid2] = [await getBackendPid(c1), await getBackendPid(c2)];
            await c1.query("BEGIN");
            c1InTx = true;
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
            c1InTx = false;
            await racer;
            racer = undefined;
            void locks;
          } finally {
            if (c1InTx) {
              c1Destroy = true;
              await c1.query("ROLLBACK").catch(() => {});
              c1InTx = false;
            }
            if (racer !== undefined) {
              c2Destroy = true;
              await racer.catch(() => {});
            }
            c2.release(c2Destroy);
          }
        } finally {
          c1.release(c1Destroy);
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

### 2. `@pgcanon/verify` — Reference-DB Catalog Oracle + Compact `SemanticOverlay`

Diff a live PostgreSQL 18 database's catalog (tables, partitions & sub-partitions including partition-local columns & generated expressions, user-defined enum types, columns + defaults + schema-qualified collations + physical order, constraints, indexes across tables/partitions/matviews, triggers & non-`_RETURN` rewrite rules across tables/partitions/views, views/matviews, deparsed RLS policies + `pg_depend` proof dependencies, schema/table/column/`PUBLIC`/database-`TEMPORARY` grants, roles, DB-level settings, default ACLs, and normalized `pg_get_functiondef` digests) against a pre-migrated reference DB (`--ref-url`) or flat ordered `.sql` migrations, optionally paired with a compact `defineOverlay`:

```ts
import { createPgDriver, defineOverlay, verifyAgainstReference } from "@pgcanon/verify";

export const overlay = defineOverlay({
  tables: {
    tenants: { scope: { kind: "tenant", tenantKey: "id" }, lifecycle: { kind: "mutable" } },
    wallets: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    wallet_events: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    webhook_outbox: {
      scope: { kind: "sink", tenantKey: "tenant_id" },
      lifecycle: { kind: "queue", mode: "standard" },
    },
  },
  lockOrder: [["tenants", "wallets"], ["wallets", "wallet_events"]],
  receipts: { table: "public.command_receipts" },
  ignoreOverlayTables: ["public.system_access_log", "public.command_receipts"],
});

const liveDriver = createPgDriver({ connectionString: process.env["LIVE_MIGRATOR_URL"], max: 2 });
const referenceDriver = createPgDriver({ connectionString: process.env["REF_MIGRATOR_URL"], max: 2 });
try {
  const report = await verifyAgainstReference(
    liveDriver,
    { kind: "driver", driver: referenceDriver },
    { overlay, mode: "exact" },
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

`withScope` (or a pre-bound `createTxRunner(driver, { overlay, applicationName: true })`) owns `BEGIN ISOLATION LEVEL ...`, DB-verified scope entry (`app.enter_*`), bounded retries (`maxRetries`, default `2` — keep external side effects outside the callback), timeouts (`57014`/`25P03`/`25P04`), and `CommitUnknown` socket-drop preservation while handing Drizzle, Kysely, `sqlc-gen-ts`, or raw `pg` a guarded `tx.pgClient` (`pg.PoolClient` query facade) that parses standard `pg` JS types, blocks manual `BEGIN`/`COMMIT`/`ROLLBACK` (do not call ORM `db.transaction()` inside `withScope`), and catches leaked/unawaited queries:

```ts
import pg from "pg";
import { drizzle } from "drizzle-orm/node-postgres";
import { asTenant, codecs, createTxRunner, fromPgPool } from "@pgcanon/tx";
import { billingOverlay } from "./overlay.js";
import * as schema from "./schema.js";

// Pool must connect as least-privilege runtime role (`app_web` / `app_worker`, never SUPERUSER/BYPASSRLS).
const driver = fromPgPool(new pg.Pool({ connectionString: process.env["APP_WEB_URL"] }));
const txRunner = createTxRunner(driver, { overlay: billingOverlay, applicationName: true });

const result = await txRunner.withScope(
  asTenant(tenantId, userId),
  { operation: "billing.transfer", allowedScopes: ["tenant"], requiredRoles: ["owner", "admin"] },
  async (tx) => {
    const [walletLock] = await txRunner.acquireLocks(tx, [
      {
        kind: "rows",
        table: "wallets",
        keys: [{ id: fromId }, { id: toId }],
        keyCodecs: { id: codecs.uuid },
        returning: { id: codecs.uuid, balance_minor: codecs.bigint },
      },
    ]);
    // `walletLock.rows` is typed `{ readonly id: string; readonly balance_minor: bigint }[]`!
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.PoolClient query facade
    return { locked: walletLock.rows.length, rows: await db.select().from(schema.wallets) };
  },
);
```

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
