# pgcanon

**Composable PostgreSQL 18+ Custody, Verification & Execution Toolkit:** keep Drizzle, Kysely, `sqlc`, or raw `pg` for queries — use `pgcanon` for the hard OLTP subsystems query builders leave unsolved: unforgeable role/RLS/audit scopes, operation-owned transactions, Reference-DB catalog verification, lossless codecs, idempotency receipts, lock ordering, and deterministic concurrency testing.

After two independent adversarial audits and a completed 4-way Rosetta benchmark on PostgreSQL 18.7 ([ROSETTA-REPORT.md](docs/ROSETTA-REPORT.md)), `pgcanon` pivoted from a monolithic "ORM replacement" pitch into strictly unbundled, composable layers codified in **[ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md)**.

## Package Map

| Layer | Package / Import Paths | Dependencies | What It Owns | Status |
|---|---|---|---|---|
| **Core Primitives** | `@pgcanon/core` | `pg` | Tiny leaf: `driver`, zero-cast `asPgClient` returning `pg.PoolClient`, sole module-private `WeakSet` scope brand in `scopes`, lossless `codecs` / `codec-shape` / `canonical-json`, `errors`, `hash`, `sql-ident` / `ParamCollector`, `sql-lex`, `standard-schema`, shared types. | Active |
| **Execution & Custody** | `@pgcanon/tx` | `@pgcanon/core`, `pg` | Lean, `Graph`-free: `withScope`, `asPgClient` (`tx.pgClient` typed as `pg.PoolClient` for zero-cast Drizzle/Kysely/`pg`, with in-flight leak tracking & manual tx-control blocking), `acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`, `defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`, `exec-scope`, `exec-receipts`, re-exported core primitives. Zero `Graph` / `Projection` / `Transition` / `atomic` / `format-sql` / `sql-fragment-check` / `exec-read`. | Active |
| **Verification & Bootstrap** | `@pgcanon/verify` | `@pgcanon/core`, `pg` | Lean, `Graph`-free: `verifyAgainstReference`, `loadSqlMigrationsFromDir`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `defineOverlay`, `verifyOverlay`, `emitKernelBootstrapSql`, `verifyKernelRuntimeContract`, plus **`pgcanon` bin** (`diff`, `bootstrap`). Zero `Graph` / `Projection` / `verifySchema` / `emitCatalogGuards` / `scaffoldGraph` / `reconcileCounters`. | Active |
| **Concurrency Test Harness** | `@pgcanon/pgtest` | `@pgcanon/core`, `pg` | Standalone: `STRATEGY FILE_COPY` template DB cloning + deterministic 2-connection `pg_blocking_pids()` / `pg_locks` harness + optional PgBouncer helper. | Active |
| **Full-Kernel Umbrella** | `@pgcanon/kernel` (incl. `/tx`, `/verify`, `/pgtest`) | `@pgcanon/{core,tx,verify,pgtest}`, `pg` | Full-kernel contract: `Graph`, `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, subpath re-exports, and **`pgcanon-kernel` bin** (all 5 commands: `diff`, `bootstrap`, `scaffold`, `verify`, `guards`) with zero bin collision. | Active (optional full-kernel) |
| **Read Projection Companion** | `@pgcanon/kernel/projection` | `@pgcanon/kernel` | Optional `LATERAL` / `batched` `Projection` DSL, `expr.sql(codec)`, `defineViewProjection`, `defineFunctionProjection`. | Frozen / optional (ADR-003) |

## Quick Examples

### 1. `@pgcanon/tx` — `withScope` Wrapping Drizzle, Kysely, or Raw `pg`

`withScope` owns `BEGIN ISOLATION LEVEL ...`, `app.enter_*()` proof binding, bounded `40001`/`40P01` retries, `57014`/`25P03`/`25P04` timeouts, and `CommitUnknown` socket-drop handling while handing your existing query library a guarded `tx.pgClient` (via `asPgClient`) that blocks manual `BEGIN`/`COMMIT`/`ROLLBACK` and catches post-callback leaks:

```ts
import { drizzle } from "drizzle-orm/node-postgres";
import { acquireLocks, asTenant, codecs, withScope } from "@pgcanon/tx"; // or "@pgcanon/kernel/tx"
import { billingOverlay } from "./overlay.js";
import * as schema from "./schema.js";

const result = await withScope(
  driver,
  asTenant(tenantId, userId),
  { operation: "billing.transfer", allowedScopes: ["tenant"], requiredRoles: ["owner", "admin"] },
  async (tx) => {
    await acquireLocks(tx, [{ kind: "rows", table: "wallets", keys: [{ id: fromId }, { id: toId }], keyCodecs: { id: codecs.uuid } }], billingOverlay);
    const db = drizzle(tx.pgClient, { schema }); // zero-cast pg.PoolClient; works equally with Kysely or raw pg queries
    return await db.select().from(schema.wallets);
  },
);
```

### 2. `@pgcanon/verify` — Reference-DB Catalog Oracle + Compact `SemanticOverlay`

Diff your live database's full `pg_catalog` snapshot (tables, partitions, columns + `pg_get_expr` defaults, constraints, indexes, `pg_get_triggerdef` triggers, `pg_get_viewdef` views/matviews, deparsed RLS policies, schema/table/column/`PUBLIC` grants, roles, DB-level settings, and `pg_get_functiondef` SHA-256 hashes) against a freshly migrated ephemeral PG 18 reference DB, paired with a compact ~50–120 LOC `defineOverlay` declaring only what PostgreSQL cannot infer:

```ts
import { defineOverlay, verifyAgainstReference } from "@pgcanon/verify"; // or "@pgcanon/kernel/verify"

export const overlay = defineOverlay({
  tables: {
    wallets: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    wallet_events: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    webhook_outbox: { scope: { kind: "sink" }, lifecycle: { kind: "queue", mode: "standard" } },
  },
  lockOrder: [["tenants", "wallets"], ["wallets", "wallet_events"]],
  receipts: { table: "public.command_receipts" },
});

const report = await verifyAgainstReference(
  liveDriver,
  { kind: "driver", driver: referenceDriver },
  { overlay, mode: "exact" },
);
```

Or run the zero-dependency CLI directly in CI:

```bash
pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --migrations ./sql \
  --admin-url "$EPHEMERAL_PG18_ADMIN_URL" \
  --overlay ./dist/overlay.js \
  --mode exact
```

### 3. `@pgcanon/pgtest` — Deterministic Concurrency Verification

Clone real PostgreSQL 18 template databases with `STRATEGY FILE_COPY` and synchronize 2-connection races directly on `pg_blocking_pids()` (no sleeps, no mocks, no PGlite):

```ts
import { createPgDriver } from "@pgcanon/tx";
import { cloneTemplateDatabase, getBackendPid, inspectActiveLocks, waitUntilBlockedBy } from "@pgcanon/pgtest";

const clone = await cloneTemplateDatabase(template, "test_lock_order");
const driver = createPgDriver({ connectionString: clone.urlFor("app_web", pw) });
const [c1, c2] = [await driver.connect(), await driver.connect()];
const [pid1, pid2] = [await getBackendPid(c1), await getBackendPid(c2)];
await c1.query("BEGIN");
await c1.query("SELECT 1 FROM tenants WHERE id = $1::uuid FOR NO KEY UPDATE", [tenantId]);
const racer = c2.query("SELECT 1 FROM tenants WHERE id = $1::uuid FOR NO KEY UPDATE", [tenantId]);
await waitUntilBlockedBy({ observer: adminDriver, blockedPid: pid2, expectedBlockerPid: pid1, racingPromise: racer });
const locks = await inspectActiveLocks(adminDriver, [pid1, pid2]);
```

## Documentation & Examples

- **[Drizzle Custody Starter](examples/drizzle-starter/README.md)** — Complete, standalone `Graph`-free Drizzle ORM + plain SQL migrations example using `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/pgtest` (zero `defineGraph`, zero `Projection`, zero `envelope.ts`).
- **[Architecture Decisions (ADRs)](docs/ARCHITECTURE-DECISIONS.md)** — Binding ADR-001 through ADR-006: why regex SQL analyzers, dual schema mirroring, `Projection` AST growth, and `rosetta/` are frozen, how the toolkit is unbundled, and PG 18+ / future PG 16–17 gating.
- **[CLI & Managed PostgreSQL Guide](docs/MANAGED-PG-AND-CLI.md)** — `pgcanon` (`diff`, `bootstrap`) from `@pgcanon/verify` and `pgcanon-kernel` (`diff`, `bootstrap`, `scaffold`, `verify`, `guards`) from `@pgcanon/kernel`; managed-host profiles (RDS, Cloud SQL, Neon, Supabase); incremental adoption without a full `Graph`.
- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real post-ORM PostgreSQL codebases, architectural pivot, success criteria, and non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Full specification of `Graph`, `SemanticOverlay`, `Projection` (frozen/optional), `Transition`, `withScope` + `asPgClient`, PG 18+ role topology, DB-authoritative invariants, canonical codecs, and receipts.
- **[House Style](docs/HOUSE-STYLE.md)** — Pure core boundaries, physical `@pgcanon/{core,tx,verify,pgtest}` package constraints, thin `PgDriver` port, fail-closed assertions, and real-PG 18 testing discipline.
- **[Rosetta Report](docs/ROSETTA-REPORT.md)** — Frozen historical 4-way benchmark (`classic-orm`, `drizzle-triggers` RQB, `raw-pg`, `pgcanon`) on PostgreSQL 18.7 (Tier 1 parity, Tier 2 drift detection `0/5` vs. `3/5` vs. `2/5` vs. `5/5`, round-trips `91`/`83`/`75`/`76`, LOC, and `tsc` cost).
- **[Iteration Plan](docs/ITERATION-PLAN.md)** — Historical vertical-slice roadmap (Iterations 0a/0b–5).
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — 17-table Anti-Todo domain, 12 scenarios (`R1–R5`, `W0–W6`), deterministic concurrency schedules, and planted catalog probes.

## Quickstart

### Local (PostgreSQL 18+ in `PATH` or Homebrew `postgresql@18`)

```bash
pnpm install
pnpm typecheck
pnpm lint
pnpm test
pnpm rosetta:metrics
```

### One-Command Docker Compose (PostgreSQL 18 + PgBouncer + Full Test Suite)

```bash
docker compose up --build --abort-on-container-exit --exit-code-from rosetta
```

## Status

- **Completed baseline (PostgreSQL 18.7):** Iterations 0a/0b through 5 verified (`25/25` test files, `208/208` tests).
- **Frozen historical surfaces (per [ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md)):**
  - Hand-rolled regex/token SQL grammar heuristics (`sql-fragment-check.ts`, `compile-cte.ts` regexes, `format-sql.ts` heuristics) — ADR-001.
  - Heuristic PL/pgSQL body checks — ADR-002.
  - `@pgcanon/kernel/projection` (`ast.ts`, `expr.ts`, `projection*.ts`, `compile-projection-*.ts`) — ADR-003.
  - `rosetta/` 4-way benchmark — ADR-004.
- **Active focus:** `@pgcanon/tx`, `@pgcanon/verify` (Reference-DB Catalog Oracle + `SemanticOverlay` + `pgcanon diff`), and `@pgcanon/pgtest` for incremental adoption on real Drizzle, Kysely, `sqlc`, and raw `pg` applications.
