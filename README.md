# pgcanon

**Beyond ORMs and query builders:** a canonical PostgreSQL 18+ ontology, architecture specification, and readable TypeScript reference kernel demonstrating a principled architectural replacement for both classic Entity-Graph ORMs and ad-hoc "post-ORM" query-builder glue.

## Core Thesis

The dominant ORM mental model fails because it pretends a remote relational database is a persistent, mutable in-memory object graph. The modern "post-ORM" wave (Drizzle, Kysely, `sqlc`, Prisma) escaped mutable entity graphs, **yet left the hard half of OLTP data engineering unsolved** — forcing teams to hand-build the same brittle subsystems in every serious PostgreSQL repo:

1. **Table classification, role separation, data lifecycles, RLS policy matrices, and CI catalog meta-tests.**
2. **Dual-enforced state machines and aggregate invariants** (writing every rule twice: once in TypeScript for typed errors, again in PL/pgSQL triggers — plus fragile `23505`/`23503`/`23514` constraint-name switches).
3. **Concurrency, lock ordering, and transaction ownership** (anchor pre-locks, topological lock ordering, `FOR NO KEY UPDATE` vs. `FOR SHARE`, optimistic concurrency `StaleVersion`, `40001`/`40P01` retries, and `25P02` aborted-transaction handling).
4. **Idempotent command receipts, canonical payload fingerprinting, append-only ledgers, transactional queues/outboxes, and bounded operational retention.**
5. **Nested read shaping and codec fidelity** (preventing N+1s, sibling `has-many` Cartesian blowups, column-visibility leaks, microsecond cursor truncation, and silent JSON `bigint`/timestamp/API serialization drift).

`pgcanon` replaces the entity layer with **three composable relational primitives** over vanilla **PostgreSQL 18+**:

| Classic ORM / Post-ORM Ad-Hoc Glue | `pgcanon` Primitive | Role |
|---|---|---|
| `Model` / `Entity` + scattered `WHERE tenant_id` + hand-written RLS meta-tests + duplicated SQL triggers | **`Graph`** | Declarative tables, named relations, exhaustive `scope` (`tenant` \| `principal` \| `system` \| `sink` \| `global` \| `world`) separated from role grant matrices, 5-state `lifecycle` (`mutable` \| `softArchivable` \| `appendOnly` \| `appendOnlyWithRetention` \| `queue` including coalescing `dirty_rev` mode), **DB-authoritative invariants** (state machines + `freezePayload`, counter-on-anchor `CHECK`/constraint triggers with `invariant_owner` security, composite tenant & natural PKs/FKs, statement+deferred ledger triggers, aggregate footprints, `lockOrder` DAGs, `companionOf` secret tables), type-level `visibleTo`, distinct DB role tiers, catalog-diffed `emitCatalogGuards`, and deep `verifySchema` (`exact` \| `compatible`). |
| `find()` + `include` + DTO sprawl + manual join deduplication + nested JSON type drift | **`Projection`** | Ephemeral, structurally typed nested read trees (`run` in `READ ONLY`, `runAll` / `batched` in `REPEATABLE READ READ ONLY`), compiling to **1 readable `LATERAL` + `json_agg` query** (or opt-in `strategy: "batched"` with composite `unnest` joins), mandatory policy/soft-archive weaving, canonical lossless codecs (`bigint`, `YYYY-MM-DDTHH:MM:SS.ffffffZ` `PgInstant`) + `.toWire()`, and `expr.sql(codec)`. |
| `entity.x = y; save()` or 6-round-trip imperative callbacks + `25P02`/retry bugs + form-edit clobbering | **`Transition`** | Operation-owned transactions (`sqlTransition` + `lockedTransition` + `definerTransition` + `atomic([...])` + traced `unsafeSql`) with explicit lock strength (`FOR NO KEY UPDATE` default, `FOR SHARE`, canonical `lockPeers`, `lockOrder` DAG + FK-topological ordering), OCC (`StaleVersion`) & scoped 3-step / PG 18 `MERGE` reconciliation, verified `onConstraint` mapping, advisory-locked applied-only idempotency receipts (`Applied` \| `Replayed` \| `IdempotencyConflict`), explicit codec-backed `outputShape`, and `apply` / `can` / `canApply` / `preview` from one spec. |

## Documentation

- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real PostgreSQL codebases, landscape map, success criteria, and explicit non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Complete specification of `Graph`, `Projection`, `Transition`, PG 18+ features, role topology & policy matrix, DB-authoritative invariants, operation-owned transactions, canonical codecs, advisory-locked receipts, and hardened `verifySchema`.
- **[House Style](docs/HOUSE-STYLE.md)** — Kysely × Ecto × TigerStyle × Flat Functional TS conventions, pure compiler core, thin `PgDriver` port, fail-closed assertions, and template-DB / deterministic concurrency testing rules.
- **[Iteration Plan (Iterations 0a/0b–5)](docs/ITERATION-PLAN.md)** — Vertical-slice roadmap from hand-written PG 18 SQL oracles to readable reference kernel and fair 3-tier, 4-way Rosetta benchmark.
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — The 17-table multi-tenant, ledger, proposal-visibility, draft-edit OCC, and credit-cap domain plus the 12 scenarios (`R1–R5`, `W0–W6`), deterministic 2-connection concurrency schedules, negative controls, and planted catalog probes.
- **[Rosetta Report](docs/ROSETTA-REPORT.md)** — Empirical 4-way comparison (`classic-orm`, `drizzle-triggers` with Relational Query Builder, `raw-pg`, `pgcanon`) across Tier 1 black-box/concurrency parity, Tier 2 planted catalog-drift detection (0/5 vs. 3/5 vs. 2/5 vs. 5/5), live PG 18.7 round-trips (76 vs. 83 vs. 91), LOC, and uncached `tsc` instantiations.
- **[CLI & Managed PostgreSQL Guide](docs/MANAGED-PG-AND-CLI.md)** — Zero-dependency `pgcanon` CLI (`bootstrap`, `scaffold`, `verify`, `guards`), managed-host role/schema profiles (RDS, Cloud SQL, Neon, Supabase), and progressive adoption checklist.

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

**All planned iterations (Iterations 0a/0b through 5) are complete and verified against live PostgreSQL 18.7:**
- **Iterations 0a/0b–1:** 17-table Anti-Todo PostgreSQL 18 SQL migrations (`0001..0004`), hand-written SQL oracles, `Graph` DSL, role topology & policy matrix (`scope: 'world'`, `asGuest`, `asActor`, `coalescingQueue`, `companionOf`, `lockOrder`), catalog-diffed `emitCatalogGuards`, and hardened `verifySchema` (`exact` | `compatible`).
- **Iteration 2:** `Projection` compiler (`LATERAL` + `json_agg` and composite-PK `unnest` `batched` strategy), `visibleTo`, `expr.sql(codec)`, canonical lossless `PgInstant` / `bigint` codecs, and `.toWire()`.
- **Iteration 3:** Operation-owned `Transition` compiler & executor (`sqlTransition`, `lockedTransition`, `definerTransition`, `atomic([...])`, `unsafeSql`), canonical `lockPeers` & FK-topological locking, `FOR SHARE` / `FOR NO KEY UPDATE`, OCC + 3-step / PG 18 `MERGE` reconciliation, advisory-locked applied-only receipts, `apply` / `can` / `canApply` / `preview`.
- **Iteration 4:** Combinators + `<1ms` `dryRunDecide()`, `claimQueueBatch` (`SKIP LOCKED`) + `completeQueueItem` + `completeCoalescingItem` (`dirty_rev` CAS), `defineViewProjection` (`security_invoker = true`) & `defineFunctionProjection`, `SET LOCAL application_name` + `sensitive: true` trace redaction, `explain()`, `assertSafeSqlFragment` (+ optional `libpg_query` port), `scaffoldGraph()`, and 200-table `tsc` scalability verification.
- **Iteration 5:** Fair 3-tier, 4-way Rosetta suite (`rosetta/classic-orm`, `rosetta/drizzle-triggers`, `rosetta/raw-pg`, `rosetta/pgcanon`), empirical [Rosetta Report](docs/ROSETTA-REPORT.md), and one-command `docker-compose.yml` (PostgreSQL 18 + PgBouncer) verification runner.
