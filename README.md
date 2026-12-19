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
| `Model` / `Entity` + scattered `WHERE tenant_id` + hand-written RLS meta-tests + duplicated SQL triggers | **`Graph`** | Declarative tables, named relations, exhaustive `scope` (`tenant` \| `principal` \| `system` \| `sink` \| `global`) separated from role grant matrices, 5-state `lifecycle` (`mutable` \| `softArchivable` \| `appendOnly` \| `appendOnlyWithRetention` \| `queue`), **DB-authoritative invariants** (state machines, counter-on-anchor `CHECK`/constraint triggers with `invariant_owner` security, composite tenant PKs/FKs, statement+deferred ledger triggers, aggregate footprints), type-level `visibleTo`, distinct DB role tiers, catalog-diffed `emitCatalogGuards`, and deep `verifySchema` (`exact` \| `compatible`). |
| `find()` + `include` + DTO sprawl + manual join deduplication + nested JSON type drift | **`Projection`** | Ephemeral, structurally typed nested read trees (`run` in `READ ONLY`, `runAll` / `batched` in `REPEATABLE READ READ ONLY`), compiling to **1 readable `LATERAL` + `json_agg` query** (or opt-in `strategy: "batched"`), mandatory policy/soft-archive weaving, canonical lossless codecs (`bigint`, `YYYY-MM-DDTHH:MM:SS.ffffffZ` `PgInstant`) + `.toWire()`, and `expr.sql(codec)`. |
| `entity.x = y; save()` or 6-round-trip imperative callbacks + `25P02`/retry bugs + form-edit clobbering | **`Transition`** | Operation-owned transactions (`sqlTransition` + `lockedTransition` + `atomic([...])`) with explicit lock strength (`FOR NO KEY UPDATE` default, `FOR SHARE`, FK-topological lock order), OCC (`StaleVersion`) & scoped PG 18 `MERGE` reconciliation, verified `onConstraint` mapping, advisory-locked applied-only idempotency receipts (`Applied` \| `Replayed` \| `IdempotencyConflict`), explicit codec-backed output shapes, and `apply` / `can` / `canApply` / `preview` from one spec. |

## Documentation

- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real PostgreSQL codebases, landscape map, success criteria, and explicit non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Complete specification of `Graph`, `Projection`, `Transition`, PG 18+ features, role topology & policy matrix, DB-authoritative invariants, operation-owned transactions, canonical codecs, advisory-locked receipts, and hardened `verifySchema`.
- **[House Style](docs/HOUSE-STYLE.md)** — Kysely × Ecto × TigerStyle × Flat Functional TS conventions, pure compiler core, thin `PgDriver` port, fail-closed assertions, and template-DB / deterministic concurrency testing rules.
- **[Iteration Plan (Iterations 0a/0b–5)](docs/ITERATION-PLAN.md)** — Vertical-slice roadmap from hand-written PG 18 SQL oracles to readable reference kernel and fair 3-tier, 4-way Rosetta benchmark.
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — The 17-table multi-tenant, ledger, proposal-visibility, draft-edit OCC, and credit-cap domain plus the 12 scenarios (`R1–R5`, `W0–W6`), deterministic 2-connection concurrency schedules, negative controls, and planted catalog probes.

## Status

**Current phase:** Iteration 0a & 0b complete — All 17 Anti-Todo tables + `security_invoker=true` view (`0001`–`0004`), complete 12-scenario typed port (`R1–R5`, `W0–W6`) and raw-PG 18 SQL oracles, pure `<1ms` `decide()` & canonical JSON/codec tests, deterministic 2-connection `pg_blocking_pids()` + `pg_locks` concurrency & negative-control suites, empirical PG 18.7 `EXPLAIN` probes (confirming scoped 3-step strictly beats full-tenant `MERGE ... WHEN NOT MATCHED BY SOURCE` scan and proving `search_owner` GIN + `force_custom_plan`/`force_generic_plan` plans), and real transaction-mode PgBouncer 1.26.2 lane (`25P03`/`25P04` FATAL timeouts & GUC non-leakage) all passing on live PostgreSQL 18.7.
**Next milestone:** Iteration 1 — Two-phase composable `Graph`, pure immutable `WeakSet`-branded scopes, catalog-diffed lock-safe `emitCatalogGuards(graph)`, deep `verifySchema(clientOrPool, graph, { mode })`, planted-violation self-tests, and synthetic 200-table `tsc --extendedDiagnostics` benchmark.
