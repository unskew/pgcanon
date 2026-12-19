# pgcanon

**Beyond ORMs and query builders:** a canonical PostgreSQL 18+ ontology, architecture specification, and readable TypeScript reference kernel demonstrating a direct architectural replacement for both classic Entity-Graph ORMs and ad-hoc "post-ORM" query-builder glue.

## Core Thesis

The dominant ORM mental model fails because it pretends a remote relational database is a persistent, mutable in-memory object graph. The modern "post-ORM" wave (Drizzle, Kysely, `sqlc`, Prisma) escaped mutable entity graphs, **yet left the hard half of OLTP data engineering unsolved** — forcing teams to hand-build the same brittle subsystems in every serious PostgreSQL repo:

1. **Table classification, role separation, data lifecycles, RLS/context plumbing, and CI catalog meta-tests.**
2. **Dual-enforced state machines and aggregate invariants** (writing every rule twice: once in TypeScript for typed errors, again in PL/pgSQL triggers — plus fragile `23505`/`23503`/`23514` constraint-name switches).
3. **Concurrency, lock ordering, and transaction ownership** (anchor locks, topological lock ordering, `FOR NO KEY UPDATE` vs. `FOR SHARE`, optimistic concurrency `StaleVersion`, `40001`/`40P01` retries, and `25P02` aborted-transaction handling).
4. **Idempotent command receipts, canonical payload fingerprinting, append-only ledgers, transactional queues/outboxes, and bounded operational retention.**
5. **Nested read shaping and codec fidelity** (preventing N+1s, sibling `has-many` Cartesian blowups, column-visibility leaks, microsecond cursor truncation, and silent `json_agg` `bigint`/API serialization drift).

`pgcanon` replaces the entity layer with **three composable relational primitives** over vanilla **PostgreSQL 18+**:

| Classic ORM / Post-ORM Ad-Hoc Glue | `pgcanon` Primitive | Role |
|---|---|---|
| `Model` / `Entity` + scattered `WHERE tenant_id` + hand-written RLS meta-tests + duplicated SQL triggers | **`Graph`** | Declarative tables, named relations, exhaustive `scope` (`tenant` \| `principal` \| `system` \| `sink` \| `global`), 5-state `lifecycle` (`mutable` \| `softArchivable` \| `appendOnly` \| `appendOnlyWithRetention` \| `queue`), **DB-authoritative invariants** (state machines, counter-on-anchor `CHECK`s, composite tenant FKs, aggregate footprints), type-level `visibleTo`, distinct DB role tiers (`app_web`, `app_worker`, `retention_owner`, `migrator`), idempotent `emitCatalogGuards`, and deep `verifySchema` (`exact` \| `compatible`). |
| `find()` + `include` + DTO sprawl + manual join deduplication + nested JSON type drift | **`Projection`** | Ephemeral, structurally typed nested read trees in `BEGIN READ ONLY`, compiling to **1 readable `LATERAL` + `json_agg` query** (or opt-in `strategy: "batched"` for wide fan-outs), mandatory policy/soft-archive weaving, lossless symmetric codecs (`bigint`, microsecond `PgInstant`) + `.toWire()`, and `expr.sql(codec)` escape hatch. |
| `entity.x = y; save()` or 6-round-trip imperative callbacks + `25P02`/retry bugs + form-edit clobbering | **`Transition`** | Operation-owned transactions (`sqlTransition` + `lockedTransition` + `atomic([...])`) with explicit lock strength (`FOR NO KEY UPDATE` default, `FOR SHARE`, topological lock order), OCC (`StaleVersion`) & PG 18 `MERGE` reconciliation, verified `onConstraint` error mapping, concurrency-safe advisory-locked idempotency receipts (`Applied` \| `Replayed` \| `IdempotencyConflict`), and `apply` / `can` / `canApply` / `preview` from one spec. |

## Documentation

- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real PostgreSQL codebases, landscape map, success criteria, and explicit non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Complete specification of `Graph`, `Projection`, `Transition`, PG 18+ features, role topology & honest threat model, DB-authoritative invariants, operation-owned transactions, lossless codecs, advisory-locked receipts, and hardened `verifySchema`.
- **[House Style](docs/HOUSE-STYLE.md)** — Kysely × Ecto × TigerStyle × Flat Functional TS conventions, pure compiler core, thin `PgDriver` port, fail-closed assertions, and template-DB / deterministic concurrency testing rules.
- **[Iteration Plan (Iterations 0–5)](docs/ITERATION-PLAN.md)** — Vertical-slice roadmap from hand-written PG 18 SQL oracles to readable reference kernel and unbiased 4-way Rosetta benchmark.
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — The 16-table multi-tenant, ledger, proposal-visibility, draft-edit OCC, and credit-cap domain plus the 12 scenarios (`R1–R5`, `W0–W6`), deterministic 2-connection concurrency schedules, negative controls, and planted catalog probes.

## Status

**Current phase:** Pre-Iteration 0 (North Star, PG 18+ ontology spec, house style, and iteration plan finalized after dual architectural audit).
**Next milestone:** Iteration 0 — PG 18+ role/schema/invariant DDL, hand-written SQL oracles, cloned template-DB harness, deterministic concurrency & negative-control suite, and PgBouncer transaction-mode verification.
