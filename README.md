# antiorm

A reference ontology, architecture specification, and readable PostgreSQL-native TypeScript kernel demonstrating a direct replacement for both classic Entity-Graph ORMs and ad-hoc "post-ORM" query-builder glue.

## Core Thesis

The dominant ORM mental model fails because it pretends a remote relational database is a persistent, mutable in-memory object graph. The modern "post-ORM" wave (Drizzle, Kysely, `sqlc`, Prisma) escaped mutable entity graphs, **yet left the hard half of OLTP data engineering unsolved** — forcing teams to hand-build the same four brittle subsystems in every serious PostgreSQL repo:

1. **Table classification, RLS/context plumbing, and CI catalog meta-tests.**
2. **Dual-enforced state machines** (writing every rule twice: once in TypeScript for typed domain errors, again in PL/pgSQL triggers for DB integrity).
3. **Concurrency & lock-ordering discipline** (`FOR NO KEY UPDATE` scope locks, canonical multi-row lock ordering, writable CTEs, `40001`/`40P01` retries).
4. **Idempotent command receipts, payload fingerprinting, and append-only ledgers/outboxes.**

`antiorm` replaces the entity layer with **three composable relational primitives** over vanilla PostgreSQL:

| Classic ORM / Post-ORM Ad-Hoc Glue | `antiorm` Primitive | Role |
|---|---|---|
| `Model` / `Entity` + scattered `WHERE tenant_id` + hand-written RLS meta-tests | **`Graph`** | Declarative tables, relations, exhaustive classification (`tenant` \| `system` \| `global`, `appendOnly`), typed capabilities (`withUser`, `withTenant`, audited `withSystem`), app-side visibility predicates, and matching Postgres catalog verification (`verifySchema`). |
| `find()` + `include` + DTO sprawl + manual join deduplication | **`Projection`** | Ephemeral, structurally typed nested read trees compiled into **1 readable SQL query** (`LEFT JOIN LATERAL` + `jsonb_agg`), with mandatory policy weaving at every nesting level and column-level visibility. |
| `entity.x = y; save()` or 6-round-trip imperative transactions + duplicated SQL triggers | **`Transition`** | Two-tier atomic write algebra (`sqlTransition` + `lockedTransition`) with explicit lock strategy, native idempotency receipts (`Applied` \| `Replayed` \| `IdempotencyConflict`), typed domain errors, and three derived verbs (`apply`, `can`, `preview`) from one spec. |

## Documentation

- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real PostgreSQL codebases, landscape map, success criteria, and explicit non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Complete specification of `Graph`, `Projection`, `Transition`, PostgreSQL MVCC/EPQ concurrency rules, defense-in-depth catalog verification, and glass-box SQL compilation.
- **[Iteration Plan (Iterations 0–5)](docs/ITERATION-PLAN.md)** — Vertical-slice roadmap from hand-written SQL oracle to readable ~2k-LOC reference kernel and runnable Rosetta benchmark.
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — The non-trivial multi-tenant, ledger, proposal-visibility, and credit-cap domain plus the 10 scenarios used to prove the ontology against real PostgreSQL.

## Status

**Current phase:** Pre-Iteration 0 (North Star, ontology spec, and iteration plan established).
**Next milestone:** Iteration 0 — PostgreSQL DDL, hand-written ideal SQL oracles for all 10 scenarios, and adversarial concurrency + policy-leak test harnesses.
