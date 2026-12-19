# pgcanon

**Beyond ORMs and query builders:** a canonical PostgreSQL-native ontology, architecture specification, and readable TypeScript reference kernel demonstrating a direct replacement for both classic Entity-Graph ORMs and ad-hoc "post-ORM" query-builder glue.

## Core Thesis

The dominant ORM mental model fails because it pretends a remote relational database is a persistent, mutable in-memory object graph. The modern "post-ORM" wave (Drizzle, Kysely, `sqlc`, Prisma) escaped mutable entity graphs, **yet left the hard half of OLTP data engineering unsolved** — forcing teams to hand-build the same brittle subsystems in every serious PostgreSQL repo:

1. **Table classification, lifecycle governance, RLS/context plumbing, and CI catalog meta-tests.**
2. **Dual-enforced state machines** (writing every rule twice: once in TypeScript for typed domain errors, again in PL/pgSQL triggers for DB integrity — plus fragile `23505`/`23503` constraint-name error switches).
3. **Concurrency & lock-ordering discipline** (`FOR NO KEY UPDATE` scope locks, canonical multi-row lock ordering, optimistic concurrency `StaleVersion` checks, writable CTEs, `40001`/`40P01` retries).
4. **Idempotent command receipts, payload fingerprinting, append-only ledgers/outboxes, and bounded operational retention.**
5. **Nested read shaping & codec fidelity** (preventing N+1s, sibling `has-many` Cartesian blowups, column visibility leaks, and silent `jsonb_agg` `bigint`/date corruption).

`pgcanon` replaces the entity layer with **three composable relational primitives** over vanilla PostgreSQL:

| Classic ORM / Post-ORM Ad-Hoc Glue | `pgcanon` Primitive | Role |
|---|---|---|
| `Model` / `Entity` + scattered `WHERE tenant_id` + hand-written RLS meta-tests + fragile constraint error switches | **`Graph`** | Declarative tables, relations, exhaustive `scope` (`tenant` \| `system` \| `global`), 4-state `lifecycle` (`mutable` \| `softArchivable` \| `appendOnly` \| `appendOnlyWithRetention`), named constraints & index contracts, typed capabilities (`withUser`, `withTenant`, audited `withSystem`), app-side visibility predicates, and matching Postgres catalog verification (`verifySchema` in `exact` or rolling-deploy `compatible` mode). |
| `find()` + `include` + DTO sprawl + manual join deduplication + nested JSON type drift | **`Projection`** | Ephemeral, structurally typed nested read trees compiled into **1 readable SQL query** (`LEFT JOIN LATERAL` + `jsonb_agg`), with mandatory policy weaving at every nesting level, column-level visibility, and symmetric top-level/nested codecs. |
| `entity.x = y; save()` or 6-round-trip imperative transactions + duplicated SQL triggers + form-edit clobbering | **`Transition`** | Two-tier atomic write algebra (`sqlTransition` + `lockedTransition`) with explicit lock strategy, optimistic concurrency (`StaleVersion`) & patch semantics (`undefined` vs. `null`), verified constraint-to-domain-error mapping, native idempotency receipts (`Applied` \| `Replayed` \| `IdempotencyConflict`), and three derived verbs (`apply`, `can`, `preview`) from one spec. |

## Documentation

- **[North Star](docs/NORTH-STAR.md)** — Problem diagnosis grounded in real PostgreSQL codebases, landscape map, success criteria, and explicit non-goals.
- **[Ontology & Architecture](docs/ONTOLOGY.md)** — Complete specification of `Graph`, `Projection`, `Transition`, 4-state lifecycles, symmetric codecs, PostgreSQL MVCC/EPQ concurrency rules, defense-in-depth catalog verification, testing ergonomics, and glass-box SQL compilation.
- **[House Style](docs/HOUSE-STYLE.md)** — Kysely × Ecto × TigerStyle × Flat Functional TS conventions, pure compiler boundaries, fail-closed assertions, and testing rules.
- **[Iteration Plan (Iterations 0–5)](docs/ITERATION-PLAN.md)** — Vertical-slice roadmap from hand-written SQL oracle to readable ~2–3k-LOC reference kernel and runnable 4-way Rosetta benchmark.
- **[Iteration 0 Domain & Torture Suite](docs/ITERATION-0-DOMAIN.md)** — The non-trivial multi-tenant, ledger, proposal-visibility, draft-edit OCC, and credit-cap domain plus the 11 scenarios (`R1–R5`, `W1–W6`) used to prove the ontology against real PostgreSQL.

## Status

**Current phase:** Pre-Iteration 0 (North Star, ontology spec, and iteration plan established).
**Next milestone:** Iteration 0 — PostgreSQL DDL, hand-written ideal SQL oracles for all 11 scenarios, and adversarial concurrency + policy-leak + catalog-drift test harnesses.
