# AGENTS.md — pgcanon

## Project Overview

`pgcanon` is a **PostgreSQL 18+**-native TypeScript reference kernel and ontology specification (`Graph`, `Projection`, `Transition`) demonstrating a principled replacement for both classic ORMs and ad-hoc post-ORM query-builder glue.

Read these canonical docs before designing or editing code:
- [docs/NORTH-STAR.md](docs/NORTH-STAR.md) — Thesis, success criteria, and explicit non-goals.
- [docs/ONTOLOGY.md](docs/ONTOLOGY.md) — `Graph`, `Projection`, `Transition`, PG 18+ features, role topology, DB-authoritative invariants, operation-owned transactions, codecs, receipts, and `verifySchema`.
- [docs/HOUSE-STYLE.md](docs/HOUSE-STYLE.md) — Pure compiler core, thin `PgDriver` port, TypeScript/codec rules, fail-closed AST assertions, and testing rules.
- [docs/ITERATION-PLAN.md](docs/ITERATION-PLAN.md) — Vertical-slice roadmap (Iterations 0–5).
- [docs/ITERATION-0-DOMAIN.md](docs/ITERATION-0-DOMAIN.md) — 16-table Anti-Todo domain, 12 torture scenarios (`R1–R5`, `W0–W6`), deterministic concurrency schedules, and adversarial probes.

## Non-Negotiable Invariants

1. **PostgreSQL 18+ only & no migration generator:** Do not add multi-dialect abstractions or DDL migration generators. Plain SQL migrations + idempotent `emitCatalogGuards(graph)` + `verifySchema(clientOrPool, graph, { mode })` are the contract.
2. **Pure compiler core & thin `PgDriver` shell:** Compiler modules (`ast`, `compile-*`, `format-sql`, `codecs`, `canonical-json`) must never import `pg` or perform I/O. All I/O goes through a thin `PgDriver` port (shipping a `pg` adapter by default, pipelining-ready).
3. **Operation-owned transactions & unforgeable role tiers:** `asUser`/`asTenant`/`asSystem` are immutable scope descriptors branded via a module-private `WeakSet` (never `Symbol.for`). Each `run`/`apply`/`atomic` owns `BEGIN ... COMMIT`, retry, timeout envelope, and commit-time error mapping. Enforce web/worker/audit/retention boundaries with distinct PostgreSQL roles (`app_web`, `app_worker`, `retention_owner`, `migrator`), not GUCs alone.
4. **Honest PostgreSQL MVCC & DB-authoritative invariants:** Prefer DB-authoritative `Graph` invariants (counter-on-anchor `CHECK`, generated state-machine triggers, tenant-composite FKs, statement-level `REFERENCING NEW TABLE` triggers). Never claim single-statement writable-CTE safety for cross-row aggregates under `READ COMMITTED`; enforce `BEGIN ISOLATION LEVEL READ COMMITTED` on `scopeLock` paths, never mix `serializable` + `READ COMMITTED` on the same invariant, default row locks to `FOR NO KEY UPDATE` (with `FOR SHARE` for read-locks), and sort locks by FK/anchor topological order.
5. **Fail closed across layers & lossless codecs:** Use `strict`, `noUncheckedIndexedAccess`, and runtime `undefined`-omit checks (never assuming consumer `exactOptionalPropertyTypes`); assert AST policy coverage (`AS RESTRICTIVE` in PG), lifecycle rules, 63-byte alias limits, 100-arg JSON object limits, `$n::type` casts, and whitelist codecs (`bigint`, microsecond `PgInstant`, `.toWire()`) on every column, aggregate, and `expr.sql(codec)`.
6. **Glass-box SQL & real-Postgres verification:** Emit deterministic, readable SQL with semantic aliases and `/* pgcanon:... */` attribution. Verify concurrency with **deterministic 2-connection schedules (`pg_blocking_pids()`) + negative controls** and `pg_stat_database.deadlocks` (with retries off), on cloned real PostgreSQL 18+ template DBs (no PGlite, no repository mocks).
7. **Readable per-module budgets:** Keep compiler core compact and idiomatic; reject class inheritance trees, `Proxy` magic, decorators, Effect/monad runtimes, and global `pg.types.setTypeParser`.
