# AGENTS.md — pgcanon

## Project Overview

`pgcanon` is a PostgreSQL-native TypeScript reference kernel and ontology specification (`Graph`, `Projection`, `Transition`) demonstrating a drop-in replacement for both classic ORMs and ad-hoc post-ORM query-builder glue.

Read these canonical docs before designing or editing code:
- [docs/NORTH-STAR.md](docs/NORTH-STAR.md) — Thesis, success criteria, and explicit non-goals.
- [docs/ONTOLOGY.md](docs/ONTOLOGY.md) — `Graph`, `Projection`, `Transition`, 4-state lifecycles, symmetric codecs, MVCC/EPQ rules, and `verifySchema`.
- [docs/HOUSE-STYLE.md](docs/HOUSE-STYLE.md) — Architecture, TypeScript style, fail-closed compiler assertions, and testing rules.
- [docs/ITERATION-PLAN.md](docs/ITERATION-PLAN.md) — Vertical-slice roadmap (Iterations 0–5).
- [docs/ITERATION-0-DOMAIN.md](docs/ITERATION-0-DOMAIN.md) — 16-table Anti-Todo domain and 11 torture scenarios (`R1–R5`, `W1–W6`).

## Non-Negotiable Invariants

1. **PostgreSQL-only & no migration engine:** Do not add multi-dialect abstractions or DDL migration generators. Plain SQL migrations + `verifySchema(pool, graph)` + `emitCatalogGuards(graph)` are the contract.
2. **Pure compiler core:** Compiler modules (`ast`, `compile-*`, `format-sql`, `codecs`) must never import `pg`.
3. **Fail closed at 3 layers:** Static TS types (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`), runtime compiler AST assertions before SQL emission, and PostgreSQL catalog enforcement (`FORCE RLS`, `app_user` with `NOBYPASSRLS`, lifecycle revokes/triggers).
4. **Honest PostgreSQL MVCC semantics:** Never claim single-statement writable-CTE safety for cross-row/aggregate invariants under `READ COMMITTED`; require explicit `scopeLock` (lock before CTE snapshot) or `isolation: "serializable"` retry.
5. **Glass-box SQL:** Preserve semantic CTE/table/guard aliases and deterministic formatting; snapshot-test emitted SQL against Iteration 0's hand-written SQL oracles.
6. **No repository mocks:** Unit-test pure `decide()` functions directly, golden-test pure SQL compilers, and run real multi-connection PostgreSQL tests for RLS, triggers, codecs, and 50-worker concurrency scenarios.
7. **Keep the kernel readable:** Target ~2,000–3,000 LOC for `packages/kernel`; reject class hierarchies, `Proxy` magic, decorators, and heavy runtime dependencies.
