# North Star

## 1. The Real Problem We Are Solving

The industry already knows that classic Entity-Graph ORMs (ActiveRecord, Hibernate, EF Core, TypeORM, SQLAlchemy ORM) rest on a broken premise: **treating a remote relational database as a persistent, mutable in-memory object graph.**

From that single premise flow three chronic failures:
- **Pointer traversal disguises set algebra** (`user.orders[0].items` hides cardinality, join geometry, and N+1 round trips).
- **Read shape is welded to write shape** (one `Entity` class tries to serve every projection and every mutation, creating over-fetching, partial-hydration hazards, and parallel DTO layers).
- **Writes become field mutations instead of state transitions** (`entity.status = 'canceled'; entity.save()` tries to reverse-engineer relational invariants and multi-table SQL from an object diff).

What is *less* widely recognized is what happens **after** experienced teams graduate off classic ORMs onto modern TypeScript + PostgreSQL stacks (Drizzle, Kysely, `sqlc`, or raw `pg`).

### Evidence from Real Post-ORM PostgreSQL Codebases

Auditing real production-grade PostgreSQL repositories that already abandoned classic ORMs reveals the exact same four brittle subsystems being hand-rolled over and over again:

1. **Table Classification, Context Plumbing & Catalog Meta-Tests**
   - Every table must be classified (`tenant` vs. `system` vs. `global`), protected with transaction-local context (`set_config('app.tenant_id', ..., true)`), and audited with hand-written CI meta-tests querying `pg_class`, `pg_policy`, and `pg_trigger` to prove no table slipped through without `FORCE ROW LEVEL SECURITY` or `REVOKE UPDATE, DELETE, TRUNCATE`.
   - Background work without a human user requires a separate audited capability (`withSystem` + single-tenant `enterTenant` + `system_access_log`), while user entrypoints need anti-enumeration `404` guarantees so non-members cannot probe tenant existence.

2. **Dual-Enforced State Machines ("What Query Builders Cannot Express")**
   - Business invariants like *"never remove or demote the last owner"*, *"invitations transition linearly without reuse"*, or *"double-entry ledger transactions must balance per currency and remain immutable"* are written **twice**: once in TypeScript to return crisp typed domain errors (`LAST_OWNER`, `UNBALANCED`, `ALREADY_REVERSED`), and a second time in hand-written PL/pgSQL triggers so no bug or alternate caller can corrupt the database.
   - Even `preview` vs. `apply` logic (e.g., previewing an invitation vs. accepting it) has to be manually factored into shared transaction wrappers so UI previews and mutations do not drift apart.

3. **Concurrency & Lock-Ordering Discipline**
   - Preventing write skew and deadlocks forces repetitive, error-prone imperative plumbing: parent `FOR NO KEY UPDATE` scope locks before aggregate checks, canonical multi-row lock ordering across pairs of entities, hand-crafted multi-CTE single-statement commits, and `40001`/`40P01` serialization/deadlock retry wrappers.

4. **Idempotent Command Receipts & Append-Only Ledgers / Outboxes**
   - Real financial and workflow mutations require idempotency keys with canonical command payload fingerprinting (replaying identical requests while returning `409 Conflict` when a key is reused with a different payload), paired atomically with append-only ledger entries, audit trails, or outbox rows.

**Conclusion:** The post-ORM wave improved *query syntax*, not the *data-access ontology*. Reads became cleaner SQL builders, while **authorization policies, nested visibility shaping, atomic state transitions, concurrency invariants, and idempotent append-only writes** remained ad-hoc imperative glue.

---

## 2. Why Existing Alternatives Haven't Made This Legible as a Replacement

Across the broader database landscape, three adjacent paths each captured part of the answer while leaving a gap:

- **Path A — Semantic Relational Compilers & Policy-Aware Tools (Gel/EdgeDB, Malloy, PostgREST, Hasura, Drizzle, Ecto, Rel8, ZenStack):**
  - *Malloy* solved fan-out-safe nested relational queries, but is read-only OLAP.
  - *Gel/EdgeDB* unified nested queries and schema access policies, but demands a custom database proxy, protocol, and query language instead of vanilla PostgreSQL.
  - *PostgREST / Hasura / PostGraphile* live at the HTTP/GraphQL edge rather than inside backend domain code.
  - *Drizzle / Kysely / `sqlc`* stay in vanilla Postgres, but provide no mandatory graph-level policy enforcement, no unified catalog verification, and no first-class guarded state-transition algebra.
  - *Ecto* proved the value of `Changeset` and splitting Schema/Query/Repo, but still executes multi-step writes imperatively in Elixir.
- **Path B — Incremental / Reactive Views & Sync Engines (Zero, ElectricSQL, Convex, Materialize, Feldera):**
  - Actively championed by well-funded teams and transformative for local-first UIs, *yet* server-side write invariants, complex dynamic authorization, and non-UI transactional backends (billing, webhooks, partner APIs, workers) still drop straight back into imperative mutators.
- **Path C — Fact-Oriented / Datalog / Database-as-a-Value (Datomic, XTDB, CozoDB, SpiceDB):**
  - Already has a famous intellectual canon (immutable facts, composable recursive rules, `pull`, speculative `with` transactions), *yet* requires leaving PostgreSQL and taking on EAV operational/ecosystem trade-offs.

**`antiorm` stakes out the missing unified center of Path A — on vanilla PostgreSQL — while borrowing the highest-leverage ideas from Paths B and C** (declarative policy rules, append-only fact/ledger primitives, derived projection versioning, and speculative `preview` execution).

---

## 3. The North Star

Build a **legible, drop-in replacement ontology for PostgreSQL OLTP applications** proven by three tightly coupled artifacts:

1. **A Language-Agnostic Ontology Specification** (`docs/ONTOLOGY.md`) that gives engineers a crisp replacement vocabulary — **`Graph`**, **`Projection`**, **`Transition`** (plus first-class **`appendOnly`** tables and **typed execution capabilities**) — so teams stop defaulting to *Model / Entity / Repository / Unit of Work*.
2. **A "Redux-Sized" Reference Kernel in TypeScript (~2,000–3,000 LOC)** targeting vanilla PostgreSQL: small enough for a senior engineer to read in an afternoon, zero codegen required for full structural return-type inference, emitting clean glass-box SQL that reads like hand-written Postgres.
3. **An "Anti-Todo" Rosetta Benchmark Suite** built on real-world multi-tenant, ledger, visibility-shaping, and concurrency-sensitive workflows — comparing `antiorm` side-by-side against:
   - a classic Entity-Graph ORM baseline,
   - a realistic, non-strawman **Drizzle + SQL triggers** baseline (modeled on real production patterns, not toy CRUD),
   - and a raw `pg` SQL baseline,
   measured on round trips, concurrency correctness under 50+ parallel racers, fail-closed policy leak tests, dual-enforcement drift, and implementation clarity.

### Target Host Language & Test Velocity
- **Primary Reference Kernel:** TypeScript (strict ESM, zero-codegen structural type inference for ephemeral `Projection` shapes and discriminated-union `Transition` outcomes).
- **Portability:** The ontology and SQL compilation rules are strictly language-agnostic so Go (`pgx`), Rust (`sqlx`), or Python ports can follow the exact same spec and pass the exact same SQL/concurrency test suite.
- **Real-PostgreSQL Verification:** Fast local feedback via ephemeral PostgreSQL (and PGlite where single-session SQL/catalog compilation is being tested), plus mandatory multi-connection real PostgreSQL runs for locking, `EvalPlanQual` (EPQ), `FORCE RLS`, triggers, and 50-worker concurrency stress tests.

---

## 4. What Success Looks Like

`antiorm` succeeds if a senior PostgreSQL engineer can inspect the repo for 30 minutes and verify all six claims against live Postgres:

1. **Zero Entity Layer:** No mutable row classes, no identity map, no dirty tracking, no `save()`, no hand-written DTO layer.
2. **Fail-Closed by Construction (App + DB Unified):** Adding an unclassified table or bypassing a tenant/system visibility policy fails at compile time *and* in `verifySchema(pool)` catalog verification — eliminating ad-hoc CI meta-test boilerplate and app/DB policy drift.
3. **Single-Query Nested Reads:** Multi-branch `has-many` reads with aggregates, dynamic filters, keyset pagination, and column-level visibility compile into **1 readable `LATERAL` + `jsonb_agg` SQL query** with zero N+1s and zero Cartesian blowups.
4. **Honest, Race-Free Atomic Writes:** Both pure-SQL transitions (`sqlTransition`) and compute-bearing locked transitions (`lockedTransition`) make locking/MVCC semantics explicit, support native idempotency receipts (`Applied` | `Replayed` | `IdempotencyConflict`), and pass 50-worker adversarial concurrency tests with zero lost updates, zero write skew, and zero deadlocks.
5. **Single Source of Truth for `apply`, `can`, and `preview`:** One `Transition` specification powers execution, read-only authorization/UI availability checks, and speculative dry-run previews without duplicating business rules.
6. **Glass-Box SQL:** Every generated query uses semantic aliases and clean formatting — no opaque `t0_c1` ORM gibberish.

---

## 5. Explicit Non-Goals

To keep the ontology sharp and the reference kernel readable, `antiorm` will **not**:

- **Support multiple SQL dialects.** PostgreSQL-only (modern Postgres 16+). Lowest-common-denominator SQL kills lateral JSON aggregation, writable CTEs, `FOR NO KEY UPDATE`, `FORCE RLS`, and catalog introspection.
- **Build a migration generator.** Users own plain SQL migrations (or any migration runner). `antiorm` ships `verifySchema(pool)` and optional defense-in-depth DDL emitters (`emitCatalogGuards`) to verify and generate RLS/append-only invariants without taking over DDL lifecycle.
- **Wrap 100% of PostgreSQL syntax.** Keep the typed expression AST intentionally compact (~80% algebraic core) and offer a first-class typed `sql<T>` escape hatch everywhere an expression is accepted.
- **Run a proxy server or custom wire protocol.** It is a plain library over standard `pg` pools/clients, safe behind transaction-mode connection poolers (PgBouncer / Supavisor).
- **Replace streaming IVM or local-first sync engines.** `antiorm` owns transactional OLTP reads, writes, policies, and append-only event/outbox emission — cleanly feeding downstream sync/IVM consumers without pretending to be one.
