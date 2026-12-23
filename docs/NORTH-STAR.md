# North Star

## 1. The Real Problem We Are Solving

The industry already knows that classic Entity-Graph ORMs (ActiveRecord, Hibernate, EF Core, TypeORM, SQLAlchemy ORM) rest on a broken premise: **treating a remote relational database as a persistent, mutable in-memory object graph.**

From that single premise flow three chronic failures:
- **Pointer traversal disguises set algebra** (`user.orders[0].items` hides cardinality, join geometry, and N+1 round trips).
- **Read shape is welded to write shape** (one `Entity` class tries to serve every projection and every mutation, creating over-fetching, partial-hydration hazards, and parallel DTO layers).
- **Writes become field mutations instead of state transitions** (`entity.status = 'canceled'; entity.save()` tries to reverse-engineer relational invariants and multi-table SQL from an object diff).

What is *less* widely recognized is what happens **after** experienced teams graduate off classic ORMs onto modern TypeScript + PostgreSQL stacks (Drizzle, Kysely, `sqlc`, or raw `pg`).

### Evidence from Real Post-ORM PostgreSQL Codebases

Auditing real production-grade PostgreSQL repositories that already abandoned classic ORMs reveals the exact same brittle subsystems being hand-rolled over and over again:

1. **Table Classification, Role Separation, Data Lifecycles & Catalog Meta-Tests**
   - Every table must be classified (`tenant`, `principal`, `system`, `sink`, `global`), paired with explicit role grants and an explicit mutation lifecycle (`mutable`, `softArchivable`, strictly `appendOnly`, `appendOnlyWithRetention`, or `queue` for outboxes), protected by real PostgreSQL roles + permissive/`RESTRICTIVE` RLS matrices + tenant-composite PKs/FKs, and audited with hand-written CI meta-tests querying `pg_catalog`.
   - Background work without a human user requires a separate database trust tier (`app_worker` + 2-step `SECURITY DEFINER` `app.issue_system_audit()` + `app.attach_system_audit()` writing `system_access_log` proven by `system_entry_proven()`), while user entrypoints need anti-enumeration `404` guarantees across both reads and FK/unique writes.

2. **Dual-Enforced State Machines, Aggregate Invariants & Fragile Constraint Mapping**
   - Business invariants like *"never remove or demote the last owner"*, *"invitations transition linearly without reuse"*, *"proposals only edit in draft"*, or *"double-entry ledger transactions must balance per currency and stay sealed"* are written **twice**: once in TypeScript for typed domain errors, and again in hand-written PL/pgSQL triggers — where counting triggers often quietly inherit the very MVCC write-skew races they were meant to stop.
   - Database constraint rejections (`23505`, `23503`, `23514`) are caught via scattered, unverified string-matching switches that silently regress into HTTP 500s when constraints are renamed.
   - Even `preview` vs. `apply` logic has to be manually factored into shared wrappers so UI availability/previews and mutations do not drift apart.

3. **Transaction Ownership, Concurrency, Lock Ordering & Draft-Edit Clobbering**
   - Callback-scoped transaction wrappers (`withTenant(fn)`) break down the moment an inner write hits a constraint error (`25P02` aborted transaction poisoning the rest of the callback), needs a `40001`/`40P01` retry from `BEGIN`, or triggers a commit-time deferred error.
   - Preventing write skew and deadlocks forces repetitive imperative plumbing: anchor pre-locks (`FOR NO KEY UPDATE`), read locks (`FOR SHARE`) to avoid serializing hot accounts, FK-topological lock ordering, `40001`/`40P01` retry loops, and optimistic concurrency (`StaleVersion`) + `undefined`-vs-`null` patch discipline on everyday draft edits.

4. **Idempotent Command Receipts & Append-Only Ledgers / Outboxes**
   - Real financial and workflow mutations require concurrency-safe idempotency with canonical command fingerprinting (`Applied` | `Replayed` | `IdempotencyConflict`) that survives simultaneous duplicate requests under `READ COMMITTED`, restores exact codecs on replay, scopes keys by principal, and expires cleanly under retention.

5. **Nested Projection Codecs, Planner Reality & No-Mock Testing Friction**
   - Reaching for Postgres JSON aggregation without a unified canonical codec layer silently corrupts `bigint > 2^53 - 1`, emits mismatched timestamp formats top-level vs. nested (or truncates microseconds in JS `Date`, breaking `(created_at, id)` keyset cursors), crashes `JSON.stringify` at HTTP boundaries, and hides RLS non-`LEAKPROOF` index cliffs.
   - Single-transaction savepoint test wrappers freeze `now()`, skip deferred checks, and leak `SET LOCAL` across savepoints — while mocked repositories test nothing real.

**Conclusion:** The post-ORM wave improved *query syntax*, not the *data-access ontology*. Reads became cleaner SQL builders, while **trust tiers, DB-authoritative invariants, transaction ownership, lock discipline, canonical codecs, lifecycles, and idempotent writes** remained ad-hoc imperative glue.

---

## 2. Why Existing Alternatives Haven't Made This Legible as a Replacement

Across the broader database landscape, three adjacent paths each captured part of the answer while leaving a gap:

- **Path A — Semantic Relational Compilers & Policy-Aware Tools (Gel/EdgeDB, Malloy, PostgREST, Hasura, Drizzle, Ecto, Rel8, ZenStack):**
  - *Malloy* solved fan-out-safe nested relational queries, but is read-only OLAP.
  - *Gel/EdgeDB* unified nested queries and schema access policies, but demands a custom database proxy, protocol, and query language instead of vanilla PostgreSQL.
  - *PostgREST / Hasura / PostGraphile* live at the HTTP/GraphQL edge rather than inside backend domain code.
  - *Drizzle / Kysely / `sqlc`* stay in vanilla Postgres, but provide no mandatory graph-level policy enforcement, no DB-authoritative invariant generator/verifier, and no first-class guarded state-transition algebra.
  - *Ecto* proved the value of `Changeset`, `Ecto.Multi`, and splitting Schema/Query/Repo, but lives in Elixir and leaves PostgreSQL catalog/RLS/invariant alignment manual.
- **Path B — Incremental / Reactive Views & Sync Engines (Zero, ElectricSQL, Convex, Materialize, Feldera):**
  - Actively championed by well-funded teams and transformative for local-first UIs, *yet* server-side write invariants, complex dynamic authorization, and non-UI transactional backends (billing, webhooks, partner APIs, workers) still drop straight back into imperative mutators.
- **Path C — Fact-Oriented / Datalog / Database-as-a-Value (Datomic, XTDB, CozoDB, SpiceDB):**
  - Already has a famous intellectual canon (immutable facts, composable recursive rules, `pull`, speculative `with` transactions), *yet* requires leaving PostgreSQL and taking on EAV operational/ecosystem trade-offs.

**`pgcanon` stakes out the missing unified center of Path A — on vanilla PostgreSQL 18+ — while borrowing the highest-leverage ideas from Paths B and C** (declarative policy rules, append-only fact/ledger primitives, transactional queues/outboxes, and speculative `preview` execution).

---

## 3. The North Star

Build a **legible, principled OLTP custody, verification, and execution foundation on PostgreSQL 18+** proven by three artifacts *(see §5 and [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md) for the post-Rosetta composable toolkit pivot)*:

1. **A Language-Agnostic Ontology Specification** (`docs/ONTOLOGY.md`) establishing a concrete counter-vocabulary — **`Graph`** (with first-class invariants, scopes, grant matrices, and 5-state lifecycles), **`Projection`**, and **`Transition`** (operation-owned, two-tier, composable via `atomic`) — grounded in PostgreSQL 18+ as it actually works.
2. **A Modular Reference Toolkit in TypeScript** targeting vanilla PostgreSQL 18+ (~35.8k LOC across `packages/{core,tx,verify,pgtest,kernel}/src/**/*.ts`, with ~21k LOC in private `@pgcanon/kernel` and ~14.8k LOC across the four standalone publishable packages, governed by explicit module boundaries, zero runtime validation deps, and a thin `PgDriver` port), emitting clean glass-box SQL.
3. **A Fair, Unbiased 3-Tier "Anti-Todo" Rosetta Benchmark Suite** built on real-world multi-tenant, ledger, visibility-shaping, draft-edit OCC, and concurrency-sensitive workflows — requiring **every** baseline (given equal access to the shared role/RLS SQL migrations) to pass the exact same black-box adversarial, security, codec, and deterministic concurrency suite, then comparing real cost-to-pass across:
   - a named Entity-Graph ORM baseline (non-strawman),
   - a well-engineered **Drizzle + SQL triggers** baseline,
   - a raw `pg` SQL baseline (the Iteration 0 oracle runner),
   - and `pgcanon`.

### Target Host Language & Test Velocity
- **Primary Reference Kernel:** TypeScript (strict ESM, zero-codegen structural type inference for ephemeral `Projection` shapes and discriminated-union `Transition` outcomes).
- **Portability:** The ontology, catalog metadata (`COMMENT ON TABLE`), and SQL compilation rules are strictly language-agnostic so Go (`pgx`), Rust (`sqlx`), or Python ports can implement the exact same spec and pass the exact same PostgreSQL test suite.
- **Real-PostgreSQL 18+ Verification:** Fast local isolation via **`CREATE DATABASE ... STRATEGY FILE_COPY`** (using PG 18 `file_copy_method = clone` on APFS) against real PostgreSQL 18+ (distinct runtime and definer-owner roles; no PGlite), paired with deterministic 2-connection concurrency schedules (`pg_blocking_pids()` on direct connections), negative controls proving unanchored variants fail, 50-worker smoke bursts, and a transaction-mode PgBouncer test lane.

---

## 4. What Success Looks Like

`pgcanon` succeeds if a senior PostgreSQL engineer can inspect the repo for 30 minutes and verify all seven claims against live PostgreSQL 18+:

1. **Zero Entity Layer:** No mutable row classes, no identity map, no dirty tracking, no `save()`, no hand-written DTO layer.
2. **Honest Defense-in-Depth (DB Roles + Policy Matrix + Deep `verifySchema`):** Distinct runtime and `NOLOGIN NOBYPASSRLS` definer-owner roles enforce unforgeable web/worker/audit/retention/counter boundaries; permissive access-path policies + `AS RESTRICTIVE` scope ceilings + tenant-composite PKs/FKs prevent cross-tenant leaks across reads and writes; `verifySchema(clientOrPool, graph, { mode })` catches weakened policies, public `EXECUTE` leaks, replica-only triggers, invalid concurrent indexes, renamed constraints, `NOT ENFORCED`/`NOT VALID` constraints, `pg_parameter_acl` escalations, and privilege/ownership leaks — with rolling-deploy `compatible` mode that never crash-loops on harmless expand migrations.
3. **DB-Authoritative Invariants (Clearly Separated from Compiler Footprints):** State machines, counter-on-anchor `CHECK`/constraint triggers (protected by `invariant_owner`), composite FKs, and statement+deferred ledger triggers are enforced by PostgreSQL across every writer (including raw SQL and cascades), while non-materializable aggregate footprints (like W5 export sealing) are explicitly distinguished and enforced by the compiler + advisory locks.
4. **Operation-Owned Atomic Writes (Workflows AND Draft Edits):** Pure-SQL `sqlTransition`, compute-bearing `lockedTransition`, `atomic([...])`, and scoped PG 18 `MERGE` (or 3-step) draft edits with OCC (`StaleVersion`) + `undefined`-vs-`null` patch semantics own `BEGIN ... COMMIT`, bounded retries, timeout envelopes (`57014`/`25P03`/`25P04`), verified `onConstraint` mapping, and advisory-locked applied-only idempotency receipts (`Applied` | `Replayed` | `IdempotencyConflict`).
5. **Single-Query Nested Reads with Canonical Codecs & Planner Respect:** `READ ONLY` projections (`LATERAL` + `json_agg`, mandatory root `limit`, plus opt-in `strategy: "batched"` and declarative `runAll` in `REPEATABLE READ READ ONLY`) deliver identical `bigint` / canonical microsecond `PgInstant` codecs at top level and nested depth, auto-derived `.toWire()` serialization, and verified index plans under `app_web` (including explicit handling of RLS non-`LEAKPROOF` operators via `search_owner`).
6. **Single Source of Truth for `apply`, `can`, `canApply`, and `preview`:** One `Transition` powers UI availability (`can` using derived counter predicates), input validation (`canApply`), speculative previews (`preview` with `SET CONSTRAINTS ALL IMMEDIATE`), and atomic execution (`apply`).
7. **Glass-Box SQL & Deterministic Proof:** Clean semantic SQL with `/* pgcanon:... */` attribution, honest envelope-vs-body round-trip reporting, zero repository mocks, and deterministic concurrency tests with negative controls.

---

## 5. Architectural Pivot & Scope Boundaries

Following two independent adversarial audit cycles (Claude Opus [1M] XHigh and GPT-6.3-Astra XHigh) and completion of the live 4-way Rosetta benchmark on PostgreSQL 18.7 ([ROSETTA-REPORT.md](ROSETTA-REPORT.md), `25/25` test files, `208/208` tests), `pgcanon` pivoted from a monolithic "replace your ORM" package to a **composable PostgreSQL 18+ Custody, Verification & Execution Toolkit** that wraps Drizzle, Kysely, `sqlc`, or raw `pg`. See **[ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md)** for the binding ADRs:

- **Composable packages over monolithic replacement (ADR-005):** Unbundle into **`@pgcanon/core`** (shared leaf: `driver`/`fromPgPool`, `asPgClient`, sole `WeakSet` scope/codec brands, lossless codecs, canonical JSON, errors, shared types), **`@pgcanon/tx`** (`withScope`, `asPgClient`, `acquireLocks`, lease-fenced queues, receipts), **`@pgcanon/verify`** (`verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `defineOverlay`, `verifyOverlay`, `emitBootstrapSql`, `emitTenantEntrySql`, `verifyRuntimeContract`, CLI `pgcanon diff` / `bootstrap` / `stubs`), and **`@pgcanon/pgtest`** (`STRATEGY FILE_COPY` + deterministic `pg_blocking_pids()` / `pg_locks` harness), while keeping the full-kernel umbrella (`@pgcanon/kernel`: `Graph`, `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, frozen `/projection`, and `pgcanon-kernel`) permanently private (ADR-007). Neither `@pgcanon/tx` nor `@pgcanon/verify` imports `Graph` or `Projection`/`expr` AST at runtime.
- **Reference-DB Catalog Oracle + compact `SemanticOverlay` (ADR-002):** Rather than forcing teams to hand-mirror 1,897 LOC of TypeScript `Graph` alongside 3,892 LOC of SQL migrations, the primary verification contract diffs a live DB's full `pg_catalog` snapshot (including whitespace-normalized `prosrc` SHA-256 hashes) directly against a freshly migrated ephemeral PG 18 reference DB, paired with a compact ~50–120 LOC `defineOverlay` covering only properties PG's catalog cannot infer (`scope`, `lifecycle`, `visibleTo`, `sensitive`, `companionOf`, `invariants`, `lockOrder`, `receipts`). `defineGraph` + `verifySchema` remain intact for full-kernel usage, with zero new heuristic PL/pgSQL body checks.
- **Query-builder interop via `withScope` + `asPgClient` (ADR-005):** Keep Drizzle RQB, Kysely, `sqlc`, or raw `pg` for queries while `withScope` owns `BEGIN ISOLATION LEVEL ...`, unforgeable scope entry, bounded retries, timeouts, `CommitUnknown`, in-flight leak tracking, and manual tx-control blocking via `tx.pgClient`.
- **Four frozen surfaces (ADR-001 through ADR-004):**
  1. Hand-rolled regex/token SQL grammar heuristics (`sql-fragment-check.ts`, `compile-cte.ts` regexes, `format-sql.ts` heuristics) — bug fixes only; real boundaries live in PostgreSQL, and static SQL AST checks belong behind `PgQueryParserPort` (`libpg_query`).
  2. Heuristic PL/pgSQL body checks — replaced by normalized `prosrc` SHA-256 diffing against the reference DB.
  3. `@pgcanon/kernel/projection` (`ast.ts`, `expr.ts`, `projection*.ts`, `compile-projection-*.ts`) — frozen optional companion (Drizzle 0.45.4 RQB already matches 6-query read parity on `R1–R5`; no window functions, recursive CTE builders, `UNION`, or general query-builder features).
  4. `rosetta/` 4-way benchmark — frozen historical record in [ROSETTA-REPORT.md](ROSETTA-REPORT.md).
- **PG 15+ for the published packages, PG 18+ for the private kernel (ADR-006, amended):** One capability descriptor covers the differences between majors, and catalogs are only compared within one major.

---

## 6. Explicit Non-Goals & Deferred v0 Surface

To keep the ontology sharp and the reference kernel readable, `pgcanon` will **not**:

- **Support multiple SQL dialects or end-of-life Postgres versions.** PostgreSQL only: 15+ for the published packages, 18+ for the private kernel, which relies on `MERGE ... WHEN NOT MATCHED BY SOURCE ... RETURNING` and `RETURNING OLD/NEW` (ADR-006).
- **Own DDL migration lifecycle.** Users author and run plain SQL migrations. `pgcanon` ships diffed, lock-safe `emitCatalogGuards(graph)` and `verifySchema(clientOrPool, graph, { mode })` (with actionable remediation SQL in diagnostics) without becoming a migration runner.
- **Wrap 100% of PostgreSQL syntax.** Keep the typed expression AST intentionally compact (~80% algebraic core) and offer typed `expr.sql(codec)` for reads and traced `unsafeSql(scope, sql, codec)` for rare imperative writes inside the capability envelope.
- **Run a proxy server or custom wire protocol.** It is a plain library over a thin `PgDriver` port (shipping a `pg` adapter by default, pipelining-ready), tested behind transaction-mode PgBouncer. The only proxy anywhere is test tooling: `@pgcanon/pgtest`'s `startWireProxy` cuts a test connection at a chosen protocol message, and no runtime package uses or needs it.
- **Replace streaming IVM or local-first sync engines.** `pgcanon` owns transactional OLTP reads, writes, invariants, and `queue` outbox emission.

**Explicitly deferred past v0 (API kept forward-compatible, not claimed until exercised by a scenario):**
- Temporal `WITHOUT OVERLAPS` / `23P01` exclusion constraints, time-partitioned retention DDL (partition detection in `verifySchema` stays in v0), `pg_logical_emit_message` tableless outbox, and full read-replica routing (API reserves `commitLsn` / `minLsn` hooks and `run` retries `40001` cleanly so replica routing is non-breaking later).
