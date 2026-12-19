# Iteration Plan (Iterations 0–5)

`pgcanon` is built in **six vertical slices (Iterations 0–5)** targeting **PostgreSQL 18+**, designed to retire technical risk early, verify every claim against real multi-connection PostgreSQL, and keep every module compact and readable.

---

## Toolchain & Verification Strategy

- **Language & Runtime:** TypeScript (strict ESM, Node 24+, `pnpm` workspaces, `vitest`, `biome`).
- **PostgreSQL 18+ Test Velocity (Single Authoritative Engine — No PGlite):**
  - **Pure unit & compiler loop (<1ms):** `lockedTransition.decide()` unit tests, codec unit tests, and pure `.sql` golden snapshots with zero DB connection.
  - **Fast real-Postgres integration (`CREATE DATABASE ... TEMPLATE` clones):** One migrated template DB per test run (with `migrator`, `app_web`, `app_worker`, and `retention_owner` roles) cloned per worker/suite in milliseconds — giving real commits, real `now()` progression, real deferred constraints, real RLS/privileges, and zero `SET LOCAL` savepoint leakage. *(Savepoint `withTestRollback` is reserved strictly for read-only single-statement tests.)*
  - **Deterministic Concurrency & Pooler Lane:** Deterministic 2-connection schedules synchronized via `pg_blocking_pids()` (with **negative controls** proving unanchored naive variants fail!), `pg_stat_database.deadlocks = 0` checks with retries **off**, 50-worker smoke bursts, realistic skewed-volume `EXPLAIN` plan checks under `app_web`, and a transaction-mode PgBouncer verification lane.

---

## Planned Repository Structure (as Iterations Land)

```text
pgcanon/
├── AGENTS.md
├── README.md
├── docs/
│   ├── NORTH-STAR.md
│   ├── ONTOLOGY.md
│   ├── HOUSE-STYLE.md
│   ├── ITERATION-PLAN.md
│   └── ITERATION-0-DOMAIN.md
├── packages/
│   └── kernel/                 # Modular compiler core, thin PgDriver shell, verifySchema, emitCatalogGuards, codecs, testing helpers
├── examples/
│   └── anti-todo/              # Iteration 0 PG 18 DDL, 12 SQL oracles, scenario port, pgcanon impl & torture suite
└── rosetta/                    # Iteration 5 unbiased 4-way comparison (Classic ORM vs Drizzle+Triggers vs Raw pg vs pgcanon)
```

---

## Iteration 0 — The "Anti-Todo" Domain, PG 18 DDL, SQL Oracles & Adversarial Harness

**Goal:** Lock in every protocol decision and establish an executable ground-truth oracle on real PostgreSQL 18+ before writing compiler code.

**Deliverables:**
1. **Protocol & Scenario Port Specification:**
   - Typed 12-operation scenario port (`R1–R5`, `W0–W6`) shared identically by the SQL oracles and all Iteration 5 Rosetta baselines (the Iteration 0 oracle driver becomes `rosetta/raw-pg`).
   - Settled envelope functions (`app.current_tenant_id()`, `app.current_user_id()`, `app.current_token_hash()`, `app.enter_tenant_user()`, `SECURITY DEFINER` `app.enter_tenant_system()`, `retention_owner` retention definer).
2. **Complete PostgreSQL 18+ DDL (`migrations/`):**
   - Role bootstrap (`migrator` `BYPASSRLS`, `app_web` `NOBYPASSRLS`, `app_worker` `NOBYPASSRLS`, `retention_owner` `NOLOGIN`).
   - All 16 tables across all 5 scopes (`tenant`, `principal`, `system`, `sink`, `global`) and 5 lifecycles (`mutable`, `softArchivable`, `appendOnly`, `appendOnlyWithRetention`, `queue`), using `uuidv7()` keys and tenant-composite FKs.
   - Complete DB-authoritative invariants: `AS RESTRICTIVE` + bridge/token RLS policies, `app_forbid_mutation()` + retention triggers, state-machine triggers (`ERRCODE = '23514'`), counter-on-anchor `CHECK`s (`tenants.owner_count`, `proposals.credited_minor`), statement-level `AFTER INSERT REFERENCING NEW TABLE` ledger zero-sum + `entry_count` trigger, `DEFERRABLE` unique on `(tenant_id, proposal_id, position)`, required composite/partial indexes, and `security_invoker = true` view (`proposal_credit_balances`).
3. **Cloned Template-DB Test Harness & `seedScenario` Builders** (needed from Day 1, not deferred to Iteration 4).
4. **Hand-written ideal PG 18 SQL oracles** (using raw-text codecs, `MERGE ... WHEN NOT MATCHED BY SOURCE ... RETURNING`, `RETURNING OLD/NEW`, advisory-locked receipts) for all **12 scenarios (`R1–R5`, `W0–W6`)**.
5. **Adversarial, Codec, Plan & Deterministic Concurrency Suite:**
   - Read + write-side FK/unique cross-tenant enumeration probes.
   - Role-tier isolation probes (`app_web` attempting `set_config` escalation into `system` tables, `system_access_log`, or retention).
   - Symmetric lossless `bigint > 2^53 - 1` and microsecond `PgInstant` (including same-millisecond keyset pagination!) codec probes.
   - Deterministic 2-connection concurrency schedules (`pg_blocking_pids()`) + **negative controls** (proving naive unanchored variants fail) + `pg_stat_database.deadlocks = 0` (retries off) + 50-worker smoke bursts (covering 3-owner W1, W2, W3 lock ordering + `FOR SHARE`, W4 vs. W6 credit cap/total lowering, W5 concurrent different-batch seals, W6 OCC `StaleVersion` + position swap + foreign line-id injection).
   - Realistic skewed-volume `EXPLAIN` plan assertions under `app_web` (both `force_custom_plan` and `force_generic_plan`) + transaction-mode PgBouncer GUC-leak lane.

**Exit Criteria:**
- All 12 hand-written PG 18 SQL oracles pass the full functional, security, codec, plan-property, PgBouncer, and deterministic concurrency suite (and every negative control reliably fails its unanchored variant).

---

## Iteration 1 — `Graph`, DB-Authoritative Invariants, Scopes, `emitCatalogGuards` & `verifySchema`

**Goal:** Prove fail-closed schema governance, two-phase composable `Graph`, distinct role tiers, idempotent guard generation, and deep catalog verification.

**Deliverables:**
1. Two-phase composable `defineGraph(tables).relations(...).invariants(...).policies(...)` supporting named relations, all 5 scopes, all 5 lifecycles, type-level `visibleTo`, `sensitive`, named constraints (with `deferrable` flag), index contracts, declarative `states`, counter-on-anchor `CHECK` invariants, and aggregate footprints.
2. Pure immutable scope descriptors (`asUser`, `asTenant`, `asSystem`, `asInvitationToken`, `asShareToken`) branded via a module-private `WeakSet`, plus the thin ~25-line `PgDriver` port (with default `pg` adapter using per-pool raw-text `types` overrides).
3. Idempotent `emitCatalogGuards(graph)` generating `AS RESTRICTIVE` + bridge/token RLS policies, role grants, `appendOnly`/retention triggers, state-machine and counter-on-anchor triggers, and `COMMENT ON TABLE` metadata — verified to match Iteration 0's hand-written guard DDL semantically.
4. Hardened `verifySchema(clientOrPool, graph, { mode: "exact" | "compatible" })` checking every catalog security and integrity class (exact deparsed policies, `tgenabled IN ('O','A')`, `indisvalid AND indisready` + index defs, `convalidated` + PG 18 `conenforced` + `contype = 'n'`, tenant-composite FKs + `confdeltype`, `has_table_privilege`/`has_any_column_privilege`, `relowner`, `rolbypassrls`, schema `CREATE`, `SECURITY DEFINER` `search_path`, `pg_class.reloptions` `security_invoker`, partitions, no tenant matviews) with actionable remediation SQL diagnostics.
5. Comprehensive planted-violation self-tests (via `verifySchema(client, ...)` inside rolled-back transactions) proving every weakened-schema class fails `exact`, while expand-migration nullable/defaulted columns and ungranted RLS tables pass `compatible`.

**Exit Criteria:**
- Zero entity classes; `emitCatalogGuards(graph)` reproduces Iteration 0's full security/lifecycle/invariant catalog cleanly and passes `verifySchema(pool, graph, { mode: "exact" })`.
- Every planted violation class fails with actionable remediation diagnostics; synthetic 200-table graph meets the `tsc --extendedDiagnostics` type-instantiation budget.

---

## Iteration 2 — `Projection` Compiler (Nested Read Algebra, Symmetric Codecs & Batched Strategy)

**Goal:** Prove single-query `lateral` (`json_agg`) and opt-in `batched` reads in `BEGIN READ ONLY`, lossless symmetric codecs + `.toWire()`, column visibility, and realistic planner behavior.

**Deliverables:**
1. Compact typed expression AST (`eq`, `neq`, `gt`, `lt`, `in`/`any`, `and`, `or`, `not`, `isNull`, `exists`, aggregates) + `expr.sql(codec)` (explicit codec required, never untyped `sql<T>`).
2. Whitelist symmetric codec system (`bigint`, microsecond `PgInstant`, `PgNumeric`, `count({ as: "number" })`, honest `sum(bigint)` codec, `encode` for JSONB arrays, auto-derived `.toWire()`).
3. `defineProjection` compiling per call (zero `Proxy`, full Standard Schema support, `$n::type` casts everywhere) to:
   - `strategy: "lateral"` (default): root-limited subquery first → `LEFT JOIN LATERAL` + `json_agg` (splitting > 100 args cleanly), `INNER JOIN` vs `LEFT JOIN` sound `one` nullability.
   - `strategy: "batched"` (opt-in): 1 root query + 1 `= ANY($ids)` per child branch stitched through the same decoders.
4. Automatic `readPolicy` weaving at every level, `softArchivable` weaving on root and `many` (preserving `one` historical targets unless opted out), and 2-layer `visibleTo` enforcement (blocking gated columns from `WHERE`/`ORDER BY`/`GROUP BY`/aggregates/cursors/unmasked selects).
5. `run(projection, scope, params)` in `BEGIN READ ONLY` + `withReadSnapshot(scope, fn)` (`REPEATABLE READ READ ONLY`), composable dynamic filters, and lossless microsecond / `uuidv7()` keyset pagination (handling nullable & mixed-direction sort keys).

**Exit Criteria:**
- All 5 read scenarios (`R1–R5`) match Iteration 0 oracle results over generated datasets, pass golden `.sql` compiler snapshots, meet `envelope` + `body` round-trip budgets, pass all nested tenant-leak / soft-archive / `visibleTo` / same-ms keyset / large-`bigint` codec probes, and pass skewed-volume `EXPLAIN` plan assertions under `app_web` (including explicit non-`LEAKPROOF` search handling).

---

## Iteration 3 — Operation-Owned `Transition` Compiler (`sqlTransition`, `lockedTransition`, Receipts, OCC & PG 18 `MERGE`)

**Goal:** Prove the complete write algebra — operation-owned transactions, DB-authoritative invariants, advisory-locked receipts, OCC + PG 18 `MERGE` draft edits, bulk `unnest` writes, and `apply` / `can` / `canApply` / `preview`.

**Deliverables:**
1. **Operation-owned executor:** `apply`, `can` (availability guards, `BEGIN READ ONLY`), `canApply` (full input + guards, `BEGIN READ ONLY`), `preview` (`SAVEPOINT` + `SET CONSTRAINTS ALL IMMEDIATE` + `lock_timeout` + skips receipt insert), `atomic(scope, [...])`, and traced `unsafeSql(scope, sql, codec)` — with default timeouts (`lock_timeout`, `statement_timeout`, `transaction_timeout`, `idle_in_transaction_session_timeout`), bounded `40001`/`40P01` retries from `BEGIN`, and typed operational rejections (`Contended`, `TimedOut`, `CommitUnknown`).
2. **`sqlTransition`:** Row-local 4-stage writable CTE (`FOR NO KEY UPDATE` default, `RETURNING OLD/NEW`, re-deriving actor role inside the locked statement), anchored aggregate path (`BEGIN ISOLATION LEVEL READ COMMITTED` + `scopeLock` or advisory anchor), and `unnest(...)` bulk transitions (supporting W5 directly in Iteration 3).
3. **`lockedTransition`:** FK/anchor topological lock ordering (`ORDER BY key COLLATE "C"`, supporting `forNoKeyUpdate`, `forUpdate`, `forShare`, `forKeyShare`, `nowait`, `skipLocked`, forbidding locks on `appendOnly`), under-lock `Projection`, pure deterministic `decide({ state, input, actor, now, newId })`, and atomic effect commit.
4. **OCC (`StaleVersion`), patch semantics & PG 18 `MERGE` reconciliation:** Runtime `undefined`-omit (asserting zero `undefined` params), optional stable-text `CASE` patch SQL, `version` CAS, and scoped `MERGE ... WHEN NOT MATCHED BY SOURCE THEN DELETE ... RETURNING` for W6.
5. **Advisory-locked Idempotency (`Applied | Replayed | IdempotencyConflict`, applied-only, principal-scoped default + shared opt-in)** + **Verified `onConstraint` mapping** (statement-time + commit-time) + **Compiler AST assertions** (`appendOnly` write/lock ban, `visibleTo` leak ban, 63-byte alias check, `$n::type` check).

**Exit Criteria:**
- All 7 write scenarios (`W0–W6`) match Iteration 0 oracle behavior, pass all deterministic 2-connection schedules + negative controls + 50-worker bursts + `pg_stat_database.deadlocks = 0` (retries off), pass `onConstraint` + `StaleVersion` + `IdempotencyConflict` + PG 18 `MERGE` swap/hijack probes, and satisfy the scoped `can` / `canApply` / `preview` / `apply` agreement contract.
- Static TS + compiler AST tests confirm `update`/`delete`/`ON CONFLICT DO UPDATE`/`MERGE`/row-lock cannot target `appendOnly` or `appendOnlyWithRetention` tables.

---

## Iteration 4 — Combinators, Observability, `libpg_query` Checks & Readability Audit

**Goal:** Round out day-to-day ergonomic composition, operational observability, and compiler-core readability.

**Deliverables:**
1. Reusable policy, filter, and guard combinators + generalized bulk-transition helpers (per-row vs. atomic all-or-nothing outcomes) + `queue` claiming (`FOR UPDATE SKIP LOCKED`) and `pg_logical_emit_message` helpers.
2. Observability & diagnostics polish: `/* pgcanon:op=... */` SQL attribution, `SET LOCAL application_name`, `sensitive: true` trace redaction, structured `envelopeRoundTrips` vs. `bodyRoundTrips` tracing, `explain()` helper, and optional `libpg_query` structural validation for `expr.sql(codec)` fragments.
3. Optional `scaffoldGraph(pool)` one-off source generator for existing Postgres databases (writes readable TS source, never runtime codegen).
4. Per-module readability & type-performance audit (`tsc --extendedDiagnostics` on 200-table synthetic graph, golden `.sql` snapshot review).

**Exit Criteria:**
- Pure `decide()` tests run in <1ms; cloned template-DB integration tests run fast with zero repository mocks; every trace redacts `sensitive` params; every emitted SQL query passes formatting, alias-length, and semantic-name snapshot tests.

---

## Iteration 5 — Unbiased 4-Way Rosetta Suite & Publication

**Goal:** Prove the ontology's value without strawmen by requiring **every** baseline to pass the exact same adversarial PostgreSQL 18+ suite and measuring real cost-to-pass.

**Deliverables:**
1. **Four implementations of the exact same 12-scenario port (`R1–R5`, `W0–W6`)** running the identical functional, security, codec, PgBouncer, and deterministic concurrency suite:
   - `rosetta/classic-orm` — A named, idiomatic Entity-Graph ORM (e.g., Prisma or TypeORM) given every fair chance to pass the exact same rubric.
   - `rosetta/drizzle-triggers` — Well-engineered **Drizzle + hand-written PL/pgSQL triggers + catalog meta-tests**.
   - `rosetta/raw-pg` — Clean hand-written `pg` SQL (the Iteration 0 oracle driver).
   - `rosetta/pgcanon` — Reference Kernel implementation.
2. **Objective Comparison Report** comparing *cost-to-pass* across all four baselines:
   - `envelope` + `body` round trips per scenario,
   - lines of domain code + boilerplate/glue + SQL triggers + catalog meta-tests,
   - number of places each invariant is stated (dual-enforcement count),
   - which layer catches a planted deleted guard, renamed constraint, or leaked column,
   - `EXPLAIN` buffer/plan parity under `app_web` and type-check latency.
3. Finalized language-agnostic [ONTOLOGY.md](ONTOLOGY.md) + one-command `docker compose up` (PostgreSQL 18 + PgBouncer) verification runner.

**Exit Criteria:**
- Fresh clone + one command boots PostgreSQL 18 + PgBouncer and runs the full 4-way Rosetta suite cleanly with reproducible metrics.
