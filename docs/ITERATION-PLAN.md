# Iteration Plan (Iterations 0a/0b–5)

`pgcanon` is built in **seven vertical slices (Iterations 0a, 0b, and 1–5)** targeting **PostgreSQL 18+**, designed to retire technical risk early, verify every claim against real multi-connection PostgreSQL, and keep every module compact and readable.

---

## Toolchain & Verification Strategy

- **Language & Runtime:** TypeScript (strict ESM, Node 24+, `pnpm` workspaces, `vitest`, `biome`). Kernel carries zero runtime validation dependency (Standard Schema is type-only).
- **PostgreSQL 18+ Test Velocity (Single Authoritative Engine — No PGlite):**
  - **Pure unit & compiler loop (<1ms):** `lockedTransition.decide()` unit tests, canonical JSON & codec unit tests, and pure `.sql` golden snapshots with zero DB connection.
  - **Fast real-Postgres integration (`CREATE DATABASE ... STRATEGY FILE_COPY`):** One migrated template DB per test run (disconnected before cloning, using PG 18 `file_copy_method = clone` on APFS, with distinct runtime and `NOLOGIN NOBYPASSRLS` definer roles) cloned per worker/suite — giving real commits, real `now()` progression, real deferred constraints, and zero `SET LOCAL` savepoint leakage. *(Savepoint `withTestRollback` is reserved strictly for read-only single-statement tests; throwaway clones handle non-transactional DDL plants like `CREATE INDEX CONCURRENTLY`.)*
  - **Deterministic Concurrency & Pooler Lane:** Deterministic 2-connection schedules on **direct connections** synchronized via `pg_blocking_pids()` (with **negative controls** proving unanchored naive variants fail!), asserting **zero `40P01` client errors** (retries **off**), `pg_locks` non-blocking proof for `FOR SHARE`, 50-worker smoke bursts, realistic skewed-volume `EXPLAIN` checks under `app_web`, and a transaction-mode PgBouncer lane.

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
└── rosetta/                    # Iteration 5 fair 3-tier, 4-way comparison (Classic ORM vs Drizzle+Triggers vs Raw pg vs pgcanon)
```

---

## Iteration 0a — Roles, RLS Matrix, Envelopes, Tenancy/System Oracles & Harness

**Goal:** Prove the entire PostgreSQL 18+ security foundation, role separation, policy matrix, bootstrap/entry definers, and template-DB harness before adding financial/proposal complexity.

**Deliverables:**
1. Workspace bootstrap (`pnpm`, `tsconfig.base.json`, `vitest`, `biome`, `pg`) + cloned PostgreSQL 18+ template-DB harness (`STRATEGY FILE_COPY` + `seedScenario` + deterministic 2-connection `pg_blocking_pids()` helper).
2. **Role & Security DDL (`0001_roles_and_helpers.sql`, `0002_tenancy_and_system.sql`):**
   - Full role bootstrap (`migrator`, `app_web`, `app_worker`, `invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, `search_owner`), `ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`, and `ALTER ROLE ... SET` session/timeout pinning.
   - Tables: `currencies` (`global`), `users` (`principal`), `tenants` (`owner_count CHECK (>= 0)` + `DEFERRABLE INITIALLY IMMEDIATE` `tenants_last_owner` trigger), `tenant_members`, `tenant_invitations`, `system_access_log` (`appendOnlyWithRetention`), `outbox_messages` (`sink`/`queue`), `webhook_events` (`system`/`appendOnlyWithRetention`).
   - Complete permissive-paths + `AS RESTRICTIVE` `scope_kind` policy matrix, `app.enter_user()`, `app.enter_tenant_user()`, `app.enter_tenant_system()` + `app.system_entry_proven()`, `app.enter_invitation()`, `app.create_tenant()`, retention definers, and `app.forbid_mutation()`.
3. **Hand-written PG 18 SQL oracles for `R3`, `R5`, `W0`, `W1`, `W2`** + hand-run catalog self-tests (proving public `EXECUTE` revocation, role isolation, `system_entry_proven()`, `42P17` recursion freedom, `tenants_last_owner` bootstrap/race, and W1 3-owner pre-locked anchor race + negative control).

**Exit Criteria:**
- `R3`, `R5`, `W0`, `W1`, and `W2` pass all functional, role-escalation, `system_entry_proven`, and deterministic 2-connection concurrency + negative-control probes on real PostgreSQL 18+.

---

## Iteration 0b — Ledger, Proposals, `MERGE`, Codecs, `EXPLAIN` & PgBouncer Lane

**Goal:** Complete the remaining 7 oracles (`R1`, `R2`, `R4`, `W3`, `W4`, `W5`, `W6`), verify every PG 18+ mechanic empirically (especially `MERGE` cost, canonical `PgInstant`, `search_owner` plans, and FATAL timeouts under PgBouncer), and lock the 12-scenario Rosetta port.

**Deliverables:**
1. **Ledger & Proposals DDL (`0003_ledger_and_receipts.sql`, `0004_proposals_and_credits.sql`):**
   - `ledger_accounts` (`softArchivable` + archived-parent child trigger), `ledger_transactions` (deferred `entry_count` trigger + `num_nonnulls`), `ledger_entries` (statement-level `REFERENCING NEW TABLE` zero-sum trigger + composite currency FK), `command_receipts` (`appendOnlyWithRetention`, `UNIQUE NULLS NOT DISTINCT`, scope-polymorphic policy), `proposals` (`credited_minor CHECK (<= total_minor)` via `invariant_owner` + `states` freeze trigger), `proposal_lines` (`DEFERRABLE INITIALLY IMMEDIATE` position unique), `export_batches`, `credit_adjustments` (`(tenant_id, proposal_id, supersedes_id)` FK), `export_batch_items`, plus `app.enter_share_token()`.
2. **Typed 12-scenario port** (`examples/anti-todo/port.ts`) shared identically by the SQL oracles (`rosetta/raw-pg`) and all Iteration 5 baselines, plus the remaining 7 hand-written PG 18 SQL oracles (`R1`, `R2`, `R4`, `W3`, `W4`, `W5`, `W6`).
3. **Empirical PG 18 verification probes:**
   - Canonical `PgInstant` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) + large `bigint > 2^53 - 1` + same-ms keyset cursor probes.
   - `MERGE ... WHEN NOT MATCHED BY SOURCE AND t.tenant_id = $t AND t.proposal_id = $p THEN DELETE` `EXPLAIN` cost vs. 3-step `DELETE` + `UPDATE ... FROM unnest` + `INSERT` under realistic volume (locking in the winning pattern for Iteration 3!).
   - Skewed-volume `EXPLAIN` under `app_web` (both `force_custom_plan` and `force_generic_plan`) + `search_owner` R4 search probe.
   - Deterministic 2-connection schedules + negative controls for W3 (`FOR SHARE` verified via `pg_locks` + reverse-order lock pairs + zero-leg header rejection), W4 vs. W6 (`draft | sent` credit cap vs. `total_minor` reduction), W5 (concurrent different-batch seals), W6 (OCC `StaleVersion`, position swap, foreign line-id injection, empty patch), and `REPEATABLE READ` isolation-override probe.
   - Transaction-mode PgBouncer lane testing GUC non-leakage and FATAL timeout (`25P03`/`25P04`) surfacing.

**Exit Criteria:**
- All 12 scenarios (`R1–R5`, `W0–W6`) and every adversarial, codec, `EXPLAIN`, PgBouncer, and deterministic concurrency (+ negative-control) probe pass 100% green on PostgreSQL 18+.

---

## Iteration 1 — `Graph`, DB-Authoritative Invariants, Scopes, `emitCatalogGuards` & `verifySchema`

**Goal:** Prove fail-closed schema governance, two-phase composable `Graph`, distinct role tiers, catalog-diffed guard emission, and deep PG 18 catalog verification.

**Deliverables:**
1. Two-phase composable `defineGraph(tables).relations(...).invariants(...).policies(...)` supporting named relations, all 5 scopes separated from per-table role grant matrices, all 5 lifecycles, type-level `visibleTo`, `sensitive`, named constraints (`deferrable` + trigger-declared constraint registry), index contracts, declarative `states`, counter-on-anchor invariants (with derived read-side predicates + recompute SQL), and aggregate footprints.
2. Pure immutable scope descriptors (`asUser`, `asTenant`, `asSystem`, `asShareToken`, `asUser(u).withInvitation(token)`) branded via a module-private `WeakSet`, plus the thin ~25-line `PgDriver` port (shipping default `pg` adapter with per-pool raw-text `types` overrides).
3. Lock-safe, catalog-diffed `emitCatalogGuards(graph)` (`lock_timeout`, `ALTER POLICY` where possible, 1 table per tx, `COMMENT ON TABLE`, full permissive/`AS RESTRICTIVE` matrix, role grants, `REVOKE EXECUTE FROM PUBLIC`, triggers) matching Iteration 0a/0b guards semantically.
4. Deep `verifySchema(clientOrPool, graph, { mode: "exact" | "compatible" })` running under `SET LOCAL search_path = pg_catalog` against a fresh PG 18 template reference, verifying every security and integrity class (complete policy matrix, `has_table_privilege`/`has_any_column_privilege`/`has_function_privilege`, `pg_default_acl`, `pg_parameter_acl`, `pg_get_acl()`, `tgenabled IN ('O','A')`, `indisvalid AND indisready`, `convalidated` + PG 18 `conenforced` + `contype = 'n'`, tenant PKs `(tenant_id, id)` + composite FKs + `confdeltype`, `ALTER ROLE ... SET`, `SECURITY DEFINER` `pg_temp`-last `search_path`, `pg_class.reloptions` `security_invoker`, partitions, no tenant matviews, extension/temp exclusions) with actionable remediation SQL.
5. Comprehensive planted-violation self-tests (rolled-back `verifySchema(client, ...)` plus throwaway clones for `CREATE INDEX CONCURRENTLY`), plus synthetic 200-table graph `tsc --extendedDiagnostics` benchmark (`<= 250k` instantiations / `<= 2.5s`).

**Exit Criteria:**
- Zero entity classes; `emitCatalogGuards(graph)` reproduces Iteration 0's full catalog and passes `verifySchema(pool, graph, { mode: "exact" })`; every planted violation fails with remediation SQL; expand-migration nullable/defaulted columns and ungranted RLS tables pass `mode: "compatible"`.

---

## Iteration 2 — `Projection` Compiler (Nested Read Algebra, Canonical Codecs, `batched` & `runAll`)

**Goal:** Prove `lateral` (`json_agg`) and `batched` reads, declarative `runAll`, canonical lossless codecs + `.toWire()`, 2-layer `visibleTo`, and realistic planner behavior.

**Deliverables:**
1. Compact typed expression AST + `expr.sql(codec)` (explicit codec required, never untyped `sql<T>`).
2. Whitelist canonical codec pipeline: `to_char(... 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')` `PgInstant` (identical top-level & nested), `bigint`, `PgNumeric`, `count({ as: "number" })`, `count(*)::text` in JSON, honest `sum(bigint)` codec, `encode` for JSONB arrays, and auto-derived `.toWire()`/`.fromWire()`.
3. `defineProjection` compiling per call (zero `Proxy`, full Standard Schema support, `$n::type` casts everywhere) to:
   - `strategy: "lateral"` (`BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`, or `READ WRITE` on primary for audited `asSystem` reads): root-limited subquery first → `LEFT JOIN LATERAL` + `coalesce(json_agg(... ORDER BY ...), '[]')`, `to_json(subselect)` for wide objects (> 50 fields), sound `INNER JOIN` vs `LEFT JOIN` on `one`.
   - `strategy: "batched"` (`BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`): 1 root query + 1 `= ANY($ids)` per child branch stitched through the same codecs.
4. `run(projection, scope, params, { minLsn? })` + declarative **`runAll(scope, { a: p1, b: p2 })`** (`REPEATABLE READ READ ONLY`), automatic `40001` read retry, typed operational read failures, `readPolicy` + `softArchivable` (root & `many`) weaving, `visibleTo` enforcement (authorized roles may filter/sort/aggregate; unauthorized roles blocked everywhere outside SQL-masked selects), and lossless microsecond keyset pagination.

**Exit Criteria:**
- All 5 read scenarios (`R1–R5`) match Iteration 0 oracle results over generated datasets, pass golden `.sql` snapshots, pass nested tenant-leak / soft-archive / `visibleTo` / same-ms keyset / large-`bigint` probes, and pass skewed-volume `EXPLAIN` assertions under `app_web` (including `search_owner` R4 search).

---

## Iteration 3 — Operation-Owned `Transition` Compiler (`sqlTransition`, `lockedTransition`, Receipts, OCC & `MERGE`)

**Goal:** Prove the complete write algebra — operation-owned transactions, fixed statement order, DB-authoritative invariants, advisory-locked receipts, OCC + scoped `MERGE` (or 3-step) draft edits, `unnest` bulk writes, and `apply` / `can` / `canApply` / `preview`.

**Deliverables:**
1. **Operation-owned executor:** Pre-`BEGIN` input validation, fixed phase order (entry returning `now` → advisory idempotency lock(s) → receipt lookup → anchor pre-locks → dedicated `SELECT ... ORDER BY ... FOR ...` row locks → body/effects → receipt insert → `COMMIT` returning `commitLsn`), phase-aware socket/FATAL timeout handling (`57014`/`25P03`/`25P04` → `TimedOut`, pre-commit drop → retry, post-commit drop → `CommitUnknown`), bounded `40001`/`40P01` retries, `atomic(scope, [...])` with lock hoisting, and traced `unsafeSql(scope, sql, codec)`.
2. **`sqlTransition`, `lockedTransition` & `definerTransition`:** Lock strength derived from `Graph` unique indexes (`FOR NO KEY UPDATE` default, `FOR SHARE` / opt-in `pg_advisory_xact_lock_shared` for hot rows, `FOR NO KEY UPDATE SKIP LOCKED` for queues), canonical `lockPeers` + FK-topological + `lockOrder` DAG lock ordering (`COLLATE "C"` on text keys only), mandatory anchor pre-lock for counter-covered tables, PG 18 `RETURNING OLD/NEW`, `unnest(...)` bulk transitions (W5), pure deterministic `decide({ state, input, actor, now, newId })`, zero `RETURNING` on `sink` inserts, and zero-DML `definerTransition` RPC execution reusing the same envelope, receipts, codecs, and `onConstraint`.
3. **OCC (`StaleVersion`), patch semantics & W6 child reconciliation:** `version: integer` CAS, runtime `undefined`-omit (asserting zero `undefined` params, empty-patch defined, optional stable-text `CASE` SQL), scoped PG 18 `MERGE` (or 3-step per Iteration 0b `EXPLAIN` verdict) + `DEFERRABLE INITIALLY IMMEDIATE` position unique.
4. **Advisory-locked Applied-Only Receipts** (principal-scoped default + shared opt-in, codec-backed `Transition` output shape, `fingerprint_version` + `outcome_schema_version`) + **Verified `onConstraint` mapping** (statement-time + commit-time + trigger-declared registry + `42501` → `Forbidden`) + **Derived verbs:** `apply`, `can` (derived counter predicates, no locks, `READ ONLY`), `canApply`, and `preview` (`BEGIN ... ROLLBACK`, `pg_try_advisory_xact_lock`, `SET CONSTRAINTS ALL IMMEDIATE`).

**Exit Criteria:**
- All 7 write scenarios (`W0–W6`) match Iteration 0 oracle behavior, pass all deterministic 2-connection schedules + negative controls + 50-worker smoke bursts + zero `40P01` client errors (retries off) + `pg_locks` checks, satisfy the `can`/`canApply`/`preview`/`apply` contract, and fail compile-time + AST assertions on any `appendOnly` mutation/lock or `sink` `RETURNING`.

---

## Iteration 4 — Combinators, Observability, `libpg_query` Checks & Ergonomics Audit

**Goal:** Round out ergonomic composition, operational observability, and compiler-core readability.

**Deliverables:**
1. Reusable policy, filter, and guard combinators + generalized bulk-transition helpers + `queue` lease-claiming and `coalescing` `dirty_rev` CAS completion helpers (`available_at` lease committed before delivery I/O) + typed `fromView` / `fromFunction` projection sources (`security_invoker = true` / allowlisted `definerRead`) + pure `decide()` dry-run helper for UIs.
2. Observability & diagnostics polish: `/* pgcanon:op=... */` attribution, `SET LOCAL application_name`, `sensitive: true` trace redaction, structured `envelopeRoundTrips` vs. `bodyRoundTrips` tracing, `explain()` helper, and optional `libpg_query` structural validation for `expr.sql(codec)` fragments.
3. Optional `scaffoldGraph(pool)` one-off source generator for existing Postgres databases (emits readable TS source, never runtime codegen).
4. Per-module readability & 200-table `tsc --extendedDiagnostics` type-performance audit.

**Exit Criteria:**
- Pure `decide()` tests run in <1ms; template-DB integration tests run cleanly with zero repository mocks; traces redact all `sensitive` params; every emitted SQL query passes golden snapshot, alias-length, and semantic-name assertions.

---

## Iteration 5 — Fair 3-Tier, 4-Way Rosetta Suite & Publication

**Goal:** Prove the ontology's value without strawmen by requiring **every** baseline to pass the exact same black-box PostgreSQL 18+ suite and measuring real cost-to-pass.

**Deliverables:**
1. **Four implementations of the exact same 12-scenario port (`R1–R5`, `W0–W6`)**, all given equal access to the shared role/RLS/trigger SQL migrations for fairness:
   - `rosetta/classic-orm` — A named, idiomatic Entity-Graph ORM (e.g., Prisma or TypeORM).
   - `rosetta/drizzle-triggers` — Well-engineered **Drizzle + hand-written PL/pgSQL triggers + catalog meta-tests**.
   - `rosetta/raw-pg` — Clean hand-written `pg` SQL (the Iteration 0 oracle driver).
   - `rosetta/pgcanon` — Reference Kernel implementation.
2. **3-Tier Test Partitioning:**
   - *Tier 1 (All 4 Baselines):* Identical black-box functional, security, role-escalation, codec, PgBouncer, and deterministic concurrency (+ negative-control) probes through the 12-scenario port.
   - *Tier 2 (Scored per Baseline Mechanism):* Catalog-drift, constraint-rename, and planted-violation probes documenting which layer catches each planted fault.
   - *Tier 3 (`pgcanon`-Only):* Kernel compile-time/AST unit probes (excluded from cross-baseline pass/fail comparison).
3. **Objective Cost-to-Pass Report:** `envelope` + `body` round trips, lines of domain + glue + trigger + meta-test code, number of places each invariant is authored, `EXPLAIN` plan/buffer parity under `app_web`, and type-check latency — plus finalized language-agnostic [ONTOLOGY.md](ONTOLOGY.md) and one-command `docker compose up` (PostgreSQL 18 + PgBouncer) runner.

**Exit Criteria:**
- Fresh clone + one command boots PostgreSQL 18 + PgBouncer and runs the complete 4-way Rosetta suite cleanly with reproducible metrics.
