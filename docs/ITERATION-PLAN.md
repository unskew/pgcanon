# Iteration Plan (Iterations 0–5)

`pgcanon` is built in **six vertical slices (Iterations 0–5)** designed to retire technical risk early, test every claim against real PostgreSQL, and keep the reference kernel compact (~2,000–3,000 LOC).

---

## Toolchain & Verification Strategy

- **Language & Runtime:** TypeScript (strict ESM, Node 24+, `pnpm` workspaces, `vitest`, `biome`).
- **Database Testing (Two-Tier Real-Postgres Velocity):**
  - **Fast unit/compiler loop:** Pure `decide()` unit tests (<1ms), `withTestRollback` savepoint-isolated tests against local ephemeral PostgreSQL, and PGlite where single-session SQL/catalog compilation is being tested.
  - **Mandatory Real-PostgreSQL Concurrency & Security Suite:** Multi-connection PostgreSQL 16+ (with distinct `migrator` and non-superuser `app_user` roles!) for `FORCE ROW LEVEL SECURITY`, `REVOKE` privilege checks, `EvalPlanQual` (EPQ), `FOR NO KEY UPDATE` scope locks, canonical lock-ordering deadlock tests, and 50-worker concurrent race tests. *(Single-session embedded engines cannot substitute for true multi-connection lock/MVCC verification.)*

---

## Planned Repository Structure (as Iterations Land)

```text
pgcanon/
├── docs/
│   ├── NORTH-STAR.md
│   ├── ONTOLOGY.md
│   ├── ITERATION-PLAN.md
│   └── ITERATION-0-DOMAIN.md
├── packages/
│   └── kernel/                 # ~2–3k LOC reference kernel (Graph, Projection, Transition, verifySchema, codecs, SQL printer, test helpers)
├── examples/
│   └── anti-todo/              # Iteration 0 domain DDL, SQL oracles, pgcanon implementation & torture tests
└── rosetta/                    # Iteration 5 side-by-side comparison (Classic ORM vs Drizzle+Triggers vs Raw pg vs pgcanon)
```

---

## Iteration 0 — The "Anti-Todo" Domain, SQL Oracles & Adversarial Harness

**Goal:** Establish the ground truth before writing a single line of kernel compiler code.

**Deliverables:**
1. PostgreSQL DDL (`migrations/`) for the Iteration 0 domain defined in [ITERATION-0-DOMAIN.md](ITERATION-0-DOMAIN.md):
   - Role bootstrap (`migrator` + non-superuser `app_user` with `NOBYPASSRLS`).
   - All 16 tables across `tenant`, `system`, and `global` scopes and all 4 lifecycles (`mutable`, `softArchivable`, `appendOnly`, `appendOnlyWithRetention`).
   - Defense-in-depth `FORCE RLS`, `app_forbid_mutation()` triggers, retention actor function/grant, required composite/partial indexes, named constraints, and `security_invoker = true` view(s).
2. **Hand-written ideal PostgreSQL SQL oracles** for all **11 torture scenarios** (`R1–R5`, `W1–W6`).
3. **Executable test harness** running against real Postgres (`app_user` role) covering:
   - policy-leak & cross-tenant anti-enumeration tests,
   - column-visibility leak tests (internal cost vs. customer-safe proposal) & soft-archive leak tests,
   - symmetric `bigint` (> `Number.MAX_SAFE_INTEGER`) & `timestamptz` nested JSON codec tests,
   - 50-worker concurrent race tests (last-owner protection, invitation single-accept, invoice credit-cap under `scopeLock`, idempotent replay vs. `IdempotencyConflict`, canonical lock-ordered ledger posting without deadlocks, draft proposal OCC `StaleVersion`).

**Exit Criteria:**
- All 11 hand-written SQL oracles pass the full security, codec, functional, and 50-worker concurrency test suite against real PostgreSQL.
- Every oracle's exact query plan, round-trip count, and formatted SQL is locked as the compiler target for Iterations 2–3.

---

## Iteration 1 — `Graph`, Lifecycles, Capabilities, `emitCatalogGuards` & `verifySchema`

**Goal:** Prove fail-closed schema governance, 4-state lifecycles, constraint/index contracts, and typed capability plumbing without an entity layer.

**Deliverables:**
1. `defineGraph`, `table`, symmetric `col` codecs, relation declarations (`one`/`many`), `scope`, 4-state `lifecycle` (`mutable` | `softArchivable` | `appendOnly` | `appendOnlyWithRetention`), `visibility`, column-level `visibleWhen`, named `constraints`, and required `indexes`.
2. Typed capability runners using `set_config(..., true)`:
   - `withUser`, `withTenant` (membership check + opaque 404), `withSystem` (`actor`/`reason` + single-tenant `enterTenant` + `system_access_log` + `TENANT_ALREADY_ENTERED`).
3. `verifySchema(pool, graph, { mode: "exact" | "compatible" })` introspecting `pg_catalog`:
   - unclassified table detection,
   - `tenant` and `system` `FORCE RLS` + policy verification,
   - all 4 lifecycle invariants (`REVOKE UPDATE, DELETE, TRUNCATE` + row/truncate triggers + retention actor gate + `archived_at` column),
   - named constraint (`pg_constraint`) and index contract (`pg_index`) verification,
   - `security_invoker = true` view verification,
   - exact vs. rolling-deploy (`expand/contract`) nullable-column compatibility checks.
4. `emitCatalogGuards(graph)` generating deterministic RLS and lifecycle SQL guards directly from `Graph`.
5. Planted-violation self-tests (inside rolled-back transactions) proving `verifySchema` catches every violation class.

**Exit Criteria:**
- Zero entity classes; `Graph` compiles cleanly with strict TypeScript.
- Deleting a policy, dropping `FORCE RLS`, granting `UPDATE` on an `appendOnly` table, renaming a declared constraint, dropping a required tenant index, or adding an unclassified table immediately fails `verifySchema(pool)` — while an expand-migration extra nullable column passes `mode: "compatible"` and fails `mode: "exact"`.
- Static type tests prove `update`/`delete` cannot be constructed against `appendOnly` or `appendOnlyWithRetention` tables.

---

## Iteration 2 — `Projection` Compiler (Nested Read Algebra + Symmetric Codecs → 1 Query)

**Goal:** Prove single-roundtrip nested reads with automatic policy/soft-archive weaving, column visibility, lossless nested codecs, and zero DTO boilerplate.

**Deliverables:**
1. Compact typed expression AST (`eq`, `neq`, `gt`, `lt`, `in`, `and`, `or`, `not`, `isNull`, `exists`, aggregates) + `expr.sql<T>` typed SQL escape hatch.
2. `defineProjection` compiler emitting **1 single formatted SQL query** via `LEFT JOIN LATERAL (...)` + `coalesce(jsonb_agg(...), '[]'::jsonb)`.
3. **Symmetric codec pipeline:** lossless `::text` serialization inside `jsonb_build_object` for `bigint`/`numeric`/`timestamptz`/`bytea`, decoded by the identical codec layer used for top-level `pg` rows.
4. Automatic `readPolicy` and `softArchivable` (`archived_at IS NULL`, opt-out via `includeArchived: true`) injection at root **and** every nested `LATERAL` level.
5. Column-level `visibleWhen` enforcement (compile-time rejection on unauthorized actor types + optional masked projection).
6. Composable dynamic filters, sorts, and keyset cursor pagination + structural TypeScript return-type inference.

**Exit Criteria:**
- All 5 read torture scenarios (`R1–R5`) compile to **1 round trip** (asserted by query tracer), match the Iteration 0 SQL oracles structurally, pass all nested tenant-leak, soft-archive, and column-visibility leak tests, and round-trip `bigint > 2^53 - 1` losslessly inside nested `jsonb_agg` arrays.

---

## Iteration 3 — Two-Tier `Transition` Compiler (`sqlTransition` + `lockedTransition` + OCC + Constraint Mapping)

**Goal:** Prove the missing write half of relational algebra — honest concurrency, draft-edit OCC, verified constraint mapping, native idempotency, and unified `apply` / `can` / `preview`.

**Deliverables:**
1. **`sqlTransition`:**
   - Input validation (Standard Schema / Zod) + capability gating.
   - Row-local 4-stage writable CTE compiler (`target FOR UPDATE` → `evaluated` → `applied` + atomic `appendOnly` inserts → diagnostic `SELECT`).
   - `scopeLock` 2-statement transaction compiler (`FOR NO KEY UPDATE` before CTE snapshot) + optional `isolation: "serializable"` retry loop.
   - Optimistic concurrency (`version` CAS → `{ kind: "StaleVersion", expected, current }`) and unambiguous patch semantics (`undefined` = omit, `null` = clear nullable column).
2. **`lockedTransition`:**
   - Declarative lock targets sorted in **canonical `(table, key)` order** + bounded `40001`/`40P01` retry policy.
   - Under-lock `Projection` loader → pure synchronous `decide({ state, input, actor })` → atomic effect + child reconciliation + `appendOnly` + receipt commit.
3. **First-class Idempotency (`Applied | Replayed | IdempotencyConflict`)** + **Verified `onConstraint` Mapping** (`23505`/`23503`/`23514`/`23P01`/`P0001` → typed `ConstraintViolation`).
4. **Derived Verbs:** `apply(cap, input)`, `can(cap, input)` (read-only), and `preview(cap, input)` (rolled-back `SAVEPOINT`).
5. **`dbGuards` verification** linking high-stakes transitions to Postgres triggers/constraints in `verifySchema`.

**Exit Criteria:**
- All 6 write torture scenarios (`W1–W6`) pass the **exact same 50-worker concurrency stress suite** with 0 lost updates, 0 write skew, 0 deadlocks, exact `StaleVersion` / `ConstraintViolation` / `IdempotencyConflict` / `GuardFailed` codes, and 1-query fast paths.
- `can()` and `preview()` agree 100% with `apply()` across every guard and policy edge case with zero duplicated business logic.

---

## Iteration 4 — Composition, Bulk Transitions, Testing Helpers & Glass-Box Ergonomics

**Goal:** Ensure the ontology scales smoothly past the 11 core scenarios and makes day-to-day development & testing genuinely pleasant.

**Deliverables:**
1. Reusable policy, filter, and guard combinators (composing shared predicates across `Projection` and `Transition`).
2. **Bulk transitions** (applying the same policy + named guards + atomic `appendOnly` emission across a set of target rows or predicate without bypassing invariants).
3. **No-mock testing helpers:** `withTestRollback(pool, fn)` savepoint-isolated test runner + typed invariant-respecting scenario builders (`seedScenario`).
4. Glass-box SQL formatter & instrumentation hooks (`explain()`, round-trip assertions, semantic alias verification) + `expr.sql<T>` proof (e.g., `tsvector` full-text search inside a policy-enforced `Projection`).
5. Kernel size & readability audit: keep core compiler cleanly modular and well under ~3,000 LOC.

**Exit Criteria:**
- Pure `decide()` unit tests run in <1ms; `withTestRollback` DB integration tests run cleanly against real Postgres with zero repository mocks.
- Every emitted SQL query passes formatting & semantic-alias snapshot tests.

---

## Iteration 5 — The Rosetta Suite & Language-Agnostic Publication

**Goal:** Make the ontology undeniably legible as a replacement by comparing against real, non-strawman baselines.

**Deliverables:**
1. **Four implementations of the exact same 11-scenario Iteration 0 torture suite** running the exact same PostgreSQL test harness:
   - `rosetta/classic-orm` — Classic Entity-Graph ORM (showing N+1, entity/DTO sprawl, hook bypass, OCC/lock/policy leaks).
   - `rosetta/drizzle-triggers` — Realistic, well-engineered **Drizzle + hand-written PL/pgSQL triggers + catalog meta-tests** (a genuinely strong non-strawman baseline showing the exact dual-enforcement & boilerplate tax `pgcanon` removes).
   - `rosetta/raw-pg` — Clean hand-written `pg` SQL + manual transaction/lock/idempotency/codec helpers.
   - `rosetta/pgcanon` — Reference Kernel implementation.
2. Automated comparison report capturing:
   - query round trips per operation,
   - concurrency stress test pass/fail matrix,
   - auth-leak, soft-archive, codec-fidelity, and column-visibility test matrix,
   - dual-enforcement / catalog-drift / constraint-rename test matrix,
   - lines of domain code + boilerplate overhead per approach.
3. Finalized language-agnostic **Ontology Spec** (`docs/ONTOLOGY.md`) + `docker compose up` one-command verification runner so any engineer can clone, run the torture suite, and inspect every generated SQL query themselves.

**Exit Criteria:**
- Fresh clone + one command runs PostgreSQL and executes the full 4-way Rosetta comparison suite cleanly.
- The contrast against both classic ORMs *and* strong post-ORM baselines is concrete, measurable, and completely reproducible.
