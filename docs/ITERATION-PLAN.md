# Iteration Plan (Iterations 0–5)

`antiorm` is built in **six vertical slices (Iterations 0–5)** designed to retire technical risk early, test every claim against real PostgreSQL, and keep the reference kernel compact (~2,000–3,000 LOC).

---

## Toolchain & Verification Strategy

- **Language & Runtime:** TypeScript (strict ESM, Node 24+, `pnpm` workspaces, `vitest`, `biome`).
- **Database Testing (Two-Tier Real-Postgres Velocity):**
  - **Fast unit/compiler loop:** Ephemeral PostgreSQL (local managed instance per test suite) and/or PGlite for single-connection SQL compilation, AST snapshot, and catalog verification tests.
  - **Mandatory Real-PostgreSQL Concurrency & Security Suite:** Multi-connection PostgreSQL 16+ (with distinct `migrator` and non-superuser `app_user` roles!) for `FORCE ROW LEVEL SECURITY`, `REVOKE` privilege checks, `EvalPlanQual` (EPQ), `FOR NO KEY UPDATE` scope locks, canonical lock-ordering deadlock tests, and 50-worker concurrent race tests. *(Single-session embedded engines cannot substitute for true multi-connection lock/MVCC verification.)*

---

## Planned Repository Structure (as Iterations Land)

```text
antiorm/
├── docs/
│   ├── NORTH-STAR.md
│   ├── ONTOLOGY.md
│   ├── ITERATION-PLAN.md
│   └── ITERATION-0-DOMAIN.md
├── packages/
│   └── kernel/                 # ~2–3k LOC reference kernel (Graph, Projection, Transition, verifySchema, SQL printer)
├── examples/
│   └── anti-todo/              # Iteration 0 domain DDL, SQL oracles, antiorm implementation & torture tests
└── rosetta/                    # Iteration 5 side-by-side comparison (Classic ORM vs Drizzle+Triggers vs Raw pg vs antiorm)
```

---

## Iteration 0 — The "Anti-Todo" Domain, SQL Oracles & Adversarial Harness

**Goal:** Establish the ground truth before writing a single line of kernel compiler code.

**Deliverables:**
1. PostgreSQL DDL (`migrations/`) for the Iteration 0 domain defined in [ITERATION-0-DOMAIN.md](ITERATION-0-DOMAIN.md):
   - Role bootstrap (`migrator` + non-superuser `app_user` with `NOBYPASSRLS`).
   - Tenant, system, global, and `appendOnly` tables (`users`, `tenants`, `tenant_members`, `tenant_invitations`, `system_access_log`, `ledger_accounts`, `ledger_transactions`, `ledger_entries`, `outbox_messages`, `command_receipts`, `webhook_events`, `proposals`, `proposal_lines`, `credit_adjustments`, `export_batches`, `export_batch_items`).
   - Defense-in-depth `FORCE RLS`, `app_forbid_mutation()` triggers, and `security_invoker = true` view(s).
2. **Hand-written ideal PostgreSQL SQL oracles** for all 10 torture scenarios (5 reads + 5 writes).
3. **Executable test harness** running against real Postgres (`app_user` role) covering:
   - policy-leak & cross-tenant anti-enumeration tests,
   - column-visibility leak tests (internal cost vs. customer-safe proposal),
   - 50-worker concurrent race tests (last-owner protection, invitation single-accept, invoice credit-cap under `scopeLock`, idempotent replay vs. `IdempotencyConflict`, canonical lock-ordered ledger posting without deadlocks).

**Exit Criteria:**
- All 10 hand-written SQL oracles pass the full security, functional, and 50-worker concurrency test suite against real PostgreSQL.
- Every oracle's exact query plan, round-trip count, and formatted SQL is locked as the compiler target for Iterations 2–3.

---

## Iteration 1 — `Graph`, Capabilities, `emitCatalogGuards` & `verifySchema`

**Goal:** Prove fail-closed schema governance and typed capability plumbing without an entity layer.

**Deliverables:**
1. `defineGraph`, `table`, `col`, relation declarations (`one`/`many`), `scope: 'tenant' | 'system' | 'global'`, `appendOnly: true`, `visibility`, and column-level `visibleWhen`.
2. Typed capability runners using `set_config(..., true)`:
   - `withUser`, `withTenant` (membership check + opaque 404), `withSystem` (`actor`/`reason` + single-tenant `enterTenant` + `system_access_log` + `TENANT_ALREADY_ENTERED`).
3. `verifySchema(pool, graph)` introspecting `pg_catalog`:
   - unclassified table detection,
   - `tenant` and `system` `FORCE RLS` + policy expression verification,
   - `appendOnly` privilege (`REVOKE UPDATE, DELETE, TRUNCATE`) + row/truncate trigger verification,
   - `security_invoker = true` view verification,
   - column/nullability/FK/index drift detection.
4. `emitCatalogGuards(graph)` generating deterministic RLS and append-only SQL guards directly from `Graph`.
5. Planted-violation self-tests (inside rolled-back transactions) proving `verifySchema` catches every single violation class.

**Exit Criteria:**
- Zero entity classes; `Graph` compiles cleanly with strict TypeScript.
- Deleting a policy, dropping `FORCE RLS`, granting `UPDATE` on an `appendOnly` table, or adding an unclassified table immediately fails `verifySchema(pool)`.
- Static type tests prove `update`/`delete` cannot be constructed against `appendOnly: true` tables.

---

## Iteration 2 — `Projection` Compiler (Nested Read Algebra → 1 Readable Query)

**Goal:** Prove single-roundtrip nested reads with automatic policy weaving, column visibility, and zero DTO boilerplate.

**Deliverables:**
1. Compact typed expression AST (`eq`, `neq`, `gt`, `lt`, `in`, `and`, `or`, `not`, `isNull`, `exists`, aggregates) + `expr.sql<T>` typed SQL escape hatch.
2. `defineProjection` compiler emitting **1 single formatted SQL query** via `LEFT JOIN LATERAL (...)` + `coalesce(jsonb_agg(...), '[]'::jsonb)`.
3. Automatic `readPolicy` injection at root **and** every nested `LATERAL` level.
4. Column-level `visibleWhen` enforcement (compile-time rejection on unauthorized actor types + optional masked projection).
5. Composable dynamic filters, sorts, and keyset cursor pagination.
6. Structural TypeScript return-type inference (zero codegen, zero hand-written DTO interfaces).

**Exit Criteria:**
- All 5 read torture scenarios from Iteration 0 compile to **1 round trip** (asserted by query tracer), match the Iteration 0 SQL oracles structurally, and pass all nested tenant-leak and column-visibility leak tests.
- Zero N+1 queries and zero Cartesian row-multiplication bugs across sibling `has-many` branches.

---

## Iteration 3 — Two-Tier `Transition` Compiler (`sqlTransition` + `lockedTransition`)

**Goal:** Prove the missing write half of relational algebra — honest concurrency, native idempotency, and unified `apply` / `can` / `preview`.

**Deliverables:**
1. **`sqlTransition`:**
   - Input validation (Zod / Standard Schema) + capability gating.
   - Row-local 4-stage writable CTE compiler (`target FOR UPDATE` → `evaluated` → `applied` + atomic `appendOnly` inserts → diagnostic `SELECT`).
   - `scopeLock` 2-statement transaction compiler (`FOR NO KEY UPDATE` before CTE snapshot) + optional `isolation: 'serializable'` retry loop.
2. **`lockedTransition`:**
   - Declarative lock targets sorted in **canonical `(table, key)` order** + bounded `40001`/`40P01` retry policy.
   - Under-lock `Projection` loader → pure synchronous `decide({ state, input, actor })` → atomic effect + `appendOnly` + receipt commit.
3. **First-class Idempotency & Command Receipts:**
   - Canonical JSON payload fingerprinting (SHA-256) + `command_receipts` atomic write returning `Applied | Replayed | IdempotencyConflict`.
4. **Derived Verbs:**
   - `apply(cap, input)`, `can(cap, input)` (read-only guard + policy check), and `preview(cap, input)` (rolled-back `SAVEPOINT`).
5. **Optional `dbGuards` catalog verification** linking high-stakes transitions to Postgres triggers/constraints in `verifySchema`.

**Exit Criteria:**
- All 5 write torture scenarios from Iteration 0 pass the **exact same 50-worker concurrency stress suite** with 0 lost updates, 0 write skew, 0 deadlocks, and exact typed failure codes (`NotFound`, `Forbidden`, `GuardFailed`, `IdempotencyConflict`).
- `can()` and `preview()` agree 100% with `apply()` across every guard and policy edge case with zero duplicated business logic.

---

## Iteration 4 — Composition, Bulk Transitions & Glass-Box Ergonomics

**Goal:** Ensure the ontology scales smoothly past the 10 core scenarios without abstraction walls.

**Deliverables:**
1. Reusable policy, filter, and guard combinators (composing shared predicates across `Projection` and `Transition`).
2. **Bulk transitions** (applying the same policy + named guards + atomic `appendOnly` emission across a set of target rows or predicate without bypassing invariants).
3. Glass-box SQL formatter & instrumentation hooks (`explain()`, round-trip assertions, clean semantic alias verification).
4. Escape-hatch proof: real Postgres feature test (`tsvector` full-text search or JSONB path filter via `expr.sql<T>`) inside a policy-enforced `Projection`.
5. Kernel size & readability audit: keep core compiler cleanly modular and well under ~3,000 LOC.

**Exit Criteria:**
- Bulk transitions enforce identical guards/policies as single-row transitions and return per-row or atomic all-or-nothing outcomes cleanly.
- Every emitted SQL query passes formatting & semantic-alias snapshot tests.

---

## Iteration 5 — The Rosetta Suite & Language-Agnostic Publication

**Goal:** Make the ontology undeniably legible as a replacement by comparing against real, non-strawman baselines.

**Deliverables:**
1. **Four implementations of the exact same Iteration 0 torture suite** running the exact same PostgreSQL test harness:
   - `rosetta/classic-orm` — Classic Entity-Graph ORM (showing N+1, entity/DTO sprawl, hook bypass, and lock/policy leaks).
   - `rosetta/drizzle-triggers` — Realistic, well-engineered **Drizzle + hand-written PL/pgSQL triggers + catalog meta-tests** (a genuinely strong non-strawman baseline showing the exact dual-enforcement & boilerplate tax `antiorm` removes).
   - `rosetta/raw-pg` — Clean hand-written `pg` SQL + manual transaction/lock/idempotency helpers.
   - `rosetta/antiorm` — Reference Kernel implementation.
2. Automated comparison report capturing:
   - query round trips per operation,
   - concurrency stress test pass/fail matrix,
   - auth-leak & column-visibility test matrix,
   - dual-enforcement / catalog-drift test matrix,
   - lines of domain code + boilerplate overhead per approach.
3. Finalized language-agnostic **Ontology Spec** (`docs/ONTOLOGY.md`) + `docker compose up` one-command verification runner so any engineer can clone, run the torture suite, and inspect every generated SQL query themselves.

**Exit Criteria:**
- Fresh clone + one command runs PostgreSQL and executes the full Rosetta comparison suite cleanly.
- The contrast against both classic ORMs *and* strong post-ORM baselines is concrete, measurable, and completely reproducible.
