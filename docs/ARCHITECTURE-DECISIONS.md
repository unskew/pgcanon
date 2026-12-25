# Architecture Decision Records (ADRs)

This document records the **seven binding Architecture Decision Records** established after independent adversarial audit cycles (Claude Opus [1M] XHigh and GPT-6.3-Astra XHigh) and the completed live 4-way Rosetta benchmark on PostgreSQL 18.7 (at benchmark freeze: `25/25` test files, `208/208` tests; see [ROSETTA-REPORT.md](ROSETTA-REPORT.md)).

Together, these decisions pivot `pgcanon` from a monolithic "ORM replacement" pitch to a **composable PostgreSQL 15+ Custody, Verification & Execution Toolkit** that wraps Drizzle, Kysely, `sqlc`, or raw `pg` instead of forcing teams to replace their query layer.

## Summary

| ADR | Title | Status | Core Boundary |
|---|---|---|---|
| **ADR-001** | Shut down hand-rolled regex/token SQL grammar analysis | Accepted | Freeze `sql-fragment-check.ts`, `compile-cte.ts` regexes, `format-sql.ts` heuristics |
| **ADR-002** | Reference-DB Catalog Oracle + Compact Semantic Overlay | Accepted | `verifyAgainstReference` / `pgcanon diff` + `defineOverlay`; normalized `pg_get_functiondef` SHA-256 digests (`prosrc` fallback), zero heuristic PL/pgSQL body checks |
| **ADR-003** | Freeze `Projection` / `expr` AST DSL as optional companion | Accepted | Freeze `@pgcanon/kernel/projection` at current tested surface |
| **ADR-004** | Freeze `rosetta/` as a completed historical benchmark | Accepted | Minimal harness maintenance only; no new ORM parity baselines |
| **ADR-005** | Unbundle into composable custody, execution & concurrency layers | Accepted | Physical `@pgcanon/{core,tx,verify,pgtest}` split; `@pgcanon/verify` owns `pgcanon` bin (`diff`, `bootstrap`, `stubs`); `@pgcanon/kernel` owns workspace-only `pgcanon-kernel` (all 6 commands) |
| **ADR-006** | Published packages support PostgreSQL 15+; the private kernel stays on 18+ | Accepted (amended) | One capability descriptor; same-major catalog diffs only |
| **ADR-007** | Keep `@pgcanon/kernel` permanently private | Accepted | Publish only `@pgcanon/{core,pgtest,tx,verify}`; retain `@pgcanon/kernel` as internal reference/verification suite |
| **ADR-008** | Non-UUID scope identity IDs (`text`, `bigint`) with `uuid` default | Proposed (Design Spike) | [ADR-008-NON-UUID-SCOPE-IDS.md](ADR-008-NON-UUID-SCOPE-IDS.md); pure `@pgcanon/core` spec spike in `0.2.3`, runtime/SQL rollout targeted for `0.3.0` |

---

## ADR-001 — Shut Down Hand-Rolled Regex/Token SQL Grammar Analysis

**Status:** Accepted

### Context (Empirical Evidence)
Independent audits flagged hand-rolled regex and token scanners across `packages/kernel/src/sql-fragment-check.ts`, SQL-extraction regexes in `packages/kernel/src/compile-cte.ts`, and raw-SQL heuristics in `packages/kernel/src/format-sql.ts` as fragile against legal PostgreSQL constructs (nested dollar-quoting, CTE shadowing, casts, comments, qualified identifiers, and grammar productions). Meanwhile, PostgreSQL itself already enforces real privilege boundaries reliably via roles, column-level `REVOKE SELECT`, `security_invoker = true` views, `SET TRANSACTION READ ONLY`, RLS, triggers, and constraints.

### Structural Ceiling
PostgreSQL's SQL grammar is recursive and context-sensitive. Regex and ad-hoc token analyzers over raw SQL fragments or CTE strings hit an unbounded edge-case treadmill: each false negative invites another heuristic patch, and each patch risks breaking valid PostgreSQL syntax while still failing to provide a real security boundary.

### Decision
1. **Freeze** `sql-fragment-check.ts`, `compile-cte.ts` SQL-extraction regexes, and `format-sql.ts` raw-SQL heuristics. Accept **strict bug fixes only** — zero new grammar heuristics.
2. **Enforce real security boundaries in PostgreSQL itself:** column-level `REVOKE SELECT` (or 1:1 `companionOf` tables with narrower `FORCE RLS`), `security_invoker = true` views, distinct runtime and `NOLOGIN NOBYPASSRLS` definer roles, `SET TRANSACTION READ ONLY`, declarative constraints, and DB triggers.
3. **Route true static SQL AST analysis behind `PgQueryParserPort` (`libpg_query`)** when callers opt in to parser-backed checks.
4. **Document raw SQL escape hatches honestly:** `expr.sql(codec)` and `unsafeSql(scope, sql, codec)` are explicitly capability-enveloped escape hatches, not statically sandboxed SQL subsets.

### Enforcement / Boundary Rules
- PRs adding regexes, keyword lists, or lexer heuristics to `sql-fragment-check.ts`, `compile-cte.ts`, or `format-sql.ts` are rejected unless fixing a concrete bug in existing behavior.
- Any new static SQL inspection must consume `PgQueryParserPort` (`libpg_query`) or run directly against PostgreSQL's own parser/catalog (`pg_catalog`).

---

## ADR-002 — Replace Dual Hand-Authored Schema Mirroring & Heuristic PL/pgSQL Body Checks with Reference-DB Catalog Oracle + Compact Semantic Overlay

**Status:** Accepted

### Context (Empirical Evidence)
In the 17-table Anti-Todo Rosetta evaluation ([ROSETTA-REPORT.md](ROSETTA-REPORT.md)):
- Hand-mirroring the domain in TypeScript (`examples/anti-todo/src/graph/*`) required **1,897 LOC** on top of **3,892 LOC** of plain SQL migrations (`examples/anti-todo/sql/0001..0004`) — down from 2,821 LOC even after policy synthesizers.
- Tier 2 planted catalog-drift detection proved the value of deep catalog verification (**5/5** caught by `pgcanon` vs. **3/5** by Drizzle's hand-written meta-test, **2/5** by `raw-pg`, and **0/5** by TypeORM) — yet building `F2` also exposed a self-inflicted mirroring gap where `tenants_last_owner` lived in `graph.spec.invariants` rather than `tables.tenants.checks`.
- Adversarial audits confirmed that checking PL/pgSQL function bodies via keyword regexes produces both false confidence and false positives.

### Structural Ceiling
Maintaining a second full schema mirror in TypeScript duplicates source-of-truth DDL without eliminating SQL migrations. Worse, scanning Turing-complete PL/pgSQL bodies with keyword regexes is trivially bypassable and creates an unbounded whack-a-mole maintenance loop.

### Decision
1. **Make `verifyAgainstReference(live, reference, { overlay })` and CLI `pgcanon diff` the primary verification architecture.**
   - Introspect the live database's raw `pg_catalog` snapshot (`introspectCatalogRaw`) and diff it (`diffCatalogSnapshots`) directly against a freshly migrated ephemeral reference database of the same PostgreSQL major.
   - Compare tables (including partition keys), partitions (including partition bounds), columns, defaults, constraints, indexes, triggers, deparsed RLS policies + `pg_depend` proof-function dependencies, grants, roles, and **canonicalized `pg_get_functiondef` SHA-256 digests** (capturing signature, volatility, `SECURITY DEFINER`, `SET search_path`, and body while preserving significant literal whitespace; falling back to normalized `prosrc` only when `pg_get_functiondef` is unavailable — zero keyword-regex body guessing).
2. **Pair the reference oracle with a compact ~50–120 LOC `SemanticOverlay` (`defineOverlay` / `verifyOverlay`).**
   - Declare **only** properties PostgreSQL's catalog cannot infer from DDL alone:
     - `scope`
     - `lifecycle`
     - `visibleTo`
     - `sensitive`
     - `companionOf`
     - `invariants`
     - `lockOrder`
     - `receipts`
3. **Retain `defineGraph` + `verifySchema` + `emitCatalogGuards`** for the existing Anti-Todo suite and teams choosing the full-kernel contract, **while stopping all new heuristic PL/pgSQL body checks.**

### Enforcement / Boundary Rules
- `catalog-diff.ts` and `overlay.ts` remain pure, zero-I/O modules (no `pg` imports, deterministic diff output).
- Do not add new regex/keyword heuristics inspecting PL/pgSQL bodies; drift detection compares canonicalized `pg_get_functiondef` SHA-256 digests (with `prosrc` fallback) against the reference database migrated from source-controlled SQL.
- Do not require a full TypeScript `Graph` mirror to adopt `@pgcanon/verify`.

---

## ADR-003 — Freeze `Projection` / `expr` AST DSL as an Optional Companion

**Status:** Accepted

### Context (Empirical Evidence)
Our own live PostgreSQL 18.7 Rosetta benchmark ([ROSETTA-REPORT.md](ROSETTA-REPORT.md)) showed that Drizzle 0.45.4's Relational Query Builder (`db.query.*`) already matches single-query read round-trip parity across all five read scenarios (`R1–R5`: **6 body queries** total — `1 + 1 + 1 + 2 + 1` — identical to both `raw-pg` and `pgcanon`). The genuine differentiators uncovered in reads were codec precision (`bigint > 2^53 - 1` truncating `9007199254740993777` to `9007199254740994048` inside `json_build_array`, mismatched `timestamptz` formats), unsound reverse-`one()` nullability, and missing `COLLATE "C"` nested ordering — **not** the lack of a bespoke TypeScript `SELECT` builder.

### Structural Ceiling
Expanding a custom TypeScript SQL AST to chase full PostgreSQL `SELECT` expressiveness multiplies type-level instantiation cost and compiler edge cases while perpetually covering only a fraction of SQL syntax that mature query builders, `sqlc`, views, and raw SQL already express.

### Decision
1. **Freeze `@pgcanon/kernel/projection`** (`ast.ts`, `expr.ts`, `projection*.ts`, `compile-projection-*.ts`) at its current tested surface as an **optional companion**.
2. **Do not add** window functions, recursive CTE builders, `UNION`/`INTERSECT`/`EXCEPT` builders, or general-purpose query-builder clauses.
3. Complex reads stay in plain PostgreSQL (`WITH (security_invoker = true)` views, allowlisted `definerRead` functions, Drizzle RQB, Kysely, `sqlc`, or raw `pg`) with canonical codecs applied at the boundary.

### Enforcement / Boundary Rules
- Only strict correctness fixes are permitted inside `ast.ts`, `expr.ts`, `projection*.ts`, and `compile-projection-*.ts`.
- Neither `@pgcanon/tx` nor `@pgcanon/verify` may have runtime imports of `Projection` / `expr` AST modules.

---

## ADR-004 — Freeze `rosetta/` as a Completed Historical 4-Way Benchmark

**Status:** Accepted

### Context (Empirical Evidence)
`rosetta/` (`classic-orm` / TypeORM 0.3.28, `drizzle-triggers` / Drizzle 0.45.4, `raw-pg`, and `pgcanon`) completed all planned Tiers 1, 2, and 3 against live PostgreSQL 18.7, with full round-trip, LOC, `tsc` instantiation, and planted catalog-drift numbers published in [ROSETTA-REPORT.md](ROSETTA-REPORT.md). Total round-trips settled at `91` (TypeORM), `83` (Drizzle RQB), `75` (`raw-pg`), and `76` (`pgcanon`, including the explicit `W4` `export_seal` advisory lock), with Tier 2 drift detection at `0/5`, `3/5`, `2/5`, and `5/5`.

### Structural Ceiling
Keeping four full 17-table application implementations at feature parity imposes an $O(4 \times N)$ maintenance sink whose empirical thesis is already answered.

### Decision
1. **Freeze `rosetta/`** as a completed historical benchmark artifact.
2. Perform only minimal maintenance when a shared harness contract or test runner breaks.
3. Ground future validation in **real external/composable adoption** of `@pgcanon/tx`, `@pgcanon/verify`, and `@pgcanon/pgtest` rather than adding ORM baselines or expanding Anti-Todo scenarios.

### Enforcement / Boundary Rules
- Do not add new ORM/query-builder baselines or expand `AntiTodoPort` scenarios inside `rosetta/`.
- Treat `docs/ROSETTA-REPORT.md` as the frozen empirical record for the 4-way comparison.

---

## ADR-005 — Unbundle into Composable PostgreSQL Custody, Execution & Concurrency Layers

**Status:** Accepted

### Context (Empirical Evidence)
Rosetta proved where the real moat lives — and where it does not:
- Hand-written transaction/scope/retry/receipt envelope glue consumed **331 LOC** (TypeORM), **336 LOC** (Drizzle), and **529 LOC** (`raw-pg`), while `@pgcanon/kernel` reduced that operational glue to **0 LOC** in application code.
- Even well-engineered Drizzle/raw-`pg` baselines missed **2–3 of 5** realistic catalog regressions, lacked automatic `40001`/`40P01` retry loops, lacked `CommitUnknown` socket-drop handling, and dropped to raw SQL for `sink` column-level `INSERT`s and precision codecs.
- Forcing teams to discard Drizzle, Kysely, `sqlc`, or raw `pg` just to gain those guarantees creates unnecessary adoption friction.

### Structural Ceiling
A monolithic "replace your entire ORM" package bundles high-value, low-coupling PostgreSQL custody primitives with an optional AST read DSL, discouraging incremental adoption and coupling verification/execution bundles to AST code they never execute.

### Decision
Unbundle `pgcanon` into physically separated workspace packages that **wrap** Drizzle, Kysely, `sqlc`, or raw `pg`:

| Package / Subpath | Primary Exports | Dependency Constraint | Status |
|---|---|---|---|
| **`@pgcanon/core`** | Tiny leaf package: `driver`, zero-cast `asPgClient` returning `pg.PoolClient`, single module-private `WeakSet` scope brand in `scopes`, lossless `codecs` / `codec-shape` / `canonical-json`, `errors`, `hash`, `sql-ident` / `ParamCollector`, `sql-lex`, `standard-schema`, shared types | Depends only on `pg`; zero I/O in pure modules; sole owner of the `WeakSet` scope brand | Active primary leaf |
| **`@pgcanon/tx`** | Lean, `Graph`-free execution & custody: `withScope` (whose `tx.pgClient` wraps the guarded connection via `asPgClient` for zero-cast Drizzle/Kysely/`sqlc`/`pg` with in-flight leak tracking & manual tx/role-control blocking), `createTxRunner`, `asPgClient`, `acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`, `defineQueue` / `queueFromOverlay` / `claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`, `exec-scope`, `exec-receipts`, re-exported core primitives | Depends **only** on `@pgcanon/core` + `pg`; **zero** `Graph`, `Projection`, `Transition`, `atomic`, `format-sql`, `sql-fragment-check`, or `exec-read` imports | Active primary surface (published) |
| **`@pgcanon/verify`** | Lean, `Graph`-free verification & bootstrap: `verifyAgainstReference`, `loadSqlMigrationsFromDir`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `defineOverlay`, `verifyOverlay`, `emitOverlayPolicyStubs`, `emitBootstrapSql`, `emitTenantEntrySql`, `verifyRuntimeContract`, plus executable **`pgcanon` bin** (`diff`, `bootstrap`, `stubs`) | Depends **only** on `@pgcanon/core` + `pg`; **zero** `Graph`, `Projection`, `verifySchema`, `emitCatalogGuards`, `scaffoldGraph`, or `reconcileCounters` imports; pure `catalog-diff.ts` / `overlay.ts` / `overlay-stubs.ts` | Active primary surface (published) |
| **`@pgcanon/pgtest`** | Standalone concurrency harness: `STRATEGY FILE_COPY` template DB cloning (`prepareTemplateDatabase`, `cloneTemplateDatabase`), deterministic 2-connection `pg_blocking_pids()` / `pg_locks` harness (`createBarrier`, `getBackendPid`, `waitUntilBlockedBy`, `inspectActiveLocks`), PgBouncer helper | Depends **only** on `@pgcanon/core` + `pg`; test-only harness, zero mocks, zero PGlite | Active primary surface (published) |
| **`@pgcanon/kernel`** | Full-kernel internal umbrella: `Graph`, `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, subpath re-exports (`@pgcanon/kernel/tx`, `@pgcanon/kernel/verify`, `@pgcanon/kernel/pgtest`), frozen `@pgcanon/kernel/projection`, and **`pgcanon-kernel` bin** (all 6 CLI commands: `diff`, `bootstrap`, `stubs`, `scaffold`, `verify`, `guards`) with zero bin collision | Depends on `@pgcanon/{core,tx,verify,pgtest}` + `pg`; permanently `"private": true` per ADR-007; `/projection` frozen per ADR-003 | Internal workspace suite (private) |

### Enforcement / Boundary Rules
- `@pgcanon/core` is the sole owner of the module-private `WeakSet` scope brand so capability tokens validate cleanly across `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel` without duplication.
- `@pgcanon/tx` depends only on `@pgcanon/core` + `pg` and must not import `Graph`, `Projection`, `Transition`, `atomic`, `format-sql`, `sql-fragment-check`, or `exec-read`.
- `@pgcanon/verify` depends only on `@pgcanon/core` + `pg` and must not import `Graph`, `Projection`, `verifySchema`, `emitCatalogGuards`, `scaffoldGraph`, or `reconcileCounters`; `catalog-diff.ts` and `overlay.ts` perform zero I/O.
- `@pgcanon/pgtest` depends only on `@pgcanon/core` + `pg`.
- `withScope` hands callers `tx.pgClient` typed natively as `pg.PoolClient` by wrapping its guarded transaction connection with `asPgClient` (zero `as never` casts for `drizzle(tx.pgClient, { schema })`, Kysely, or raw `pg`); the guarded connection tracks in-flight queries to detect post-callback leaks and blocks manual `BEGIN`/`COMMIT`/`ROLLBACK` transaction control so operation-owned transaction invariants remain intact, while standalone `asPgClient(conn)` is the thin `pg.PoolClient` adapter over any `PgConnection`.
- Keep zero runtime validation dependencies (Standard Schema remains type-only) and keep `PgDriver` thin with per-query raw-text `types` overrides on pgcanon-managed queries (never global `pg.types.setTypeParser` and never overriding pool-wide parsing for caller `tx.pgClient` / `queryRaw` queries).

---

## ADR-006 — Published Packages Support PostgreSQL 15+; the Private Kernel Stays on 18+

**Status:** Accepted (amended 2026-12-21; the original decision kept everything on PostgreSQL 18+)

### Context (Empirical Evidence)
The 18+ floor kept the design focused until the first release. It also excluded hosts that do not offer 18 (Supabase ships 15 and 17). An inventory showed the four published packages needed PostgreSQL 18 only for `uuidv7()` defaults, `pg_get_acl()`, `pg_constraint.conenforced`, and `file_copy_method`, all of which have equivalents or can be omitted. PostgreSQL 15 is the floor because `UNIQUE NULLS NOT DISTINCT`, `security_invoker` views, and `STRATEGY FILE_COPY` first appear there.

### Decision
1. **`@pgcanon/{core,tx,verify,pgtest}` support PostgreSQL 15 and newer.** `@pgcanon/kernel`, `examples/anti-todo`, and `rosetta/` stay on 18+ (`MERGE ... RETURNING`, `RETURNING OLD/NEW`).
2. **Prefer one SQL text that works everywhere over a branch.** Where servers really differ, `packages/core/src/pg-capabilities.ts` is the only place that maps a version to named capabilities; other modules read a capability, never a version number:

| Feature | From | Below that version |
|---|---|---|
| Per-grant `INHERIT` / `SET` on role membership | 16 | Reported from the member's `rolinherit`; `SET` is always allowed |
| `transaction_timeout` | 17 | Not pinned; `verifyRuntimeContract` reports the warning `KERNEL_TRANSACTION_TIMEOUT_UNAVAILABLE` |
| `MAINTAIN` privilege | 17 | Not checked, because it cannot be granted |
| `NOT ENFORCED` constraints (`conenforced`) | 18 | Every constraint is enforced |
| `file_copy_method = clone` | 18 | Template clones use plain `STRATEGY FILE_COPY` |

3. **Compare catalogs only within one major.** Majors store the same schema differently (18 adds a `NOT NULL` row to `pg_constraint`), so a cross-major diff reports false drift. `verifyAgainstReference` and `diffCatalogSnapshots` fail with `PGCANON_PG_MAJOR_MISMATCH`, before any reference database is created.

### Weaker Guarantees on Older Majors
- **15 and 16:** the server cannot bound a transaction's total duration. `statement_timeout`, `lock_timeout`, and `idle_in_transaction_session_timeout` still apply. We did not add a client-side deadline: it could not cover time spent inside the server.
- **15:** role inheritance is a property of the member, not of each grant, and only a superuser can create a `BYPASSRLS` role, unless the host allows it.

### Enforcement / Boundary Rules
- `pnpm test` runs on 18; `pnpm test:compat` runs the published-package suites on 15, 16, 17, and 19. `pnpm release:check` runs both.
- Do not add a version check outside `pg-capabilities.ts`, except the bootstrap SQL's own floor check and server-side feature test.
- Drop a major when the PostgreSQL project stops supporting it (15: November 2027).

---

## ADR-007 — Keep `@pgcanon/kernel` Permanently Private as an Internal Reference & Verification Suite

**Status:** Accepted

### Context (Empirical Evidence)
After unbundling `@pgcanon/{core,pgtest,tx,verify}` (ADR-005), `@pgcanon/kernel` holds ~59% of the workspace's implementation lines — dominated by the full-`Graph` `Transition` compiler, `atomic`, `verifySchema`, `emitCatalogGuards`, `scaffoldGraph`, and frozen `@pgcanon/kernel/projection` / `sql-fragment-check.ts` surfaces (ADR-001 through ADR-003). External PostgreSQL teams adopting `pgcanon` alongside Drizzle, Kysely, `sqlc`, or raw `pg` need the lean composable toolkit (`@pgcanon/{core,pgtest,tx,verify}`), not a second full schema-mirroring ORM surface.

### Decision
1. **Publish only `@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/tx`, and `@pgcanon/verify`** in lockstep, always at the same version ([RELEASING.md](RELEASING.md)).
2. **Keep `@pgcanon/kernel` permanently `"private": true`** as an internal monorepo reference and verification suite (alongside `examples/*` and `rosetta/suite`), enforced by `scripts/release.mjs`.
3. **Keep public READMEs, CLI help, and published package manifests free of pointers directing external users to `@pgcanon/kernel` or `pgcanon-kernel`.**
4. Revisit publishing any subset of `@pgcanon/kernel` only if concrete external demand emerges for full-`Graph` `Transition`s.

---

## ADR-008 — Non-UUID Scope Identity IDs (`text` / `bigint`) with `uuid` Default

**Status:** Proposed (Design Spike)

See [ADR-008-NON-UUID-SCOPE-IDS.md](ADR-008-NON-UUID-SCOPE-IDS.md) for the full proposal evaluating `text` (prefixed ULIDs / opaque tokens for applications whose primary keys are `TEXT`) and `bigint` (`int8`) scope identity IDs across `{ tenant, user, actor }` while keeping `uuid` as the default. `0.2.3` ships only the pure `@pgcanon/core` `ScopeId` canonicalizer and framing spike (`scope-id.ts`) with zero runtime SQL changes; full `bootstrap`/`tx`/`verify` rollout (including length-prefixed `receiptAdvisoryKey` framing) is targeted for `0.3.0`.
