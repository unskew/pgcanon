# House Style

`pgcanon` is a **PostgreSQL toolkit (15+) and reference kernel (18+)** meant to be read in an afternoon and trusted in production. Its house style is a deliberate syncretism:

- **Kysely** — pure, DB-free AST compilation and strict quarantine of complex TypeScript type helpers.
- **Ecto** — plain immutable descriptors passed to explicit runners, zero ambient singletons, and actionable diagnostics.
- **TigerStyle / SQLite / `opusapps`** — fail-closed compiler assertions, bounded explicit concurrency, deterministic isolation testing with negative controls, and planted-violation self-tests.
- **Flat Functional TypeScript (`esbuild` / Valibot)** — tagged unions, exhaustive `switch`, plain `async/await`, zero `Proxy`/decorator magic, and minimal runtime dependencies.

---

## 1. Module Boundaries: Composable Layers, Pure Core & Thin `PgDriver` Shell

Keep compilation and diffing strictly separated from I/O, and keep execution/verification strictly decoupled from the frozen read-projection AST (see [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md), ADR-001 through ADR-007). Budget modules for readability (excluding `types/` and tests):

- **Strict physical package boundaries (`@pgcanon/{core,tx,verify,pgtest}` + internal private `@pgcanon/kernel`):**
  - **`@pgcanon/core`** is the tiny leaf package (depends only on `pg`) holding `driver`, zero-cast `asPgClient` returning `pg.PoolClient`, lossless `codecs` / `codec-shape` / `canonical-json`, `contracts`, `errors`, `hash`, `sql-ident` / `ParamCollector`, `sql-lex`, `standard-schema`, shared types, and the **sole** module-private `WeakSet` scope brand in `scopes`.
  - **`@pgcanon/tx`** depends **only** on `@pgcanon/core` + `pg` and has **zero** `Graph`, `Projection`, `Transition`, `atomic`, `format-sql`, `sql-fragment-check`, or `exec-read` dependencies.
  - **`@pgcanon/verify`** depends **only** on `@pgcanon/core` + `pg`, has **zero** `Graph`, `Projection`, `verifySchema`, `emitCatalogGuards`, `scaffoldGraph`, `reconcileCounters`, or `catalog-deparse` dependencies, and owns the **`pgcanon` bin** (`diff`, `bootstrap`, `stubs`).
  - **`@pgcanon/pgtest`** depends **only** on `@pgcanon/core` + `pg`.
  - **`@pgcanon/kernel`** is the permanently private full-kernel workspace suite (ADR-007) depending on `@pgcanon/{core,tx,verify,pgtest}` + `pg`: holds `Graph`, `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, `reconcileCounters`, `scaffoldGraph`, frozen `@pgcanon/kernel/projection`, and the workspace-only **`pgcanon-kernel` bin** (all 6 CLI commands: `diff`, `bootstrap`, `stubs`, `scaffold`, `verify`, `guards`) with zero bin collision.
  - `withScope` exposes `tx.pgClient` via `asPgClient` typed natively as `pg.PoolClient` (zero casts for `drizzle(tx.pgClient, { schema })`), tracking in-flight queries to flag post-callback leaks and blocking manual `BEGIN`/`COMMIT`/`ROLLBACK` transaction control.
- **Pure core (`ast`, `compile-*`, `format-sql`, `codecs`, `codec-shape`, `canonical-json`, `sql-ident`, `sql-lex`, `catalog-diff`, `overlay`):**
  - **Zero `pg`, crypto, or I/O imports.** Pure functions taking immutable specs/snapshots + values and returning deterministic outputs (`{ sql, params, decode, plan }` or structured diff/overlay reports; hashing runs in the shell or SQL `sha256()`, while canonical serialization with explicit key-order, `bigint`, and `PgInstant` rules stays pure).
  - Enables pure golden `.sql` snapshot and catalog-diff unit testing without booting PostgreSQL.
- **Frozen regex/heuristic SQL analyzers (ADR-001, ADR-002):**
  - Do **not** add new regex or token-scanning SQL grammar heuristics to `sql-fragment-check.ts`, `compile-cte.ts` SQL-extraction regexes, or `format-sql.ts` raw-SQL heuristics (strict bug fixes only). Static SQL AST checks belong behind `PgQueryParserPort` (`libpg_query`), and real security boundaries are enforced in PostgreSQL (column-level `REVOKE SELECT`, views/roles, `SET TRANSACTION READ ONLY`, triggers/constraints).
  - Do **not** add new heuristic PL/pgSQL body checks; compare canonicalized `pg_get_functiondef` SHA-256 digests (`prosrc` fallback) against a freshly migrated reference database of the same major via `diffCatalogSnapshots` / `verifyAgainstReference`.
- **Thin I/O shell (`driver`, `scopes`, `exec-*`, `catalog-introspect`, `verify-schema`, `emit-guards`, `testing`):**
  - All database I/O goes through a thin `PgDriver` port (shipping `createPgDriver` and `fromPgPool` adapters with per-query raw-text `types` overrides on pgcanon-managed queries — **forbidding** global `pg.types.setTypeParser` and keeping `tx.pgClient` / `queryRaw` on standard `pg` parsing — and ready for pipelining drivers).
  - No ambient or global database singletons; drivers and scope descriptors are always passed explicitly. (`tx-nesting.ts` uses `AsyncLocalStorage` only to reject nested transactions, never to look up a connection.)
- **Quarantined TypeScript type gymnastics (`types/*.ts`):**
  - Keep conditional/mapped type machinery in small, documented helper files covered by `expectTypeOf` tests and a concrete `tsc --extendedDiagnostics` instantiation budget (`<= 250k` instantiations / `<= 2.5s` check time on a synthetic 200-table graph).
  - Runtime compiler functions should read like textbook TypeScript.

## 2. Data Representation, Branding & Error Discipline

- **Plain data over class hierarchies:** Prefer `readonly` interfaces and tagged unions (`{ kind: "..." }`) with exhaustive `switch` checks (`assertNever`). Avoid inheritance trees, decorators, `reflect-metadata`, and `Proxy` traps.
- **Plain `async/await` + discriminated-union results (no Effect/monad runtime):**
  - **Expected domain & operational outcomes return typed values:** `applied` | `replayed` | `rejected` (`InvalidInput`, `NotFound`, `Forbidden`, `StaleVersion`, `GuardFailed`, `ConstraintViolation`, `IdempotencyConflict`, `Contended`, `TimedOut` [`57014` | `25P03` | `25P04`], `CommitUnknown`).
  - **Programmer bugs and security invariant breaches throw loudly:** unclassified tables, unguarded AST nodes, `TENANT_ALREADY_ENTERED` (`PGC01`), concurrent/post-commit tx reuse, or unmapped unexpected SQLSTATEs.
- **Right branding for each role:**
  - Use **`Symbol.for("pgcanon/...")`** for sentinel error classes (surviving bundler duplication).
  - Use a **module-private `WeakSet`** owned exclusively by `@pgcanon/core` for capability/scope tokens (never globally forgeable via `Symbol.for`), so scope descriptors validate cleanly across `@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`, and `@pgcanon/kernel` while failing loudly if duplicate `@pgcanon/core` copies interact.
- **No external I/O inside transaction runners:** Input validation runs **before `BEGIN`**; `decide()` is strictly synchronous and deterministic (receiving DB-sourced `now` and kernel UUIDv7 `newId`); role defaults (`ALTER ROLE ... SET`) establish `lock_timeout`, `statement_timeout`, `transaction_timeout`, and `idle_in_transaction_session_timeout` (tightened per operation via `SET LOCAL` when needed).
- **Short, cohesive files:** Target ~150–350 LOC per module, starting with a 2–4 line comment stating the module's core invariant.
- **Minimal runtime dependencies:** Zero validation library dependency in the kernel (Standard Schema is type-only; examples/apps may use Zod or any Standard Schema library). Only `pg` in the default driver adapter.

## 3. Fail Closed at All Three Layers

Never trust TypeScript types alone (`as any` happens, and consumers control their own `tsconfig`):

1. **Static TS layer:** Kernel compiles with `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true` — **while emitted `.d.ts` types and runtime patch builders stay 100% sound even when consumers turn `exactOptionalPropertyTypes` off** (always omitting `undefined` at runtime and asserting zero `undefined` values ever reach driver bind parameters, where `pg` coerces `undefined` to SQL `NULL`). `appendOnly` and `appendOnlyWithRetention` tables omit `update`/`delete` from their TS write surface.
2. **Compiler assertion layer (checked right before SQL formatting):**
   - Every `tenant`, `principal`, or `system` table reference (root or nested `LATERAL`) carries its compiled visibility predicate.
   - No `UPDATE`, `DELETE`, `ON CONFLICT DO UPDATE`, `MERGE`, or row-locking (`FOR ...`) AST node (including effects returned by `decide()`) targets an `appendOnly` or `appendOnlyWithRetention` table.
   - No `RETURNING` clause emitted on `sink` table inserts (`app_web` has `INSERT` only, no `SELECT`).
   - No sibling CTE reads a table modified by another CTE in the same statement.
   - Whitelist codecs enforced on **every** column, aggregate, `expr.sql(codec)` fragment, and `Transition` output shape; canonical `PgInstant` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) emitted identically at top level and inside JSON; `count(*)::text` inside JSON.
   - Unauthorized roles/capabilities blocked from referencing `visibleTo`-gated columns anywhere outside an explicitly masked `SELECT` (authorized roles may filter/sort/aggregate gated columns, with SQL role masks guarding against mid-request demotion).
   - Every parameter carries an explicit `$n::type` cast (preventing `42P18` and non-implicit `int4`→`smallint` call failures), no `undefined` parameter exists, every identifier/alias is `<= 63` bytes and unique, SQL grammar productions (`COALESCE`, `NULLIF`, `GREATEST`, `LEAST`, multi-arg `UNNEST`, `CURRENT_USER`) are never `pg_catalog.`-qualified, wide JSON objects use `to_json(subselect)` (preserving key order past 50 fields / 100 `json_build_object` args), and bulk writes / multi-column batched joins use `unnest(...)` arrays (avoiding the 65,535 bind limit and composite-key cross-pair false matches).
   - Every locking CTE is fully consumed; anchored/idempotent paths emit `BEGIN ISOLATION LEVEL READ COMMITTED`; multi-row/peer/bulk locks run via dedicated `SELECT ... ORDER BY ... FOR ...` in FK/anchor + declared `lockOrder` DAG order (`COLLATE "C"` on text keys only, never `uuid`); lock strength respects PG non-partial unique key columns; `scopeLock` asserts exactly 1 locked row; `SET CONSTRAINTS ALL IMMEDIATE` runs once at end of `preview()` (never mid-`atomic`).
3. **PostgreSQL catalog layer:** Primary verification runs `verifyAgainstReference(live, reference, { overlay })` (CLI `pgcanon diff`) diffing live `pg_catalog` snapshots (including partition keys/bounds, `pg_depend` policy proof dependencies, and canonicalized `pg_get_functiondef` SHA-256 digests with `prosrc` fallback) against a freshly migrated PG 18 reference DB paired with a compact `SemanticOverlay` (`defineOverlay` / `verifyOverlay`). For full-kernel graphs, `verifySchema(clientOrPool, graph, { mode })` continues to run with `SET LOCAL search_path = pg_catalog`, verifying the complete permissive/`AS RESTRICTIVE` policy matrix, `has_table_privilege`/`has_any_column_privilege`/`has_function_privilege`, `pg_default_acl`, `pg_parameter_acl`, `pg_get_acl()`, `tgenabled IN ('O','A')`, `indisvalid AND indisready`, `convalidated` + PG 18 `conenforced`, tenant PKs `(tenant_id, id)`, composite FKs, `ALTER ROLE ... SET`, `SECURITY DEFINER` `search_path = pg_catalog, app, pg_temp`, and `pg_class.reloptions` `security_invoker=true`.

## 4. Glass-Box SQL, Tracing & Diagnostics

- **Semantic SQL identifiers only:** Emit human-authored CTE and alias names (`target_member`, `evaluated`, `guard_not_last_owner`, `proposal_lines`) — never `t0_c1` or random suffixes.
- **Deterministic formatting & observability:** Prefix every query with `/* pgcanon:op=<name> */`, set `SET LOCAL application_name`, redact `sensitive: true` codec params in traces by default, and report `envelopeRoundTrips` separately from `bodyRoundTrips` (treating body query counts as reported metrics, never forcing unsafe single-statement shapes).
- **Actionable diagnostics:** Every `verifySchema` failure or compiler assertion must print the exact table/constraint/index/function involved and the concrete remediation SQL.

## 5. Testing Discipline

- **Version differences live in one place:** only `packages/core/src/pg-capabilities.ts` maps a server version to features; everything else reads a named capability. Run `pnpm test:compat` after changing catalog queries, bootstrap SQL, or queue SQL.
- **Zero repository mocks:** Test pure `lockedTransition.decide()` directly (<1ms), golden-test pure compiler output, and run DB tests against **cloned real PostgreSQL template databases (`CREATE DATABASE ... STRATEGY FILE_COPY`, with `file_copy_method = clone` on 18+)** with real commits and distinct runtime/definer roles (reserving savepoint rollback strictly for single-statement read tests, and using throwaway clones for non-transactional plants like `CREATE INDEX CONCURRENTLY`).
- **Deterministic concurrency + negative controls:** Prove every lock/invariant claim with deterministic 2-connection schedules synchronized via `pg_blocking_pids()` on **direct connections** plus a **negative control** proving an unanchored variant reliably fails, asserting **zero `40P01` client errors** (retries **off**), `pg_locks` non-blocking proof for `FOR SHARE`, 50-worker smoke bursts, and a separate transaction-mode PgBouncer lane.
- **Realistic plan verification:** Assert `EXPLAIN` plan properties (index use, no large seq scans, `MERGE` vs. 3-step cost, RLS non-`LEAKPROOF` search via `search_owner`) under `app_web` after `ANALYZE` at realistic skewed volume, under both `force_custom_plan` and `force_generic_plan`.
