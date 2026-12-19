# House Style

`pgcanon` is a **PostgreSQL 18+ reference kernel** meant to be read in an afternoon and trusted in production. Its house style is a deliberate syncretism:

- **Kysely** — pure, DB-free AST compilation and strict quarantine of complex TypeScript type helpers.
- **Ecto** — plain immutable descriptors passed to explicit runners, zero ambient singletons, and actionable diagnostics.
- **TigerStyle / SQLite / `opusapps`** — fail-closed compiler assertions, bounded explicit concurrency, deterministic isolation testing with negative controls, and planted-violation self-tests.
- **Flat Functional TypeScript (`esbuild` / Valibot)** — tagged unions, exhaustive `switch`, plain `async/await`, zero `Proxy`/decorator magic, and minimal runtime dependencies.

---

## 1. Module Boundaries: Pure Core, Thin `PgDriver` Shell

Keep compilation strictly separated from I/O, budgeted per module for readability (excluding `types/` and tests):

- **Pure compiler core (`ast`, `compile-projection`, `compile-transition`, `format-sql`, `codecs`, `canonical-json`):**
  - **Zero `pg` or crypto/I/O imports.** Pure functions taking immutable specs + values and returning `{ sql, params, decode, plan }` (hashing runs in the shell or SQL `sha256()`, while canonical serialization with explicit `bigint`/`PgInstant` rules stays pure).
  - Enables pure golden `.sql` snapshot testing without booting PostgreSQL.
- **Thin I/O shell (`driver`, `scopes`, `exec`, `verify-schema`, `emit-guards`, `testing`):**
  - All database I/O goes through a ~25-line `PgDriver` port (shipping a default `pg` adapter with per-pool raw-text `types` overrides — **forbidding** global `pg.types.setTypeParser` — and ready for pipelining drivers).
  - No ambient or global database singletons; pools/drivers and scope descriptors are always passed explicitly.
- **Quarantined TypeScript type gymnastics (`types/*.ts`):**
  - Keep conditional/mapped type machinery in small, documented helper files covered by `expectTypeOf` tests and a `tsc --extendedDiagnostics` instantiation budget on a synthetic 200-table graph.
  - Runtime compiler functions should read like textbook TypeScript.

## 2. Data Representation, Branding & Error Discipline

- **Plain data over class hierarchies:** Prefer `readonly` interfaces and tagged unions (`{ kind: "..." }`) with exhaustive `switch` checks (`assertNever`). Avoid inheritance trees, decorators, `reflect-metadata`, and `Proxy` traps.
- **Plain `async/await` + discriminated-union results (no Effect/monad runtime):**
  - **Expected domain & operational outcomes return typed values:** `applied` | `replayed` | `rejected` (`InvalidInput`, `NotFound`, `Forbidden`, `StaleVersion`, `GuardFailed`, `ConstraintViolation`, `IdempotencyConflict`, `Contended`, `TimedOut`, `CommitUnknown`).
  - **Programmer bugs and security invariant breaches throw loudly:** unclassified tables, unguarded AST nodes, `TENANT_ALREADY_ENTERED`, concurrent/post-commit tx reuse, or unmapped unexpected SQLSTATEs.
- **Right branding for each role:**
  - Use **`Symbol.for("pgcanon/...")`** for sentinel error classes (surviving bundler duplication).
  - Use a **module-private `WeakSet`** for capability/scope tokens (never globally forgeable via `Symbol.for`), failing loudly if duplicate kernel copies interact.
- **No external I/O inside transaction runners:** `decide()` is strictly synchronous and deterministic (receiving injected `now` and `newId`); capability runners set `SET LOCAL lock_timeout`, `statement_timeout`, `transaction_timeout`, and `idle_in_transaction_session_timeout` by default.
- **Short, cohesive files:** Target ~150–350 LOC per module, starting with a 2–4 line comment stating the module's core invariant.
- **Minimal runtime dependencies:** Only `pg` (in the default driver adapter) and Standard Schema-compatible validation (e.g., `zod`).

## 3. Fail Closed at All Three Layers

Never trust TypeScript types alone (`as any` happens, and consumers control their own `tsconfig`):

1. **Static TS layer:** Kernel compiles with `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true` — **while emitted `.d.ts` types and runtime patch builders stay 100% sound even when consumers turn `exactOptionalPropertyTypes` off** (always omitting `undefined` at runtime and asserting zero `undefined` values ever reach driver bind parameters, where `pg` coerces `undefined` to SQL `NULL`). `appendOnly` and `appendOnlyWithRetention` tables omit `update`/`delete` from their TS write surface.
2. **Compiler assertion layer (checked right before SQL formatting):**
   - Every `tenant`, `principal`, or `system` table reference (root or nested `LATERAL`) carries its compiled visibility predicate.
   - No `UPDATE`, `DELETE`, `ON CONFLICT DO UPDATE`, `MERGE`, or row-locking (`FOR ...`) AST node (including effects returned by `decide()`) targets an `appendOnly` or `appendOnlyWithRetention` table.
   - Whitelist codecs enforced on **every** column, aggregate, and `expr.sql(codec)` fragment (no untyped `expr.sql<T>`).
   - No reference to a `visibleTo`-gated column anywhere outside an explicitly masked `SELECT` (blocked in `WHERE`, `ORDER BY`, `GROUP BY`, aggregates, join keys, and cursors).
   - Every parameter carries an explicit `$n::type` cast (preventing `42P18`), no `undefined` parameter exists, every identifier/alias is `<= 63` bytes and unique, `json_build_object` calls stay `<= 100` arguments (splitting wider objects), and bulk writes use `unnest(...)` arrays (avoiding the 65,535 bind limit).
   - Every locking CTE is fully consumed; anchored paths emit `BEGIN ISOLATION LEVEL READ COMMITTED` and assert `scopeLock` locks exactly 1 row; lock sets follow FK/anchor topological order (never alphabetical `(table, key)`).
3. **PostgreSQL 18+ catalog layer:** `verifySchema(clientOrPool, graph, { mode })` enforces exact `AS RESTRICTIVE` + bridge policies, `tgenabled IN ('O','A')`, `indisvalid AND indisready` + index defs, `convalidated` + PG 18 `conenforced`, tenant-composite FKs, privilege/owner/definer checks, and `pg_class.reloptions` `security_invoker=true` — self-tested via planted-violation rollbacks.

## 4. Glass-Box SQL, Tracing & Diagnostics

- **Semantic SQL identifiers only:** Emit human-authored CTE and alias names (`target_member`, `evaluated`, `guard_not_last_owner`, `proposal_lines`) — never `t0_c1` or random suffixes.
- **Deterministic formatting & observability:** Prefix every query with `/* pgcanon:op=<name> */`, set `SET LOCAL application_name`, redact `sensitive: true` codec params in traces by default, and report `envelopeRoundTrips` separately from `bodyRoundTrips`.
- **Actionable diagnostics:** Every `verifySchema` failure or compiler assertion must print the exact table/constraint/index involved and the concrete remediation SQL.

## 5. Testing Discipline

- **Zero repository mocks:** Test pure `lockedTransition.decide()` functions directly (<1ms), golden-test pure compiler output, and run DB tests against **cloned PostgreSQL 18+ template databases (`CREATE DATABASE ... TEMPLATE`)** with real commits and distinct `migrator`, `app_web`, `app_worker`, and `retention_owner` roles (reserving savepoint rollback strictly for single-statement read tests).
- **Deterministic concurrency + negative controls:** Prove every lock/invariant claim with deterministic 2-connection schedules synchronized on `pg_blocking_pids()` plus a **negative control** proving an unanchored variant reliably fails, asserting `pg_stat_database.deadlocks = 0` with retries **off**, alongside 50-worker smoke bursts and a transaction-mode PgBouncer lane.
- **Realistic plan verification:** Assert `EXPLAIN` plan properties (index use, no large seq scans, RLS non-`LEAKPROOF` handling) under `app_web` after `ANALYZE` at realistic skewed volume, under both `force_custom_plan` and `force_generic_plan`.
