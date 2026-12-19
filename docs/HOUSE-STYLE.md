# House Style

`pgcanon` is a **~2,000–3,000 LOC reference kernel** meant to be read in an afternoon and trusted in production. Its house style is a deliberate syncretism:

- **Kysely** — pure, DB-free AST compilation and strict quarantine of complex TypeScript type helpers.
- **Ecto** — plain immutable descriptors passed to explicit runners, zero ambient singletons, and actionable diagnostics.
- **TigerStyle / SQLite / `opusapps`** — fail-closed compiler assertions, bounded explicit concurrency, `Symbol.for`-branded capabilities, and planted-violation self-tests.
- **Flat Functional TypeScript (`esbuild` / Valibot)** — tagged unions, exhaustive `switch`, plain `async/await`, zero `Proxy`/decorator magic, and minimal runtime dependencies.

---

## 1. Module Boundaries: Pure Core, Thin Shell

Keep compilation strictly separated from I/O:

- **Pure compiler core (`ast`, `compile-*`, `format-sql`, `codecs`, `fingerprint`):**
  - **Zero `pg` imports.** Pure functions taking immutable specs and returning `{ sql, params, decode, plan }`.
  - Enables golden `.sql` snapshot testing directly against Iteration 0's hand-written SQL oracles without booting Postgres.
- **Thin I/O shell (`capabilities`, `exec`, `verify-schema`, `testing`):**
  - The only files allowed to talk to `pg.Pool` / `pg.PoolClient`.
  - No ambient or global database singletons; pools and capabilities are always passed explicitly.
- **Quarantined TypeScript type gymnastics (`types/*.ts`):**
  - Keep conditional/mapped type machinery in small, documented helper files covered by `expectTypeOf` tests.
  - Runtime compiler functions should read like textbook TypeScript, never tangled with type-level hacks.

## 2. Data Representation & API Discipline

- **Plain data over class hierarchies:** Prefer `readonly` interfaces and tagged unions (`{ kind: "..." }`) with exhaustive `switch` checks (`assertNever`). Avoid inheritance trees, decorators, `reflect-metadata`, and `Proxy` traps.
- **Plain `async/await` + discriminated-union results:** Never introduce an Effect/monad runtime.
  - **Expected domain outcomes return values:** `applied` | `replayed` | `rejected` (`InvalidInput`, `NotFound`, `Forbidden`, `StaleVersion`, `GuardFailed`, `ConstraintViolation`, `IdempotencyConflict`).
  - **Programmer bugs and security invariant breaches throw loudly:** unclassified tables, unguarded AST nodes, `TENANT_ALREADY_ENTERED`, or exhausted retry ceilings.
- **Bundler-safe branding:** Brand capabilities and sentinel error classes with `Symbol.for("pgcanon/...")` rather than relying solely on `instanceof`.
- **Short, cohesive files:** Target ~150–350 LOC per module, starting with a 2–4 line comment stating the module's core invariant.
- **Minimal runtime dependencies:** Only `pg` and Standard Schema-compatible validation (e.g., `zod`).

## 3. Fail Closed at All Three Layers

Never trust TypeScript types alone (`as any` happens):

1. **Static TS layer:** `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true` (enforcing `undefined` = omit vs. `null` = clear nullable column), and `appendOnly` / `appendOnlyWithRetention` tables omitting `update`/`delete` from their type surface.
2. **Compiler assertion layer:** Right before formatting SQL, assert invariants on the AST itself:
   - Every `tenant` or `system` table reference (root or nested `LATERAL`) carries a compiled visibility predicate.
   - No `UPDATE` or `DELETE` AST node targets an `appendOnly` or `appendOnlyWithRetention` table.
   - Every `bigint`/`numeric`/`timestamptz`/`bytea` column inside `jsonb_build_object` uses its symmetric JSON-safe serializer.
   - Lock targets in `lockedTransition` are canonically sorted by `(table, key)`, and retry loops have explicit bounded ceilings.
3. **PostgreSQL catalog layer:** `verifySchema(pool, graph, { mode })` verifies `FORCE RLS`, lifecycle revokes/triggers, mapped `pg_constraint` names, required `pg_index` coverage, and `security_invoker = true` views — verified itself via planted-violation rollback tests.

## 4. Glass-Box SQL & Diagnostics

- **Semantic SQL identifiers only:** Emit human-authored CTE and alias names (`target_member`, `evaluated`, `guard_not_last_owner`, `proposal_lines`) — never `t0_c1` or random suffixes.
- **Deterministic formatting:** Consistent indentation and clause order so generated SQL diffs cleanly against Iteration 0 oracles.
- **Actionable diagnostics:** Every `verifySchema` failure or compiler assertion must report the exact table/constraint/index involved and the concrete remediation needed.

## 5. Testing Discipline

- **Zero repository mocks:** Test pure `lockedTransition.decide()` functions directly with plain JS values (<1ms), test SQL generation with pure golden `.sql` snapshots, and test execution/security/catalog checks against real PostgreSQL (`migrator` + `app_user` `NOBYPASSRLS` roles).
- **Savepoint isolation for single-connection tests (`withTestRollback`):** Keep integration tests fast without bypassing `FORCE RLS` or lifecycle triggers.
- **True multi-connection Postgres for concurrency:** Never claim lock, EPQ, or deadlock safety from a single-session embedded engine; prove every concurrency claim with parallel pool connections.
