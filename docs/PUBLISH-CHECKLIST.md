# Publishability & Usability Checklist (`0.1.0`)

This document tracks the concrete engineering, security, packaging, verification, and documentation gates required to publish `pgcanon` `0.1.0` cleanly to npm and make incremental adoption reliable for external PostgreSQL + TypeScript teams.

It reflects the consolidated findings of independent read-only audit rounds (initial checklist audits by GPT-6.3-Astra XHigh, Claude Opus XHigh, and Gemini Neon XHigh, plus pre-`0.1.0` publishing polish audits by GPT-6.3-Astra XHigh and Claude Opus XHigh) and respects [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md) (ADR-001 through ADR-007) and [HOUSE-STYLE.md](HOUSE-STYLE.md).

---

## Release Scope & Entry Points (`0.1.0`)

### Packages to Publish in `0.1.0` (Lockstep `0.1.x` Versioning)

| Package | Role | Standalone Entry Point |
|---|---|---|
| `@pgcanon/core` | Internal/shared leaf primitives (`PgDriver`, `fromPgPool`, `asPgClient`, `WeakSet` scope/codec brands, lossless codecs, canonical JSON, errors, shared types) | Shared leaf (`workspace:^` + lockstep `0.1.x` releases so one physical instance loads) |
| `@pgcanon/pgtest` | `STRATEGY FILE_COPY` template DB cloning + deterministic `pg_blocking_pids()` / `pg_locks` concurrency harness | **Testing-first:** standalone PG 18 test isolation & lock-race testing (zero custody infrastructure required) |
| `@pgcanon/verify` | Reference-DB `pg_catalog` oracle, compact `SemanticOverlay`, starter RLS/trigger stubs, PG 18+ bootstrap SQL, `pgcanon` CLI (`diff`, `bootstrap`, `stubs`) | **Verification-first:** CI catalog drift gate via `--ref-url` or `--migrations`, with or without an overlay |
| `@pgcanon/tx` | `withScope`, zero-cast `tx.pgClient`, `acquireLocks`, lease-fenced queues, receipts | **Execution-first:** operation-owned scoped transactions, retries, lock ordering, outbox workers |

These three user-facing packages are **independent entry points**, not a single mandatory ladder: teams can adopt `@pgcanon/pgtest`, `pgcanon diff --ref-url`, or `@pgcanon/tx` in any order.

### Packages Intentionally Held Private for `0.1.0`

- **`@pgcanon/kernel`** (~59% of package implementation lines: 21,011 / 35,801 src LOC) stays permanently `"private": true` as an internal reference/verification suite (revisiting only if external demand emerges for full-`Graph` `Transition`s). It hosts `Graph`, `Transition`, `atomic`, `verifySchema`, `emitCatalogGuards`, `scaffoldGraph`, and frozen `@pgcanon/kernel/projection` / `sql-fragment-check.ts`. Published packages, CLI help, and npm READMEs never direct external users to an unpublished `@pgcanon/kernel` / `pgcanon-kernel` package.

---

## P0 — Hard Invariants & Publishability Blockers (Required Before `0.1.0`)

### P0.1 — Safe Database Lifecycle, Fail-Closed Same-Cluster Guard & PG 18 Preflight
- [x] **Safe template DB lifecycle in `@pgcanon/pgtest` (`packages/pgtest/src/template-db.ts`):**
  - Never unconditionally `DROP DATABASE` a pre-existing database matching `templateName` on `prepareTemplateDatabase`: fail closed with `PGCANON_TEMPLATE_EXISTS` unless the caller explicitly passes `replaceExisting: true`.
  - Clean up (drop) any newly created database if a migration step fails mid-initialization.
  - Use `DROP DATABASE IF EXISTS ... WITH (FORCE)` consistently.
  - Make `migratorPassword`, `connectRoles`, and `SqlMigrationStep.runAs` optional (default `runAs: "admin"`, skip `REVOKE ALL ON DATABASE ... FROM PUBLIC` when `connectRoles` is omitted) and re-export `createPgDriver` / `fromPgPool` / `PgDriver` / `PgConnection` from `packages/pgtest/src/index.ts` so `@pgcanon/pgtest` is genuinely standalone.
  - Enforce upfront `server_version_num >= 180000` (`PGCANON_PG_VERSION`) in both `prepareTemplateDatabase` and `cloneTemplateDatabase`.
- [x] **3-state fail-closed same-cluster guard (`packages/verify/src/verify-reference.ts`):**
  - Classify cluster isolation explicitly as `"same" | "distinct" | "unknown"` instead of returning `false` when probes fail.
  - Refuse automatic migration replay on both `"same"` and `"unknown"` unless `allowSameCluster: true` (emitting `SAME_CLUSTER_REFERENCE` or `UNVERIFIED_CLUSTER_ISOLATION` warning).
  - Verify `server_version_num >= 180000` on **both** `live` and `reference`/`admin` *before* `CREATE DATABASE` / migration replay, and defensively inside `introspectCatalogRaw`.

### P0.2 — Driver Semantics, Production Pool Support & Runtime Role Custody
- [x] **Separate managed raw-text decoding from caller-facing `tx.pgClient` parsing (`packages/core/src/driver.ts`):**
  - Add `fromPgPool(pool: pg.Pool, options?: { readonly closePool?: boolean })` defaulting to `closePool: false` and never attaching a silent no-op `pool.on("error")` handler onto a borrowed pool.
  - Extend `PgDriverConfig` with standard `pg.PoolConfig` connection options (`ssl`, `host`, `port`, `database`, `user`, `password`, `statement_timeout`, etc.) while keeping `createPgDriver({ connectionString })` backward-compatible.
  - Move `RAW_TEXT_PG_TYPES` from pool-wide to **per-query** on `pgcanon`-managed paths (`conn.query`, `conn.pipeline`, `driver.query`), **omitting `values` when `params === undefined`** so `node-postgres` preserves Simple Query protocol for multi-statement SQL.
  - Route **`asPgClient`'s string overload** (`tx.pgClient.query(sql, params)`) through `conn.queryRaw({ text: sql }, params)` whenever `conn.queryRaw` exists so both string and config-object queries on `tx.pgClient` use standard `pg` type parsers and return real `fields`.
  - Sync [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md) (ADR-005) and [HOUSE-STYLE.md](HOUSE-STYLE.md) wording from "per-pool" to "per-query" raw-text overrides (keeping the ban on global `pg.types.setTypeParser`).
  - Document `tx.query` (lossless raw text) vs `tx.pgClient.query` (standard `pg` parsers) and test owned + borrowed pools with raw `pg` (`boolean`, `int4`, `jsonb`) and Drizzle (`boolean`, `serial`, `integer`, `bigint`, `jsonb`, `timestamptz`, `db.execute`).
- [x] **Runtime role-tier / `rolsuper` / `rolbypassrls` guard (`packages/verify/src/bootstrap-sql.ts`, `packages/tx/src/exec-scope.ts`):**
  - Fail closed in bootstrap `enter_*` / `issue_system_audit` / `attach_system_audit` functions (and `emitTenantEntrySql`) when `session_user` is `rolsuper` or `rolbypassrls` (preventing a borrowed superuser/owner pool passed to `fromPgPool` from silently bypassing RLS under `withScope`).
  - Document in `fromPgPool` JSDoc/README that application pools must connect as `app_web` or `app_worker`.
- [x] **Align interop claims with tested reality:**
  - Scope `0.1.0` docs and `CHANGELOG.md` claims strictly to live-tested targets (**Drizzle ORM** and **raw `pg`**); defer Kysely and `sqlc` claims until backed by live tests in P1.

### P0.3 — Transaction, Concurrency & Type-Soundness Invariants (`@pgcanon/tx`)
- [x] **Stable receipt identity across retries (`packages/tx/src/exec-with-scope.ts`):**
  - Evaluate `options.idempotency(...)` and lock in the resolved `KernelReceiptDescriptor` + canonical fingerprint **once per logical `withScope` invocation** (on first resolution) and reuse it unchanged across every retry—including after `CommitUnknown`—refusing execution if identity would change or disappear.
- [x] **Sound `ScopedTxContext<TGuard>.reject` (`packages/tx/src/exec-with-scope.ts`):**
  - Thread `withScope`'s `TGuard` type parameter into `ScopedTxContext<TGuard extends string = string>` so `tx.reject(guard: TGuard, detail?: string): never` rejects misspelled guard codes at compile time.
- [x] **Durable coalescing lease fencing & queue validation (`packages/tx/src/exec-queues.ts`):**
  - Support monotonic `leaseEpochColumn` (auto-detected when `"lease_epoch"` is declared in `columns`, incremented on every `claimQueueBatch`, never reset on `completeCoalescingItem`, and enforced via `expectedLeaseEpoch` so a delayed completion from an earlier claim cycle cannot clobber a later cycle after `attempts` resets to `0`).
  - Require `unsafeAllowUnfenced: true` whenever completion runs without any fence column (`leaseEpochColumn` or `attempts`).
  - Validate `retryDelaySeconds` (`Number.isFinite` and `>= 0`) and avoid redundant `ROLLBACK` after `COMMIT` returns a SQLSTATE in `runQueueStatement`.
- [x] **Total deadlock-free lock ordering (`packages/tx/src/overlay-locks.ts`):**
  - Merge compatible same-table lock requests (same `strength`, `keyCols`, `orderBy`, `returning`) or reject incompatible same-table split requests (`PGCANON_SPLIT_TABLE_LOCK`) so multi-request groups like `[1,3]` + `[2]` vs `[2,3]` can never acquire rows in opposing orders.
  - Append all remaining `keyCols` to custom `orderBy` as deterministic tiebreakers (total ordering).
  - Fail closed (`PGCANON_LOCK_ORDER_CONFLICT`) when explicit `lockOrder` contradicts a `counterOnAnchor` edge rather than silently discarding the anchor edge.

### P0.4 — Verifier Soundness, Secret-Table Protection & CLI Hygiene (`@pgcanon/verify`)
- [x] **Separate overlay classification exemptions from catalog diff exclusions (`packages/verify/src/verify-reference.ts`, `overlay.ts`, `catalog-diff.ts`):**
  - Never let `overlay.ignoreTables` silently remove `app._scope_secret` / `app._system_audit_secret` from `diffCatalogSnapshots`. Exempt bootstrap secret tables from `UNCLASSIFIED_TABLE` in `verifyOverlay` while still diffing their owners/grants/structure, and keep `ignoreOverlayTables` distinct from catalog `ignoreTables` / `ignoreSchemas` (while threading catalog `ignoreSchemas`/`ignoreTables` into `verifyOverlay` so ignored migration tables don't fail with `UNCLASSIFIED_TABLE`).
  - Automatically run `verifyKernelRuntimeContract` from `pgcanon diff` when bootstrap `app._scope_secret` is present (or expose `--check-runtime-contract`), catching planted grants on secret tables.
- [x] **Fix `verifyKernelRuntimeContract` (`packages/verify/src/bootstrap-sql.ts`):**
  - Reuse `withCatalogSession` (explicit isolation level, `SAVEPOINT` for active caller `PgConnection`, `destroy = true` on error), cast all booleans `::text` (and accept `boolean | string` in `parsePgBool`), return early when `server_version_num < 180000`, verify the full 5-column receipt uniqueness contract (`tenant_id, scope_kind, principal_key, transition_name, idempotency_key` + `UNIQUE NULLS NOT DISTINCT`), and add `allowMigratorBypassRls?: boolean`.
- [x] **Compatible-mode write-safety soundness (`packages/verify/src/catalog-diff.ts`):**
  - Treat write-breaking extra live columns (`NOT NULL` with no `DEFAULT`, non-identity, non-generated) as `error` (`INCOMPATIBLE_EXTRA_COLUMN`), not `warning`, even in `compatible` mode. Add positive and negative unit tests.
- [x] **Close `SemanticOverlay` fail-open gaps & lock in `0.1.0` queue naming (`packages/core/src/shared-types.ts`, `packages/verify/src/overlay.ts`):**
  - Introduce a dedicated `OverlayTableLifecycle` (preserving `@pgcanon/kernel`'s `TableLifecycle` intact so `emit-guards.ts` doesn't regress) using unified `mode?: "standard" | "coalescing"` and optional queue retention fields.
  - Close verified catalog checks in `verifyOverlay`: `global { public: false }` `FORCE RLS`, unprotected `UNCLASSIFIED_TABLE` as `error` in `compatible` mode, `appendOnly*` `ON DELETE CASCADE`/`SET NULL` FK ban, tenant `CROSS_TENANT_UNIQUE_INDEX` & positional tenant FK `refColumns`, sink `SELECT` ban on non-worker runtime roles, `COALESCING_REV_COLUMN_GRANT` + `mutableDeliveryColumns` UPDATE-grant check + `appendOnlyWithRetention` `BEFORE DELETE` trigger check, default `command_receipts_idempotency_unique` 5-column `UNIQUE NULLS NOT DISTINCT` check, and role-level `visibleTo` checks (emitting an explicit `OVERLAY_FIELD_UNVERIFIED` warning for intra-role `visibleTo` scopes that PG grants cannot verify).
  - Remove the remaining `fn.source.includes(...)` heuristic body check at `packages/verify/src/overlay.ts:358` (verify trigger existence/enablement + reference-DB `pg_get_functiondef` digest instead, honoring ADR-002).
  - Allow config-only overlays (`tables: {}` when configuring `trackedRoles`/`runtimeRoles`/`ignoreSchemas`/`ignoreTables`).
- [x] **Harden `pgcanon` CLI & migration loader (`packages/verify/src/cli.ts`, `verify-reference.ts`):**
  - **Credential safety:** Never embed `PGCANON_*_PASSWORD` env vars into `pgcanon bootstrap --out <file>` unless explicitly opted in (`--emit-passwords`); reject contradictory `--rotate-passwords --no-create-roles` with exit code `2`.
  - Remove dead/insecure `--migrator-password` CLI flag from `pgcanon diff`.
  - Expose `--ignore-schema`, `--ignore-table`, `--tracked-roles`, `--runtime-roles`, and `--ignore-owners` (warning when none of the tracked roles exist on live DB) so non-bootstrapped repos work cleanly on day one.
  - Fail closed in `loadSqlMigrationsFromDir` on unsupported migration layouts (`*.down.sql`, Flyway `V<n>__`, nested `migration.sql` folders, `-- migrate:down` markers) with clear remediation pointing to `--ref-url`.
- [x] **Eliminate the `bootstrap` → `asTenant` cliff (`packages/verify/src/bootstrap-sql.ts`, `cli.ts`):**
  - Add `emitTenantEntrySql` (and `pgcanon bootstrap` `--users-table` / `--members-table` options) emitting `invariant_owner`-owned `app.enter_user` and `app.enter_tenant_user` (clearing **all** scope GUCs including `app.actor_id`, rejecting `NULL` IDs, guarding against `rolsuper`/`rolbypassrls`, and emitting idempotent `GRANT SELECT` + permissive `SELECT` RLS policies for `invariant_owner` and `audit_writer` under `FORCE RLS`). Also fix the missing `app.actor_id` reset in `examples/anti-todo/sql/0002_tenancy_and_system.sql`.
  - Document the scope-to-required-function matrix (including `enter_invitation`/`enter_share_token` and the `uuid` principal/tenant ID requirement for `0.1.0`).

### P0.5 — Packaging, Single-Core `WeakSet` Identity, Docs & Real Tarball Qualification
- [x] **Add MIT `LICENSE`** at repo root and inside each publishable package (`packages/{core,tx,verify,pgtest}/LICENSE`), updating `files` to `["dist", "!dist/**/*.map", "README.md", "LICENSE"]` so tarballs ship `LICENSE` and zero dangling `.js.map`/`.d.ts.map` files referencing excluded `../src/`.
- [x] **Complete `0.1.0` publish manifests (`packages/{core,tx,verify,pgtest}/package.json`):**
  - Set `"version": "0.1.0"`, remove `"private": true`, add `"license": "MIT"`, `"engines": { "node": ">=22.12.0" }` (supports `parseArgs({ allowNegative })` and CJS `require(esm)`), `"main"`, `"types"`, `"keywords"`, `"prepublishOnly"`, normalize `bin` to `"dist/bin.js"`, and add `"publishConfig": { "access": "public", "exports": ... }` stripping `"pgcanon-source"`.
  - Switch `"@pgcanon/core": "workspace:*"` → `"workspace:^"` across `@pgcanon/{tx,verify,pgtest}` (plus lockstep `0.1.x` versioning and a one-time `Symbol.for` diagnostic warning if a second `@pgcanon/core` copy loads) to protect `WeakSet` scope/codec brands across patch updates.
  - Keep `pg` cleanly resolved without breaking standalone CLI or strict TypeScript consumers: declare `"pg": ">=8.13.0 <9"` in `peerDependencies` on `@pgcanon/{core,tx,pgtest}` and in `dependencies` on `@pgcanon/verify` (for standalone `pnpm dlx @pgcanon/verify`), put `"@types/pg": "^8.15.0"` in `dependencies` on `@pgcanon/core` (per TS guidance so `tx.pgClient` never degrades to `any` under `skipLibCheck: true`), and update `architecture-boundaries.test.ts` accordingly.
- [x] **Scrub broken snippets, unpublished `@pgcanon/kernel` references & stale docs:**
  - Fix compiling/executable snippets in `README.md` and `packages/{core,tx,verify,pgtest}/README.md` (including `tx.pgClient` `pg.PoolClient` wording, retry-idempotency & `db.transaction()` caveats, and removing broken npm pointers to unpublished `@pgcanon/kernel` / `pgcanon-kernel` from `packages/verify/src/cli.ts`, `packages/{core,verify}/README.md`, and `packages/core/src/{scopes,codecs,errors}.ts`).
  - Sync `docs/NORTH-STAR.md`, `docs/ONTOLOGY.md`, `docs/ARCHITECTURE-DECISIONS.md`, `docs/HOUSE-STYLE.md`, and `docs/MANAGED-PG-AND-CLI.md`.
- [x] **Real consumer tarball & `pnpm` installation qualification (`consumer-tsconfig.test.ts`):**
  - Pack `@pgcanon/{core,tx,verify,pgtest}` with `pnpm pack`, assert transformed `package.json` inside each `.tgz` (no `workspace:`, no `pgcanon-source`, `./package.json` export present, `LICENSE` present, zero `src/` or `*.map` files, zero dangling `//# sourceMappingURL=` comments), install tarballs via local `pnpm` resolution AND isolated extraction, run `tsc --noEmit` with both `exactOptionalPropertyTypes: false` and `skipLibCheck: false`, typecheck README snippets, execute ESM/CJS imports (including `@pgcanon/verify/cli` and `pgcanon --help`/`--version`), and verify `pnpm publish --dry-run`. *(Real registry `npm` and `pnpm` installs are verified post-publish.)*
- [x] **Configure canonical git remote & manifest repository URLs:** Created `unskew/pgcanon` remote (`https://github.com/unskew/pgcanon.git`) and added `repository` (with per-package `directory`), `homepage`, and `bugs` URLs to root and `packages/{core,tx,verify,pgtest}/package.json`.
- [ ] **[Manual pre-publish] Make `unskew/pgcanon` public, reserve npm names & publish `0.1.0`:** Flip `unskew/pgcanon` public (so npm `repository`/`homepage`/`bugs` links resolve anonymously), sign in via `npm login`, reserve ownership of the `@pgcanon` npm org and unscoped `pgcanon` name, and publish via `pnpm -r --filter '@pgcanon/core' --filter '@pgcanon/pgtest' --filter '@pgcanon/tx' --filter '@pgcanon/verify' publish`.

### P0.6 — Pre-`0.1.0` Publishing Polish Audit Remediation (Astra XHigh + Opus XHigh)
- [x] **RLS & Policy Proof Hardening (`packages/verify/src/{overlay-stubs,overlay,bootstrap-sql}.ts`):**
  - Fixed `emitOverlayPolicyStubs` (`pgcanon stubs`) tenant-table `app_worker` policies to require audited `scope_kind() = 'system' AND tenant_id = current_tenant_id() AND system_entry_proven()` (never bare `'worker'` on tenant tables, never fakeable `system_scope_pinned()`), added `sink.tenantKey` support (defaulting to fail-closed `WITH CHECK (false)` + TODO when omitted), added age-gated `retention_owner` & `purge_owner` RLS policies, fixed queue column-scoped `UPDATE` grants before generic scope branches, wrapped stubs in `BEGIN; ... COMMIT;` with `SET LOCAL ROLE`, and added 63-byte UTF-8 hash-deduplicated `uniqueIdent()` with collision assertions.
  - Added `pg_depend` policy proof verification in `verifyOverlay` (`UNPROVEN_SCOPE_CEILING`, `UNSAFE_POLICY_PROOF_FUNCTION`), full `defineOverlay` scope/lifecycle identifier & `minAgeDays` validation, shared `resolveReceiptStoreSpec` (so `receipts: {}` verifies `public.command_receipts`), `PGC01` re-entry guards on web entry functions, zero `pg_auth_members` membership check in `verifyKernelRuntimeContract`, and transient `GRANT/REVOKE CREATE ON SCHEMA app` around ownership transfers for non-superuser managed-host bootstrap.
- [x] **Cluster Guard, Connection Rewriting & Catalog Diff Completeness (`packages/core/src/{conn-url,codecs,driver,sql-lex}.ts`, `packages/verify/src/{verify-reference,catalog-diff,catalog-queries-objects}.ts`):**
  - Hardened `compareClusters` so only unequal `pg_control_system().system_identifier` values classify as `"distinct"` (endpoint differences fail closed as `"unknown"`).
  - Fixed `rewritePgConnectionString` / `normalizePgConnectionString` to strip superseded `?user=`/`?password=`/`?dbname=`/`?database=` query params and handle Unix socket (`host=/tmp`) & hostless libpq strings cleanly in both WHATWG `URL` and `pg`.
  - Fixed `codecs.integer` / `smallint` / `countNumber` symmetric validation across `encode`/`toWire`/`decode`/`decodeJson`/`fromWire`; fixed `asPgClient` to reject callbacks in every argument position; normalized multi-statement Simple Query array results and added `execScript`.
  - Fixed `requiresNonTransactionalExecution` to inspect statement-leading tokens (no false split on `SELECT 1 AS vacuum;`, detects `REINDEX (CONCURRENTLY)`), added partition key & partition bound diffing, and classified write-breaking extra constraints/unique indexes/enabled triggers as errors in `compatible` mode.
- [x] **Queue, Lock, Type Soundness, Runner & `pgtest` Hardening (`packages/tx/src/*`, `packages/pgtest/src/*`):**
  - Required monotonic `leaseEpochColumn` by default on coalescing queues (`completeCoalescingItem`); moved `claimQueueBatch` row decoding/validation inside the transaction before `COMMIT`; quoted queue identifiers consistently; fixed dynamic `selectColumns` and excess `keyCodecs` type inference; rejected conflicting codecs during same-table lock merging; stripped explicit `undefined` overrides in `createTxRunner`; validated `scope` & `operation` across all `exec-scope.ts` entrypoints.
  - Added upfront `initdb --version` preflight and clean postmaster stop before `dataDir` removal in `ensurePg18Cluster`; removed redundant superuser-only `CHECKPOINT` and added orphan-clone drop on ACL failure in `template-db.ts`; bounded `waitUntilBlockedBy` observer queries to `timeoutMs`.
- [x] **Packaging, Release Script, Docker & Documentation Alignment:**
  - Disabled `.map` generation in `tsconfig.base.json` (zero dangling `//# sourceMappingURL=` comments), added `"./package.json"` exports and clean `prepublishOnly` builds, hardened `scripts/release.mjs` (SemVer 2.0.0, privacy allowlist in both paths, `CHANGELOG.md` check, explicit `--skip-tests` warning), added isolated `postgres_profiles` service to `docker-compose.yml`, removed hardcoded `"0.1.0"` test assertions, synced READMEs (`webDriver`/`workerDriver`, `asSystem().forTenant()`, `.withInvitation()`, `--no-system-tables`, Node `>=22.18` for `.ts` overlays, `jsonb` `2^53` precision), split `MANAGED-PG-AND-CLI.md` public CLI vs internal appendix, aligned ADR-002, and added ADR-007.

---

## P1 — High-Leverage Adoption Work (`0.1.x`)

- [x] **Non-transactional migration splitting & tool recipes:** Single-pass migration execution via `executeSqlMigrationStep` + `planMigrationStatements` (`lexSqlStatementTokens` / `splitTopLevelSqlStatements`) in `verify-reference.ts` and `pgtest/template-db.ts` when `-- pgcanon: non-transactional` or statement-leading non-transactional DDL (`CREATE/DROP INDEX CONCURRENTLY`, `REINDEX [(CONCURRENTLY)]`, `VACUUM`, etc.) is present, verified Drizzle Kit output (`--> statement-breakpoint`), and verified/documented native Node `>=22.18.0` `.ts` overlay loading (`--overlay ./overlay.ts`, or `--experimental-strip-types` on `22.12–22.17`).
- [x] **Live-tested Kysely & `sqlc` integration:** Added ~35-LOC Kysely `Driver` copy-paste recipe (`examples/kysely-sqlc/src/kysely-adapter.ts`, `kysely` test-only `devDependency`) and zero-cast `sqlc-gen-ts` (`rowMode: "array"`) live PostgreSQL 18.7 integration tests (`examples/kysely-sqlc/test/kysely-and-sqlc.test.ts`), keeping `@pgcanon/tx` zero-ORM-dependency.
- [x] **Managed-host profile verification matrix:** Verified Self-hosted/Docker, AWS RDS/Aurora (`--table-schema app --no-manage-public`), Cloud SQL/Neon/Supabase IaC (`--no-create-roles --no-pin-role-settings --no-search-bypass-rls`), restricted `migrator NOBYPASSRLS` (`--no-migrator-bypass-rls`), and non-superuser managed-host bootstrap end-to-end against both `verifyKernelRuntimeContract` and `pgcanon diff` on an isolated local PG 18.7 cluster, not on the hosted services themselves (including auto-detection of `tableSchema: "app"` and `--table-schema` override).
- [x] **Share/invite entry generalization:** Renamed `shareProposalId` / `app.share_proposal_id()` / `proposal_id` → generic `shareResourceId` / `app.share_resource_id()` / `resource_id` across `@pgcanon/{core,tx,verify}`, bootstrap SQL, runtime contract verification, and examples, and verified `asUser(userId).withInvitation(token)` matrix documentation (deferring speculative share/invite SQL emitters).
- [ ] **PG 15–17 compatibility evaluation for `@pgcanon/pgtest` (deferred post-`0.1.0`, ADR-006 unchanged):** Keep strict PG 18+ across all 4 packages for `0.1.0`; revisit PG 15–17 on `@pgcanon/pgtest` only once tested against live PG 16/17.

---

## P2 — Ergonomics, Polish & Release Automation

- [x] **Projection- & nullability-aware `@pgcanon/tx` row inference:** Inferred decoded row types in `defineQueue`/`queueFromOverlay` → `claimQueueBatch` (respecting `selectColumns`, `nullableField` SQL `NULL` soundness with `PGCANON_QUEUE_NULL_COLUMN`, plus typed `completeQueueItem`/`completeCoalescingItem` keys) and tuple-preserving `acquireLocks` (respecting `returning`, `nullableField` with `PGCANON_LOCK_NULL_COLUMN`, and key codecs).
- [x] **Lightweight bound runner (`createTxRunner(driver, defaults)`):** Pre-binds `driver`, `overlay`, `receipts` (defaulting to `overlay.spec.receipts`), `applicationName`, `maxRetries`, `isolation`, `lockTimeoutMs`, and `onTrace` per service.
- [x] **CLI `--version` flag & libpq key=value admin URL handling** in `packages/verify/src/cli.ts`, `packages/core/src/conn-url.ts`, `verify-reference.ts`, and `pgtest/src/cluster.ts`.
- [x] **External-first `README.md` & per-package npm READMEs + local lockstep release script (`scripts/release.mjs`):** Zero-dependency `pnpm run release:check` / lockstep bumper + `publish --dry-run` gate (no GitHub Actions).
- [x] **Overlay-driven RLS/trigger starter stubs (`emitOverlayPolicyStubs` + `pgcanon stubs`):** Pure, zero-I/O opt-in starter SQL emitter in `@pgcanon/verify` emitting `ENABLE`/`FORCE RLS`, `REVOKE ALL FROM PUBLIC`, role grants, permissive + `AS RESTRICTIVE` ceilings, and `appendOnly*` triggers from `SemanticOverlay`, verified with `verifyOverlay` (0 errors) on live PG 18.7.

---

## Post-`0.1.0` / Deferred Architectural Avenues

- **PG 15–17 tier for `@pgcanon/pgtest` / PG 16–17 tier for `@pgcanon/verify`:** Revisit via ADR-006 amendment once live PG 16/17 testing is in place.
- **Configurable tenant/user/actor ID types (`uuid | bigint | text`):** Lift the `0.1.0` `uuid`-only principal/tenant ID ceiling.
- **Optional `libpg_query` (`PgQueryParserPort`) adapter** (ADR-001).
