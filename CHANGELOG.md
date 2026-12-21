# Changelog

All notable changes to the publishable `pgcanon` packages (`@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/verify`, `@pgcanon/tx`) are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Workspace-internal packages (`@pgcanon/kernel`, `examples/*`, `rosetta/*`) are permanently private (ADR-007).

## [0.1.0] - 2026-12-21

### Added

#### `@pgcanon/core` — Shared leaf primitives
- **Driver port & zero-cast ORM interop:** `createPgDriver`, `fromPgPool`, and `asPgClient` (typing `tx.pgClient` as a promise-based `pg.PoolClient` query facade so `drizzle(tx.pgClient, { schema })` and `sqlc-gen-ts` compile with zero casts). Never mutates global `pg.types.setTypeParser`.
- **Protocol & pool safety:** unnamed Extended Query Protocol (`singleStatement: true`, PgBouncer transaction-pooling safe), `ReadyForQuery` (`'I'`/`'T'`/`'E'`) one-shot connection hygiene, `ParameterStatus` session-drift disposal (`standard_conforming_strings`), text-mode enforcement, and `executeSqlMigrationStep` single-pass migration execution with uncommitted-tx (`PGCANON_MIGRATION_UNCOMMITTED_TX`) and partial-apply (`PGCANON_MIGRATION_PARTIALLY_APPLIED`) diagnostics.
- **Unforgeable scope & codec brands:** module-private `WeakSet`-branded scope descriptors (`asTenant`, `asUser`, `asSystem`, `asActor`, `asGuest`, `asShareToken`) and lossless scalar/structured codecs (`codecs`, `defineCodec`, `outputShape`, `nullableField`, `shape`, `canonicalJsonStringify`) with symmetric wire validation across `decode`/`encode`/`toWire`/`fromWire`.
- **Error & URL utilities:** `PgCanonInvariantError`, `PgCanonCommitUnknownError`, cause-chain `isCommitOutcomeUnknownError` (`08xxx`, `40003`, `57P01`–`57P03`, transport loss), wire-provenance error classification, `classifyInsufficientPrivilege` (separating RLS `42501` denials from broken `GRANT`s), and URI + libpq `key=value` connection URL rewriting.
- **Clean public vs unstable `/internal` subpaths:** cross-package SQL-lexer and contract plumbing lives under `@pgcanon/core/internal`, keeping root exports focused.

#### `@pgcanon/tx` — Scoped custody, locks, queues & receipts
- **Operation-owned transactions (`withScope` & `createTxRunner`):** owns `BEGIN ISOLATION LEVEL ...`, DB-verified scope entry (`app.enter_*`), bounded retries (`40001`/`40P01`/`55P03`/receipt `23505`) releasing the pooled connection before backoff sleep, timeouts (`57014`/`25P03`/`25P04`), rollback-only `preview`, in-flight query leak detection, manual tx/role-control blocking, and unconditional `CommitUnknown` preservation across post-dispatch `COMMIT` ambiguity.
- **Keyed idempotency receipts:** canonical single-pass `INSERT ... RETURNING outcome_json::text` receipts with command fingerprinting and conflict/replay handling.
- **Typed deterministic locks (`acquireLocks`, `planOverlayLockOrder`, `compileOverlayLock`):** topological lock ordering from `overlay.lockOrder`, canonical table-wide row lock ordering led by `overlay.tables[t].primaryKey`, `COLLATE "C"` strictly on text/varchar keys, O(K) `unnest` bulk/merged binding, and collation-safe `WHERE EXISTS` + O(N+K) membership fan-out.
- **Typed lease-fenced queues (`defineQueue`, `queueFromOverlay`, `claimQueueBatch`, `completeQueueItem`, `completeCoalescingItem`):** physical `(tableoid, ctid)` claiming, PG 18 `uuidv7()` `uuid` `lease_epoch` claim tokens (surviving row pruning, cascades, and key reuse), coalescing `revColumn` CAS + revision-aware `attempted_rev` `maxAttempts`, `clock_timestamp()` leases, and `PgCanonCommitUnknownError` on ambiguous completion commits.
- **Clean `/internal` boundary:** low-level receipt/scope-entry helpers live under `@pgcanon/tx/internal`.

#### `@pgcanon/verify` — Reference-DB catalog oracle, overlay, bootstrap & `pgcanon` CLI
- **Reference-DB `pg_catalog` oracle (`verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `loadSqlMigrationsFromDir`):** coherent `REPEATABLE READ READ ONLY` catalog diffing against a pre-migrated PG 18 reference DB (`--ref-url`) or flat `.sql` migrations (`--migrations` + `--admin-url`) with cluster-isolation enforcement (`system_identifier`). Supports `exact` and additive-expand `compatible` modes.
- **Compact `SemanticOverlay` & starter stubs (`defineOverlay`, `verifyOverlay`, `emitOverlayPolicyStubs`):** declares table scopes, lifecycles, invariants, lock order, and receipt store; verifies `pg_depend`-backed RLS proofs, queue column/privilege/FK safety, and append-only triggers/FKs; generates transaction-wrapped starter RLS/retention/trigger SQL stubs.
- **PG 18+ bootstrap & runtime contract (`emitKernelBootstrapSql`, `emitTenantEntrySql`, `verifyKernelRuntimeContract`):** idempotent zero-extension role topology, owner-only secret tables with non-forced zero-policy RLS defense in depth, database `TEMPORARY` lockdown, advisory-lock `PGC01`/`PGC02` scope pinning, non-superuser `app.rotate_scope_secrets()`, and live runtime-contract verification.
- **Zero-dependency `pgcanon` CLI:** `pgcanon diff`, `pgcanon bootstrap`, `pgcanon stubs`, and `--version`, with credential redaction and native Node `>=22.18` `.ts` overlay loading.
- **Clean `/internal` boundary:** low-level catalog introspection helpers live under `@pgcanon/verify/internal`.

#### `@pgcanon/pgtest` — Fast template cloning & deterministic concurrency testing
- **Scoped ergonomics (`withPg18Cluster`, `withTemplateDatabase`, `withClonedDatabase`, `withTwoConnections`):** eliminates nested `try/finally` boilerplate for 2-connection lock-race tests while automatically rolling back open transactions and settling tracked racing queries on teardown.
- **Low-level primitives:** `ensurePg18Cluster`, `prepareTemplateDatabase` / `cloneTemplateDatabase` (`STRATEGY FILE_COPY` with `clone` -> `copy` fallback, full `datacl` and `pg_db_role_setting` parity, advisory-lock lifecycle serialization, and OID-bound teardown), `waitUntilBlockedBy`, `inspectActiveLocks`, `createBarrier`, and `startPgBouncer` (`pool_mode = transaction`).

#### Tooling, examples & docs
- Standalone workspace examples (`examples/drizzle-starter`, `examples/kysely-sqlc`), lockstep release checker (`scripts/release.mjs`), architecture decisions ([docs/ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md), ADR-001–ADR-007), and CLI/managed-PG guide ([docs/MANAGED-PG-AND-CLI.md](docs/MANAGED-PG-AND-CLI.md)).

### Changed
- Positioned `pgcanon` as a composable PostgreSQL 18+ Custody, Verification & Execution Toolkit wrapping Drizzle ORM, Kysely, `sqlc-gen-ts`, or raw `pg` rather than a monolithic ORM replacement.
- Generalized `asShareToken` to domain-neutral `shareResourceId` / `app.share_resource_id()`.
- Held `@pgcanon/kernel` permanently private (ADR-007) and froze hand-rolled SQL AST checks (ADR-001), `Projection` DSL (ADR-003), and `rosetta/` baselines (ADR-004).

### Security
- Enforced single-statement unnamed Extended Query Protocol execution and transaction/role/`standard_conforming_strings` guards inside `withScope`.
- Enforced database `TEMPORARY` revocation, advisory-lock single-entry `PGC01`/`PGC02` scope pinning, zero `pg_auth_members` runtime memberships, pre-committed `system_access_log` audit tickets, and `pg_depend`-verified RLS ceiling proofs across all scoped table kinds.
- Enforced cluster-identity isolation on ephemeral reference DBs, credential redaction in CLI errors, and `0o600` atomic writes for opt-in bootstrap password files.

### Known Limitations (`0.1.0`)
- **Runtime requirements:** PostgreSQL **18+** (`server_version_num >= 180000`), **`pg >=8.13.0 <9`**, **TypeScript `>=5.4`**, and **Node.js `>=22.12.0`** (native `.ts` CLI overlays require Node `>=22.18.0` or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`; compiled `.js` works on all `>=22.12.0`).
- **Fixed kernel conventions:** Principal, tenant, and actor scope IDs are `uuid`, and kernel helper functions live in schema `app` (`--table-schema` is configurable for `system_access_log` and `command_receipts`).
- **Catalog verification inventory (`0.1.0`):** Covers schemas, installed extensions (`deptype='e'`), tables (including `COMMENT ON TABLE` via `obj_description`), partitions/sub-partitions (`inhdetachpending`, partition-local columns/generated expressions), user-defined `ENUM` types, columns (types, defaults, generated expressions, identity sequences, collations by name, storage/compression, `exact`-mode order), constraints & internal constraint-trigger states, indexes (tables, partitions, materialized views), triggers & non-`_RETURN` rewrite rules, views, materialized views (`relispopulated`), RLS policies & `pg_depend` proof functions, `pg_get_functiondef` SHA-256 digests, roles, memberships, database/role settings, default/parameter ACLs, and schema/table/column/database-`TEMPORARY` privileges. Column-level `COMMENT ON COLUMN`, standalone sequences, domains, composite types, collation provider/version definitions across clusters, FDW servers/user mappings, and standalone foreign tables are not introspected in `0.1.0`.
- **`compatible` mode tuple-width checks:** Use conservative worst-case UTF-8 (4 bytes/char) and static catalog bounds without interpreting arbitrary `CHECK` constraints or non-UTF-8 encodings.
- **Migration auto-splitting:** `executeSqlMigrationStep` (`"auto"` mode) detects standard non-transactional utility DDL (`CREATE/DROP INDEX CONCURRENTLY`, `DETACH PARTITION CONCURRENTLY`, `VACUUM`, `REINDEX`, bare `CLUSTER`); for exotic escape-string utility options (`E'...'` / `U&'...'`) or custom transaction scripts, pass an explicit `executionMode` or `-- pgcanon: non-transactional`.
- **`asPgClient` / `tx.pgClient`:** Implements the promise-based query surface (`query`, `escapeIdentifier`, `escapeLiteral`) while typing as `pg.PoolClient` for zero-cast Drizzle/sqlc ergonomics; callback queries, streams, and manual `connect`/`release`/`end` are rejected at runtime.
- **Authentication & intra-role column visibility:** Scope entry verifies DB membership and blocks GUC tampering/forged scopes, but trusts the application tier to authenticate callers first. Intra-role `visibleTo` column restrictions within `app_web` require `companionOf` tables or `security_invoker` views (ADR-001).
- **Codecs:** `codecs.jsonb` uses `JSON.parse` (store large integers outside $\pm (2^{53} - 1)$ as strings or use `codecs.bigint` / `codecs.numeric`); `codecs.array` models standard 1-based 1D dense PostgreSQL arrays (`PGCANON_MULTIDIM_ARRAY` / `PGCANON_NON_DEFAULT_ARRAY_BOUNDS` fail closed).
- **Secret rotation:** `app.rotate_scope_secrets()` rotates signing secrets immediately; run during a maintenance window because in-flight transactions re-evaluate proofs on their next statement.
