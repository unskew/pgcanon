# Changelog

All notable changes to the publishable `pgcanon` packages (`@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/verify`, `@pgcanon/tx`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Workspace-internal packages (`@pgcanon/kernel`, `examples/*`, `rosetta/*`) are not published in `0.1.0` and are noted as internal where relevant.

## [Unreleased]

### Added
- **`@pgcanon/core`** — shared leaf primitives: thin `PgDriver` port (`createPgDriver`, `fromPgPool`), zero-cast `asPgClient` (`pg.PoolClient` query facade), single module-private `WeakSet` scope and codec brands (`asTenant`, `asUser`, `asSystem`, `asActor`, `asGuest`, `asShareToken`), lossless wire codecs (`PgInstant`, `bigint`, `PgNumeric`, `outputShape`), canonical JSON fingerprinting, SQL identifier/lexer & top-level statement splitting utilities (`lexSqlSegments`, `splitTopLevelSqlStatements`, `requiresNonTransactionalExecution`), URI + libpq `key=value` connection string rewriting (`rewritePgConnectionString`), error classifiers, and shared types.
- **`@pgcanon/pgtest`** — standalone PostgreSQL 18+ `STRATEGY FILE_COPY` (`file_copy_method = 'clone'` with `0A000` fallback) template DB cloning (supporting `CREATE/DROP INDEX CONCURRENTLY`, Drizzle Kit `--> statement-breakpoint`, and URI/libpq admin connection strings), ephemeral cluster lifecycle, transaction-mode PgBouncer helper, and deterministic 2-connection `pg_blocking_pids()` / `pg_locks` concurrency harness.
- **`@pgcanon/verify`** — standalone `Graph`-free Reference-DB Catalog Oracle (`verifyAgainstReference`, `loadSqlMigrationsFromDir` with non-transactional `CONCURRENTLY` / Drizzle Kit statement splitting and URI/libpq admin URLs, `diffCatalogSnapshots`, `introspectCatalogRaw`), compact `SemanticOverlay` (`defineOverlay`, `verifyOverlay`), opt-in starter RLS/trigger SQL (`emitOverlayPolicyStubs`), idempotent PG 18+ bootstrap DDL (`emitKernelBootstrapSql`, `emitTenantEntrySql`, `verifyKernelRuntimeContract` verified across self-hosted, RDS, Cloud SQL, Neon, and Supabase flag profiles), and the `pgcanon` CLI (`diff`, `bootstrap`, `stubs`, `--version`, native Node `.ts` overlay loading) built on Node's built-in `parseArgs` (zero CLI framework dependencies).
- **`@pgcanon/tx`** — standalone `Graph`-free custody & execution envelope: `withScope` (operation-owned `BEGIN ... COMMIT`, bounded `40001`/`40P01`/`55P03`/receipt-`23505` retries, `57014`/`25P03`/`25P04` timeouts, `CommitUnknown` preservation, in-flight/escaped-query & manual tx/role-control guards, rollback-only `preview`, pre-committed system audit tickets, keyed idempotency receipts), `createTxRunner` bound service runner, nullability-aware typed `acquireLocks` / `planOverlayLockOrder` / `compileOverlayLock`, and typed lease-fenced queues (`defineQueue`, `queueFromOverlay`, `claimQueueBatch`, `completeQueueItem`, `completeCoalescingItem`).
- **Standalone starter & interop examples (internal workspace examples):** `examples/drizzle-starter` (end-to-end `Graph`-free Drizzle ORM + plain SQL billing app) and `examples/kysely-sqlc` (live-tested Kysely `Driver` recipe, zero-cast `sqlc-gen-ts` passthrough, `emitOverlayPolicyStubs` / `pgcanon stubs`, `createTxRunner`, typed locks/queues, and `shareResourceId`).
- **Local lockstep release helper (`scripts/release.mjs`):** zero-dependency `pnpm run release:check` / lockstep version bumper & `publish --dry-run` verifier.
- **Architecture decisions & verification docs:** binding [docs/ARCHITECTURE-DECISIONS.md](docs/ARCHITECTURE-DECISIONS.md) (ADR-001 through ADR-006), [docs/MANAGED-PG-AND-CLI.md](docs/MANAGED-PG-AND-CLI.md), and [docs/PUBLISH-CHECKLIST.md](docs/PUBLISH-CHECKLIST.md).

### Changed
- Pivoted positioning from a monolithic ORM replacement to a composable PostgreSQL 18+ Custody, Verification & Execution Toolkit wrapping live-tested **Drizzle ORM**, **Kysely**, **`sqlc-gen-ts`**, and **raw `pg`**.
- Generalized `asShareToken` from Anti-Todo's domain naming (`shareProposalId` / `app.share_proposal_id()` / `proposal_id`) to domain-neutral `shareResourceId` / `app.share_resource_id()` / `resource_id`.
- Typed `asPgClient` / `tx.pgClient` as `pg.PoolClient` (promise-based query facade), eliminating `as never` casts in Drizzle consumers.
- Replaced dual TypeScript schema mirroring and heuristic PL/pgSQL body checks as the primary verification path with Reference-DB `pg_catalog` diffing (`pg_get_functiondef` normalized digest with `prosrc` fallback) + compact `SemanticOverlay` (ADR-002).
- Held internal workspace surfaces private and frozen for `0.1.0`: `@pgcanon/kernel` (including `/tx`, `/verify`, `/pgtest`, `/testing`, `/projection`, `/cli`, and `pgcanon-kernel`), hand-rolled SQL grammar heuristics (ADR-001), `Projection` AST DSL (ADR-003), and the completed PostgreSQL 18.7 4-way `rosetta/` benchmark (ADR-004).

### Security
- Enforced fail-closed transaction/role control blocking inside `withScope`, pre-committed `system_access_log` audit custody, and `WeakSet`-branded scope/codec validation across packages.
- Enforced fail-closed same-cluster isolation checks (`same | distinct | unknown`) before automatic reference migration replay, credential redaction in CLI error diagnostics, and opt-in-only password emission for bootstrap SQL files.

### Known Limitations (`0.1.0`)
- Requires **PostgreSQL 18+** (`server_version_num >= 180000`) and **Node.js `>=22.12.0`**.
- Principal/tenant/actor scope IDs are `uuid` in `0.1.0`.
- `asPgClient` / `tx.pgClient` implements the promise-based query surface (`query`, `escapeIdentifier`, `escapeLiteral`) and rejects callback queries, streams, and manual `connect`/`release`/`end` lifecycle calls.
- Intra-role `visibleTo` column restrictions within `app_web` cannot be verified through PostgreSQL role grants alone (use `companionOf` tables or `security_invoker` views per ADR-001).
