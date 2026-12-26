# Changelog

All notable changes to the publishable `pgcanon` packages (`@pgcanon/core`, `@pgcanon/pgtest`, `@pgcanon/verify`, `@pgcanon/tx`) are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Workspace-internal packages (`@pgcanon/kernel`, `examples/*`, `rosetta/*`) are permanently private (ADR-007).

## [Unreleased]

## [0.3.0] - 2026-12-26

Closes a way for session state to pass from one tenant to the next through a connection pool, compares and audits grants in more detail, and hardens the bootstrap. It also contains everything listed under 0.2.3, which was tagged but never published to npm.

### Upgrading from 0.2.x

1. Update all `@pgcanon/*` packages together. `@pgcanon/core` must be installed only once.
2. Run the `pgcanon bootstrap` SQL again, generated with the same options as before. Until then, a `pgcanon diff` against a reference made with the new SQL reports a changed function.
3. If you share a `pg.Pool` with pgcanon through `fromPgPool` and set session settings in `pool.on("connect", ...)`, move them to `ALTER ROLE ... SET` or the pool's `options`. `withScope` now resets them ([details](https://github.com/unskew/pgcanon/blob/main/packages/tx/README.md#session-settings-and-shared-pools)).
4. Inside `withScope` callbacks, replace `SET` with `SET LOCAL`. `SET`, `RESET`, `PREPARE`, and `DECLARE` are refused.
5. Behind PgBouncer in transaction mode, set `server_reset_query = DISCARD ALL` and `server_reset_query_always = 1`.
6. Expect `pgcanon diff` and `pgcanon audit` to find more. A check that passed before can fail now, mostly on `WITH GRANT OPTION`.

### Security

- **`@pgcanon/tx`, `@pgcanon/core` — session state between tenants:** a callback could leave a `WITH HOLD` cursor, a prepared statement, or a session setting such as `search_path` on its connection, where the next `withScope` found it, possibly for another tenant. `withScope` now sends `DISCARD ALL` after every callback and closes the connection if that fails. The bundled driver also closes a connection that is released after `DECLARE`, `PREPARE`, `LISTEN`, or `LOAD` without such a reset.
- **`@pgcanon/verify` — bootstrap passwords and quoting:** passwords are written so that they mean the same under every `standard_conforming_strings` setting, and a value can no longer end the `DO` block it is quoted in. A password with a NUL byte is refused (`PGCANON_INVALID_PASSWORD`).
- **`@pgcanon/core`, `@pgcanon/pgtest` — connection URLs:** when a URL is rewritten for another user without a new password, the old user's password is removed instead of being sent for the new one.
- **`@pgcanon/verify` — passwords in error output:** `password=` values with backslash escapes, or whose closing quote is missing, are redacted whole.
- **`@pgcanon/pgtest` — test servers:** `startPgBouncer` checks that PgBouncer is ready over a private Unix socket, so no password goes to another process that took the port. A cloned database accepts connections only once its access rules are in place.

### Breaking

- **`@pgcanon/tx` — `withScope`:** one more round trip per transaction, for `DISCARD ALL`. It resets everything in the session, including settings from a `connect` hook, `LISTEN`, session-level advisory locks, and temporary tables. Named statements of your own on the same pool keep working.
- **`@pgcanon/tx` — statements in a callback:** `SET` (other than `SET LOCAL` and `SET CONSTRAINTS`), `RESET`, `PREPARE`, and `DECLARE` fail with `PGCANON_TX_CONTROL_FORBIDDEN`.
- **`@pgcanon/tx` — text arguments:** idempotency keys, operation names, and the actor, reason, token, and role of a scope must be well-formed Unicode without NUL. Otherwise they fail with `PGCANON_INVALID_RECEIPT_KEY`, `PGCANON_INVALID_OPERATION_NAME`, or `PGCANON_INVALID_SCOPE_ARG` before anything is sent. Two different malformed keys could become the same key.
- **`@pgcanon/verify` — `pgcanon diff`, new findings (all errors):**
  - `GRANT_OPTION_DRIFT`: a privilege is held `WITH GRANT OPTION` on one side only. In `compatible` mode, only where the live side has it.
  - `ACL_PROVENANCE_DRIFT`, in `exact` mode: the explicit grants differ although the effective privileges agree. Examples are a direct grant that a group membership hides, another grantor, or a privilege the owner revoked from itself.
  - Column-level `REFERENCES` is compared, and `SCHEMA_USAGE_DRIFT` covers every tracked role instead of only runtime roles.
  - `EXTRA_SCHEMA` is an error in `compatible` mode when any tracked role can use the schema. It names the roles.
- **`@pgcanon/verify` — `pgcanon audit`, new findings (errors):** `AUDIT_GRANT_OPTION` reports a runtime role that can pass on a privilege on a schema, table, view, or function. Partitions of an audited table are audited at every level when they are in an ignored schema, not only at the first.
- **`@pgcanon/verify` — tenant entry SQL:** the membership table must have a valid unique constraint or index that makes the tenant and user columns unique: on both, or on one of them. It must not be partial or deferrable. Otherwise the SQL stops with `42P16`, because `app.enter_tenant_user` could have picked any of several roles.
- **`@pgcanon/verify` — bootstrap:** it stops with `42P07` when an existing `system_access_log` or `command_receipts` could not work: not a regular table, extra `NOT NULL` columns without a default, or a missing primary key or idempotency constraint. Tables made by an earlier pgcanon bootstrap pass.
- **Migrations (`@pgcanon/pgtest`, `@pgcanon/verify`):** `-- pgcanon: non-transactional` counts only as a comment on its own line before the first statement. A script that fails after some of its statements were committed is `PGCANON_MIGRATION_PARTIALLY_APPLIED`, also when it was sent as one request or ended without its last `COMMIT`.
- **`@pgcanon/pgtest` — `startWireProxy().urlFor`:** it accepts only a `postgres://` or `postgresql://` URL with one host (`PGCANON_WIRE_PROXY_URL`), and removes `host` and `port` query parameters that would have bypassed the proxy.
- **`@pgcanon/verify` — catalog snapshots:** snapshots hold more fields. Take a stored one again before you pass it to `diffCatalogSnapshots`: what an old one lacks is reported as unsafe or as drift.

### Added

- **`@pgcanon/pgtest` — wire proxy:** `quiesce(timeoutMs)` waits for `intercept` hooks that are still running, and the hook's context has `upstreamClosed`, which resolves when the server side of the connection has closed.

### Changed

- **`@pgcanon/verify`:** a diff reads each side in a single session with fewer catalog queries, and large partition trees and role graphs take time in proportion to their size.
- **`@pgcanon/verify` — bootstrap grants:** a role other than a superuser that owns tables in a schema whose `PUBLIC` access the bootstrap removes keeps `USAGE` on it.
- **`@pgcanon/pgtest` — `startPgBouncer`:** the server it starts resets sessions between clients (`server_reset_query_always = 1`), as production should.

### Fixed

- **`@pgcanon/pgtest` — wire proxy:** `firedFaults()` no longer lists a `delay` or `split` that the connection's end cut short, `failures()` reports it, and messages that arrived before `reset()` no longer match the new plan.

## [0.2.3] - 2026-12-24

Tagged but never published to npm. These changes are released in 0.3.0.

### Added

- **`@pgcanon/verify` — accepted audit findings:** `pgcanon audit --accept <file>` and the `accept` option of `auditLiveDatabase` and `auditCatalogSnapshot` take a list of known findings, each with a reason. Those findings stop counting toward the exit code, and the report lists them separately (`report.accepted`). An entry covers one finding on one object, unlike `--ignore-table`, which hides all of them. A finding accepted as a warning counts again once it becomes an error, and an entry that matches nothing is reported.
- **`@pgcanon/core` — `ScopeId` design spike (ADR-008):** added pure, zero-I/O `defineScopeIdProfile`, `canonicalizeScopeId`, `encodeScopeProofField`, and supporting types. `DEFAULT_SCOPE_ID_PROFILE` keeps `uuid` as the default for all three scope axes (`tenant`, `user`, `actor`), while validating bounded `text` IDs, signed 64-bit `bigint` IDs, and length-prefixed framing for unambiguous HMAC/lock keys. Existing `asTenant`/`asUser`/`asActor`/`asSystem` behavior is unchanged; full SQL and runtime rollout is planned for a later minor release.
- **Release helper — `--dry-run`:** `node scripts/release.mjs <semver> --dry-run` runs all validations, gates, and `pnpm publish --dry-run` at `<semver>`, then restores the four `package.json` manifests without committing, tagging, or publishing.
- **Docs — Azure Database for PostgreSQL profile:** added the Azure row, role constraints (`azuresu`, `azure_pg_admin`, `pg_database_owner`-owned `public`), and both `BYPASSRLS` and restricted no-`BYPASSRLS` bootstrap/`diff` commands to `docs/MANAGED-PG-AND-CLI.md`, backed by local restricted-role fixtures on PostgreSQL 15–19 (not yet run on hosted Azure).

### Changed

- **`@pgcanon/verify` — `AUDIT_RLS_DISABLED`:** when the table has no policies, the suggested SQL says that enabling row-level security hides every row from all roles but the owner and `BYPASSRLS` roles until policies exist.
- **`@pgcanon/pgtest` — `getBackendPid`:** it accepts any single connection with a promise-based `query`, so a `pg.PoolClient`, `pg.Client`, or `tx.pgClient` works without a cast.
- **Docs — `fromPgPool`:** the docs say that you need your own `pool.on("error", ...)` listener. pgcanon adds none to your pool, and without one an idle connection that drops ends the process.
- **Compatibility test manifest:** `vitest.compat.config.ts` now lists every test file explicitly (`pristine`, `suite`, and `excluded` with reasons) instead of matching `p0-*`/`p1-*` filename globs, enforced by a manifest test so adding or moving a file cannot silently drop PostgreSQL 15/16/17/19 coverage.

### Fixed

- **`@pgcanon/pgtest` — `startWireProxy` faults that never fired:** a connection from before `reset()` that only closed afterwards, such as a pool ending late or an idle connection the server dropped, became connection `0` of the new plan. A fault on connection `0` then never fired, and the test passed without it. Such a connection no longer takes a number. The README now says to check `firedFaults()`.
- **`@pgcanon/verify` — `pgcanon bootstrap` on an existing database:** the tables passed as `--tenants-table`, `--actors-table`, `--users-table`, and `--members-table` no longer have to belong to `migrator`. Bootstrap acts as the role that owns each table and schema, so a database whose tables belong to the application's own role needs one run and no grants by hand. It used to fail with `permission denied` or `must be owner`. A non-superuser admin must be a member of the owning role; if it is not, the error names the missing `GRANT`. A schema `app` that belongs to another role works for such an admin too.
- **`@pgcanon/verify` — `--no-manage-public` with a locked-down `public`:** `invariant_owner` and `audit_writer` get `USAGE` on `public` when a table named in the options is there and they lack it. Without it, the first scope entry failed. Nothing else in `public` changes, and nothing at all where `PUBLIC` has `USAGE`.
- **`@pgcanon/verify` — table names already taken:** when the application has its own `system_access_log` or `command_receipts` in the target schema, bootstrap stops before it creates anything and suggests `--table-schema`.
- **`@pgcanon/verify` — owner of `app.enter_worker`:** with a tenants or actors table outside `public` and `app`, `app.enter_worker(text)` ended up owned by the admin that ran the bootstrap, and `verifyRuntimeContract` reported `KERNEL_FUNCTION_SECURITY`. It belongs to `migrator` now. Running the bootstrap again repairs a database that has the problem.
- **`@pgcanon/verify` — audit rules from real-schema dogfooding:** added `azuresu` to `MANAGED_INFRA_ROLES` so it is not treated as an application login when not marked superuser; matched `stripe_cust_id` alongside `stripe_customer_id` in `DEFAULT_SENSITIVE_COLUMN_PATTERNS`; recognized literal `false` predicates in `policiesAllow` (clearing false-positive self-updatable sensitive-column warnings on `WITH CHECK (false)` ceilings and reporting `false`-denied `anon` writes as warnings rather than errors); and clarified `AUDIT_PUBLIC_TABLE_GRANT` wording when `PUBLIC` holds only PostgreSQL 17+ `MAINTAIN`.

## [0.2.2] - 2026-12-24

### Fixed

- **`@pgcanon/verify` — roles that `pgcanon diff` compares:** without `--tracked-roles`, `pgcanon diff` and `verifyAgainstReference` compared only pgcanon's own role names (`app_web`, `migrator` and so on). For an application whose roles have other names they reported OK, at most with a warning, even when its role had gained a privilege, `BYPASSRLS`, `SUPERUSER` or membership in the owner's role. They now find the roles themselves: every role with a grant in the compared schemas on either server, every role that owns something on both, and the roles that can act as one of those. A diff that passed before can fail now, because it compares more. On a managed host, the administrator that created your roles may show up as `EXTRA_ROLE_MEMBERSHIP`: allow it with `--allow-member`.
- **`@pgcanon/verify` — role names that do not exist:** a role named in `--tracked-roles`, `--runtime-roles` or the overlay that exists on neither server is an `UNKNOWN_ROLE` error. A misspelled name used to go unnoticed as long as another one matched.
- **`@pgcanon/verify` — `CREATE` on a schema:** the diff compares it for every tracked role other than the schema's owner, not only for runtime roles.

## [0.2.1] - 2026-12-23

### Fixed

- **`@pgcanon/verify` — names that contain dots:** `a."b.c"` and `"a.b".c` are no longer taken for the same table. `pgcanon audit` and `pgcanon diff` could judge one by the grants of the other, so an open table could be reported as unused and the audit could pass. Reports now quote a schema or object name that contains a dot or a double quote (`table:a."b.c"`). Table lists such as `--ignore-table` and `protectedTables` accept names quoted the same way, to pick exactly one table; an unquoted `a.b.c` still stands for every table it could mean. All other names are written as before.

## [0.2.0] - 2026-12-23

PostgreSQL 15, 16, and 17, a security audit that needs only a connection URL (`pgcanon audit`), savepoints, and clearer outcomes when a connection is lost.

### Upgrading from 0.1.0

1. Update all `@pgcanon/*` packages together. `@pgcanon/core` must be installed only once, or scopes made by one copy are refused by the other.
2. Run the `pgcanon bootstrap` SQL again, generated with the same options as before. The new packages also work with a `0.1.0` bootstrap, so the order of the two steps does not matter.
3. Look for `withScope`, `claimQueueBatch`, or `completeQueueItem` calls on a driver inside a `withScope` callback. They fail now: use the callback's `tx`, or pass `independentTransaction: true`.
4. If you handle `commit_unknown`, expect it less often. An operation whose connection was lost before `COMMIT` is retried, or reported as `ConnectionLost` or `TimedOut`.
5. Replace renamed names in your code: `assertPg18Server` is `assertSupportedPgServer`, `PGCANON_REFERENCE_MIGRATION_FAILED` is `PGCANON_MIGRATION_FAILED`, and `PGCANON_INVALID_IDENT` is `PGCANON_INVALID_IDENTIFIER`.

### Breaking

- **`@pgcanon/tx` — nested transactions:** `withScope`, `claimQueueBatch`, and standalone `completeQueueItem` called inside a `withScope` callback now fail with `PGCANON_NESTED_TRANSACTION` instead of silently committing a second transaction. Pass `independentTransaction: true` where a separate transaction is intended.
- **`@pgcanon/tx` — outcomes after a lost connection:** a session that ended before `COMMIT` is no longer reported as `commit_unknown`. `commit_unknown` means `COMMIT` was handed to the driver and no answer proved its outcome. A session the bundled driver already knows has ended never gets a `COMMIT`. If it ended with a lost connection (`08xxx`, `57P01`–`57P03`, `57P05` or a socket error) the operation is retried (or reported `ConnectionLost`); `25P03`/`25P04` are reported `TimedOut` without a retry, and any other error that ended the session goes through the usual error mapping. Before `COMMIT`, a server error that PostgreSQL raised at an untranslated `ERROR` severity with a `routine` field (such as the `08P01` of a bind parameter count mismatch) is an ordinary error, not a lost connection; an `08xxx` with a translated severity, or from a pooler that sends no `routine`, is still treated as a lost connection. `57P05` (`idle_session_timeout`) is a lost connection. A server error raised at `FATAL` or `PANIC` in answer to `COMMIT` (other than `25P03`/`25P04`), or with a severity the server translated (unless its SQLSTATE class is `23`, `40` or `P0`), is unknown, not a rollback. A client read timeout that the callback caught and ignored leaves `COMMIT` queued behind the timed-out statement. If `COMMIT` then times out as well, that is still reported as `commit_unknown`; if the statement finishes first, both commit and the result is `applied`. The queue executor (`claimQueueBatch`, `completeQueueItem`) follows the same rules; there an unknown `COMMIT` throws `PgCanonCommitUnknownError`.
- **`@pgcanon/verify` — reference major:** `verifyAgainstReference` fails with `PGCANON_PG_MAJOR_MISMATCH` when the live and reference servers run different majors.
- **Migration errors (`@pgcanon/pgtest`, `@pgcanon/verify`):** both replay migrations through the same code now. A failed reference migration is `PGCANON_MIGRATION_FAILED`, as it already was for templates, instead of `PGCANON_REFERENCE_MIGRATION_FAILED`. A step whose `runAs` or `executionMode` is not one of the documented values fails with `PGCANON_INVALID_MIGRATION_STEP`; a misspelled `runAs` used to run the step as the administrator.
- **Identifiers (`@pgcanon/pgtest`, `@pgcanon/verify`):** an invalid database, role, or table name is `PGCANON_INVALID_IDENTIFIER` (or `PGCANON_ALIAS_TOO_LONG`) everywhere, instead of `PGCANON_INVALID_IDENT` in some places. Mixed-case database and role names are accepted; they were always quoted.
- **`@pgcanon/core` — `isConnectionLossError`:** `57P05` (`idle_session_timeout`) counts as a lost connection, as it already did for `withScope`.
- **`@pgcanon/tx` — queue options:** a `table` option, which the types never allowed, is ignored by `claimQueueBatch` and `completeQueueItem` instead of compared with the descriptor (`PGCANON_QUEUE_TABLE_MISMATCH`). The descriptor alone names the table.
- **`@pgcanon/core/internal`:** helpers that no other package used are no longer exported.
- **`@pgcanon/verify` — renamed export:** `assertPg18Server` is `assertSupportedPgServer`, which accepts PostgreSQL 15 and later.

### Added

- **PostgreSQL 15, 16, and 17** for the four published packages (previously 18+). See Known Limitations for what is missing before 17.
- **`@pgcanon/tx` — `tx.savepoint(fn)`:** undoes all the writes of a failed step, and nothing else, so the caller can catch the error and continue. Every statement belongs to the callback or savepoint that sent it: queries a failed step left running are refused, and using `tx` outside an open savepoint, or starting one while other work is running, fails the whole operation (`PGCANON_CONCURRENT_SAVEPOINT`), as does returning while a savepoint is open (`PGCANON_UNAWAITED_EFFECT`). If the `ROLLBACK TO SAVEPOINT` itself loses the connection, ends the session (`25P03`/`25P04`, or any error raised at `FATAL` or `PANIC`), or gets no server answer, the operation fails with that error, never with the one the caller caught.
- **`@pgcanon/verify` — single-URL audit:** `pgcanon audit --url ... --preset generic|supabase [--format sarif]`, `auditLiveDatabase`, and `auditCatalogSnapshot`: a read-only security and integrity audit that needs no reference database, overlay, or migrations. It judges access as PostgreSQL does (groups, `SET ROLE`, predefined roles, owners, views and schema `USAGE`), and suggests SQL that takes the access away, never SQL that grants any. The secret tables of `pgcanon bootstrap` get a check of their own instead of the general ones.
- **`@pgcanon/pgtest` — message-boundary wire faults (`startWireProxy`):** a test-only TCP proxy that reads PostgreSQL protocol messages in both directions and cuts (FIN or RST), black-holes, splits, delays, or holds the connection at an exact connection, direction and message index, while recording each connection's backend PID, last `ReadyForQuery` status, and unanswered `Sync`/`Query` count. Faults key on message counts, never timing; a fault that cannot do what it says (an intercept that throws, an impossible split) is reported through `failures()` instead of passing as a cut. `failures()` also reports a target that refuses the connection, a frame that could not be delivered or parsed (`PGCANON_WIRE_PROXY_FRAME`), and a server that switches to TLS (`PGCANON_WIRE_PROXY_TLS`). `firedFaults()` lists the faults that fired and `destroyAll()` drops every connection. An invalid plan, target, or listener throws `PGCANON_WIRE_PROXY_FAULT`, `PGCANON_WIRE_PROXY_TARGET`, or `PGCANON_WIRE_PROXY_LISTEN`.
- **`@pgcanon/pgtest` — `startPgBouncer` options for fault tests:** `serverLoginRetrySeconds` (PgBouncer's `server_login_retry`, so a cut server login does not stall the next connection for 15 s) and `adminUsers` with `adminUrlFor` (the admin console, for `KILL`/`RESUME`).
- **`@pgcanon/tx` — tracing:** the receipt lock, lookup, and insert are reported to `onTrace` with their parameters redacted.

### Changed

- **`@pgcanon/core` — session-ending errors:** after an `ErrorResponse` that ends the session (`FATAL`/`PANIC`, or `57P01`–`57P03`, `57P05`, `25P03`, `25P04` when the server translates its severities), the bundled driver closes the leased connection's socket, and every statement on it, queued or later, fails at once with that error instead of waiting for a close that may never arrive.
- **`@pgcanon/tx` — queue claim tokens:** `lease_epoch` is a random `uuid` instead of PG 18 `uuidv7()`.
- **Migration outcomes (`@pgcanon/pgtest` templates, `@pgcanon/verify` references):** a `COMMIT`, an autocommit statement, or a whole script that was sent and whose reply was lost (no server answer, or a session that ended) is reported as unknown (`PgCanonCommitUnknownError`, wrapped as `PGCANON_MIGRATION_FAILED` with a message saying "whether it committed is unknown" and the cause's SQLSTATE), never as rolled back. `PGCANON_MIGRATION_PARTIALLY_APPLIED` counts the statements of each explicit block once its `COMMIT` succeeds. The connection is always destroyed, with no `ROLLBACK` awaited, and with the bundled driver the idle check no longer costs a `SAVEPOINT` round trip.
- **`@pgcanon/core` — `asPgClient`:** a connection without `queryRaw` is rejected with one message for both SQL strings and config objects, pointing to `tx.query(...)`.
- **`@pgcanon/pgtest` — `startPgBouncer`:** invalid values for the new options throw `PGCANON_INVALID_PGBOUNCER_OPTION`.

### Fixed

- **`@pgcanon/core`, `@pgcanon/tx` — connections PostgreSQL never answered:** a leased connection whose last statement failed without an answer from PostgreSQL, such as after `pg`'s client-side `query_timeout`, is closed instead of going back to the pool. The audit statement that `asSystem` sends before `BEGIN` could return a dead connection, which then failed every later `asSystem` operation that received it.
- **`@pgcanon/verify` — `verifyRuntimeContract`:** a trigger or rewrite rule on `app._scope_secret` or `app._system_audit_secret` is reported (`KERNEL_SECRET_TABLE_EXPOSED`); it could copy the secret out when it rotates.
- **`@pgcanon/verify` — suggested SQL and names:** object names that contain line breaks or other unprintable characters are written as `U&"..."` in suggested SQL and escaped in messages, so a name can no longer add a line of SQL to a suggestion.
- **`@pgcanon/verify` — `security_invoker`:** every spelling PostgreSQL accepts for the option (`on`, `yes`, `1`, a bare name) counts as enabled.
- **`@pgcanon/tx` — `acquireLocks`:** a call that rejects before anyone awaits it no longer causes an `unhandledRejection`.
- **`@pgcanon/verify` — re-running the bootstrap on a `0.1.0` database** replaces the `uuidv7()` defaults of `system_access_log.id` and `command_receipts.id` with `gen_random_uuid()`. Without that, `pgcanon diff` against a freshly bootstrapped reference reported `COLUMN_DEFAULT_DRIFT` that no re-run cleared.
- **`@pgcanon/pgtest`, `@pgcanon/verify`:** a non-superuser admin can bootstrap the roles it creates (including on 15), clean up databases, and boot a cluster when no locale is set.

### Documentation

- The `0.1.0` entry said scope entry was folded with `lockTimeoutMs` and `applicationName` into 3 envelope round trips; a scoped transaction takes one more round trip than a plain `BEGIN`/`COMMIT`.
- The retry lists (`maxRetries`, the READMEs) now name a connection lost before `COMMIT` and, for keyed operations, an unknown `COMMIT`; both were already retried in `0.1.0`.
- The `@pgcanon/tx` README has a Timeouts section, and its quickstart sets `connectionTimeoutMillis` and `query_timeout`.

### Known Limitations

- **PostgreSQL 15 and 16:** `transaction_timeout` does not exist before 17, so nothing bounds a transaction's total duration; `verifyRuntimeContract` reports the warning `KERNEL_TRANSACTION_TIMEOUT_UNAVAILABLE`. On 15, creating a `BYPASSRLS` role needs a superuser unless the host allows it.
- **Managed hosts:** The bootstrap profiles have been run on local servers with matching role restrictions, and on Supabase's own database images for 15 and 17, but not on the hosted services themselves.

## [0.1.0] - 2026-12-21

### Added

#### `@pgcanon/core` — Shared leaf primitives
- **Driver port & zero-cast ORM interop:** `createPgDriver` (with `onError` hook), `fromPgPool`, and `asPgClient` (typing `tx.pgClient` as a promise-based `pg.PoolClient` query facade so `drizzle(tx.pgClient, { schema })` and `sqlc-gen-ts` compile with zero casts). Never mutates global `pg.types.setTypeParser`.
- **Protocol & pool safety:** unnamed Extended Query Protocol (`singleStatement: true`, PgBouncer transaction-pooling safe), synchronous nested-array param snapshotting in `pipeline`, `ReadyForQuery` (`'I'`/`'T'`/`'E'`) one-shot connection hygiene, `ParameterStatus` session-drift disposal (`standard_conforming_strings`), and text-mode enforcement.
- **Unforgeable scope, codec & overlay primitives:** module-private `WeakSet`-branded scope descriptors (`asTenant`, `asUser`, `asWorker`, `asSystem(actor, tenantId, reason)`, `asActor`, `asGuest`, `asShareToken` — with eager UUID and token-whitespace validation), `defineOverlay` (pure, zero-I/O with cached topological lock ordering so runtime apps never need `@pgcanon/verify`), and lossless scalar/structured codecs (`codecs`, `codecs.textEnum([...])`, `codecs.pgEnum(...)`, `defineCodec`, `outputShape`, `nullableField`, `shape`, `canonicalJsonStringify`) with symmetric wire validation across `decode`/`encode`/`toWire`/`fromWire`.
- **Error utilities:** `PgCanonInvariantError`, `PgCanonCommitUnknownError`, cause-chain `isCommitOutcomeUnknownError` (`08xxx`, `40003`, `57P01`–`57P03`, transport loss), wire-provenance error classification, and `classifyInsufficientPrivilege` (separating RLS `42501` denials from broken `GRANT`s).
- **Clean public vs `/internal` subpaths:** cross-package internal plumbing (`executeSqlMigrationStep`, SQL lexer, identifier, URL, and contract helpers) lives under `@pgcanon/core/internal` (kept compatible across `0.1.x` patch releases), keeping root exports focused (`TxIsolation`, single-read parameter snapshotting, actionable `PGC01`/`PGC02` remediations, and zero kernel-only types).

#### `@pgcanon/tx` — Scoped custody, locks, queues & receipts
- **Operation-owned transactions (`withScope` & `createTxRunner`):** owns `BEGIN ISOLATION LEVEL ...`, DB-verified scope entry (`app.enter_*`, folded with `lockTimeoutMs` and `applicationName` via a `MATERIALIZED` CTE into 3 envelope round trips, rejecting empty `enter_*` columns), single-ticket system-audit reuse across pre-`BEGIN` retries, bounded retries (`40001`/`40P01`/`55P03`/receipt `23505`) releasing the pooled connection before backoff sleep, timeouts (`57014`/`25P03`/`25P04`), rollback-only `preview` (validating receipt descriptors upfront), compile-time & latched runtime `guards` allowlist (`PGCANON_UNKNOWN_GUARD`), narrowed `tx.runtime` (`{ actor }` for `asActor`), actionable `PGCANON_BOOTSTRAP_MISSING` diagnostics, in-flight query leak detection, manual tx/role-control blocking, optional `.cause` on DB-caused `WithScopeFailure` variants, `LeaseLost` atomic rollback for stale in-transaction queue completions, and top-level `status: "commit_unknown"` discriminant always carrying `res.error: PgCanonCommitUnknownError`.
- **Keyed idempotency receipts:** compile-time discriminated `WithScopeOptions` preventing keyed receipts on non-keyed scopes (`asGuest`/`asWorker`/`asUser`/`asActor`) or invalid option combinations, with canonical single-pass `INSERT ... RETURNING outcome_json::text` receipts (`command_receipts.operation`) and conflict/replay handling.
- **Typed deterministic locks (`tx.acquireLocks`, `acquireLocks`, `planOverlayLockOrder`, `compileOverlayLock`):** single-pass validation and encoding with cached O(1) topological lock ordering from `overlay.lockOrder` (re-exporting `defineOverlay`), overlay-bound `tx.acquireLocks` validating table names at compile time (disallowing ad-hoc `schema` overrides and requiring explicit 2-arg `overlay | null` when unbound), canonical table-wide row lock ordering led by `overlay.tables[t].primaryKey`, `COLLATE "C"` strictly on text/varchar keys, O(K) `unnest` bulk/merged binding, and collation-safe `WHERE EXISTS` + O(N+K) membership fan-out.
- **Completion-ready lease-fenced queues (`defineQueue`, `queueFromOverlay`, `claimQueueBatch`, `completeQueueItem`):** upfront descriptor validation (fencing, reversible scalar PK types, and distinct encoded statuses verified in `defineQueue`), physical `(tableoid, ctid)` claiming returning full-contract-branded `{ row, claim }` pairs (`PGCANON_QUEUE_CLAIM_MISMATCH` on cross-queue or mismatched-descriptor use; required `rev: bigint` on coalescing claims) even with minimal `selectColumns`, unified `completeQueueItem` handling BOTH `"standard"` and `"coalescing"` queues across standalone `PgDriver` (`updated: true | false`) AND atomic in-transaction `completeQueueItem(tx, queue, ...)` execution (defaulting stale leases to automatic `LeaseLost` rollback with narrowed `updated: true`, explicit `onStale: "return"` opt-out, latched fatal post-dispatch integrity errors, and compile-time rejection of standalone envelope options in-tx), descriptor-level column/status defaults (`statuses`, `lastErrorColumn` with automatic trace redaction), compile-time table-name & union-mode-checked `queueFromOverlay`, PG 18 `uuidv7()` `uuid` `lease_epoch` claim tokens (surviving row pruning, cascades, and key reuse), coalescing `revColumn` CAS + revision-aware `attempted_rev` `maxAttempts`, bounded pre-COMMIT transient retries guarded by DB-origin error provenance, actionable `PGCANON_PRIVILEGE_MISCONFIG` diagnostics on claim and completion, full `BEGIN`/`COMMIT` envelope tracing, `clock_timestamp()` leases, and `PgCanonCommitUnknownError` on ambiguous completion commits.

#### `@pgcanon/verify` — Reference-DB catalog oracle, overlay, bootstrap & `pgcanon` CLI
- **Reference-DB `pg_catalog` oracle (`verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `loadSqlMigrationsFromDir`):** coherent parallel `REPEATABLE READ READ ONLY` catalog diffing and runtime-contract verification inside a single live MVCC session against a pre-migrated PG 18 reference DB (`--ref-url`) or flat `.sql` migrations (`--migrations` + `--admin-url`) with cluster-isolation enforcement (`system_identifier`), settled-pair sibling transaction cleanup, and `checkRuntimeContract: "auto" | "always" | "never"` (default `"auto"`, rejecting invalid modes upfront before I/O, reporting `runtimeContractChecked`). Supports `exact` and additive-expand `compatible` modes.
- **Compact `SemanticOverlay` & starter stubs (`defineOverlay`, `verifyOverlay`, `emitOverlayPolicyStubs`):** declares table scopes, lifecycles, invariants, lock order, and receipt store (`unclassifiedTables` for custom unmodeled tables; bootstrap `command_receipts` & `system_access_log` exempted strictly when `verifyRuntimeContract` succeeds and returns `verifiedSystemTableSchema`); shares one queue worker grant resolver across `defineOverlay`, `verifyOverlay`, and `emitOverlayPolicyStubs`; verifies `pg_depend`-backed RLS proofs, queue column/privilege (`MISSING_QUEUE_WORKER_UPDATE`)/FK safety, and append-only triggers/FKs; generates transaction-wrapped starter RLS/retention/trigger SQL stubs.
- **PG 18+ bootstrap & runtime contract (`emitBootstrapSql`, `emitTenantEntrySql`, `verifyRuntimeContract`):** idempotent zero-extension role topology, owner-only secret tables with non-forced zero-policy RLS defense in depth, database `TEMPORARY` lockdown, advisory-lock `PGC01`/`PGC02` scope pinning, non-superuser `app.rotate_scope_secrets()`, and live runtime-contract verification (`expectSearchOwnerBypassRls`, `expectMigratorBypassRls`, safe missing-role reporting without PG `42704` errors).
- **Zero-dependency `pgcanon` CLI (`@pgcanon/verify/cli` exporting `runCli` & `CliIo`):** `pgcanon diff`, `pgcanon bootstrap`, `pgcanon stubs`, and `--version`, with credential redaction, deduplicated `--json` diagnostics and structured redacted exit-2 errors (preserving underlying error codes), stderr remediation lines in text mode, explicit `--runtime-contract <auto|always|never>` + `[runtime contract: checked|skipped]` output, contradictory repeated-flag rejection, and native Node `>=22.18` `.ts` overlay loading.

#### `@pgcanon/pgtest` — Fast template cloning & deterministic concurrency testing
- **Scoped ergonomics (`withPgCluster`, `withTemplateDatabase`, `withClonedDatabase`, `withTwoConnections`):** eliminates nested `try/finally` boilerplate for 2-connection lock-race tests with auto-named clones (`withClonedDatabase(template, fn)`), bounded `acquireTimeoutMs`, unified concurrent `teardownTimeoutMs` (`PGCANON_CONCURRENCY_TEARDOWN_TIMEOUT`), and automatic rollback/settlement on teardown.
- **Low-level primitives:** `ensurePgCluster` (dynamic PG `>= 18` binary discovery + fail-closed `PGCANON_PG_BIN`), `verifyPgServer`, `prepareTemplateDatabase` / `cloneTemplateDatabase` (`STRATEGY FILE_COPY` with `clone` -> `copy` fallback, full `datacl` and `pg_db_role_setting` parity, advisory-lock lifecycle serialization, and OID-bound teardown), `waitUntilBlockedBy`, `inspectActiveLocks`, `createBarrier`, and `startPgBouncer` (`pool_mode = transaction`).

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
- **Migration auto-splitting:** Internal reference/template migration execution (`"auto"` mode) detects standard non-transactional utility DDL (`CREATE/DROP INDEX CONCURRENTLY`, `DETACH PARTITION CONCURRENTLY`, `VACUUM`, `REINDEX`, bare `CLUSTER`); for exotic escape-string utility options (`E'...'` / `U&'...'`) or custom transaction scripts, pass an explicit `executionMode` or `-- pgcanon: non-transactional`.
- **`asPgClient` / `tx.pgClient`:** Implements the promise-based query surface (`query`, `escapeIdentifier`, `escapeLiteral`) while typing as `pg.PoolClient` for zero-cast Drizzle/sqlc ergonomics; callback queries, streams, and manual `connect`/`release`/`end` are rejected at runtime.
- **Authentication & intra-role column visibility:** Scope entry verifies DB membership and blocks GUC tampering/forged scopes, but trusts the application tier to authenticate callers first. Intra-role `visibleTo` column restrictions within `app_web` require `companionOf` tables or `security_invoker` views (ADR-001).
- **Codecs:** `codecs.jsonb` uses `JSON.parse` (store large integers outside $\pm (2^{53} - 1)$ as strings or use `codecs.bigint` / `codecs.numeric`); `codecs.array` models standard 1-based 1D dense PostgreSQL arrays (`PGCANON_MULTIDIM_ARRAY` / `PGCANON_NON_DEFAULT_ARRAY_BOUNDS` fail closed).
- **Secret rotation:** `app.rotate_scope_secrets()` rotates signing secrets immediately; run during a maintenance window because in-flight transactions re-evaluate proofs on their next statement.
