# Managed PostgreSQL & `pgcanon` CLI Guide

`pgcanon` ships two zero-dependency CLIs (implemented with Node >=22.12.0's built-in `node:util` `parseArgs({ allowNegative: true })`) with **zero bin name collision**:

- **`pgcanon` (`@pgcanon/verify` bin, `packages/verify/dist/bin.js`, published in `0.1.0`)** — Primary CLI covering plain-SQL workflows: **Reference-DB catalog diffing (`diff`)**, **bootstrap DDL (`bootstrap`)**, and **opt-in starter RLS/trigger stubs (`stubs`)**. Invoking `verify`, `guards`, or `scaffold` on `pgcanon` prints a clear explanation that full-`Graph` commands live in workspace-only `pgcanon-kernel` and exits with code `2`.
- **`pgcanon-kernel` (`@pgcanon/kernel` bin, `packages/kernel/dist/bin.js`, workspace-only / private)** — Full-kernel CLI exposing **all 6 commands**: `diff`, `bootstrap`, `stubs`, `scaffold` (one-off `Graph` scaffolding), `verify` (full-`Graph` live catalog verification), and `guards` (catalog-diffed guard emission).

`pgcanon` does **not** generate schema migrations. Structural DDL stays in plain `.sql` files; the CLIs handle bootstrap, Reference-DB diffing with a compact `SemanticOverlay`, optional full-Graph verification, and guard diffs (see [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md), ADR-002 & ADR-005).

---

## 1. CLI Quick Reference

Invoke `pgcanon` (`@pgcanon/verify`: `pnpm exec pgcanon`, `node packages/verify/dist/bin.js`, or `./node_modules/.bin/pgcanon`) for `diff` and `bootstrap`, or `pgcanon-kernel` (`@pgcanon/kernel`: `pnpm exec pgcanon-kernel`, `node packages/kernel/dist/bin.js`, or `./node_modules/.bin/pgcanon-kernel`) for all 5 commands (`diff`, `bootstrap`, `scaffold`, `verify`, `guards`).

| Command | `pgcanon` (`@pgcanon/verify`) | `pgcanon-kernel` (`@pgcanon/kernel`) |
|---|---|---|
| `diff` | Supported | Supported |
| `bootstrap` | Supported | Supported |
| `stubs` | Supported | Supported |
| `scaffold` | Exits `2` (points to `pgcanon-kernel`) | Supported |
| `verify` | Exits `2` (points to `pgcanon-kernel`) | Supported |
| `guards` | Exits `2` (points to `pgcanon-kernel`) | Supported |

Exit codes:
- `0` — Success (for `diff` and `verify`, `report.ok === true`).
- `1` — Drift or verification failed (`diff` and `verify` only).
- `2` — Usage, config, module-load, file I/O, or database connection error.

Credential hygiene: `--url`, `--ref-url`, `--admin-url`, and `DATABASE_URL` userinfo (`://user:pass@`), URL `?password=` params, libpq `password=...` strings, URL password strings (4+ chars), and supplied `PGPASSWORD` / `PGCANON_*_PASSWORD` env var values (4+ chars) are redacted to `***` in CLI error output. Connections are always closed in `finally`.

### `pgcanon diff` *(Primary Verification Architecture, ADR-002)*

Diffs the live database's full `pg_catalog` snapshot (`introspectCatalogRaw` + `diffCatalogSnapshots` via `verifyAgainstReference`) directly against a freshly migrated PostgreSQL 18 reference database — checking tables, partitions, columns (incl. `pg_get_expr` defaults, generated kind, identity, collation), constraints, indexes, `pg_get_triggerdef` triggers, `pg_get_viewdef` views/matviews, deparsed RLS policies, schema/table/column/PUBLIC grants, roles/memberships, database-level settings, schema-scoped default ACLs, and **`pg_get_functiondef` SHA-256 hashes** — optionally paired with a compact `SemanticOverlay` (`--overlay`, re-validated via `defineOverlay`). No full TypeScript `Graph` mirror is required.

```bash
# Compare live DB against an already-migrated reference DB URL
pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --ref-url "$REF_MIGRATOR_URL" \
  --overlay dist/overlay.js \
  --mode exact

# Or build a fresh ephemeral PG 18 reference DB on a separate PG 18 cluster from plain SQL migrations
pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --migrations sql/ \
  --admin-url "$EPHEMERAL_PG18_ADMIN_URL" \
  --overlay dist/overlay.js \
  --mode compatible \
  --json
```

Flags:
- `--url <DATABASE_URL>` — Live database URL (falls back to `DATABASE_URL`).
- `--ref-url <DATABASE_URL>` — Pre-migrated PG 18 reference database URL *(mutually exclusive with `--migrations` + `--admin-url`; recommended for Prisma, Flyway, golang-migrate, or dbmate migration layouts)*.
- `--migrations <dir>` + `--admin-url <DATABASE_URL>` — Migrate a fresh ephemeral PG 18 reference database from flat ordered `.sql` files before diffing and tear it down in `finally` (accepts URI or libpq `key=value` connection strings and `PGCANON_ADMIN_URL` env var; supports Drizzle Kit `--> statement-breakpoint` markers and automatically splits top-level statements via `lexSqlSegments` when `CREATE/DROP INDEX CONCURRENTLY` or other non-transactional DDL appears; fails closed on unsupported multi-file layouts such as `*.down.sql`, Flyway `V<n>__`, nested `migration.sql` directories, or `-- migrate:down` markers). Fails closed (`PGCANON_SAME_CLUSTER_REFERENCE` / `PGCANON_UNVERIFIED_CLUSTER_ISOLATION`) if `--url` and `--admin-url` point to the same PostgreSQL cluster (`pg_control_system().system_identifier`) or cluster isolation cannot be verified. Both live and reference/admin servers must run PostgreSQL 18+ (`server_version_num >= 180000`) before any `CREATE DATABASE` or migration replay executes.
- `--allow-same-cluster` — Explicit opt-in ONLY for disposable local/CI clusters where live and reference share a cluster or cluster isolation cannot be verified (emits a `SAME_CLUSTER_REFERENCE` or `UNVERIFIED_CLUSTER_ISOLATION` warning).
- `--overlay <path>` / `--overlay-export <name>` — Optional path to a compiled JS or native Node `>=22.12.0` strip-types `.ts` module exporting a `SemanticOverlay` (`defineOverlay(...)`).
- `--ignore-schema <s1,s2>` / `--ignore-table <t1,t2>` — Comma-separated schemas or tables (e.g. `public._prisma_migrations`) to exclude from both catalog diffing and overlay classification (bootstrap secret tables `app._scope_secret` / `app._system_audit_secret` can never be hidden from catalog diffing).
- `--tracked-roles <r1,r2>` / `--runtime-roles <r1,r2>` — Comma-separated PostgreSQL roles to inspect privileges for (and which subset are runtime roles). Emits an `UNMATCHED_TRACKED_ROLES` warning if none of the tracked roles exist on the live database.
- `--ignore-owners` — Ignore schema/table/view/function owner differences (e.g. managed DB role names vs local Docker reference DB).
- `--table-schema <name>` — Override the schema checked for `system_access_log` & `command_receipts` in automatic runtime contract checks (auto-detected from the reference database by default, so `--table-schema app` and `--no-system-tables` managed profiles work out of the box).
- `--no-runtime-contract` — Skip the automatic `verifyKernelRuntimeContract` check that runs whenever `app._scope_secret` exists on the live database.
- `--no-pin-role-settings` / `--no-search-bypass-rls` / `--no-migrator-bypass-rls` — Match managed-host runtime contract choices (do not require `ALTER ROLE ... SET` pinning, expect `search_owner` as `NOBYPASSRLS`, or expect `migrator` as `NOBYPASSRLS`).
- `-v, --version` — Print `@pgcanon/verify <version>` and exit `0`.
- `--mode exact|compatible` — Verification strictness (default `exact`; `compatible` tolerates safe expand-phase drift such as nullable or defaulted extra columns while failing closed on write-breaking `NOT NULL` columns with no default (`INCOMPATIBLE_EXTRA_COLUMN`) and security-bearing extra objects such as `EXTRA_POLICY`, `SECURITY DEFINER`/`PUBLIC` functions, non-`security_invoker` views, granted matviews, or unprotected tables/partitions).
- `--json` — Emit structured JSON diff output for CI pipelines.

### `pgcanon bootstrap`

Emits self-contained, idempotent, zero-extension PostgreSQL 18+ bootstrap SQL (role topology, session/timeout pinning, schema/default-ACL lockdown, owner-only secret tables, scope/audit functions, and optional `system_access_log` / `command_receipts`).

```bash
# Self-hosted / local PG 18 default
pgcanon bootstrap --out sql/0001_bootstrap.sql

# Managed PG profile (tables in `app`, do not touch `public`, no BYPASSRLS on search_owner)
pgcanon bootstrap \
  --table-schema app \
  --no-manage-public \
  --no-search-bypass-rls \
  --out sql/0001_bootstrap.sql

# Terraform / IAM pre-provisioned roles without ALTER ROLE ... SET
pgcanon bootstrap \
  --table-schema app \
  --no-manage-public \
  --no-create-roles \
  --no-pin-role-settings \
  --out sql/0001_bootstrap.sql
```

Flags: `--schema` (must be `app`; the runtime kernel currently targets helper schema `app`, while `--table-schema` IS configurable for `system_access_log` and `command_receipts`), `--table-schema` (default `public`), `--tenants-table <schema.table>`, `--actors-table <schema.table>`, `--users-table <schema.table>` (emits `invariant_owner`-owned `app.enter_user(uuid)`), `--members-table <schema.table>` (emits `invariant_owner`-owned `app.enter_tenant_user(uuid, uuid, text[])` plus idempotent `GRANT SELECT` and permissive `SELECT` RLS policies for `invariant_owner`/`audit_writer`), `--emit-passwords` (explicitly opt in to embedding password env vars in `CREATE ROLE`; off by default so checked-in migration files stay secret-free even if password env vars exist in the shell), `--rotate-passwords` (default off; fails closed with exit code `2` unless at least one password env var below is set, and rotates only roles whose env var is provided; both `--emit-passwords` and `--rotate-passwords` fail with exit code `2` if combined with `--no-create-roles`), `--no-system-tables`, `--no-manage-public`, `--no-create-roles`, `--no-pin-role-settings`, `--no-search-bypass-rls`, `--out <file>`.

Passwords: `pgcanon bootstrap` never embeds hardcoded default passwords and never silently embeds ambient password env vars into output SQL. When `--emit-passwords` and `--rotate-passwords` are omitted, `CREATE ROLE` emits no `PASSWORD` clause (safe for checked-in migrations, IAM, peer, certificate, or externally provisioned credentials). When `--emit-passwords` or `--rotate-passwords` is passed, supply passwords exclusively via environment variables (never CLI flags): `PGCANON_MIGRATOR_PASSWORD`, `PGCANON_APP_WEB_PASSWORD`, and `PGCANON_APP_WORKER_PASSWORD`.

### `pgcanon stubs`

Emits deterministic, idempotent, opt-in starter SQL (`ENABLE`/`FORCE ROW LEVEL SECURITY`, `REVOKE ALL FROM PUBLIC`, baseline role grants, permissive + `AS RESTRICTIVE` scope ceiling policies, and `appendOnly` / `appendOnlyWithRetention` triggers) directly from a `SemanticOverlay` (`emitOverlayPolicyStubs`). Starter scaffolding only — review and customize permissive policies and column grants for your app (not a migration generator; ADR-006).

```bash
pgcanon stubs \
  --overlay ./src/overlay.ts \
  --lock-timeout 2s \
  --out sql/0003_rls_stubs.sql
```

Flags: `--overlay <path>` (required; JS or native Node `>=22.12.0` `.ts`), `--overlay-export <name>`, `--schema <name>` (default `app`), `--set-role <role>` (default `migrator`), `--no-set-role`, `--lock-timeout <duration>`, `--out <file>`.

### `pgcanon-kernel scaffold`

*Available in `@pgcanon/kernel` (`pgcanon-kernel` bin). Running `pgcanon scaffold` prints a pointer to `pgcanon-kernel` and exits `2`.*

Introspects an existing PostgreSQL 18+ database under `SET LOCAL search_path = pg_catalog` and emits editable TypeScript `defineGraph(...)` source (one-off onboarding aid, not runtime codegen).

```bash
pgcanon-kernel scaffold \
  --url "$DATABASE_URL" \
  --schema public \
  --export-name appGraph \
  --exclude schema_migrations,ar_internal_metadata \
  --out src/graph/index.ts
```

Flags: `--url <DATABASE_URL>` (falls back to `DATABASE_URL`), `--schema` (default `public`), `--export-name` (default `scaffoldedGraph`), `--exclude <t1,t2>`, `--out <file>`.

### `pgcanon-kernel verify`

*Available in `@pgcanon/kernel` (`pgcanon-kernel` bin). Running `pgcanon verify` prints a pointer to `pgcanon-kernel` and exits `2`.*

Dynamically imports the module at `--graph` (resolved relative to `cwd`; typically compiled JS such as `dist/graph/index.js`). If `--export` is omitted, auto-detects the single exported `Graph` value and fails closed (exit `2`) if zero or multiple distinct `Graph` exports exist.

Runs `verifySchema(driver, graph, { mode })` inside a rolled-back catalog session and prints either human-readable diagnostics with remediation SQL or structured JSON.

```bash
# CI / deploy gate (zero errors allowed)
pgcanon-kernel verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode exact

# Expand-phase rollout check (safe expand drift warns; security and missing/incompatible integrity errors fail)
pgcanon-kernel verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode compatible --json
```

Flags: `--graph <path>` (required), `--export <name>`, `--url <DATABASE_URL>` (falls back to `DATABASE_URL`), `--mode exact|compatible` (default `exact`), `--json`.

### `pgcanon-kernel guards`

*Available in `@pgcanon/kernel` (`pgcanon-kernel` bin). Running `pgcanon guards` prints a pointer to `pgcanon-kernel` and exits `2`.*

Emits per-table, `SET LOCAL lock_timeout`-scoped guard DDL (`COMMENT ON TABLE`, `ENABLE`/`FORCE ROW LEVEL SECURITY`, grant diffs, policies preferring `ALTER POLICY`, view `security_invoker = true`, function `REVOKE EXECUTE FROM PUBLIC`, and optional guard triggers).

- Without `--url` / `DATABASE_URL`: emits fresh full guard SQL.
- With `--url` / `DATABASE_URL`: runs `verifySchema(..., { mode: "compatible" })` first and feeds both the live `CatalogSnapshot` and PG-deparsed `expectedPolicies` into `emitCatalogGuards`, emitting minimal catalog-diffed SQL (emitting `-- pgcanon: schema converged (0 guard statements)` only when `report.ok && report.errors.length === 0`, otherwise reporting the count of remaining non-guard verify errors).

```bash
# Offline fresh guards SQL
pgcanon-kernel guards --graph dist/graph/index.js --out sql/0003_guards.sql

# Minimal live catalog-diffed guards
pgcanon-kernel guards \
  --graph dist/graph/index.js \
  --url "$MIGRATOR_URL" \
  --lock-timeout 2s \
  --triggers missing \
  --out sql/guards_diff.sql
```

Flags: `--graph <path>` (required), `--export <name>`, `--url <DATABASE_URL>` (optional), `--lock-timeout <duration>` (default `2s`), `--triggers none|missing|all`, `--out <file>`.

---

## 2. Managed PostgreSQL Profiles & Constraints Matrix

All flags below map directly to `KernelBootstrapOptions` (`emitKernelBootstrapSql`) and `VerifyKernelContractOptions` (`verifyKernelRuntimeContract`, where `pinRoleSettings` and `allowSearchOwnerBypassRls` match bootstrap choices).

| Environment | `public` schema ownership | Role provisioning | `search_owner` `BYPASSRLS` | `verifySchema` scratch deparse | Recommended `bootstrap` flags |
|---|---|---|---|---|---|
| Self-hosted / Docker PG 18 | Full control | Bootstrap creates roles & pins settings | Available (`BYPASSRLS`) | Uses `pg_temp` (or writable non-shadowing schema) | Defaults (`pgcanon bootstrap`) |
| AWS RDS / Aurora PG 18 | Restricted (`pg_database_owner` / `rds_superuser`) | Master user can create roles, or Terraform/IAM pre-provisions | Available if granted by `rds_superuser`; omit if disallowed | `pg_temp` if `TEMP` granted; otherwise `app` schema | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings` for IaC/IAM; `--no-search-bypass-rls` if restricted) |
| Google Cloud SQL PG 18 | Restricted (`cloudsqlsuperuser`) | `cloudsqlsuperuser` or Terraform/IAM | Restricted on some IAM/org policies | `pg_temp` or `app` schema | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings --no-search-bypass-rls` as needed) |
| Neon PG 18 | Restricted / shared default `public` | Console/Terraform or branch admin role | Often restricted depending on role tier | `pg_temp` if granted; otherwise `app` schema | `--table-schema app --no-manage-public --no-search-bypass-rls` |
| Supabase PG 18 | Managed (`public` holds platform/extension defaults; do not revoke/transfer) | Platform roles coexist; pre-provision via SQL/Terraform | Typically restricted outside `postgres` | `pg_temp` if granted; otherwise `app` schema | `--table-schema app --no-manage-public --no-search-bypass-rls` (add `--no-create-roles --no-pin-role-settings` if managed externally) |

### Single-schema `app`-only mode (verified)

If you keep domain tables and kernel objects together in `app` (`--table-schema app --no-manage-public`), `public` is never altered, revoked, or granted `CREATE`. Declare the receipt table on your `Graph` so keyed transitions target `app.command_receipts`:

```ts
export const appGraph = defineGraph(tables)
  .receipts({ table: "app.command_receipts" })
  .policies(policies);
```

`packages/kernel/test/canary-findings.test.ts` proves exact `verifySchema(migrator, graph, { mode: "exact" })` on PostgreSQL 18.7 in a single-schema `app`-only database where both database `TEMP` and `public` `CREATE` are revoked from `migrator` (while `CREATE` is granted on `app`):
- Scratch policy/CHECK replay cleans up completely (zero leftover `__pgcanon_dp_*` tables).
- Live policy tampering is still caught with `POLICY_EXPRESSION_DRIFT`.
- A verifier role with neither `TEMP` nor schema `CREATE` fails closed with `POLICY_VERIFICATION_UNAVAILABLE` (never silently skips policy expression checks).

### What happens without `SUPERUSER` or `BYPASSRLS`

- **Runtime roles never need `SUPERUSER` or `BYPASSRLS`.** `app_web` and `app_worker` are `LOGIN NOBYPASSRLS`; `invariant_owner`, `audit_writer`, `retention_owner`, and `purge_owner` are `NOLOGIN NOBYPASSRLS`.
- **No `BYPASSRLS` for `search_owner` (`--no-search-bypass-rls`):** `search_owner` is created as `NOLOGIN NOBYPASSRLS`. Search functions still execute as `search_owner` with `search_path = pg_catalog, app, pg_temp`, but RLS policies remain enforced on search reads (so non-`LEAKPROOF` full-text/trigram filters cannot bypass RLS barriers via `search_owner`). Pass `allowSearchOwnerBypassRls: false` to `verifyKernelRuntimeContract` and declare `bypassRls: false` on `search_owner` in your `Graph`.
- **No `BYPASSRLS` for `migrator`:** `bootstrap-sql.ts` emits `migrator` as `LOGIN BYPASSRLS` by default for backfill/inspection convenience. If your host forbids `BYPASSRLS` on migration roles, pre-provision `migrator` as `LOGIN NOBYPASSRLS` with `--no-create-roles`, pass `--no-migrator-bypass-rls` to `pgcanon diff` (or `allowMigratorBypassRls: false` to `verifyKernelRuntimeContract`), and declare `bypassRls: false` on `migrator` if using a `Graph`.
- **No `ALTER ROLE ... SET` permission (`--no-pin-role-settings`):** If role GUCs are owned by Terraform or cloud parameter groups, pass `--no-pin-role-settings` to `bootstrap` and `pinRoleSettings: false` to `verifyKernelRuntimeContract`. You must still enforce `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `standard_conforming_strings = on`, `extra_float_digits = 1`, and statement/lock/transaction/idle-in-tx timeouts via your parameter group, IaC role config, or connection startup parameters.
- **Role membership required by `bootstrap`:** Even with `--no-create-roles`, the role executing `bootstrap` SQL must be allowed to `SET ROLE` to `migrator`, `invariant_owner`, `audit_writer`, and `retention_owner` (and transfer object ownership to them) so owner-only secret tables (`_scope_secret`, `_system_audit_secret`) and `SECURITY DEFINER` helpers receive the right owners.

---

## 3. Progressive Adoption Checklists (Existing PG 18 Databases)

### 3A. Recommended Incremental Path — No Full `Graph` Required (`@pgcanon/verify` + `@pgcanon/tx`)

Existing Drizzle, Kysely, `sqlc`, or raw-`pg` teams can adopt `pgcanon` without rewriting schemas into a full `Graph`:

1. **Keep your plain SQL migrations and query builder.** Zero changes to Drizzle, Kysely, `sqlc`, or raw-`pg` queries are required.
2. **Optional: Bootstrap kernel roles & scope helpers** (once ready for distinct runtime/definer roles and unforgeable RLS scope entry):
   ```bash
   pgcanon bootstrap --table-schema app --no-manage-public --out sql/0001_bootstrap.sql
   ```
   Review and run `sql/0001_bootstrap.sql` (idempotent when re-run under the bootstrap admin role). For tenant-scoped `asTenant` / `asUser` applications, pass `--users-table` and `--members-table` (or call `emitTenantEntrySql`) after creating those tables so `app.enter_user(uuid)` and `app.enter_tenant_user(uuid, uuid, text[])` are provisioned safely.
3. **Author a compact `SemanticOverlay` (~50–120 LOC)** declaring only properties PG's catalog cannot infer (`scope`, `lifecycle`, `visibleTo`, `sensitive`, `companionOf`, `invariants`, `lockOrder`, `receipts`) using `defineOverlay(...)` from `@pgcanon/verify` (lean, `Graph`-free).
4. **Gate CI/deploys with `pgcanon diff`:**
   ```bash
   pgcanon diff \
     --url "$MIGRATOR_URL" \
     --migrations sql/ \
     --admin-url "$EPHEMERAL_PG18_ADMIN_URL" \
     --overlay dist/overlay.js \
     --mode exact \
     --json
   ```
   Use `--mode compatible` during expand-phase rollouts; expect exit code `0` in `exact` mode once converged.
5. **Wrap write/scoped paths with `withScope` + `tx.pgClient` (`@pgcanon/tx`):**
   Pass `tx.pgClient` (typed natively as `pg.PoolClient` via `asPgClient` — zero casts) straight into `drizzle(tx.pgClient, { schema })` or raw `pg` to gain operation-owned `BEGIN ISOLATION LEVEL ...`, `WeakSet`-branded scope entry, bounded `40001`/`40P01` retries, `57014`/`25P03`/`25P04` timeouts, `CommitUnknown` preservation, in-flight leak tracking, and manual tx-control blocking.
6. **Add `@pgcanon/pgtest` for concurrency tests:** Clone real PG 18 templates with `STRATEGY FILE_COPY` and verify lock ordering/blocking with `pg_blocking_pids()` and `pg_locks`.

### 3B. Optional Full-`Graph` Kernel Path

For greenfield or reference-kernel apps choosing to author a full `Graph` (`defineGraph` + `verifySchema` + `emitCatalogGuards`):

1. **Scaffold a starter Graph:**
   ```bash
   pgcanon-kernel scaffold --url "$DATABASE_URL" --schema public --out src/graph/index.ts
   ```
2. **Classify every table and policy:** Review every `// TODO` comment emitted by `scaffoldGraph()` — set real `scope` (`tenant`, `principal`, `sink`, `system`, `world`, `global`), `lifecycle` (`mutable`, `softArchivable`, `appendOnly`, `appendOnlyWithRetention`, `queue`), per-role `grants`, column `visibleTo`/`sensitive` flags, `invariants`, `functions`, `views`, and RLS `policies`.
3. **Bootstrap the kernel roles/helpers** (once ready for RLS & scope entrypoints):
   ```bash
   pgcanon-kernel bootstrap --table-schema app --no-manage-public --out sql/0001_bootstrap.sql
   ```
   Review and run `sql/0001_bootstrap.sql` (it is idempotent when re-run under the bootstrap admin role).
4. **Run compatible verification:**
   ```bash
   pgcanon-kernel verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode compatible
   ```
   Resolve `security` and `integrity` errors (missing `FORCE RLS`, `PUBLIC` grants, unsafe `SECURITY DEFINER` `search_path`, unclassified tables reachable by runtime roles, and missing/incompatible tables, columns, types, constraints, or indexes). Safe nullable/defaulted expand-phase columns, locked undeclared staging tables, comment drift, invalid concurrent indexes, and `NOT VALID` constraints only warn in `compatible` mode.
5. **Emit and apply minimal guards:**
   ```bash
   pgcanon-kernel guards --graph dist/graph/index.js --url "$MIGRATOR_URL" --lock-timeout 2s --out sql/guards.sql
   ```
   Review the per-table transactions in `sql/guards.sql` and apply them against staging, then production.
6. **Gate CI/deploys on exact mode:**
   ```bash
   pgcanon-kernel verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode exact --json
   ```
   Expect exit code `0` and `errorCount: 0`. Re-running `pgcanon-kernel guards --graph dist/graph/index.js --url "$MIGRATOR_URL"` should now emit `-- pgcanon: schema converged (0 guard statements)`.
