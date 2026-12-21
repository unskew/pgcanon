# Managed PostgreSQL & `pgcanon` CLI Guide

The **`pgcanon`** CLI (`@pgcanon/verify`, `packages/verify/dist/bin.js`) is a zero-dependency CLI (implemented with Node `>=22.12.0`'s built-in `node:util` `parseArgs`) supporting three plain-SQL commands:

- **`pgcanon diff`** — Reference-DB `pg_catalog` oracle + optional `SemanticOverlay` & runtime contract check (ADR-002).
- **`pgcanon bootstrap`** — Idempotent, zero-extension PostgreSQL 18+ role/schema/scope/audit bootstrap DDL.
- **`pgcanon stubs`** — Opt-in transaction-wrapped starter `FORCE RLS`, proof-verified ceiling policy, retention policy, and `appendOnly*` trigger stubs generated from a `SemanticOverlay`.

`pgcanon` does **not** generate schema migrations. Structural DDL stays in plain `.sql` files; the CLI handles bootstrap, opt-in starter policy stubs, and Reference-DB catalog verification (see [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md), ADR-002, ADR-005 & ADR-006).

> **Note for repository contributors:** The private workspace-only `pgcanon-kernel` binary (`@pgcanon/kernel`, see ADR-007) exposes legacy full-`Graph` commands (`scaffold`, `verify`, `guards`) alongside `diff`, `bootstrap`, and `stubs`; see [Appendix A](#appendix-a-workspace-internal-pgcanon-kernel-cli).

---

## 1. CLI Quick Reference (`pgcanon`)

Invoke `pgcanon` via a local devDependency (`pnpm exec pgcanon` or `./node_modules/.bin/pgcanon`) — preferred over `npx @pgcanon/verify` when loading `--overlay` modules so your project and CLI share one `@pgcanon/core` instance.

Exit codes:
- `0` — Success (for `diff`, `report.ok === true`).
- `1` — Drift or verification failed (`diff` only).
- `2` — Usage, config, module-load, file I/O, or database connection error.

Credential hygiene: `--url`, `--ref-url`, `--admin-url`, and `DATABASE_URL` userinfo (`://user:pass@`), URL `?password=` params, libpq `password=...` strings, URL password strings (4+ chars), and supplied `PGPASSWORD` / `PGCANON_*_PASSWORD` env var values (4+ chars) are redacted to `***` in CLI error output. Connections are always closed in `finally`.

### `pgcanon diff` *(Primary Verification Architecture, ADR-002)*

Diffs the live database's full `pg_catalog` snapshot (`introspectCatalogRaw` + `diffCatalogSnapshots` via `verifyAgainstReference`) directly against a freshly migrated PostgreSQL 18 reference database — checking tables (including `relpersistence`, `pg_inherits` inheritance, and `pg_get_partkeydef` partition keys), child partitions & sub-partitions (including `relkind`, `pg_inherits.inhdetachpending`, `pg_partitioned_table.partstrat`/`partexprs`, `pg_get_partkeydef`, `relpersistence`, `pg_get_expr(relpartbound)` bounds, inherited trigger enabled states, and partition-local columns/generated expressions), foreign partitions & foreign/local `INHERITS` children attached to verified tables, installed extensions (`pg_extension`) & their `pg_depend` (`deptype='e'`) member inventories, user-defined PostgreSQL enums (`pg_enum` labels and `enumsortorder`), columns (incl. `pg_get_expr` defaults/generated expressions, generated kind, identity & owned `pg_sequence` declarative options, schema-qualified collation, and `exact`-mode column order), constraints (including partition-local constraints and internal FK/deferrable constraint trigger execution states), indexes (on tables, partitions, and materialized views), `pg_get_triggerdef` triggers (on tables, partitions, and views), non-`_RETURN` rewrite rules (`pg_rewrite` on tables, partitions, and views), `pg_get_viewdef` views (incl. write privileges) & materialized views (including `relispopulated` scan readiness), deparsed RLS policies + `pg_depend` proof function dependencies, schema/table/column/`PUBLIC`/database-`TEMPORARY` grants, roles/memberships, global & per-database role settings, database-level settings, schema-scoped default ACLs, and **`pg_get_functiondef` SHA-256 digests** (with `prosrc` fallback) — optionally paired with a compact `SemanticOverlay` (`--overlay`, re-validated via `defineOverlay`).

> **Catalog verification surface (`0.1.0`):** Supported objects are schemas, installed extensions & their `deptype='e'` member inventories, tables, partitions/sub-partitions (including `inhdetachpending`, partition-local columns, and generated expressions), user-defined `ENUM` types (`pg_enum`), columns (including owned identity sequence declarative options), constraints & internal constraint-trigger execution states, indexes (tables, partitions, materialized views), triggers & non-`_RETURN` rewrite rules (tables, partitions, views), views, materialized views (including `relispopulated`), RLS policies, functions/procedures, roles, role memberships, database/role settings, default ACLs, parameter ACLs, and schema/table/column/database-`TEMPORARY` privileges. Standalone sequences, domains, composite types, FDW servers/user mappings, and standalone foreign tables (not attached to verified tables via partitioning or `INHERITS`) are outside the `0.1.0` catalog-diff contract.

```bash
# Compare live DB against an already-migrated reference DB URL
pnpm exec pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --ref-url "$REF_MIGRATOR_URL" \
  --overlay ./dist/overlay.js \
  --mode exact

# Or build a fresh ephemeral PG 18 reference DB on a separate PG 18 cluster from flat SQL migrations
pnpm exec pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --migrations sql/ \
  --admin-url "$EPHEMERAL_PG18_ADMIN_URL" \
  --overlay ./src/overlay.ts \
  --mode compatible \
  --json
```

Flags:
- `--url <DATABASE_URL>` — Live database URL (falls back to `DATABASE_URL`).
- `--ref-url <DATABASE_URL>` — Pre-migrated PG 18 reference database URL *(mutually exclusive with `--migrations` + `--admin-url`; recommended for Prisma, Flyway, golang-migrate, or dbmate migration layouts)*.
- `--migrations <dir>` + `--admin-url <DATABASE_URL>` — Migrate a fresh ephemeral PG 18 reference database from flat ordered `.sql` files before diffing and tear it down in `finally` (accepts URI or libpq `key=value` connection strings and `PGCANON_ADMIN_URL` env var; supports Drizzle Kit `--> statement-breakpoint` markers and splits top-level statements via `lexSqlSegments` when statement-leading non-transactional DDL such as `CREATE/DROP INDEX CONCURRENTLY`, `ALTER TABLE ... DETACH PARTITION CONCURRENTLY`, `REINDEX [(CONCURRENTLY)] ...`, `REINDEX SCHEMA|DATABASE|SYSTEM`, `VACUUM`, or `-- pgcanon: non-transactional` appears; fails closed on unsupported layouts such as `*.down.sql`, Flyway `V<n>__`, nested `migration.sql` directories, or `-- migrate:down` markers). Fails closed (`PGCANON_SAME_CLUSTER_REFERENCE` / `PGCANON_UNVERIFIED_CLUSTER_ISOLATION`) unless both connections report distinct `pg_control_system().system_identifier` values. Both live and reference/admin servers must run PostgreSQL 18+ (`server_version_num >= 180000`) before any `CREATE DATABASE` or migration replay executes.
- `--allow-same-cluster` — Explicit opt-in ONLY for disposable local/CI clusters where live and reference share a cluster or cluster isolation cannot be verified (emits a `SAME_CLUSTER_REFERENCE` or `UNVERIFIED_CLUSTER_ISOLATION` warning).
- `--overlay <path>` / `--overlay-export <name>` — Optional path to a compiled `.js`/`.mjs` module (Node `>=22.12.0`) or native TypeScript `.ts` module (Node `>=22.18.0`, or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`) exporting a `SemanticOverlay` (`defineOverlay(...)`).
- `--ignore-schema <s1,s2>` / `--ignore-table <t1,t2>` — Comma-separated unmodeled schemas or tables (e.g. `public._prisma_migrations`) to exclude from catalog diffing (including schema-scoped default ACLs) and overlay unclassified-table checks. Kernel helper schema `app`, bootstrap secret tables (`app._scope_secret` / `app._system_audit_secret`), kernel system/receipt tables (`command_receipts` / `system_access_log`), tables explicitly declared in a `SemanticOverlay`, attached partitions/`INHERITS` children of non-ignored tables, and genuinely new/drifted incoming FKs referencing verified tables (unlike identical reference FKs, which match cleanly) are never hidden.
- `--tracked-roles <r1,r2>` / `--runtime-roles <r1,r2>` — Comma-separated PostgreSQL roles to inspect privileges for (and which subset are runtime roles). Emits an `UNMATCHED_TRACKED_ROLES` warning if none of the tracked roles exist on the live database. Non-owner table/function grants to untracked roles are also surfaced via `UNTRACKED_TABLE_GRANT` / `FUNCTION_EXECUTE_DRIFT`.
- `--allow-member <r1,r2>` — Comma-separated non-runtime, non-kernel external admin/provisioning roles (e.g. a managed-host admin role like `mgadmin`) permitted to hold extra memberships in tracked owner roles (`EXTRA_ROLE_MEMBERSHIP` / `KERNEL_SECRET_OWNER_MEMBERSHIP`). Tracked kernel roles (`migrator`, `app_web`, `app_worker`, `invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, `search_owner`) can never be allowlisted, and allowlisting an admin role never exempts other roles holding direct or transitive `MEMBER` edges into it (including `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`). Passing `--allow-member` (or other contract-tuning flags) preserves automatic runtime-contract gating (running only when `app._scope_secret` exists).
- `--ignore-owners` — Ignore schema/table/view/function/extension owner differences (e.g. managed DB role names vs local Docker reference DB; OID-10 built-in bootstrap superuser extension owners like `plpgsql` already match automatically across clusters).
- `--table-schema <name>` — Override the schema checked for `system_access_log` & `command_receipts` in automatic runtime contract checks (auto-detected unambiguously from kernel system-table provenance in the reference database by default; fails closed on ambiguity).
- `--system-tables` / `--no-system-tables` — Explicitly require (`--system-tables`, forcing unconditional runtime-contract verification even if `app._scope_secret` is missing) or disable (`--no-system-tables`) kernel system-table (`system_access_log` & `command_receipts`) contract checks. Cannot be combined with `--no-runtime-contract`.
- `--no-runtime-contract` — Skip the automatic `verifyKernelRuntimeContract` check that runs whenever `app._scope_secret` exists on the live database.
- `--no-pin-role-settings` / `--no-search-bypass-rls` / `--no-migrator-bypass-rls` / `--allow-runtime-temp` — Match managed-host runtime contract choices (do not require `ALTER ROLE ... SET` pinning, expect `search_owner` as `NOBYPASSRLS`, expect `migrator` as `NOBYPASSRLS`, or allow `PUBLIC`/`app_web`/`app_worker` database `TEMPORARY` privilege).
- `-v, --version` — Print `@pgcanon/verify <version>` and exit `0`.
- `--mode exact|compatible` — Verification strictness (default `exact`).
  - `exact` fails on every structural, security, and metadata drift (including table/partition `pg_class.reloptions` and owned identity-sequence qualified names).
  - `compatible` permits safe additive expand-phase drift (ordinary nullable extra columns assuming named-column access rather than positional column order, non-generated columns with provably safe literal/built-in defaults — including precision-qualified `timestamp(p)`/`time(p)` — or high-capacity permanent non-`smallint` `IDENTITY` sequences verified against live `(last_value, is_called)` remaining capacity and cache-allocation headroom — including inherited sequences on partitioned tables via `pg_partition_root()` — and their inherited PG 18 `NOT NULL` constraints on partitions, PG auto-cloned FKs targeting accepted extra partitions of FK-referenced partitioned tables, plain non-unique non-expression non-partial extra `btree` indexes on tables, partitions, and materialized views over catalog-verified bounded scalar/enum/short-varchar columns including `INCLUDE` columns whose combined width fits within the `block_size`-scaled B-tree tuple budget, ordinary non-unique non-expression non-partial extra `hash` indexes over existing columns with catalog-verified runtime hash support — including unbounded `text` columns, e.g. `CREATE INDEX idx_note_hash ON items USING hash (note)`, because PostgreSQL hash indexes store fixed 4-byte hashes (while failing closed on polymorphic `hash` indexes whose concrete element/subtype lacks a PostgreSQL hash function, such as `json[]`) — plain bounded non-unique `INVALID_INDEX` warnings during in-flight `CREATE INDEX CONCURRENTLY`, locked-down staging tables/partitions — including sub-partitions with simple column keys and complete `HASH` modulus/remainder or `RANGE`/`LIST` `DEFAULT` leaf coverage — with permanent persistence and effective leaf `REPLICA IDENTITY` compatible with reference sibling leaves, zero `PUBLIC`/runtime-role grants, zero new incoming FKs into matched tables, and zero write-breaking partition-local constraints/indexes/triggers, comment/`reloptions` drift, unenforced/disabled extra non-FK objects) while **failing closed as errors** on:
    - Any missing or drifted declared object, type, default/generated expression, TOAST storage restriction (`COLUMN_STORAGE_DRIFT`, e.g. `EXTENDED` -> `PLAIN`; `COLUMN_COMPRESSION_DRIFT` fails `exact` and warns `compatible`), owned identity-sequence name or option (`COLUMN_IDENTITY_DRIFT`), table/leaf-partition `REPLICA IDENTITY` (`REPLICA_IDENTITY_DRIFT` / `PARTITION_REPLICA_IDENTITY_DRIFT` / `INDEX_REPLICA_IDENTITY_DRIFT`, with partitioned-root drift warning in `compatible` and erroring in `exact`), partition key/bound, unlogged partition under a durable relation (`PARTITION_PERSISTENCE_DRIFT`), pending concurrent partition detach (`PARTITION_DETACH_PENDING`), unpopulated materialized view (`MATVIEW_NOT_POPULATED`), invalid unique/expression/partial/unbounded B-tree index (whether matched or extra), disabled/missing inherited partition trigger (`TRIGGER_ENABLED_DRIFT` / `MISSING_TRIGGER`), disabled/drifted internal FK or deferrable constraint trigger (`CONSTRAINT_TRIGGER_DRIFT`), global or per-database role-setting drift (`ROLE_SETTINGS_DRIFT`), or privilege regression.
    - Write-breaking extra live objects (on matched tables, live-only extra partitions of matched roots, and new/drifted incoming FKs from live-only or ignored tables): extra generated columns (stored or virtual), domain-typed extra columns with domain-level `DEFAULT` or `NOT NULL`/`CHECK` constraints, extra variable-length columns with oversized/non-literal `STORAGE PLAIN` defaults or oversized unverified literal defaults (`INCOMPATIBLE_EXTRA_COLUMN`), tables whose combined additive non-null/default columns exceed PostgreSQL's `block_size`-scaled heap tuple limit or shrink the maximum storable payload of any matched bounded/unbounded `STORAGE PLAIN` column (`INCOMPATIBLE_TABLE_TUPLE_WIDTH`), `NOT NULL` columns lacking a high-capacity permanent `IDENTITY` or provably type-and-range-safe non-null default (rejecting overflow/underflow literals), nullable columns with unverified or out-of-range `DEFAULT` expressions such as `40000::smallint` or standalone `nextval(...)` sequences (`INCOMPATIBLE_EXTRA_COLUMN`), extra enforced constraints and ANY new foreign key (enforced OR `NOT ENFORCED`, because PG 18 follows all `pg_constraint` FKs during `TRUNCATE` / `TRUNCATE CASCADE`) across matched, live-only, ignored, or extra-partition owners (`INCOMPATIBLE_EXTRA_CONSTRAINT`), extra unique indexes (`INCOMPATIBLE_EXTRA_UNIQUE_INDEX`), extra expression, partial-predicate, or unbounded-column (`bytea`/`text`/`jsonb`/etc.) B-tree indexes (`INCOMPATIBLE_EXTRA_INDEX`), extra enabled triggers (`INCOMPATIBLE_EXTRA_TRIGGER`), and expression-keyed or incomplete live-only sub-partitions (`INCOMPATIBLE_EXTRA_SUBPARTITION`).
    - Security-bearing extra objects (`EXTRA_EXTENSION`, `EXTRA_EXTENSION_MEMBER`, `EXTRA_POLICY`, `EXTRA_FUNCTION`, `EXTRA_VIEW`, `EXTRA_MATVIEW`, `EXTRA_UNPROTECTED_TABLE` — including any extra table with `PUBLIC` or runtime-role grants — `EXTRA_UNPROTECTED_PARTITION`, `FOREIGN_PARTITION`, `FOREIGN_INHERITANCE_CHILD`, `INCOMPATIBLE_EXTRA_INHERITANCE_CHILD`, `EXTRA_SCHEMA`, `EXTRA_ROLE`). Child partitions and `INHERITS` children attached to any non-ignored table are never hidden by child-side `--ignore-schema` / `--ignore-table`.
- `--json` — Emit structured JSON diff output for CI pipelines.

### `pgcanon bootstrap`

Emits self-contained, idempotent, zero-extension PostgreSQL 18+ bootstrap SQL (role topology, session/timeout pinning, schema/default-ACL lockdown, owner-only secret tables, scope/audit functions with `PGC01`/`PGC02` guards, and optional `system_access_log` / `command_receipts`). Ownership transfers transiently grant and revoke `CREATE ON SCHEMA app` for definer roles so bootstrap runs cleanly under non-superuser managed-host admin roles.

```bash
# 1. Initial bootstrap before domain tables exist (omit system tables until public.tenants exists)
pnpm exec pgcanon bootstrap --no-system-tables --out sql/0001_bootstrap.sql

# 2. After domain tables exist, emit system tables (with real tenants FKs) + enter_user / enter_tenant_user
pnpm exec pgcanon bootstrap \
  --no-create-roles --no-pin-role-settings --no-manage-public \
  --tenants-table public.tenants \
  --users-table public.users \
  --members-table public.tenant_members \
  --out sql/0003_entries_and_system.sql

# Managed PG profile when admin can create roles with BYPASSRLS for migrator (tables in `app`, do not touch `public`, no BYPASSRLS on search_owner)
pnpm exec pgcanon bootstrap \
  --table-schema app \
  --no-manage-public \
  --no-search-bypass-rls \
  --out sql/0001_bootstrap.sql

# Restricted managed PG / Terraform / IAM profile when admin CANNOT grant BYPASSRLS (even to `migrator`):
# Pre-provision `migrator` as LOGIN NOBYPASSRLS (plus the other 7 roles), pass `--no-create-roles` here,
# and pass `--no-migrator-bypass-rls --no-search-bypass-rls` (and `--no-pin-role-settings` if omitted) to `pgcanon diff`:
pnpm exec pgcanon bootstrap \
  --table-schema app \
  --no-manage-public \
  --no-create-roles \
  --no-pin-role-settings \
  --out sql/0001_bootstrap.sql
```

Flags: `--schema` (must be `app`; `--table-schema` IS configurable for `system_access_log` and `command_receipts`), `--table-schema` (default `public`), `--tenants-table <schema.table>` (also emits custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policies for `invariant_owner` and `audit_writer`), `--actors-table <schema.table>` (also emits custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--users-table <schema.table>` (emits `invariant_owner`-owned `app.enter_user(uuid)` plus custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--members-table <schema.table>` (emits `invariant_owner`-owned `app.enter_tenant_user(uuid, uuid, text[])` plus custom-schema `USAGE`, idempotent `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--emit-passwords` (opt in to embedding password env vars in `CREATE ROLE`; off by default), `--rotate-passwords` (fails closed unless at least one password env var is set; cannot combine with `--no-create-roles`), `--no-system-tables`, `--no-manage-public`, `--no-manage-temp` (skip revoking database `TEMPORARY` from `PUBLIC`/`app_web`/`app_worker`), `--no-create-roles`, `--no-pin-role-settings`, `--no-search-bypass-rls`, `--out <file>` (written atomically at mode `0o600` when password flags are enabled).

Passwords: `pgcanon bootstrap` never embeds hardcoded default passwords and never silently embeds ambient password env vars into output SQL. Supply passwords exclusively via environment variables (`PGCANON_MIGRATOR_PASSWORD`, `PGCANON_APP_WEB_PASSWORD`, `PGCANON_APP_WORKER_PASSWORD`) when opting in via `--emit-passwords` or `--rotate-passwords`.

### `pgcanon stubs`

Emits deterministic, idempotent, `BEGIN; ... COMMIT;`-wrapped opt-in starter SQL (`ENABLE`/`FORCE ROW LEVEL SECURITY`, `REVOKE ALL FROM PUBLIC`, role grants, permissive + proof-verified `AS RESTRICTIVE` ceilings using `app.web_scope_proven()` / `app.system_entry_proven()`, age-gated `retention_owner` RLS policies, and `appendOnly` / `appendOnlyWithRetention` triggers) directly from a `SemanticOverlay` (`emitOverlayPolicyStubs`). Starter scaffolding only — review and customize permissive policies and column grants for your app (not a migration generator; ADR-006).

```bash
pnpm exec pgcanon stubs \
  --overlay ./src/overlay.ts \
  --lock-timeout 2s \
  --out sql/0004_rls_stubs.sql
```

Flags: `--overlay <path>` (required; `.js` on Node `>=22.12.0` or native `.ts` on Node `>=22.18.0`), `--overlay-export <name>`, `--schema <name>` (must be `app`; default `app`), `--set-role <role>` (default `migrator`), `--no-set-role`, `--lock-timeout <duration>`, `--out <file>`.

---

## 2. Managed PostgreSQL Profiles & Constraints Matrix

All flags below map directly to `KernelBootstrapOptions` (`emitKernelBootstrapSql`) and `VerifyKernelContractOptions` (`verifyKernelRuntimeContract`, where `pinRoleSettings`, `allowSearchOwnerBypassRls`, and `allowMigratorBypassRls` match bootstrap choices).

| Environment | `public` schema ownership | Role provisioning | `search_owner` `BYPASSRLS` | Recommended `bootstrap` flags |
|---|---|---|---|---|
| Self-hosted / Docker PG 18 | Full control | Bootstrap creates roles & pins settings | Available (`BYPASSRLS`) | Defaults (`pgcanon bootstrap`) |
| AWS RDS / Aurora PG 18 | Restricted (`pg_database_owner` / `rds_superuser`) | Master user can create roles, or Terraform/IAM pre-provisions | Available if granted by `rds_superuser`; omit if disallowed | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings` for IaC/IAM; `--no-search-bypass-rls` if restricted) |
| Google Cloud SQL PG 18 | Restricted (`cloudsqlsuperuser`) | `cloudsqlsuperuser` or Terraform/IAM | Restricted on some IAM/org policies | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings --no-search-bypass-rls` as needed) |
| Neon PG 18 | Restricted / shared default `public` | Console/Terraform or branch admin role | Often restricted depending on role tier | `--table-schema app --no-manage-public --no-search-bypass-rls` |
| Supabase PG 18 | Managed (`public` holds platform/extension defaults; do not revoke/transfer) | Platform roles coexist; pre-provision via SQL/Terraform | Typically restricted outside `postgres` | `--table-schema app --no-manage-public --no-search-bypass-rls` (add `--no-create-roles --no-pin-role-settings` if managed externally) |

### Single-schema `app`-only mode (verified)

If you keep domain tables and kernel objects together in `app` (`--table-schema app --no-manage-public`), `public` is never altered, revoked, or granted `CREATE`. Declare `receipts: { table: "app.command_receipts" }` in your `SemanticOverlay` (and pass `overlay` to `createTxRunner` or `receipts` to `withScope`), and `pgcanon diff` auto-detects `--table-schema app` from your reference catalog.

### What happens without `SUPERUSER` or `BYPASSRLS`

- **Runtime roles never need `SUPERUSER` or `BYPASSRLS` — and hold zero `pg_auth_members` memberships.** `app_web` and `app_worker` are `LOGIN NOBYPASSRLS`; `invariant_owner`, `audit_writer`, `retention_owner`, and `purge_owner` are `NOLOGIN NOBYPASSRLS`. `verifyKernelRuntimeContract` verifies zero role memberships for `app_web` and `app_worker`.
- **No `BYPASSRLS` for `search_owner` (`--no-search-bypass-rls`):** `search_owner` is created as `NOLOGIN NOBYPASSRLS`. Pass `--no-search-bypass-rls` to `pgcanon diff` (or `allowSearchOwnerBypassRls: false` to `verifyKernelRuntimeContract`).
- **No `BYPASSRLS` for `migrator`:** Pre-provision `migrator` as `LOGIN NOBYPASSRLS` with `--no-create-roles`, and pass `--no-migrator-bypass-rls` to `pgcanon diff` (or `allowMigratorBypassRls: false` to `verifyKernelRuntimeContract`).
- **No `ALTER ROLE ... SET` permission (`--no-pin-role-settings`):** Pass `--no-pin-role-settings` to `bootstrap` and `diff` (or `pinRoleSettings: false` to `verifyKernelRuntimeContract`), and enforce `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `standard_conforming_strings = on`, `extra_float_digits = 1`, and statement/lock/transaction/idle-in-tx timeouts via your parameter group, IaC role config, or connection startup parameters.
- **Role membership required by `bootstrap`:** Even as a non-superuser managed-host admin (`--no-create-roles`), the bootstrap admin role needs membership in all 6 owner roles (`migrator`, `invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, and `search_owner`) so it can `SET ROLE`, transfer ownership, and execute `ALTER DEFAULT PRIVILEGES FOR ROLE` for each owner role (bootstrap automatically grants/revokes transient `CREATE ON SCHEMA app` around ownership transfer; zero `app_web`/`app_worker` membership, `SUPERUSER`, `CREATEROLE`, or `BYPASSRLS` is required). Pass `--allow-member <admin_role>` to `pgcanon diff` (or `allowedRoleMembers: ["<admin_role>"]` in your `SemanticOverlay` / `verifyKernelRuntimeContract`) so `diff` accepts that explicit admin role's owner-role memberships while still failing closed on any unexpected direct/transitive membership (including `pg_read_all_data` / `pg_write_all_data` holders or indirect admin-role inheritance) and runtime-role memberships. As defense in depth, bootstrap enables non-forced RLS with zero policies on `app._scope_secret` and `app._system_audit_secret` so `pg_read_all_data`/`pg_write_all_data` holders see and modify zero rows while owning roles continue operating normally. Note: standalone `verifyKernelRuntimeContract` is a targeted live-contract check; pair it with Reference-DB `verifyAgainstReference` (`pgcanon diff`) for full exact policy/function/catalog drift verification.
- **Secret rotation (`app.rotate_scope_secrets()`):** Uses owner-scoped `SECURITY DEFINER` helpers (`app._rotate_web_scope_secret()` owned by `invariant_owner` and `app._rotate_system_audit_secret()` owned by `audit_writer`, granted exclusively to `migrator`) so non-superuser `migrator` can rotate secrets on managed hosts. Run secret rotation during a maintenance window, as active transactions re-evaluate `web_scope_proven()` / `system_entry_proven()` against the newly rotated secret on their next statement.

---

## 3. Progressive Adoption Checklist (Existing PG 18 Databases)

Existing Drizzle, Kysely, `sqlc`, or raw-`pg` teams can adopt `pgcanon` incrementally without changing their query layer:

1. **Keep your plain SQL migrations and query builder.** Zero changes to Drizzle, Kysely, `sqlc`, or raw-`pg` queries are required.
2. **Bootstrap kernel roles & scope helpers** (two-stage when `public.tenants` is created in domain migrations):
   ```bash
   pnpm exec pgcanon bootstrap --no-system-tables --table-schema app --no-manage-public --out sql/0001_bootstrap.sql
   # ...apply domain migrations creating tenants/users/tenant_members...
   pnpm exec pgcanon bootstrap --no-create-roles --no-pin-role-settings --no-manage-public \
     --table-schema app --tenants-table public.tenants \
     --users-table public.users --members-table public.tenant_members \
     --out sql/0003_entries_and_system.sql
   ```
3. **Author a compact `SemanticOverlay` (~50–120 LOC)** declaring only properties PG's catalog cannot infer (`scope`, `lifecycle`, `visibleTo`, `sensitive`, `companionOf`, `invariants`, `lockOrder`, `receipts`) using `defineOverlay(...)` from `@pgcanon/verify`. Optionally bootstrap your starter RLS/trigger SQL with `pnpm exec pgcanon stubs --overlay ./src/overlay.ts --out sql/0004_rls_stubs.sql`.
4. **Gate CI/deploys with `pgcanon diff`:**
   ```bash
   pnpm exec pgcanon diff \
     --url "$LIVE_MIGRATOR_URL" \
     --ref-url "$REF_MIGRATOR_URL" \
     --overlay ./dist/overlay.js \
     --mode exact \
     --json
   ```
   Use `--mode compatible` during expand-phase rollouts; expect exit code `0` in `exact` mode once converged.
5. **Wrap scoped transactions with `withScope` / `createTxRunner` (`@pgcanon/tx`):**
   Pass `tx.pgClient` (typed natively as `pg.PoolClient` via `asPgClient` — zero casts) straight into `drizzle(tx.pgClient, { schema })`, Kysely, `sqlc-gen-ts`, or raw `pg` using least-privilege `app_web` and `app_worker` pools.
6. **Add `@pgcanon/pgtest` for concurrency tests:** Clone real PG 18 templates with `STRATEGY FILE_COPY` and verify lock ordering/blocking with `pg_blocking_pids()` and `pg_locks` (using `max >= 3` or a dedicated observer connection).

---

## Appendix A — Workspace-Internal `pgcanon-kernel` CLI

`@pgcanon/kernel` stays permanently private (`"private": true`, see ADR-007) as the monorepo's internal full-`Graph` reference and verification suite. Within the `pgcanon` repository, `pnpm exec pgcanon-kernel` (`packages/kernel/dist/bin.js`) exposes **all 6 commands** (`diff`, `bootstrap`, `stubs`, `scaffold`, `verify`, `guards`) with zero bin collision against `pgcanon`:

| Command | `pgcanon` (`@pgcanon/verify`, published) | `pgcanon-kernel` (`@pgcanon/kernel`, workspace-only) |
|---|---|---|
| `diff` | Supported | Supported |
| `bootstrap` | Supported | Supported |
| `stubs` | Supported | Supported |
| `scaffold` | Exits `2` | Supported (`defineGraph` one-off scaffold) |
| `verify` | Exits `2` | Supported (`verifySchema(driver, graph, { mode })`) |
| `guards` | Exits `2` | Supported (`emitCatalogGuards` minimal guard DDL) |
