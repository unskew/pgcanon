# `@pgcanon/verify`

Fails your CI when a live PostgreSQL database differs from your migrations, including RLS policies, grants, triggers, and function bodies. Also provides the `pgcanon` CLI, which generates the roles and functions `@pgcanon/tx` needs and starter RLS policies.

Depends only on `@pgcanon/core` and `pg`. Requires **PostgreSQL 15+** and **Node.js `>=22.12.0`** (native `.ts` CLI overlays require Node `>=22.18.0`, or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`; compiled `.js` overlays work on all `>=22.12.0`).

## Install

```bash
pnpm add -D @pgcanon/verify
```

> **Tip:** Prefer a local devDependency + `pnpm exec pgcanon` over `npx @pgcanon/verify` when using `--overlay` so your overlay module and the CLI share a single installed copy of `@pgcanon/core`.

## APIs

- **Single-URL Security & Integrity Audit:** `auditLiveDatabase` reads the catalog in one read-only transaction; no reference database, overlay, or migrations needed. `auditCatalogSnapshot` is the same rules over a snapshot you already have, without I/O. `formatAuditSarif` turns a report into SARIF 2.1.0 for code scanning. [What it checks and whose access counts](https://github.com/unskew/pgcanon/blob/main/docs/MANAGED-PG-AND-CLI.md#pgcanon-audit-single-url-read-only-security--integrity-audit).
- **Reference-DB Catalog Oracle:** `verifyAgainstReference` (runs catalog introspection and `verifyRuntimeContract` inside one coherent `REPEATABLE READ READ ONLY` snapshot when `checkRuntimeContract: "auto" | "always"` or an options object is supplied, rejecting unknown modes before I/O and reporting `runtimeContractChecked`), `diffCatalogSnapshots`, `introspectCatalogRaw`, `assertSupportedPgServer`, `loadSqlMigrationsFromDir`
- **Compact Semantic Overlay & Starter Stubs:** `defineOverlay` (re-exported from `@pgcanon/core` so runtime apps can import it from `@pgcanon/tx` while keeping `@pgcanon/verify` a pure `devDependency`), `verifyOverlay` (exempts verified bootstrap `command_receipts` and `system_access_log` strictly when `verifyRuntimeContract` succeeds and returns `verifiedSystemTableSchema`, and shares one queue grant resolver with `defineOverlay` and `emitOverlayPolicyStubs`), `emitOverlayPolicyStubs` (zero I/O; transaction-wrapped opt-in starter RLS/policy/retention/trigger SQL)
- **Bootstrap & Runtime Contract:** `emitBootstrapSql`, `emitTenantEntrySql`, `verifyRuntimeContract` (`expectSearchOwnerBypassRls`, `expectMigratorBypassRls`, `pinRoleSettings`, `allowRuntimeTempTables`)

Pure modules (`audit-accept.ts`, `audit-rules.ts`, `audit-sarif.ts`, `bootstrap-sql.ts`, `catalog-diff.ts`, `catalog-diff-helpers.ts`, `catalog-partitions.ts`, `catalog-privileges.ts`, `catalog-relations.ts`, `catalog-tuple-width.ts`, `catalog-types.ts`, `overlay.ts`, `overlay-stubs.ts`, `role-reach.ts`, `search-path.ts`, `system-tables.ts`) perform zero I/O and never import `pg`.

## CLI (`pgcanon`)

Run via `pnpm exec pgcanon`:

```sh
# 0. Single-URL security & integrity audit (zero migrations or overlays required)
pnpm exec pgcanon audit --url "$DATABASE_URL" --preset supabase --format sarif --out pgcanon-audit.sarif

# 1. Emit initial PG 15+ kernel bootstrap SQL (secret-free; defer system tables until public.tenants exists)
pnpm exec pgcanon bootstrap --no-system-tables --out sql/0001_bootstrap.sql

# 2. After domain tables exist, emit system tables (with real tenants FKs) + enter_user / enter_tenant_user
pnpm exec pgcanon bootstrap \
  --no-create-roles --no-pin-role-settings --no-manage-public \
  --tenants-table public.tenants \
  --users-table public.users \
  --members-table public.tenant_members \
  --out sql/0003_entries_and_system.sql

# 3. Emit starter transaction-wrapped FORCE RLS, proof-verified ceiling, retention, and trigger SQL from your overlay
pnpm exec pgcanon stubs --overlay ./src/overlay.ts --out sql/0004_rls_stubs.sql

# 4. Diff a live PG 15+ DB against an already-migrated reference DB (recommended for Prisma/Flyway/golang-migrate/dbmate)
pnpm exec pgcanon diff --url "$DATABASE_URL" --ref-url "$REF_DATABASE_URL" --overlay ./dist/overlay.js --json

# Or diff against flat ordered .sql migrations on a separate ephemeral cluster of the same major
pnpm exec pgcanon diff \
  --url "$DATABASE_URL" \
  --migrations ./migrations \
  --admin-url "$PGCANON_ADMIN_URL" \
  --ignore-schema drizzle \
  --ignore-owners
```

Exit codes: `0` ok, `1` verification or audit failed (`audit`/`diff`), `2` usage/config/module-load/runtime error (emits structured redacted `{ ok: false, exitCode: 2, error }` JSON on stdout when `--json` is set, and prints actionable `remediation` lines on stderr in text mode). Human-readable `pgcanon diff` output always shows `[runtime contract: checked]` or `[runtime contract: skipped]`; override via `--runtime-contract <auto|always|never>`.

## Bootstrap Scope Functions & Policy Proof Verification

- `emitBootstrapSql()` provisions `app.enter_guest()`, `app.enter_actor(uuid)`, `app.enter_worker(text)`, `app.issue_system_audit(...)`, `app.attach_system_audit(...)`, non-superuser-capable `app.rotate_scope_secrets()`, and database-level `REVOKE TEMPORARY ON DATABASE ... FROM PUBLIC, app_web, app_worker` — all enforcing a fail-closed `PGC02` guard rejecting `SUPERUSER`/`BYPASSRLS` roles and un-releasable transaction-scoped advisory-lock `PGC01` single-entry guards (`app.web_scope_pinned()` / `app.system_scope_pinned()`) preventing mid-transaction scope switching even if GUCs are cleared.
- `emitTenantEntrySql()` (or `pgcanon bootstrap --tenants-table ... --actors-table ... --users-table ... --members-table ...`) provisions `invariant_owner`-owned `app.enter_user(uuid)` and `app.enter_tenant_user(uuid, uuid, text[])` (clearing all scope GUCs including `app.actor_id`, acquiring the web advisory-lock pin, and enforcing `PGC01` re-entry protection) plus idempotent `GRANT SELECT` and permissive `SELECT` RLS policies for `invariant_owner` and `audit_writer`. The members table needs a primary key or a unique constraint or index on the tenant and user columns, or on one of them (not partial, not deferrable); otherwise the SQL stops with `42P16`.
- `emitOverlayPolicyStubs()` / `pgcanon stubs` revokes all runtime table privileges before granting minimal DML, gates `app_worker` on `tenant` tables strictly on audited `scope_kind() = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven())` (never bare `'worker'`, never `system_scope_pinned()`/`web_scope_pinned()`), and `verifyOverlay` verifies via `pg_depend` that restrictive ceilings across all scoped table kinds depend on `app.web_scope_proven()` / `app.system_entry_proven()`, verifies declared queue/lifecycle columns against the catalog, and rejects `TRUNCATE`, `TRIGGER`, and `REFERENCES` grants on runtime roles.
- Applications using `asUser(id).withInvitation(token)` or `asShareToken(token)` supply `app.enter_invitation(uuid, text)` / `app.enter_share_token(text)` (owned by `invariant_owner`, checking `app.web_scope_pinned() OR app.system_scope_pinned()`, acquiring `pg_catalog.pg_advisory_xact_lock_shared(1885823794, pg_catalog.pg_backend_pid())`, setting `app.web_scope_proof = app._web_scope_mac()`, and returning `(now_utc, tenant_id, resource_id)` with `app.share_resource_id` for share tokens) in their own migrations. Principal, tenant, and actor IDs must be `uuid`.
