# `@pgcanon/verify`

Standalone, Graph-free PostgreSQL 18+ verification and bootstrap toolkit depending only on `@pgcanon/core` and `pg`. Requires **PostgreSQL 18+** and **Node.js `>=22.12.0`**.

## APIs

- **Reference-DB Catalog Oracle:** `verifyAgainstReference`, `diffCatalogSnapshots`, `introspectCatalogRaw`, `assertPg18Server`, `loadSqlMigrationsFromDir`
- **Compact Semantic Overlay & Starter Stubs:** `defineOverlay`, `verifyOverlay`, `emitOverlayPolicyStubs` (zero I/O; opt-in starter RLS/policy/trigger SQL)
- **Bootstrap & Runtime Contract:** `emitKernelBootstrapSql`, `emitTenantEntrySql`, `verifyKernelRuntimeContract`
- **Introspection primitives:** `withCatalogSession`, `runIntrospectionOnConn`, `introspectSchemaObjects`, `userSchemaPredicate`, `FALLBACK_TRACKED_ROLES`, `FALLBACK_RUNTIME_ROLES`, `qualifiedName`, `quoteIdent`, `parsePgBool`, `parsePgTextArray`, `mapPgPolicyCmd`

Pure modules (`catalog-diff.ts`, `catalog-types.ts`, `overlay.ts`) perform zero I/O and never import `pg`.

## CLI (`pgcanon`)

Run via `pnpm exec pgcanon` or `npx @pgcanon/verify`:

```sh
# Emit idempotent PG 18+ kernel bootstrap SQL (secret-free by default)
pnpm exec pgcanon bootstrap --out sql/0001_bootstrap.sql

# Emit tenant/user scope entrypoints after domain tables exist
pnpm exec pgcanon bootstrap \
  --no-create-roles --no-pin-role-settings --no-manage-public \
  --tenants-table public.tenants \
  --users-table public.users \
  --members-table public.tenant_members \
  --out sql/0002_entries_and_system.sql

# Emit starter FORCE RLS, scope ceiling policy, and appendOnly trigger SQL from your overlay
pnpm exec pgcanon stubs --overlay ./src/overlay.ts --out sql/0003_rls_stubs.sql

# Diff a live PG 18+ DB against an already-migrated reference DB (recommended for Prisma/Flyway/golang-migrate/dbmate)
pnpm exec pgcanon diff --url "$DATABASE_URL" --ref-url "$REF_DATABASE_URL" --overlay ./dist/overlay.js --json

# Diff a live PG 18+ DB against flat ordered .sql migrations on a separate PG 18 cluster
pnpm exec pgcanon diff \
  --url "$DATABASE_URL" \
  --migrations ./migrations \
  --admin-url "$PGCANON_ADMIN_URL" \
  --ignore-schema drizzle \
  --ignore-owners
```

Exit codes: `0` ok, `1` verification failed, `2` usage/config/runtime error.

## Bootstrap Scope Functions (`0.1.0`)

- `emitKernelBootstrapSql()` provisions `app.enter_guest()`, `app.enter_actor(uuid)`, `app.enter_worker(text)`, `app.issue_system_audit(...)`, and `app.attach_system_audit(...)` — all enforcing a fail-closed `PGC02` guard rejecting `SUPERUSER` and `BYPASSRLS` session roles.
- `emitTenantEntrySql()` (or `pgcanon bootstrap --users-table ... --members-table ...`) provisions `invariant_owner`-owned `app.enter_user(uuid)` and `app.enter_tenant_user(uuid, uuid, text[])` (clearing all scope GUCs including `app.actor_id`) plus idempotent `GRANT SELECT` and permissive `SELECT` RLS policies for `invariant_owner` and `audit_writer`.
- Applications using `asUser(id).withInviteToken(token)` or `asShareToken(token)` supply `app.enter_invitation(uuid, text)` / `app.enter_share_token(text)` (returning `(now_utc, tenant_id, resource_id)` and setting `app.share_resource_id`) in their own migrations. `0.1.0` requires `uuid` principal/tenant/actor IDs.
