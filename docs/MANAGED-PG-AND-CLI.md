# Managed PostgreSQL & `pgcanon` CLI Guide

`pgcanon` ships a zero-dependency CLI (`pgcanon` bin, implemented with Node 24's built-in `node:util` `parseArgs`) covering the four operational steps around plain SQL migrations: bootstrap DDL, one-off Graph scaffolding, live catalog verification, and catalog-diffed guard emission.

`pgcanon` does **not** generate schema migrations. Structural DDL stays in plain `.sql` files; the CLI handles kernel bootstrap, scaffolding, security/integrity verification, and guard diffs.

---

## 1. CLI Quick Reference

Invoke via the package bin (`pnpm exec pgcanon`, `node packages/kernel/dist/bin.js`, or `./node_modules/.bin/pgcanon`).

Exit codes:
- `0` — Success (for `verify`, `report.ok === true`).
- `1` — Verification failed (`verify` only).
- `2` — Usage, config, module-load, file I/O, or database connection error.

Credential hygiene: `--url` and `DATABASE_URL` userinfo (`://user:pass@`), URL password strings (4+ chars), and supplied `PGCANON_*_PASSWORD` env var values (4+ chars) are redacted to `***` in CLI error output. Connections are always closed in `finally`.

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

Flags: `--schema` (must be `app`; the runtime kernel currently targets helper schema `app`, while `--table-schema` IS configurable for `system_access_log` and `command_receipts`), `--table-schema` (default `public`), `--tenants-table <schema.table>`, `--actors-table <schema.table>`, `--rotate-passwords` (default off; fails closed with exit code `2` unless at least one password env var below is set, and rotates only roles whose env var is provided), `--no-system-tables`, `--no-manage-public`, `--no-create-roles`, `--no-pin-role-settings`, `--no-search-bypass-rls`, `--out <file>`.

Passwords: `pgcanon bootstrap` never embeds hardcoded default passwords. When omitted, `CREATE ROLE` emits no `PASSWORD` clause (for IAM, peer, certificate, or externally provisioned credentials). Supply initial or rotated passwords exclusively via environment variables (never CLI flags): `PGCANON_MIGRATOR_PASSWORD`, `PGCANON_APP_WEB_PASSWORD`, and `PGCANON_APP_WORKER_PASSWORD`.

### `pgcanon scaffold`

Introspects an existing PostgreSQL 18+ database under `SET LOCAL search_path = pg_catalog` and emits editable TypeScript `defineGraph(...)` source (one-off onboarding aid, not runtime codegen).

```bash
pgcanon scaffold \
  --url "$DATABASE_URL" \
  --schema public \
  --export-name appGraph \
  --exclude schema_migrations,ar_internal_metadata \
  --out src/graph/index.ts
```

Flags: `--url <DATABASE_URL>` (falls back to `DATABASE_URL`), `--schema` (default `public`), `--export-name` (default `scaffoldedGraph`), `--exclude <t1,t2>`, `--out <file>`.

### `pgcanon verify`

Dynamically imports the module at `--graph` (resolved relative to `cwd`; typically compiled JS such as `dist/graph/index.js`). If `--export` is omitted, auto-detects the single exported `Graph` value and fails closed (exit `2`) if zero or multiple distinct `Graph` exports exist.

Runs `verifySchema(driver, graph, { mode })` inside a rolled-back catalog session and prints either human-readable diagnostics with remediation SQL or structured JSON.

```bash
# CI / deploy gate (zero errors allowed)
pgcanon verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode exact

# Expand-phase rollout check (safe expand drift warns; security and missing/incompatible integrity errors fail)
pgcanon verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode compatible --json
```

Flags: `--graph <path>` (required), `--export <name>`, `--url <DATABASE_URL>` (falls back to `DATABASE_URL`), `--mode exact|compatible` (default `exact`), `--json`.

### `pgcanon guards`

Emits per-table, `SET LOCAL lock_timeout`-scoped guard DDL (`COMMENT ON TABLE`, `ENABLE`/`FORCE ROW LEVEL SECURITY`, grant diffs, policies preferring `ALTER POLICY`, view `security_invoker = true`, function `REVOKE EXECUTE FROM PUBLIC`, and optional guard triggers).

- Without `--url` / `DATABASE_URL`: emits fresh full guard SQL.
- With `--url` / `DATABASE_URL`: runs `verifySchema(..., { mode: "compatible" })` first and feeds both the live `CatalogSnapshot` and PG-deparsed `expectedPolicies` into `emitCatalogGuards`, emitting minimal catalog-diffed SQL (emitting `-- pgcanon: schema converged (0 guard statements)` only when `report.ok && report.errors.length === 0`, otherwise reporting the count of remaining non-guard verify errors).

```bash
# Offline fresh guards SQL
pgcanon guards --graph dist/graph/index.js --out sql/0003_guards.sql

# Minimal live catalog-diffed guards
pgcanon guards \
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
- **No `BYPASSRLS` for `migrator`:** `bootstrap-sql.ts` emits `migrator` as `LOGIN BYPASSRLS` by default for backfill/inspection convenience. If your host forbids `BYPASSRLS` on migration roles, pre-provision `migrator` as `LOGIN NOBYPASSRLS` with `--no-create-roles` and declare `bypassRls: false` on `migrator` in your `Graph` (note `verifyKernelRuntimeContract` currently expects `migrator` with `bypassRls: true`).
- **No `ALTER ROLE ... SET` permission (`--no-pin-role-settings`):** If role GUCs are owned by Terraform or cloud parameter groups, pass `--no-pin-role-settings` to `bootstrap` and `pinRoleSettings: false` to `verifyKernelRuntimeContract`. You must still enforce `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `standard_conforming_strings = on`, `extra_float_digits = 1`, and statement/lock/transaction/idle-in-tx timeouts via your parameter group, IaC role config, or connection startup parameters.
- **Role membership required by `bootstrap`:** Even with `--no-create-roles`, the role executing `bootstrap` SQL must be allowed to `SET ROLE` to `migrator`, `invariant_owner`, `audit_writer`, and `retention_owner` (and transfer object ownership to them) so owner-only secret tables (`_scope_secret`, `_system_audit_secret`) and `SECURITY DEFINER` helpers receive the right owners.

---

## 3. Progressive Adoption Checklist (Existing PG 18 Databases)

1. **Scaffold a starter Graph:**
   ```bash
   pgcanon scaffold --url "$DATABASE_URL" --schema public --out src/graph/index.ts
   ```
2. **Classify every table and policy:** Review every `// TODO` comment emitted by `scaffoldGraph()` — set real `scope` (`tenant`, `principal`, `sink`, `system`, `world`, `global`), `lifecycle` (`mutable`, `softArchivable`, `appendOnly`, `appendOnlyWithRetention`, `queue`), per-role `grants`, column `visibleTo`/`sensitive` flags, `invariants`, `functions`, `views`, and RLS `policies`.
3. **Bootstrap the kernel roles/helpers** (once ready for RLS & scope entrypoints):
   ```bash
   pgcanon bootstrap --table-schema app --no-manage-public --out sql/0001_bootstrap.sql
   ```
   Review and run `sql/0001_bootstrap.sql` (it is idempotent when re-run under the bootstrap admin role).
4. **Run compatible verification:**
   ```bash
   pgcanon verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode compatible
   ```
   Resolve `security` and `integrity` errors (missing `FORCE RLS`, `PUBLIC` grants, unsafe `SECURITY DEFINER` `search_path`, unclassified tables reachable by runtime roles, and missing/incompatible tables, columns, types, constraints, or indexes). Safe nullable/defaulted expand-phase columns, locked undeclared staging tables, comment drift, invalid concurrent indexes, and `NOT VALID` constraints only warn in `compatible` mode.
5. **Emit and apply minimal guards:**
   ```bash
   pgcanon guards --graph dist/graph/index.js --url "$MIGRATOR_URL" --lock-timeout 2s --out sql/guards.sql
   ```
   Review the per-table transactions in `sql/guards.sql` and apply them against staging, then production.
6. **Gate CI/deploys on exact mode:**
   ```bash
   pgcanon verify --graph dist/graph/index.js --url "$MIGRATOR_URL" --mode exact --json
   ```
   Expect exit code `0` and `errorCount: 0`. Re-running `pgcanon guards --graph dist/graph/index.js --url "$MIGRATOR_URL"` should now emit `-- pgcanon: schema converged (0 guard statements)`.
