# Managed PostgreSQL & `pgcanon` CLI Guide

The **`pgcanon`** CLI (`@pgcanon/verify`, `packages/verify/dist/bin.js`) is a zero-dependency CLI (implemented with Node `>=22.12.0`'s built-in `node:util` `parseArgs`) supporting four plain-SQL commands:

- **`pgcanon audit`** — Single-URL read-only PostgreSQL 15+ security & integrity audit (zero migrations, overlays, or reference DB required; `generic` and `supabase` presets; `text`, `json`, and OASIS SARIF 2.1.0 output).
- **`pgcanon diff`** — Reference-DB `pg_catalog` oracle + optional `SemanticOverlay` & runtime contract check (ADR-002).
- **`pgcanon bootstrap`** — Idempotent, zero-extension PostgreSQL 15+ role/schema/scope/audit bootstrap DDL.
- **`pgcanon stubs`** — Opt-in transaction-wrapped starter `FORCE RLS`, proof-verified ceiling policy, retention policy, and `appendOnly*` trigger stubs generated from a `SemanticOverlay`.

`pgcanon` does **not** generate schema migrations. Structural DDL stays in plain `.sql` files; the CLI handles bootstrap, opt-in starter policy stubs, and Reference-DB catalog verification (see [ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md), ADR-002, ADR-005 & ADR-006).

> **Note for repository contributors:** The private workspace-only `pgcanon-kernel` binary (`@pgcanon/kernel`, see ADR-007) exposes legacy full-`Graph` commands (`scaffold`, `verify`, `guards`) alongside `diff`, `bootstrap`, and `stubs`; see [Appendix A](#appendix-a--workspace-internal-pgcanon-kernel-cli).

---

## 1. CLI Quick Reference (`pgcanon`)

Invoke `pgcanon` via a local devDependency (`pnpm exec pgcanon` or `./node_modules/.bin/pgcanon`) — preferred over `npx @pgcanon/verify` when loading `--overlay` modules so your project and CLI share one `@pgcanon/core` instance.

Exit codes:
- `0` — Success (for `audit`/`diff`, `report.ok === true`).
- `1` — Drift, verification, or audit findings at/above threshold (`audit`/`diff` only).
- `2` — Usage, config, module-load, file I/O, or database connection error.

Credential hygiene: `--url`, `--ref-url`, `--admin-url`, and `DATABASE_URL` userinfo (`://user:pass@`), URL `?password=` params, libpq `password=...` strings, URL password strings (4+ chars), and supplied `PGPASSWORD` / `PGCANON_*_PASSWORD` env var values (4+ chars) are redacted to `***` in CLI error output. Connections are always closed in `finally`.

### `pgcanon audit` *(Single-URL Read-Only Security & Integrity Audit)*

Audits a single live PostgreSQL 15+ database inside one `REPEATABLE READ READ ONLY` transaction (always rolled back). It needs no reference database, migration directory, or `SemanticOverlay`.

It checks:
- **Row-level security:** tables without it or without `FORCE`, tables with no policies, and permissive policies that limit nothing (`USING (true)`) unless a restrictive policy covers the same commands and roles.
- **Grants:** tables open to `PUBLIC` or `anon`, partitions that can be used directly, foreign tables an application role can use (PostgreSQL has no row-level security for them), columns whose names suggest a balance, plan, or right that a runtime role may update, and privileges that a runtime role can pass on (`WITH GRANT OPTION`).
- **Views:** views that read an RLS table as an owner the policies do not apply to, materialized views that copy one, and views that hand on such a copy.
- **`SECURITY DEFINER` functions:** a `search_path` that is not pinned or that a temporary table can shadow, and `EXECUTE` for `PUBLIC` or `anon`.
- **Roles:** login roles with `BYPASSRLS`, and login roles that can act as one that has it.
- **Integrity:** invalid indexes, constraints that are `NOT VALID` or `NOT ENFORCED`, unlogged tables, and rewrite rules.

**Whose access counts.** The audit reads every role except PostgreSQL's own `pg_*`, and judges what each login role can use the way PostgreSQL does: its own grants, those of the groups it belongs to, and those of roles it can `SET ROLE` to. A table's owner, superusers and `BYPASSRLS` roles do not count as exposure, and neither does a grant in a schema the role cannot use, or `MAINTAIN`, which shows no rows. A role you name with `--runtime-roles` is judged whatever it is: if it is a superuser or has `BYPASSRLS`, nothing in the database limits your application, and that is an error (`AUDIT_RUNTIME_ROLE_BYPASSES_RLS`). The report lists the roles it inspected; if none of them looks like an application role, it says so with `AUDIT_NO_RUNTIME_ROLES`, and `--runtime-roles` names yours.

**Accepting a known finding.** Some findings are right for your application, such as a public lookup table without row-level security. List them in a JSON file, commit it, and pass it with `--accept`:

```json
[
  {
    "code": "AUDIT_RLS_DISABLED",
    "object": "public.countries",
    "severity": "error",
    "reason": "Public reference data; app_web can only read it"
  }
]
```

Copy `code`, `object` and `severity` from the `--json` report. An entry covers that one finding on that one object, and every other check on the table still counts, which is the difference from `--ignore-table`. Accepted findings no longer affect the exit code, but the report still lists them with their reasons.

- `severity` is the worst you accept. A finding accepted as a `warning` counts again once it becomes an `error` (`AUDIT_ACCEPTANCE_OUTGROWN`). An accepted `error` stays accepted, even if more roles gain access to the table later, so read the accepted list from time to time.
- An entry that matches nothing is the warning `AUDIT_ACCEPTANCE_UNUSED`: the finding is fixed, or the entry has a typo. With `--fail-on warning` it fails the run.
- `AUDIT_PGCANON_SECRET_TABLE` cannot be accepted, because that one code covers every way the secret tables can be exposed.

**Suggested SQL** is written to run as printed, as a superuser, but read it first: enabling row-level security on a table without policies denies every role that is not its owner, and a `REVOKE ... CASCADE` also takes away what the role granted on. A grant that another role gave is revoked as that role, with `SET ROLE`, because PostgreSQL ignores the owner's `REVOKE` for it. No suggestion grants access. Where there is nothing to run, the suggestion is a comment. One case needs a change by hand: a `NOT ENFORCED` check constraint that an inheriting table declares too has to be dropped from the parent first, then from the child, before it is added again. Where the right fix depends on your application (a policy's predicate, the columns a role may change), the suggestion removes the access and says what to add back.

**pgcanon's own objects.** The two secret tables that `pgcanon bootstrap` creates (`app._scope_secret`, `app._system_audit_secret`) have RLS and no policies on purpose. They are recognised by their columns and get their own check, `AUDIT_PGCANON_SECRET_TABLE`: any other owner, grant, policy, trigger, or member of the owner role is an error. The bootstrap's `migrator` may have `BYPASSRLS`, unless it also has `CREATEROLE`, `CREATEDB` or `REPLICATION` or belongs to another role. The audit does not look inside `SECURITY DEFINER` functions, so review any of your own that read the secret tables.

```bash
# Generic PostgreSQL 15+ audit (text output)
pnpm exec pgcanon audit --url "$DATABASE_URL"

# Supabase / PostgREST preset emitting SARIF 2.1.0 for GitHub Code Scanning
pnpm exec pgcanon audit --url "$DATABASE_URL" --preset supabase --format sarif --out pgcanon-audit.sarif
```

In SARIF output every finding has a location, `database/<object>`, because code scanning needs one; no such file exists in the repository. Its fingerprint is made of the rule and the object, so an alert stays the same alert between runs. Accepted findings are not results: they are listed under the run's `invocations[0].properties.accepted`, so that they do not open alerts.

Flags:
- `--url <DATABASE_URL>` — Live database URL (falls back to `DATABASE_URL`).
- `--preset <generic|supabase>` — Rule preset (default `generic`; `supabase` excludes Supabase platform schemas and enforces PostgREST `anon`/`authenticated` exposure rules).
- `--format <text|json|sarif>` — Report format (default `text`; `--json` is an alias for `--format json`).
- `--fail-on <error|warning>` — Minimum finding severity returning exit code `1` (default `error`).
- `--ignore-schema <s1,s2>` / `--ignore-table <t1,t2>` — Skip additional schemas or tables (`table` means `public.table`; otherwise `schema.table`). Quote a name that contains a dot, as in `'app."v1.orders"'`; without quotes, every table it could mean is skipped.
- `--accept <file>` — JSON list of known findings that do not count, each with a reason (see above). A malformed list is an error (exit code `2`).
- `--tracked-roles <r1,r2>` — Roles to read, with every role they can act as (default: every role except `pg_*`).
- `--runtime-roles <r1,r2>` — Roles your application connects as (default: the login roles that do not administer the server). A role that does not exist is an error (exit code `2`).
- `--out <file>` — Write report output to a file instead of stdout.

### `pgcanon diff` *(Primary Verification Architecture, ADR-002)*

Diffs the live database's `pg_catalog` snapshot (`introspectCatalogRaw` + `diffCatalogSnapshots` via `verifyAgainstReference`) directly against a freshly migrated reference database on the same PostgreSQL major version — checking schemas, installed extensions (`deptype='e'`), tables (including `COMMENT ON TABLE` via `obj_description`, `relpersistence`, `pg_inherits`, `relreplident`, and partition keys), partitions & sub-partitions (`inhdetachpending`, bounds, partition-local columns & generated expressions), user-defined `ENUM` types, columns (types, defaults, generated expressions, identity & owned `pg_sequence` options, schema-qualified collation names, TOAST storage/compression, and `exact`-mode column order), constraints & internal constraint-trigger states, indexes (tables, partitions, materialized views), triggers & non-`_RETURN` rewrite rules, views & materialized views (`relispopulated`), deparsed RLS policies + `pg_depend` proof dependencies, schema/table/column/`PUBLIC`/database-`TEMPORARY` grants, roles/memberships, global & per-database role/DB settings, default & parameter ACLs, and **`pg_get_functiondef` SHA-256 digests** — optionally paired with a compact `SemanticOverlay` (`--overlay`, re-validated via `defineOverlay`).

> **Catalog verification surface:** Supported objects are schemas, installed extensions & `deptype='e'` member inventories, tables (including `COMMENT ON TABLE`), partitions/sub-partitions (`inhdetachpending`, partition-local columns, generated expressions), user-defined `ENUM` types, columns (types, defaults, generated expressions, owned identity sequence options, collation names, TOAST storage/compression), constraints & internal constraint-trigger states, indexes (tables, partitions, materialized views), triggers & non-`_RETURN` rewrite rules (tables, partitions, views), views, materialized views (`relispopulated`), RLS policies, functions/procedures, roles, role memberships, database/role settings, default ACLs, parameter ACLs, and schema/table/column/database-`TEMPORARY` privileges. Column-level `COMMENT ON COLUMN`, standalone sequences, domains, composite types, collation provider/version definitions across clusters, FDW servers/user mappings, and standalone foreign tables (not attached to verified tables) are not compared.

```bash
# Compare live DB against an already-migrated reference DB URL
pnpm exec pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --ref-url "$REF_MIGRATOR_URL" \
  --overlay ./dist/overlay.js \
  --mode exact

# Or build a fresh ephemeral reference DB from flat SQL migrations, on a separate cluster of the same major version
pnpm exec pgcanon diff \
  --url "$LIVE_MIGRATOR_URL" \
  --migrations sql/ \
  --admin-url "$EPHEMERAL_ADMIN_URL" \
  --overlay ./src/overlay.ts \
  --mode compatible \
  --json
```

Flags:
- `--url <DATABASE_URL>` — Live database URL (falls back to `DATABASE_URL`).
- `--ref-url <DATABASE_URL>` — Pre-migrated reference database URL, on the same major version as the live database *(mutually exclusive with `--migrations` + `--admin-url`; recommended for Prisma, Flyway, golang-migrate, or dbmate migration layouts)*.
- `--migrations <dir>` + `--admin-url <DATABASE_URL>` — Migrate a fresh ephemeral reference database from flat ordered `.sql` files before diffing and tear it down in `finally` (accepts URI or libpq `key=value` connection strings and `PGCANON_ADMIN_URL` env var; supports Drizzle Kit `--> statement-breakpoint` markers and splits top-level statements via `lexSqlSegments` when statement-leading non-transactional DDL such as `CREATE/DROP INDEX CONCURRENTLY`, `ALTER TABLE ... DETACH PARTITION CONCURRENTLY`, `REINDEX [(CONCURRENTLY)] ...`, `REINDEX SCHEMA|DATABASE|SYSTEM`, `VACUUM`, or `-- pgcanon: non-transactional` appears; fails closed on unsupported layouts such as `*.down.sql`, Flyway `V<n>__`, nested `migration.sql` directories, or `-- migrate:down` markers). Fails closed (`PGCANON_SAME_CLUSTER_REFERENCE` / `PGCANON_UNVERIFIED_CLUSTER_ISOLATION`) unless both connections report distinct `pg_control_system().system_identifier` values. Both live and reference/admin servers must run PostgreSQL 15+ (`server_version_num >= 150000`) on the same major version before any `CREATE DATABASE` or migration replay executes.
- `--allow-same-cluster` — Explicit opt-in ONLY for disposable local/CI clusters where live and reference share a cluster or cluster isolation cannot be verified (emits a `SAME_CLUSTER_REFERENCE` or `UNVERIFIED_CLUSTER_ISOLATION` warning).
- `--overlay <path>` / `--overlay-export <name>` — Optional path to a compiled `.js`/`.mjs` module (Node `>=22.12.0`) or native TypeScript `.ts` module (Node `>=22.18.0`, or `NODE_OPTIONS=--experimental-strip-types` on `22.12–22.17`) exporting a `SemanticOverlay` (`defineOverlay(...)`).
- `--ignore-schema <s1,s2>` / `--ignore-table <t1,t2>` — Comma-separated unmodeled schemas or tables (e.g. `public._prisma_migrations`; quote a name that contains a dot, as in `'app."v1.orders"'`, or every table it could mean is excluded) to exclude from catalog diffing (including schema-scoped default ACLs) and overlay unclassified-table checks. Kernel helper schema `app`, bootstrap secret tables (`app._scope_secret` / `app._system_audit_secret`), kernel system/receipt tables (`command_receipts` / `system_access_log`), tables explicitly declared in a `SemanticOverlay`, attached partitions/`INHERITS` children of non-ignored tables, and genuinely new/drifted incoming FKs referencing verified tables (unlike identical reference FKs, which match cleanly) are never hidden.
- `--tracked-roles <r1,r2>` / `--runtime-roles <r1,r2>` — Roles whose flags, settings, memberships and privileges are compared, and which of them use the database rather than own it. You rarely need these flags. By default the diff compares pgcanon's own role names, every role with a grant in the compared schemas on either server, every role that owns something there on both, and the roles that can act as one of those. It leaves out superusers, the hosting provider's own roles, and roles that have nothing to do with the database.
  - A role with grants that exists on only one of the two servers is an `EXTRA_ROLE` or `MISSING_ROLE` error. A role you name that exists on neither is an `UNKNOWN_ROLE` error. If no role at all could be compared, the diff warns with `UNMATCHED_TRACKED_ROLES`.
  - Naming `--tracked-roles` replaces the default: only those roles are compared. Grants on tables and functions to other roles are then compared by who holds one, not by which privilege (`UNTRACKED_TABLE_GRANT` / `FUNCTION_EXECUTE_DRIFT`).
  - Overlay rules about runtime roles apply only to `app_web`, `app_worker`, or the names given in `--runtime-roles` or the overlay's `runtimeRoles`.
- `--allow-member <r1,r2>` — Comma-separated non-runtime, non-kernel external admin/provisioning roles (e.g. a managed-host admin role like `mgadmin`) permitted to hold extra memberships in tracked owner roles (`EXTRA_ROLE_MEMBERSHIP` / `KERNEL_SECRET_OWNER_MEMBERSHIP`). Tracked kernel roles (`migrator`, `app_web`, `app_worker`, `invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, `search_owner`) can never be allowlisted, and allowlisting an admin role never exempts other roles holding direct or transitive `MEMBER` edges into it (including `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`). Passing `--allow-member` (or other contract-tuning flags) preserves automatic runtime-contract gating (running only when `app._scope_secret` exists).
- `--ignore-owners` — Ignore schema/table/view/function/extension owner differences (e.g. managed DB role names vs local Docker reference DB; OID-10 built-in bootstrap superuser extension owners like `plpgsql` already match automatically across clusters).
- `--table-schema <name>` — Override the schema checked for `system_access_log` & `command_receipts` in automatic runtime contract checks (auto-detected unambiguously from kernel system-table provenance in the reference database by default; fails closed on ambiguity).
- `--runtime-contract <auto|always|never>` — Control runtime-contract verification: `auto` (default, runs automatically when `app._scope_secret` exists on the live DB), `always` (fail if bootstrap/runtime contract is missing), or `never` (skip runtime-contract verification; note skipping never auto-exempts `command_receipts` / `system_access_log` from `verifyOverlay`). Human-readable `pgcanon diff` output always shows `[runtime contract: checked]` or `[runtime contract: skipped]`.
- `--no-runtime-contract` — Shorthand alias for `--runtime-contract never` (cannot be combined with `--runtime-contract`, `--system-tables`, `--table-schema`, or other contract-tuning flags).
- `--system-tables` / `--no-system-tables` — Explicitly require (`--system-tables`, forcing unconditional runtime-contract verification even if `app._scope_secret` is missing) or disable (`--no-system-tables`) kernel system-table (`system_access_log` & `command_receipts`) contract checks. Cannot be combined with `--no-runtime-contract` / `--runtime-contract never`.
- `--no-pin-role-settings` / `--no-search-bypass-rls` / `--no-migrator-bypass-rls` / `--allow-runtime-temp` — Match managed-host runtime contract choices (do not require `ALTER ROLE ... SET` pinning, expect `search_owner` as `NOBYPASSRLS`, expect `migrator` as `NOBYPASSRLS`, or allow `PUBLIC`/`app_web`/`app_worker` database `TEMPORARY` privilege).
- `-v, --version` — Print `@pgcanon/verify <version>` and exit `0`.
- `--mode exact|compatible` — Verification strictness (default `exact`).
  - `exact` fails on every structural, security, and tracked metadata drift within the catalog inventory above (including `COMMENT ON TABLE`, table/partition/materialized-view `pg_class.reloptions`, column order, and owned identity-sequence qualified names; column-level `COMMENT ON COLUMN` is not introspected). It also compares explicit grants, not only the privileges they add up to: a direct grant hidden by a group membership, another grantor, or a privilege the owner revoked from itself is `ACL_PROVENANCE_DRIFT`.
  - `compatible` permits safe additive expand-phase drift (nullable extra columns assuming named-column queries, non-generated columns with provably safe literal/built-in defaults or high-capacity permanent non-`smallint` `IDENTITY` sequences verified against live `(last_value, is_called)` headroom, PG auto-cloned FKs targeting accepted extra partitions, plain non-unique non-expression non-partial bounded `btree` indexes and runtime-hash-supported `hash` indexes, locked-down staging tables and complete permanent extra partitions with compatible leaf `REPLICA IDENTITY`, table comment/`reloptions` drift, and unenforced/disabled extra non-FK objects) while **failing closed as errors** on:
    - Any missing or drifted declared object, column type/default/generated expression/TOAST storage restriction (`COLUMN_STORAGE_DRIFT`), owned identity-sequence drift, leaf `REPLICA IDENTITY` drift, unlogged partition under a durable parent, pending concurrent partition detach (`PARTITION_DETACH_PENDING`), unpopulated materialized view, invalid unique/expression/partial/unbounded index, disabled inherited partition trigger, drifted internal constraint trigger, role-setting drift, or privilege regression.
    - Write-breaking additive live objects (on matched tables, extra partitions, and incoming FKs from live-only or ignored tables): extra generated columns, constrained/defaulted domain columns, unverified/overflowing defaults, conservative post-TOAST heap tuple-width regressions (`INCOMPATIBLE_TABLE_TUPLE_WIDTH`, assuming worst-case UTF-8 without interpreting `CHECK` constraints), extra enforced constraints and ANY new foreign key (enforced or `NOT ENFORCED`, because PG 18 follows all FKs during `TRUNCATE`), extra unique/expression/partial/unbounded B-tree indexes, extra enabled triggers, and expression-keyed or incomplete extra sub-partitions.
    - Security-bearing extra objects (`EXTRA_EXTENSION`, `EXTRA_EXTENSION_MEMBER`, `EXTRA_POLICY`, `EXTRA_FUNCTION`, `EXTRA_VIEW`, `EXTRA_MATVIEW`, `EXTRA_UNPROTECTED_TABLE`, `EXTRA_UNPROTECTED_PARTITION`, `FOREIGN_PARTITION`, `FOREIGN_INHERITANCE_CHILD`, `INCOMPATIBLE_EXTRA_INHERITANCE_CHILD`, `EXTRA_SCHEMA`, `EXTRA_ROLE`), and a privilege that is held `WITH GRANT OPTION` only on the live side (`GRANT_OPTION_DRIFT`). Child partitions and `INHERITS` children attached to verified tables are never hidden by child-side `--ignore-schema` / `--ignore-table`.
- `--json` — Emit structured JSON diff output for CI pipelines (including structured redacted `{ ok: false, exitCode: 2, error: { code, message, remediation? } }` on exit-2 errors; text mode also prints `remediation:` lines on stderr).

### `pgcanon bootstrap`

Emits self-contained, idempotent, zero-extension PostgreSQL 15+ bootstrap SQL (role topology, session/timeout pinning, schema/default-ACL lockdown, owner-only secret tables, scope/audit functions with `PGC01`/`PGC02` guards, and optional `system_access_log` / `command_receipts`). Ownership transfers transiently grant and revoke `CREATE ON SCHEMA app` for definer roles so bootstrap runs cleanly under non-superuser managed-host admin roles.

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

Flags: `--table-schema` (default `public`), `--tenants-table <schema.table>` (also emits custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policies for `invariant_owner` and `audit_writer`), `--actors-table <schema.table>` (also emits custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--users-table <schema.table>` (emits `invariant_owner`-owned `app.enter_user(uuid)` plus custom-schema `USAGE`, `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--members-table <schema.table>` (emits `invariant_owner`-owned `app.enter_tenant_user(uuid, uuid, text[])` plus custom-schema `USAGE`, idempotent `GRANT SELECT`, and permissive `SELECT` RLS policy for `invariant_owner`), `--emit-passwords` (opt in to embedding password env vars in `CREATE ROLE`; off by default), `--rotate-passwords` (fails closed unless at least one password env var is set; cannot combine with `--no-create-roles`), `--no-system-tables`, `--no-manage-public`, `--no-manage-temp` (skip revoking database `TEMPORARY` from `PUBLIC`/`app_web`/`app_worker`), `--no-create-roles`, `--no-pin-role-settings`, `--no-search-bypass-rls`, `--out <file>` (written atomically at mode `0o600` when password flags are enabled).

**Tables your own role owns.** The tables you name do not have to belong to `migrator`. Bootstrap looks up who owns each table and schema and acts as that role for the `SELECT` grant, the policy, and the `USAGE` grant. `migrator` also gets `REFERENCES` on the tenants table, for the foreign keys of the system tables. Run it as a superuser, or as an admin that is a member of the owning role; otherwise it stops and prints the `GRANT` that is missing. With `--no-manage-public`, `public` is changed only if one of your tables is in it and the `NOLOGIN` roles that read the table have no `USAGE` there.

**Table names already taken.** If your application has its own `system_access_log` or `command_receipts` in the target schema, bootstrap stops before creating anything. Pass `--table-schema app` to put pgcanon's tables elsewhere.

Passwords: `pgcanon bootstrap` never embeds hardcoded default passwords and never silently embeds ambient password env vars into output SQL. Supply passwords exclusively via environment variables (`PGCANON_MIGRATOR_PASSWORD`, `PGCANON_APP_WEB_PASSWORD`, `PGCANON_APP_WORKER_PASSWORD`) when opting in via `--emit-passwords` or `--rotate-passwords`.

### `pgcanon stubs`

Emits deterministic, idempotent, `BEGIN; ... COMMIT;`-wrapped opt-in starter SQL (`ENABLE`/`FORCE ROW LEVEL SECURITY`, `REVOKE ALL FROM PUBLIC`, role grants, permissive + proof-verified `AS RESTRICTIVE` ceilings using `app.web_scope_proven()` / `app.system_entry_proven()`, age-gated `retention_owner` RLS policies, and `appendOnly` / `appendOnlyWithRetention` triggers) directly from a `SemanticOverlay` (`emitOverlayPolicyStubs`). Starter scaffolding only — review and customize permissive policies and column grants for your app (not a migration generator; ADR-006).

```bash
pnpm exec pgcanon stubs \
  --overlay ./src/overlay.ts \
  --lock-timeout 2s \
  --out sql/0004_rls_stubs.sql
```

Flags: `--overlay <path>` (required; `.js` on Node `>=22.12.0` or native `.ts` on Node `>=22.18.0`), `--overlay-export <name>`, `--set-role <role>` (default `migrator`), `--no-set-role`, `--lock-timeout <duration>`, `--out <file>`.

---

## 2. Managed PostgreSQL Profiles & Constraints Matrix

All flags below map directly to `BootstrapOptions` (`emitBootstrapSql`) and `VerifyRuntimeContractOptions` (`verifyRuntimeContract`, where `pinRoleSettings`, `expectSearchOwnerBypassRls`, and `expectMigratorBypassRls` match bootstrap choices).

| Environment | `public` schema ownership | Role provisioning | `search_owner` `BYPASSRLS` | Recommended `bootstrap` flags |
|---|---|---|---|---|
| Self-hosted / Docker | Full control | Bootstrap creates roles & pins settings | Available (`BYPASSRLS`) | Defaults (`pgcanon bootstrap`) |
| AWS RDS / Aurora | Restricted (`pg_database_owner` / `rds_superuser`) | Master user can create roles, or Terraform/IAM pre-provisions | Available if granted by `rds_superuser`; omit if disallowed | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings` for IaC/IAM; `--no-search-bypass-rls` if restricted) |
| Google Cloud SQL | Restricted (`cloudsqlsuperuser`) | `cloudsqlsuperuser` or Terraform/IAM | Restricted on some IAM/org policies | `--table-schema app --no-manage-public` (add `--no-create-roles --no-pin-role-settings --no-search-bypass-rls` as needed) |
| Neon | Restricted / shared default `public` | Console/Terraform or branch admin role | Often restricted depending on role tier | `--table-schema app --no-manage-public --no-search-bypass-rls` |
| Azure Database for PostgreSQL | Owned by `pg_database_owner` (leave unmodified; hidden superuser is `azuresu`) | `azure_pg_admin` (`NOSUPERUSER CREATEROLE CREATEDB`) creates roles if granted `BYPASSRLS`, or pre-provision via IaC/SQL | Available if `azure_pg_admin` holds `BYPASSRLS`; omit on restricted roles | `--table-schema app --no-manage-public --no-search-bypass-rls` (add `--no-create-roles --no-pin-role-settings` when `azure_pg_admin` lacks `BYPASSRLS`; [steps](#azure-database-for-postgresql)) |
| Supabase (15 and 17) | Owned by `pg_database_owner`; its API roles depend on it, so leave it alone | `postgres` can create all roles, including `BYPASSRLS` | Available (`BYPASSRLS`) | `--table-schema app --no-manage-public` ([steps](#supabase)) |

**How far this is tested:** the test suite runs the main flag combinations on local PostgreSQL 15, 16, 17, 18, and 19 servers with matching role restrictions, including a bootstrap admin without `SUPERUSER`, `CREATEROLE`, or `BYPASSRLS`, and an Azure-shaped fixture (`azuresu` + `azure_pg_admin` with and without `BYPASSRLS`). The Supabase steps were run on Supabase's own database images (`supabase/postgres` 15.20.0.012 and 17.12.0.012). Nothing has been run on the hosted services themselves, so try `bootstrap` and `diff` on a staging instance first.

**PostgreSQL versions each host offers** (15 and newer, checked 2026-12-21):

| Host | 15 | 16 | 17 | 18 | 19 |
|---|---|---|---|---|---|
| [AWS RDS](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html) | Yes | Yes | Yes | Yes | No |
| [AWS Aurora](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraPostgreSQLReleaseNotes/aurorapostgresql-release-calendar.html) | Yes | Yes | Yes | Yes | No |
| [Google Cloud SQL](https://cloud.google.com/sql/docs/postgres/db-versions) | Yes | Yes | Yes | Yes (default) | No |
| [Neon](https://neon.com/docs/postgresql/postgres-version-policy) | Yes | Yes | Yes | Yes (default) | Yes |
| [Azure Database for PostgreSQL](https://learn.microsoft.com/en-us/azure/postgresql/configure-maintain/concepts-supported-versions) | Yes | Yes | Yes | Yes | Preview |
| [Supabase](https://github.com/supabase/postgres) | Yes | No | Yes | **No** | No |

### What differs before PostgreSQL 18

The reference database must run the same major version as the live one. Otherwise `diff` stops with `PGCANON_PG_MAJOR_MISMATCH`, because each major stores the same schema differently and the comparison would report false drift.

| Live version | What changes |
|---|---|
| 17 | Nothing you need to act on. `pgtest` copies template files instead of cloning them, which is slower for large templates. |
| 16 | No `transaction_timeout`, so nothing limits how long a whole transaction runs. The statement, lock, and idle-in-transaction timeouts still apply. When role settings are checked, `diff` and `verifyRuntimeContract` report the warning `KERNEL_TRANSACTION_TIMEOUT_UNAVAILABLE` without failing. |
| 15 | As on 16. Also, only a superuser can create a `BYPASSRLS` role unless the host allows it (Supabase does), so elsewhere a managed admin must create the roles first and use `--no-create-roles`, as in the restricted profile above. |

After upgrading a database to 17 or newer, run the `bootstrap` SQL again to set `transaction_timeout`.

### Azure Database for PostgreSQL

On Flexible Server, the hidden platform superuser is `azuresu` and your server admin role is `azure_pg_admin` (`NOSUPERUSER CREATEROLE CREATEDB`). Keep pgcanon's tables in `app` and leave the `pg_database_owner`-owned `public` schema untouched.

If `azure_pg_admin` has `BYPASSRLS`, let `bootstrap` create the roles (on PostgreSQL 15, pre-create `migrator LOGIN BYPASSRLS` as a role permitted to grant `BYPASSRLS` first):

```bash
pnpm exec pgcanon bootstrap \
  --table-schema app --no-manage-public --no-search-bypass-rls --no-system-tables \
  --out sql/0001_bootstrap.sql
```

If `azure_pg_admin` lacks `BYPASSRLS` (restricted or IaC-managed servers), pre-provision `migrator` as `LOGIN NOBYPASSRLS`, `app_web`/`app_worker` as `LOGIN NOBYPASSRLS`, and the 5 owner roles (`invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, `search_owner`) as `NOLOGIN NOBYPASSRLS`, granting only the 6 owner roles (never `app_web` or `app_worker`) to `azure_pg_admin`:

```bash
pnpm exec pgcanon bootstrap \
  --table-schema app --no-manage-public \
  --no-create-roles --no-pin-role-settings --no-search-bypass-rls --no-system-tables \
  --out sql/0001_bootstrap.sql
```

Run `pgcanon diff` with `--allow-member azure_pg_admin --table-schema app --no-search-bypass-rls` (and add `--no-migrator-bypass-rls --no-pin-role-settings` for the restricted no-`BYPASSRLS` profile). When running `pgcanon audit`, expect non-error warnings naming `azure_pg_admin` as a member of the two secret-table owner roles — bootstrap grants that membership so a non-superuser admin can act as those owners.

### Supabase

Connect as `postgres`, on a direct or session-mode connection, and keep pgcanon's tables in `app`:

```bash
pnpm exec pgcanon bootstrap --table-schema app --no-manage-public --no-system-tables --out sql/0001_bootstrap.sql
```

For the reference, use the `postgres` database of a second Supabase server on the same major version with the same migrations applied, such as a local `supabase start`. A plain PostgreSQL reference reports Supabase's own schemas, extensions, and default grants as drift.

```bash
pnpm exec pgcanon diff --url "$DATABASE_URL" --ref-url "$LOCAL_SUPABASE_URL" \
  --allow-member postgres,supabase_etl_admin,supabase_read_only_user
```

**What `--allow-member` accepts here:** Supabase's `supabase_etl_admin` and `supabase_read_only_user` roles can read every table and bypass row-level security, including pgcanon's two secret tables. You cannot revoke that as `postgres`. Without the flag, `diff` reports `KERNEL_SECRET_TABLE_EXPOSED`, which is accurate. Pass it only if you accept that anyone holding those credentials can read the secrets that prove a transaction's scope.

### Single-schema `app`-only mode (verified)

If you keep domain tables and kernel objects together in `app` (`--table-schema app --no-manage-public`), `public` is never altered. Declare `receipts: { table: "app.command_receipts" }` in your `SemanticOverlay` (and pass `overlay` to `createTxRunner` or `receipts` to `withScope`), and `pgcanon diff` auto-detects `--table-schema app` from your reference catalog.

### What happens without `SUPERUSER` or `BYPASSRLS`

- **Runtime roles never need `SUPERUSER` or `BYPASSRLS` — and hold zero `pg_auth_members` memberships.** `app_web` and `app_worker` are `LOGIN NOBYPASSRLS`; `invariant_owner`, `audit_writer`, `retention_owner`, and `purge_owner` are `NOLOGIN NOBYPASSRLS`. `verifyRuntimeContract` verifies zero role memberships for `app_web` and `app_worker`.
- **No `BYPASSRLS` for `search_owner` (`--no-search-bypass-rls`):** `search_owner` is created as `NOLOGIN NOBYPASSRLS`. Pass `--no-search-bypass-rls` to `pgcanon diff` (or `expectSearchOwnerBypassRls: false` to `verifyRuntimeContract`).
- **No `BYPASSRLS` for `migrator`:** Pre-provision `migrator` as `LOGIN NOBYPASSRLS` with `--no-create-roles`, and pass `--no-migrator-bypass-rls` to `pgcanon diff` (or `expectMigratorBypassRls: false` to `verifyRuntimeContract`).
- **No `ALTER ROLE ... SET` permission (`--no-pin-role-settings`):** Pass `--no-pin-role-settings` to `bootstrap` and `diff` (or `pinRoleSettings: false` to `verifyRuntimeContract`), and enforce `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `standard_conforming_strings = on`, `extra_float_digits = 1`, and statement/lock/transaction/idle-in-tx timeouts via your parameter group, IaC role config, or connection startup parameters.
- **Letting a non-superuser admin create the roles:** The admin needs `CREATEROLE` and `BYPASSRLS` (`migrator` is created with `BYPASSRLS`; on 15 that needs a superuser or a host that allows it). Creating a role does not let the admin act as it, so `bootstrap` grants the admin membership in the six owner roles, never in `app_web` or `app_worker`. Pass `--allow-member <admin_role>` to `pgcanon diff`.
- **Role membership required by `bootstrap`:** Even as a non-superuser managed-host admin (`--no-create-roles`), the bootstrap admin role needs membership in all 6 owner roles (`migrator`, `invariant_owner`, `audit_writer`, `retention_owner`, `purge_owner`, and `search_owner`) so it can `SET ROLE`, transfer ownership, and execute `ALTER DEFAULT PRIVILEGES FOR ROLE` for each owner role (bootstrap automatically grants/revokes transient `CREATE ON SCHEMA app` around ownership transfer; zero `app_web`/`app_worker` membership, `SUPERUSER`, `CREATEROLE`, or `BYPASSRLS` is required). Pass `--allow-member <admin_role>` to `pgcanon diff` (or `allowedRoleMembers: ["<admin_role>"]` in your `SemanticOverlay` / `verifyRuntimeContract`) so `diff` accepts that explicit admin role's owner-role memberships while still failing closed on any unexpected direct/transitive membership (including `pg_read_all_data` / `pg_write_all_data` holders or indirect admin-role inheritance) and runtime-role memberships. As defense in depth, bootstrap enables non-forced RLS with zero policies on `app._scope_secret` and `app._system_audit_secret` so `pg_read_all_data`/`pg_write_all_data` holders see and modify zero rows while owning roles continue operating normally. Note: standalone `verifyRuntimeContract` is a targeted live-contract check; pair it with Reference-DB `verifyAgainstReference` (`pgcanon diff`) for full exact policy/function/catalog drift verification.
- **Secret rotation (`app.rotate_scope_secrets()`):** Uses owner-scoped `SECURITY DEFINER` helpers (`app._rotate_web_scope_secret()` owned by `invariant_owner` and `app._rotate_system_audit_secret()` owned by `audit_writer`, granted exclusively to `migrator`) so non-superuser `migrator` can rotate secrets on managed hosts. Run secret rotation during a maintenance window, as active transactions re-evaluate `web_scope_proven()` / `system_entry_proven()` against the newly rotated secret on their next statement.

---

## 3. Progressive Adoption Checklist (Existing Databases)

Existing Drizzle, Kysely, `sqlc`, or raw-`pg` teams can adopt `pgcanon` incrementally without changing their query layer:

1. **Keep your plain SQL migrations and query builder.** Zero changes to Drizzle, Kysely, `sqlc`, or raw-`pg` queries are required.
2. **Bootstrap kernel roles & scope helpers.** If your tables already exist, one run is enough:
   ```bash
   pnpm exec pgcanon bootstrap --table-schema app --no-manage-public \
     --tenants-table public.tenants --users-table public.users \
     --members-table public.tenant_members --out sql/0001_bootstrap.sql
   ```
   To build a database from nothing, where domain migrations create `public.tenants`, split it in two:
   ```bash
   pnpm exec pgcanon bootstrap --no-system-tables --table-schema app --no-manage-public --out sql/0001_bootstrap.sql
   # ...apply domain migrations creating tenants/users/tenant_members...
   pnpm exec pgcanon bootstrap --no-create-roles --no-pin-role-settings --no-manage-public \
     --table-schema app --tenants-table public.tenants \
     --users-table public.users --members-table public.tenant_members \
     --out sql/0003_entries_and_system.sql
   ```
3. **Author a compact `SemanticOverlay` (~50–120 LOC)** declaring only properties PG's catalog cannot infer (`scope`, `lifecycle`, `primaryKey`, `visibleTo`, `sensitive`, `companionOf`, `invariants`, `lockOrder`, `receipts`) using `defineOverlay(...)` from `@pgcanon/tx` (keeping `@pgcanon/verify` strictly in `devDependencies`). Optionally bootstrap your starter RLS/trigger SQL with `pnpm exec pgcanon stubs --overlay ./src/overlay.ts --out sql/0004_rls_stubs.sql`.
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
   Existing service functions that call `db.transaction()` need to take `tx` instead; see [Composing Service Functions](../packages/tx/README.md#composing-service-functions).
6. **Add `@pgcanon/pgtest` for concurrency tests:** Clone real PostgreSQL templates with `STRATEGY FILE_COPY` and verify lock ordering/blocking with `pg_blocking_pids()` and `pg_locks` (using `max >= 3` or a dedicated observer connection).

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
