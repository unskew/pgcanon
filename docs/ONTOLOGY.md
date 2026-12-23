# Ontology & Architecture Specification (PostgreSQL 18+)

> **Versions:** this specification describes the private full kernel, which needs PostgreSQL 18+. The published packages (`@pgcanon/core`, `tx`, `verify`, `pgtest`) support 15+ (ADR-006).

`pgcanon` specifies **three algebraic primitives** over vanilla **PostgreSQL 18+**: **`Graph`**, **`Projection`**, and **`Transition`**.

> **Post-Rosetta Toolkit Mapping ([ARCHITECTURE-DECISIONS.md](ARCHITECTURE-DECISIONS.md)):** After the live 4-way Rosetta benchmark on PostgreSQL 18.7, `pgcanon` unbundled this ontology into composable packages that wrap Drizzle, Kysely, `sqlc`, or raw `pg`:
> - **`@pgcanon/verify` (`@pgcanon/kernel/verify`):** Reference-DB Catalog Oracle (`verifyAgainstReference` / `pgcanon diff`) + compact **`SemanticOverlay`** (`defineOverlay`, §1.8) as the primary verification path, alongside `Graph` + `verifySchema` + `emitCatalogGuards`.
> - **`@pgcanon/tx` (`@pgcanon/kernel/tx`):** **`withScope` + `asPgClient`** (§3.6) as the query-builder-agnostic execution envelope (owning `asPgClient` via `@pgcanon/core`), alongside receipts, queues, and overlay lock planning (with `Transition`/`atomic` hosted in `@pgcanon/kernel`).
> - **`@pgcanon/kernel/projection`:** **`Projection`** (§2) is **frozen as an optional companion** (ADR-003).
> - **`@pgcanon/pgtest` (`@pgcanon/kernel/pgtest` / `./testing`):** Real-PG 18 template cloning + deterministic `pg_blocking_pids()` / `pg_locks` harness (§5).

Everything below is specified language-agnostically first, with TypeScript API sketches showing the reference kernel ergonomics.

---

## 1. `Graph` — Schema, Policy Matrix, Lifecycles & DB-Authoritative Invariants

`Graph` is pure declarative metadata, composed cleanly across modules in phases (`defineGraph(tables).relations(...).invariants(...).policies(...)` — never forced into one monolithic literal that trips TypeScript instantiation limits). It is **never instantiated as row objects** and carries no dirty tracking.

### 1.1 Policy Shape (`scope`) vs. Explicit Role Grants & the RLS Policy Matrix
`scope` defines the **RLS policy shape**, separated cleanly from the **per-table role grant matrix** (`grants: { app_web, app_worker, ... }`). For example, `system_access_log` has `tenant` policy shape while granting `app_web` zero privileges.

| `scope` | Policy Shape | Notes |
|---|---|---|
| `'tenant'` | Tenant-isolated (`tenant_id`, or `tenantKey: "id"` on `tenants`). | Supports declared `memberUser` bridge policies (for R3 `asUser` reads), `tokenPolicy` (verified via `SECURITY DEFINER` token entry, never an unverified prefix!), and `app_worker` audited entry (`system_entry_proven()`). |
| `'principal'` | User-scoped RLS (`id = (SELECT app.current_user_id())` plus co-member access via a `STABLE` definer). | Protects principal identity tables (`users`) without causing `42P17` policy recursion on `tenant_members`. |
| `'system'` | Reachable **only** by `app_worker` (`TO app_worker`; zero grants to `app_web`). Must not carry `tenant_id`. | Covers `webhook_events` and worker-only metadata. |
| `'sink'` | Tenant transitions may `INSERT` (`WITH CHECK` gated on tenant, **no `SELECT` grant**, compiler bans `RETURNING`!); `app_worker` drains cross-tenant rows and updates delivery-state columns. | Cleanly models transactional outboxes (`outbox_messages`). |
| `'global'` | Must declare either `public: true` (read-only reference data such as `currencies`) or an explicit RLS policy. | Prevents silent "unprotected catch-all" tables. |
| `'world'` | Shared readable plane (`readPolicy: "public" \| "custom"`) with actor-scoped or `definerOnly: true` writes; supports natural composite PKs. | Models multiplayer worlds, public feeds, marketplaces, and cross-polity domains without distorting `global` or breaking `AS RESTRICTIVE` ceilings for `asGuest()`/`asActor()`. |

#### The Permissive-Paths + `AS RESTRICTIVE` Scope-Ceiling Matrix
PostgreSQL evaluates RLS as `(OR of permissive policies) AND (AND of restrictive policies)`. Restrictive-only tables deny **all** access, and a naive tenant-only restrictive floor breaks cross-tenant `asUser` bridges (R3). `pgcanon` therefore compiles a complete **table × command × role × `scope_kind` matrix**:

- **Permissive policies** define each legal access path: tenant envelope, `memberUser` bridge (`user_id = (SELECT app.current_user_id())` on `tenant_members` to prevent `42P17` infinite recursion), verified share/invitation token, worker drain, and `FOR DELETE TO retention_owner`.
- **One `AS RESTRICTIVE` ceiling per table and role**, keyed on `app.scope_kind()`. Every `app_web` ceiling is additionally ANDed with the unforgeable per-transaction web-scope proof `(SELECT app.web_scope_proven())` (§1.5), and every `system` branch with `(SELECT app.system_entry_proven())`:
  ```sql
  (SELECT app.web_scope_proven())   -- app_web ceilings only
  AND CASE (SELECT app.scope_kind())
    WHEN 'tenant' THEN tenant_id = (SELECT app.current_tenant_id())
    WHEN 'user'   THEN <declared_user_bridge_predicate>
    WHEN 'share'  THEN proposal_id = (SELECT app.share_resource_id())
    WHEN 'invite' THEN id = (SELECT app.invite_id())
    WHEN 'system' THEN tenant_id = (SELECT app.current_tenant_id())
                       AND (SELECT app.system_entry_proven())
    WHEN 'guest'  THEN <declared_world_public_read_predicate>
    WHEN 'actor'  THEN <declared_actor_or_world_predicate>
    ELSE false
  END
  ```
- With this ceiling in place, an accidentally added permissive `USING (true)` policy can **never** widen access beyond the active scope, while R3 bridges, token lookups, and worker audits all compose cleanly. Because the ceiling also requires the entry proof, SQL that forges scope GUCs with `set_config(...)` sees zero rows and fails every `WITH CHECK` (`42501`).

### 1.2 Five-State Data Lifecycle
Every table declares one explicit `lifecycle`, enforced in TypeScript, asserted in the SQL compiler AST, and enforced in PostgreSQL:

1. **`mutable`**: Standard rows supporting guarded `insert` / `update` / `delete` through `Transition`.
2. **`softArchivable`** (`{ archivedAtColumn: "archived_at" }`):
   - Automatically weaves `archived_at IS NULL` into **root and `many`** `Projection` queries (`one` preserves historical belongs-to targets by default; override via `includeArchived: true`).
   - Pairs with partial unique indexes (`WHERE archived_at IS NULL`).
   - **DB-authoritative archived-parent guard:** Children of `softArchivable` parents carry a generated `BEFORE INSERT` trigger (owned by `invariant_owner`) executing `SELECT 1 FROM parent WHERE ... AND archived_at IS NULL FOR SHARE` so even raw writers cannot attach new children to an archived parent.
3. **`appendOnly`**:
   - Statically omits `update`/`delete` from the table's TS write surface; compiler refuses `UPDATE`, `DELETE`, `ON CONFLICT DO UPDATE`, `MERGE`, and row-locking (`FOR ...`) AST nodes targeting it.
   - Enforced in PostgreSQL via `REVOKE UPDATE, DELETE, TRUNCATE` from runtime roles (`app_web`, `app_worker`) plus enabled `BEFORE UPDATE OR DELETE` row and `BEFORE TRUNCATE` statement triggers calling `app.forbid_mutation()` (which exempts only `purge_owner` for privileged offboarding).
   - Foreign keys pointing into `appendOnly` tables must use `NO ACTION` or `RESTRICT` (`CASCADE` / `SET NULL` rejected by `verifySchema`).
4. **`appendOnlyWithRetention`** (`{ minAgeDays, actor, ageColumn }`):
   - Identical static immutability for `app_web` and normal transitions.
   - `BEFORE INSERT` trigger **overwrites** `ageColumn` with `now()` (preventing backdating while never rejecting DB-sourced `now`).
   - `app.forbid_mutation()` covers `UPDATE` and `TRUNCATE` only; a single dedicated `BEFORE DELETE` retention trigger permits `DELETE` **only** when `current_user = 'retention_owner'` AND `OLD.<ageColumn> < now() - interval '<minAgeDays> days'` (paired with a permissive `FOR DELETE TO retention_owner USING (<age predicate>)` RLS policy).
   - Pruning runs exclusively through a `SECURITY DEFINER` function owned by `retention_owner` (`EXECUTE` granted only to `app_worker`).
5. **`queue`** (`{ claimable: true, retentionDays, mode?: "appendOnly" | "coalescing", revColumn? }`):
   - **Append-only mode (default):** Immutable payload columns (`UPDATE` revoked on payload columns; column-level `UPDATE` granted to `app_worker` only on delivery-state columns `status`, `attempts`, `available_at`, `delivered_at`). Claimed via **`FOR NO KEY UPDATE SKIP LOCKED`** with an `available_at` lease committed **before** external delivery I/O, and pruned past `retentionDays` via `retention_owner`.
   - **Coalescing mode (`mode: "coalescing"`, `revColumn: "dirty_rev"`, optional `attemptedRevColumn: "attempted_rev"`):** Keyed by partition/entity key for dirty-set outboxes (CDN tiles, search reindexing, rollup rebuilds). Enqueue coalesces via `INSERT ... ON CONFLICT (<key>) DO UPDATE SET dirty_rev = dirty_rev + 1, attempts = 0, status = CASE WHEN status = 'processing' THEN 'processing' ELSE 'pending' END`; `app_worker` holds column-level `UPDATE` strictly on delivery columns (never `revColumn`) and completes with a revision-checked CAS (`status = CASE WHEN dirty_rev = $claimed_rev THEN 'done' ELSE 'pending' END`) so writes arriving mid-render are never lost. When combining `mode: "coalescing"` with `maxAttempts`, declare `attempted_rev` (`attemptedRevColumn`) so `claimQueueBatch` tracks attempt budgets per revision (`attempted_rev IS DISTINCT FROM dirty_rev`) and a worker crashing after exhausting attempts on an older revision never strands newer enqueued revisions.

### 1.3 First-Class Invariants (DB-Authoritative vs. Compiler-Enforced Footprints)
`pgcanon` explicitly distinguishes **DB-authoritative invariants** (enforced by PostgreSQL across *every* writer, including raw SQL and cascades) from **compiler-enforced aggregate footprints**:

1. **Tenant-Composite Primary Keys, Natural Composite Keys & Foreign Keys (DB-Authoritative):**
   - PostgreSQL PK/FK/unique checks run as table owner bypassing RLS; a single-column PK `(id)` or FK `(proposal_id)` creates cross-tenant corruption and write-side existence oracles via `23503`/`23505`.
   - Every `tenant` table uses **`PRIMARY KEY (tenant_id, id)`**; every tenant-to-tenant FK is composite `(tenant_id, parent_id) REFERENCES parent (tenant_id, id)`; every unique index on a `tenant` table leads with `tenant_id` (using `UNIQUE NULLS NOT DISTINCT` where nullable keys must conflict, e.g., `command_receipts`). Non-tenant tables (`world`, `global`, `principal`, `system`) may declare arbitrary typed natural composite PKs (e.g. `(chunk_x, chunk_y, cell, depth)`).
   - Composite FKs eliminate triggers declaratively (e.g., `(tenant_id, account_id, currency) REFERENCES ledger_accounts (tenant_id, id, currency)` for W3 currency match; `(tenant_id, proposal_id, supersedes_id) REFERENCES credit_adjustments (tenant_id, proposal_id, id)` for W4).
2. **Declarative State Machines (`states`, DB-Authoritative):**
   - `states: { column, initial: [...], transitions: { ... }, freezeAfter?: [...], freezePayload?: true }` declares legal initial states on `INSERT`, legal `from → to` transitions, optional post-draft freeze rules (`freezeAfter`), and optional monotonic-freeze mode (`freezePayload: true`: forbids updating any non-state column from creation and forbids `DELETE`/`TRUNCATE`). (`text` + named `CHECK` by default; explicit unknown-label policy if Postgres enums are used under `compatible` mode.)
   - `emitCatalogGuards` generates the transition trigger (plus column-freeze trigger and child `FOR SHARE` trigger for draft-only editing), raising `ERRCODE = '23514', CONSTRAINT = '<name>', TABLE = TG_TABLE_NAME, SCHEMA = TG_TABLE_SCHEMA`.
3. **Counter-on-Anchor + `CHECK` / Constraint Trigger (DB-Authoritative):**
   - Aggregate invariants like `LAST_OWNER` (`tenants.owner_count CHECK (owner_count >= 0)` + `CONSTRAINT TRIGGER tenants_last_owner ... DEFERRABLE INITIALLY IMMEDIATE`, deferred *only* inside W0 bootstrap!) and credit caps (`proposals.credited_minor CHECK (credited_minor <= total_minor)`) are maintained by **`SECURITY DEFINER` triggers owned by `invariant_owner`**.
   - **No counter forgery:** `invariant_owner` is the sole role holding `UPDATE` on counter columns (`owner_count`, `credited_minor`); `app_web`/`app_worker` receive column-level `UPDATE` grants excluding counters (verified by `verifySchema`).
   - **Pre-lock rule:** Every transition writing a counter-covered table pre-locks the anchor (`SELECT 1 FROM anchor WHERE ... FOR NO KEY UPDATE`) as its anchor step so both actor role checks and counter maintenance run on a fresh snapshot in strict anchor-first lock order (defeating the 3-owner W1 race and anchor lock inversion!).
   - **Derived `can`/`canApply` predicates & recompute SQL:** Each counter declaration includes (a) a read-side guard predicate (`owner_count - Δ >= 1`, `credited_minor + amount <= total_minor`) compiled into `can`/`canApply`, and (b) its canonical **recompute SQL** used for backfills, CI drift audits, and R1 parity.
4. **Statement-Level + Deferred Set Invariants (DB-Authoritative):**
   - For W3's double-entry ledger: all legs are inserted in **one multi-row `INSERT`** validated immediately by a statement-level `AFTER INSERT` trigger (`REFERENCING NEW TABLE`) checking zero-sum per currency and `>= 2` legs — paired with a deferred row-level constraint trigger on `ledger_transactions` verifying `count(legs) = entry_count` (closing the zero-leg header loophole and sealing posted transactions against post-hoc appends).
5. **Aggregate Footprints & Orthogonal Lock Ordering (Compiler-Enforced + Advisory/Row Anchors):**
   - Non-materializable cross-row invariants (e.g., W5 export batch sealing across unbatched credits) declare `{ anchor, covers, errorCode }` on `Graph`. Every `Transition` touching a covered table must acquire the declared anchor under `BEGIN ISOLATION LEVEL READ COMMITTED` (or opt into `isolation: "serializable"` uniformly across all writers of that invariant — never mixed with `READ COMMITTED`, which is also required for dynamic multi-parent reachability invariants where two peers can exhibit write-skew).
   - For domains with orthogonal mutable roots lacking an FK hierarchy, `Graph` accepts an optional `lockOrder: readonly TableName[]` DAG so the Transition compiler statically rejects lock-order inversions across transitions. *(Two-tier hot-anchor delta compaction with threshold guard bands remains an application-level pattern built out of `appendOnly` + `coalescing` `queue` + `Transition`, kept out of the kernel.)*

### 1.4 Named Relations & Column Visibility (`visibleTo`)
- **Explicitly named relations on the source table**, supporting multiple FKs to the same target (`createdBy`/`approvedBy`) and self-relations (`reversesTx`, `supersedes`).
- **Sound `one` nullability:** `INNER JOIN` (non-null `T`) **only** when the FK is `NOT NULL`, tenant-composite, and the target's RLS policy is strictly implied by the parent's policy (never across `tenant → principal` where a removed user could drop the parent row); `LEFT JOIN` (`T | null`) everywhere else.
- **Type-level `visibleTo` & `sensitive`:**
  - Columns declare `visibleTo: ["tenant:owner", "tenant:member"] as const` and optional `sensitive: true` (redacted in SQL traces).
  - **Authorized roles** may select, filter, sort, and aggregate gated columns; **unauthorized roles or capability kinds** are rejected statically in TS (on distinct capability kinds or after `requireRole(...)` — which passes required roles to the DB entry function failing `Forbidden` on mismatch) and rejected by the compiler AST in `WHERE`/`ORDER BY`/`GROUP BY`/aggregates/cursors, while emitting SQL masks (`CASE WHEN (SELECT app.actor_role()) = ANY(...) THEN col END`) against mid-request demotion staleness.
  - Because Postgres RLS filters rows (not columns), `visibleTo` is explicitly 2-layer; true 3-layer DB secrets — and private per-actor state on `principal` tables that also expose public handles — use a declared 1:1 companion table (`companionOf: { table }`, e.g., `proposal_line_internals` or `agent_wallet`) with `FORCE RLS` strictly narrower than the parent and nullable `LEFT JOIN` typing in `Projection` (preferring 1:1 companions over fragile column-level `GRANT SELECT`).

### 1.5 PostgreSQL 18+ Role Topology, Entry Functions & Honest Threat Model
Every trust tier uses a distinct PostgreSQL role; **`ALTER DEFAULT PRIVILEGES FOR ROLE migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`** and explicit `REVOKE`/`GRANT` ensure `app_web` can never call worker/retention/audit definers. Every `SECURITY DEFINER` function pins **`search_path = pg_catalog, app, pg_temp`** (`pg_temp` explicitly last!).

| Role | Flags | Purpose & Privilege Boundary |
|---|---|---|
| **`app_web`** | `LOGIN NOBYPASSRLS` | Web/API pool. Accesses `tenant`, `principal`, `global`, verified token scopes, and `INSERT` (no `SELECT`) on `sink` tables; column-level `UPDATE` excluding counter columns. Zero `EXECUTE` on worker/retention/audit definers. |
| **`app_worker`** | `LOGIN NOBYPASSRLS` | Worker/cron/webhook pool. Accesses `system` tables, `sink`/`queue` draining, `EXECUTE` on `app.issue_system_audit()` / `app.attach_system_audit()` and retention functions. Zero direct `INSERT` on `system_access_log`. |
| **`invariant_owner`** | `NOLOGIN NOBYPASSRLS` | Owns every `app_web` entry function, `app.create_tenant()`, the web-scope secret `app._scope_secret`, `app._web_scope_mac()` / `app.web_scope_proven()`, counter maintenance triggers, and archived-parent triggers; sole holder of `UPDATE` on counter columns (`owner_count`, `credited_minor`). |
| **`audit_writer`** | `NOLOGIN NOBYPASSRLS` | Owns `app.issue_system_audit()`, `app.attach_system_audit()`, `app.system_entry_proven()`, the system-audit secret `app._system_audit_secret` and `app._system_audit_mac()`; sole holder of `INSERT` on `system_access_log`. |
| **`retention_owner`** | `NOLOGIN NOBYPASSRLS` | Owns retention functions; exempted by retention `DELETE` triggers and granted `FOR DELETE` RLS policy with age floor. |
| **`purge_owner`** | `NOLOGIN NOBYPASSRLS` | Privileged leaf-to-root tenant offboarding role exempted by `app.forbid_mutation()` (never uses `session_replication_role = replica`). |
| **`search_owner`** | `NOLOGIN BYPASSRLS` | Allowlisted helper for non-`LEAKPROOF` GIN/GiST search under `FORCE RLS`: holds `SELECT` only on search columns, returns bounded IDs only, outer query re-applies RLS. |
| **`migrator`** | `LOGIN BYPASSRLS` | Owns schema objects for DDL migrations and `pg_dump`. Never used by runtime pools and never owns runtime `SECURITY DEFINER` functions. |

- **Role-level session pinning (`ALTER ROLE ... SET`, verified by `verifySchema`):** Sets `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `extra_float_digits = 1`, and default `lock_timeout` / `statement_timeout` / `transaction_timeout` / `idle_in_transaction_session_timeout` once per role (trimming per-tx envelope round trips; `SET LOCAL` is used only to tighten per-operation timeouts).
- **One explicit entry function per scope kind** (each returning `transaction_timestamp()` as canonical `now`, plus verified actor role where applicable):
  - `app.enter_user(user_id)` → sets `app.scope_kind = 'user'`, `app.user_id`.
  - `app.enter_tenant_user(tenant_id, user_id, required_roles?)` → sets `app.scope_kind = 'tenant'`, `app.tenant_id`, `app.user_id`, verifies membership (raising mapped `NotFound` for non-members/unknown tenants, `Forbidden` if `required_roles` fails — a `NULL` array element never turns a mismatch into a pass).
  - `app.enter_share_token(token)` (`SECURITY DEFINER`) → hashes and verifies token *before* setting `app.scope_kind = 'share'` and `app.share_resource_id` (zero attacker-controlled tenant prefix!).
  - `app.enter_invitation(user_id, token)` (`SECURITY DEFINER`) → verifies signed-in user + invitation token hash, sets `app.scope_kind = 'invite'`, `app.user_id`, `app.invite_id`, and verified `app.tenant_id`. The invite-scope `tenant_members` `INSERT` policy binds the inserted `role` to the invitation's `role` (a `member` invite can never self-insert as `owner`) and requires the invitation to be unexpired and pending (or accepted by the same transaction).
  - `app.create_tenant(id, name)` (`SECURITY DEFINER`, `invariant_owner`) → W0 bootstrap deferring `tenants_last_owner` inside one atomic call; requires a *proven* `user` scope (`scope_kind IS DISTINCT FROM 'user'` or a missing web proof raises `42501`).
  - **System scope (two steps, rollback-proof):**
    1. `app.issue_system_audit(tenant_id, actor, reason) → (audit_id, proof)` (`SECURITY DEFINER`, `audit_writer`) runs in its **own autocommit statement before `BEGIN`**: verifies the tenant (`P0002`) and non-empty actor/reason (`22023`), **commits** `(tenant_id, pg_current_xact_id(), actor, reason)` into `system_access_log`, and returns a keyed token over `(audit_id, tenant_id, actor)`.
    2. `app.attach_system_audit(tenant_id, actor, audit_id, proof) → (tenant_id, actor, audit_id)` (`SECURITY DEFINER`, `audit_writer`) is the first statement inside the reading/writing transaction and performs **no writes** (safe in `BEGIN ... READ ONLY`). It verifies the token, requires the audit row to exist, match `(tenant_id, actor)`, be at most 15 minutes old, and be **committed by an earlier transaction** (`pg_xact_status(xid) = 'committed'`, so issuing and attaching inside one transaction is refused with `42501`), enforces the single-tenant pin (`SQLSTATE 'PGC01'` = `TENANT_ALREADY_ENTERED`) via a transaction-level advisory lock that `set_config` cannot reset, then sets `app.scope_kind = 'system'`, `app.tenant_id`, `app.system_actor`, `app.system_audit_id`, and the per-transaction proof `app.system_tx_proof`. *(Because `attach_system_audit` stays write-free for `BEGIN ... READ ONLY`, an issued `(audit_id, proof)` is not marked consumed on attach and may be replayed across transactions for the same `(tenant_id, actor)` within the 15-minute window — single-use enforcement requires a separate autocommit consume write outside the read-only tx.)*
    - `app.system_entry_proven()` (`STABLE SECURITY DEFINER`) recomputes `app.system_tx_proof` from the current GUCs and checks that the committed audit row exists (at most 15 minutes old, `pg_xact_status(xid) = 'committed'`). `app_worker`'s restrictive ceiling calls `(SELECT app.system_entry_proven())`, so raw `set_config` (even naming a real audit id or replaying another transaction's proof) cannot skip audit logging, and a `ROLLBACK` of the system transaction (`preview`, `explain`, rejected transitions) can no longer erase the audit trail. (The former single-transaction `app.enter_tenant_system()` helper was removed because a `ROLLBACK` erased its audit row and forced `READ WRITE` on reads.)
- **Unforgeable web-scope proofs (`app.web_scope_proven()`):** scope GUCs are plain session settings that any SQL running as `app_web` could overwrite with `set_config`. Every `app_web` entry function (`enter_user`, `enter_tenant_user`, `enter_invitation`, `enter_share_token`) therefore also writes `app.web_scope_proof` = keyed digest over `(pg_backend_pid(), transaction_timestamp(), scope_kind, tenant_id, user_id, actor_role, invite_id, share_resource_id)`. `app.web_scope_proven()` (`STABLE SECURITY DEFINER`, `invariant_owner`, read-only so it works inside `READ ONLY` transactions) recomputes the digest from the current GUCs, and every `app_web` restrictive ceiling plus `app.search_ledger_transaction_ids` and `app.create_tenant` require it. Changing any scope GUC after entry (e.g. `actor_role` `member → owner`) or replaying a captured proof in another transaction yields zero rows and `42501` on writes.
  - **Keyed digest (zero extensions):** `encode(sha256(secret || sha256(secret || convert_to(json_build_array(...)::text, 'UTF8'))), 'hex')`. The nested construction is immune to SHA-256 length extension, and the `json_build_array` message keeps field boundaries unambiguous and distinguishes `NULL` from `''`.
  - **Secrets:** `app._scope_secret` (owner `invariant_owner`) and `app._system_audit_secret` (owner `audit_writer`) are single-row, 32-byte secrets (`sha256` over four `gen_random_uuid()` values from `pg_strong_random`) generated at migration time with zero grants; the digest helpers `app._web_scope_mac()` / `app._system_audit_mac()` are owner-only (zero runtime `EXECUTE`). Only the verifiers are exposed.
- **Honest threat model:** the proofs bind *which* scope a transaction may act in to a definer-verified entry call; they do not authenticate the end user (the application still decides which `user_id`/token it passes to the entry functions). Raw SQL running as `app_web`/`app_worker` (injection, `expr.sql`, `unsafeSql`) can no longer widen its scope beyond what an entry function verified in the same transaction.
- **Safe context accessors:** `app.current_tenant_id()` = `nullif(current_setting('app.tenant_id', true), '')::uuid` (same `nullif` pattern for `current_user_id`, `scope_kind`, `share_resource_id`, `invite_id`, `actor_role`, `system_audit_id`), always invoked in policies as `(SELECT app.current_...())` (InitPlan). Definer code compares possibly-unset GUCs with `IS DISTINCT FROM` or explicit allowlists so an unset (`NULL`) scope can never fall through SQL three-valued logic (e.g. `app.search_ledger_transaction_ids` returns zero rows unless the scope is a proven `tenant` or `system`).

### 1.6 Lock-Safe `emitCatalogGuards` & Deep `verifySchema`
- **`emitCatalogGuards(graph)`** produces catalog-diffed, lock-safe SQL: sets `lock_timeout`, only modifies objects differing from live catalog, prefers `ALTER POLICY` over `DROP`/`CREATE`, isolates DDL one table per transaction, and emits `COMMENT ON TABLE ... IS 'pgcanon:scope=... lifecycle=...'`.
- **`verifySchema(clientOrPool, graph, { mode })`** runs with `SET LOCAL search_path = pg_catalog` and compares deparsed catalog expressions against a fresh PG 18 reference (not brittle raw source strings), excluding extension-owned objects (`pg_depend.deptype = 'e'`), partitions of declared parents, and temp tables:
  1. Complete RLS matrix (`polpermissive`, `polcmd`, `polroles`, deparsed `polqual`/`polwithcheck`), partition RLS + zero direct partition grants, no materialized views over tenant tables.
  2. Role & function security: `has_table_privilege`, `has_any_column_privilege` (verifying app roles lack `UPDATE` on counter columns / coalescing `revColumn`, lack `INSERT` on `system_access_log`, hold zero DML on `definerOnly: true` tables, and hold `UPDATE` on at least one column of every declared lock-anchor table so `FOR SHARE` / `FOR NO KEY UPDATE` cannot fail `42501` at runtime), `has_function_privilege`, `pg_default_acl`, `pg_parameter_acl` (blocking `GRANT SET ON PARAMETER session_replication_role`), `pg_get_acl()` (PG 18), `relowner = migrator`, `NOT rolbypassrls` on runtime roles (allowlisting only `search_owner`), no schema `CREATE` on app roles, `ALTER ROLE ... SET` session settings, `companionOf` 1:1 PK=FK + `FORCE RLS`, and `SECURITY DEFINER` `proconfig` verifying `pg_temp` is explicitly last.
  3. Triggers, constraints & indexes (PG 18): `tgenabled IN ('O', 'A')`, `indisvalid AND indisready` + index defs, `convalidated` + PG 18 `conenforced` + `contype = 'n'`, tenant PKs `(tenant_id, id)`, tenant-composite FKs + `confdeltype`, tenant-leading uniques, trigger-declared constraint registry, and `pg_class.reloptions` `security_invoker=true`.
  4. **Modes:** `mode: "exact"` fails on any drift; `mode: "compatible"` fails readiness **only** on security classes (RLS, lifecycles, privileges, mapped constraints) while reporting non-security drift and tolerating extra nullable/defaulted columns, unknown enum labels (with explicit decoder policy), and new RLS-forced tables with zero app grants.

### 1.7 Offboarding & Erasure Under `appendOnly`
- **Principal erasure:** Anonymize `users` PII in place (noting that PII inside `command_receipts` and `outbox_messages` payloads expires on their retention floors).
- **Tenant purge:** Privileged leaf-to-root purge running strictly as `purge_owner` (the only role exempted by `app.forbid_mutation()`; never `session_replication_role = replica`, which disables FKs).

### 1.8 Reference-DB Catalog Oracle & Compact `SemanticOverlay` (Primary Verification Path, ADR-002)
For teams authoring plain SQL migrations without maintaining a second full TypeScript `Graph` mirror (~1,897 LOC for 17 tables in the Anti-Todo benchmark), `@pgcanon/verify` provides a two-part oracle:

1. **Reference-DB Catalog Diff (`introspectCatalogRaw`, `diffCatalogSnapshots`, `verifyAgainstReference`):**
   - Introspects raw `pg_catalog` snapshots from both the live database and a freshly migrated ephemeral reference database of the same major.
   - Diffs tables, columns, defaults, constraints (including PG 18 `conenforced` / `contype = 'n'`), indexes, triggers, deparsed RLS policies, grants, roles, and **canonicalized `pg_get_functiondef` SHA-256 digests** across all routine languages (with full structured `prosrc`/`probin`/volatility/parallel/strict/return-type fallback when `definition` is absent, eliminating heuristic keyword-regex checks over Turing-complete PL/pgSQL bodies).
   - Pure diff logic lives in `catalog-diff.ts` (zero I/O); exposed operationally via CLI **`pgcanon diff`**.
2. **Compact `SemanticOverlay` (`defineOverlay`, `verifyOverlay`):**
   - A small (~50–120 LOC) TypeScript declaration capturing **only** semantic properties PostgreSQL's catalog cannot infer from DDL alone:
     - `scope` (`tenant` | `principal` | `system` | `sink` | `global` | `world`)
     - `lifecycle` (`mutable` | `softArchivable` | `appendOnly` | `appendOnlyWithRetention` | `queue`)
     - `visibleTo` (role-gated column declarations)
     - `sensitive` (trace-redacted columns)
     - `companionOf` (1:1 secret companion table links)
     - `invariants` (DB-authoritative counter/state/set invariant declarations)
     - `lockOrder` (orthogonal mutable-root DAG)
     - `receipts` (command receipt table metadata)
   - `verifyOverlay` checks the overlay against the introspected snapshot without duplicating column types, defaults, or raw policy SQL. Full `defineGraph` + `verifySchema` remains supported for existing full-kernel / Anti-Todo suites, with zero new heuristic PL/pgSQL body checks.

---

## 2. `Projection` — Frozen Optional Nested Read Algebra & Canonical Lossless Codecs

> **Status (ADR-003):** **`@pgcanon/kernel/projection` is frozen at its current tested surface as an optional companion.** Drizzle 0.45.4 RQB already matches single-query read round-trip parity (`6` body queries across `R1–R5`). Do not add window functions, recursive CTE builders, `UNION`, or general query-builder clauses. Teams using Drizzle, Kysely, `sqlc`, or raw SQL keep their query layer while reusing `@pgcanon/tx` codecs and `withScope`.

A `Projection` describes an ephemeral, deeply readonly nested read tree over `Graph` with zero entity classes and zero DTOs.

### 2.1 Execution Modes, Strategies & Declarative Multi-Reads (`runAll`)
- **`run(projection, scope, params, opts?)`:**
  - `strategy: "lateral"` (default, 1 body query): runs in `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY` (audited `asSystem` tenant reads included: the `system_access_log` row is committed by `app.issue_system_audit()` before `BEGIN`, and `app.attach_system_audit()` performs no writes). Wraps root `ORDER BY ... LIMIT` in a subquery before joining `LEFT JOIN LATERAL (...)` with `coalesce(json_agg(... ORDER BY ...), '[]')` and uses `to_json(subselect)` for wide objects (> 50 fields, preserving declared key order instead of `jsonb ||`). Requires root `limit` on list projections.
  - `strategy: "batched"` (opt-in for wide fan-outs): runs in **`BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY`** (1 root query + 1 child query per branch using `= ANY($n::type[])` for single-column keys or `JOIN unnest($1::t1[], $2::t2[], ...)` for multi-column natural composite keys under one consistent snapshot!).
  - **Specialized & recursive reads (`WITH RECURSIVE ... CYCLE`, GIN `@>`):** Rather than bloating `Projection`'s core AST with a recursive graph query builder, specialized reads compose via typed `WITH (security_invoker = true)` views or allowlisted `definerRead` functions (with mandatory codecs and `limit`).
  - **`runAll(scope, { a: p1, b: p2 })`** *(replaces callback-based `withReadSnapshot`)*: runs multiple declarative projections in one `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` transaction with zero callback boilerplate.
  - Retries `40001` cleanly on read recovery conflicts and returns typed operational read failures (`TimedOut`, `Contended`) cleanly. API reserves optional `{ minLsn }` (paired with `commitLsn` from `apply`) so read-your-writes replica routing can be enabled without breaking changes.
- **Policy, Soft-Archive & Keyset Pagination:**
  - Weaves `readPolicy` at every depth and `archived_at IS NULL` on root and `many` (`one` keeps historical targets unless opted out). Note that InitPlan wrappers hide the tenant value from planner MCV stats — weaving the parameterized tenant predicate alongside RLS ensures accurate skewed-tenant estimates, verified under `app_web` in both `force_custom_plan` and `force_generic_plan` modes!
  - Keyset cursors preserve canonical microsecond text and expand properly for nullable or mixed-direction sort keys (`uuidv7` id-only cursors permitted only on DB-default generated IDs, never multi-host JS-minted IDs, and documented as non-commit-ordered).

### 2.2 Canonical Lossless Codecs & `.toWire()`
Every column, aggregate, `expr.sql(codec)` fragment, and **`Transition` output shape** uses a **whitelist codec** defining `{ sqlExpr, sqlJsonExpr, decode, encode, toWire }`:

- **Single Canonical `PgInstant` Form:** Both top-level SQL and nested JSON emit the exact same fixed-width UTC string `YYYY-MM-DDTHH:MM:SS.ffffffZ` via `to_char(col AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')` (wrapped in the planner-inlinable `LANGUAGE sql STABLE` function `app.canonical_instant`, which raises `22007` on non-finite input) (rejecting `infinity`/`-infinity` unless opted in; prefer `NULL` over `'-infinity'` for "ready / unbounded" cooldowns), eliminating top-level vs. `json_build_object` separator/trailing-zero mismatches across equality, cursors, and idempotency fingerprints.
- **Per-driver raw-text `types` override** (never global `pg.types.setTypeParser`): `col.bigint()` → `bigint`, `col.timestamptz()` → `PgInstant`, `col.numeric()` → `PgNumeric` (rejecting `NaN`/`±Infinity` unless opted in), `count()` → `bigint` (emitted as `count(*)::text` inside JSON) with ergonomic `count({ as: "number" })` (`<= 2^53 - 1`), and honest `sum(bigint)` → `PgNumeric | null` (or explicit overflow-checked cast codec).
- **Auto-derived `.toWire(value)` / `.fromWire(raw)`:** Powers zero-DTO HTTP JSON responses (`res.json(proj.toWire(data))`) and exact lossless `command_receipts` replay decoding.

---

## 3. `Transition` — Operation-Owned Atomic Write Algebra

### 3.1 Operation-Owned Transactions, Fixed Statement Order & Scope Descriptors
Scopes (`asGuest`, `asActor`, `asUser`, `asTenant`, `asSystem`, `asShareToken`, `asUser(u).withInvitation(token)`) are immutable descriptors branded via a **module-private `WeakSet`** (never `Symbol.for`).

**Fixed Execution Phase Order for Every `apply` / `atomic`:**
1. **Input validation (before `BEGIN`):** Async Standard Schema validators run with zero DB connections or locks held.
2. **`BEGIN ISOLATION LEVEL READ COMMITTED`** (explicit isolation level on every `BEGIN`; `SERIALIZABLE` kept open strictly as a uniform per-invariant strategy).
3. **Scope entry call:** Runs the scope's entry function (`app.enter_*()`, or `app.attach_system_audit()` for a system audit committed by `app.issue_system_audit()` before `BEGIN`), setting GUCs plus their per-transaction proof, checking roles/membership, and returning DB `transaction_timestamp()` as canonical `now` (fresh on every retry attempt).
4. **Advisory idempotency lock(s):** `pg_advisory_xact_lock(hashtextextended(...))` (sorted by hash if `atomic` carries multiple keys).
5. **Receipt lookup** (fresh `READ COMMITTED` snapshot; a rare receipt-unique `23505` triggers a clean retry from `BEGIN` → `Replayed`).
6. **Anchor lock(s):** Pre-locks counter-covered and footprint anchors (`SELECT 1 FROM anchor WHERE ... FOR NO KEY UPDATE`, asserting 1 row, or namespaced advisory lock).
7. **Row locks:** Dedicated `SELECT ... ORDER BY ... FOR ...` in FK/anchor topological order (`COLLATE "C"` applied to **text keys only**, never `uuid`!).
8. **Body / Effects:** Runs CTE / pure `decide({ state, input, actor, now, newId })` (with kernel-side UUIDv7 `newId`) + mutations (no `RETURNING` on `sink` inserts; no sibling CTE reading a table written by another CTE).
9. **Receipt insert** (codec-encoded `toWire()` payload + `fingerprint_version` + `outcome_schema_version`) + **`COMMIT`** (returning `commitLsn`).

- **`atomic(scope, [step1, step2, ...])`**: Single-tenant, forced `READ COMMITTED`, hoists all declared anchor/row locks (requiring lock keys computable from inputs) into phases 6–7 with one shared retry loop and optional shared receipt. *(The `deadlocks = 0` claim applies to single transitions; cross-step lock order in arbitrary compositions is best-effort via hoisting.)*
- **`unsafeSql(scope, sql, codec)`**: Traced write escape hatch inside the capability envelope.

### 3.2 Universal Outcome Type, Real PG 18 SQLSTATEs & Verified `onConstraint`
```ts
export type TransitionResult<
  TValue,
  TGuard extends string,
  TConstraint extends string = never,
> =
  | { status: "applied"; value: TValue; receiptId?: string; commitLsn?: string }
  | { status: "replayed"; value: TValue; receiptId: string }
  | { status: "rejected"; reason: TransitionFailure<TGuard, TConstraint> };

export type TransitionFailure<TGuard extends string, TConstraint extends string = never> =
  | { kind: "InvalidInput"; issues: ValidationIssue[] }
  | { kind: "NotFound" }
  | { kind: "Forbidden"; policy?: string }
  | { kind: "StaleVersion"; expected: number; current: number }
  | { kind: "GuardFailed"; guard: TGuard; detail?: string }
  | { kind: "ConstraintViolation"; code: TConstraint; constraint: string }
  | { kind: "IdempotencyConflict"; key: string }
  | { kind: "Contended"; code: "40001" | "40P01" | "55P03" }
  | { kind: "TimedOut"; code: "57014" | "25P03" | "25P04" }
  | { kind: "CommitUnknown" };
```

- **Guard Precedence & Entry Mapping:** Non-member/unknown tenant entry maps to `NotFound` (preserving 404 anti-enumeration); `requireRole` mismatch and `42501` RLS `WITH CHECK` failures on declared targets map to `Forbidden`; custom kernel SQLSTATE class `PGCxx` (e.g., `PGC01` = `TENANT_ALREADY_ENTERED`) throws loudly as a security invariant breach. Order: Scope/Entry → `NotFound` → `Forbidden` → `StaleVersion` → named guards in declared order.
- **Phase-Aware Timeout & Socket Handling:** `57014` (`statement_timeout`/cancel), `25P03` (`idle_in_transaction_session_timeout`, FATAL), `25P04` (`transaction_timeout`, FATAL). Connection drops *before* `COMMIT` is sent mean Postgres aborted the tx → destroy connection and retry safely; connection drops *after* `COMMIT` is sent → `CommitUnknown` (auto-retried **only** if keyed idempotent).
- **Verified `onConstraint`:** Maps `(schema, table, constraint)` across `23505`, `23503`, and `23514` (both `pg_constraint` entries and registered trigger-raised constraints using `ERRCODE = '23514', CONSTRAINT = '<name>', TABLE = TG_TABLE_NAME, SCHEMA = TG_TABLE_SCHEMA`).

### 3.3 Idempotency Receipts (Applied-Only, Principal-Scoped, Versioned)
- Advisory-locked (`pg_advisory_xact_lock`), fresh `READ COMMITTED` lookup on `command_receipts` (`appendOnlyWithRetention`, `UNIQUE NULLS NOT DISTINCT (tenant_id, scope_kind, principal_key, transition_name, idempotency_key)` with scope-polymorphic policy supporting both `tenant` and `system` scopes).
- Canonical JSON fingerprinting is specified precisely (computed on normalized post-validation input excluding volatile defaults, sorted UTF-8 keys, explicit `bigint`/`PgInstant` forms, rejecting `undefined` in arrays) and versioned via `fingerprint_version` + `outcome_schema_version`.
- Every `Transition` declares a codec-backed `output` shape so `decodeWire(receipt.outcome_json)` restores exact `bigint`/`PgInstant` types on `replayed`. Only committed `applied` outcomes persist receipts; rejections roll back cleanly without burning keys.

### 3.4 Four Derived Verbs (`apply`, `can`, `canApply`, `preview`)
1. **`apply(transition, scope, input)`** — Full operation-owned execution.
2. **`can(transition, scope, target)`** — `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY` (no locks!) evaluating capability, policy, availability guards, and **derived read-side counter predicates** (`owner_count - Δ >= 1`, `credited_minor + amount <= total_minor`).
3. **`canApply(transition, scope, input)`** — Same read-only evaluation including input validation and input guards (returns `TransitionFailure[]`).
4. **`preview(transition, scope, input)`** — Runs `BEGIN ... ROLLBACK` (savepoint only inside `atomic`) with `lock_timeout`, `pg_try_advisory_xact_lock` for receipts, and `SET CONSTRAINTS ALL IMMEDIATE` **once** right before rollback (never mid-`atomic` between steps, preserving coupled two-table `DEFERRABLE INITIALLY DEFERRED` conservation triggers); skips inserting a receipt (reporting would-be `replayed`). Exact apart from generated IDs/timestamps. **Cost note:** because `preview` takes real row/anchor locks, consumes an XID, and writes WAL/dead tuples, it is unsuitable for per-keystroke UI loops (use `can`/`canApply` or a pure `decide()` dry-run for `lockedTransition` instead).

### 3.5 Three-Tier Write Compilation, Lock Strength, Peer Locks & PG 18 `MERGE`
- **Lock Strength Derived from Unique Indexes:** PostgreSQL treats any column in a non-partial unique index (e.g., `currency` in `UNIQUE (tenant_id, id, currency)`) as a key column. The compiler derives lock strength from `Graph` unique indexes: `FOR NO KEY UPDATE` default for non-key updates, `FOR UPDATE` only on deletes or key-column changes, `FOR SHARE` (or opt-in `pg_advisory_xact_lock_shared` to avoid MultiXact churn on ultra-hot ledger accounts!) for read locks, and `FOR NO KEY UPDATE SKIP LOCKED` for `queue` claims.
- **Canonical Peer & DAG Locking (`lockPeers` + `lockOrder`):** Multi-row locks within a single table (`ledger_accounts`, peer wallets/ports/polities) compile via `lockPeers(table, keys, strength)` to `SELECT 1 FROM t WHERE ... ORDER BY <pk cols ASC> FOR ...` (native order on `uuid`/numeric keys, `COLLATE "C"` strictly on `text` keys), while cross-table locks follow FK-topological order plus any declared `Graph` `lockOrder` DAG.
- **`sqlTransition`:** Row-local 4-stage writable CTE (`FOR NO KEY UPDATE`, PG 18 `RETURNING OLD/NEW`, fully consumed locking CTEs), mandatory anchor pre-lock on counter/footprint tables, and `unnest(...)` array parameters for bulk writes (locked first via `SELECT ... ORDER BY ... FOR ...`).
- **`lockedTransition`:** Topological/peer lock order → under-lock `Projection` → pure deterministic `decide({ state, input, actor, now, newId })` → atomic effect commit.
- **`definerTransition`:** Third sibling for zero-DML `app_web` / DB-as-backend architectures (`definerOnly: true` tables). Reuses the exact same operation-owned envelope (`BEGIN`, scope entry, advisory idempotency lock + receipt, `SELECT * FROM app.<fn>($1::t1, ...)`, verified `onConstraint`, canonical output codecs, `can`/`canApply`/`preview`, `40001`/`40P01` retries) while keeping all table DML strictly inside `invariant_owner` `SECURITY DEFINER` RPCs.
- **Guarded Draft Edits & PG 18 `MERGE`:** `version: integer` OCC (`StaleVersion`), runtime `undefined`-omit (asserting zero `undefined` params, empty-patch defined, optional stable-text `CASE` SQL), and line reconciliation via **`MERGE ... WHEN NOT MATCHED BY SOURCE AND t.tenant_id = $t AND t.proposal_id = $p THEN DELETE ... RETURNING`** (with fallback to scoped `DELETE` + `UPDATE ... FROM unnest` + `INSERT` if Iteration 0b `EXPLAIN` shows full-tenant scan cost) + `DEFERRABLE INITIALLY IMMEDIATE` unique on `(tenant_id, proposal_id, position)` + server-minted IDs only (`InvalidInput` on unknown IDs).

### 3.6 Query-Builder-Agnostic Execution Envelope (`withScope` & `asPgClient`, ADR-005)
For applications keeping Drizzle, Kysely, `sqlc`, or raw `pg` instead of compiling `Transition` ASTs, `@pgcanon/tx` exposes the exact same operation-owned transaction and scope envelope directly:

- **`withScope(driver, scope, opts, fn)`:** Validates `WeakSet`-branded scope descriptors (`asUser`, `asTenant`, `asSystem`, `asShareToken`, `asGuest`, `asActor`, etc.), executes `BEGIN ISOLATION LEVEL ...`, binds the scope via `app.enter_*()` (or pre-committed `app.issue_system_audit()` + `app.attach_system_audit()`), retries `40001`/`40P01` cleanly from `BEGIN` (when enabled), classifies `57014`/`25P03`/`25P04` timeouts, and preserves `CommitUnknown` when connections drop after `COMMIT` is sent.
- **`asPgClient` (`tx.pgClient`):** Owned by `@pgcanon/core` and re-exported by `@pgcanon/tx`; exposes a promise-based `pg.PoolClient` query facade passable directly to `drizzle(tx.pgClient, { schema })` or raw `pg` queries (preserving standard `pg` type parsers). It tracks in-flight queries to fail loudly on post-callback leaks (concurrent or post-commit tx reuse) and blocks manual `BEGIN`/`COMMIT`/`ROLLBACK` transaction control so operation-owned transaction invariants cannot be bypassed.
- **One transaction per operation:** A `withScope` callback cannot open a second transaction by accident. Nested `withScope`, `claimQueueBatch`, and `completeQueueItem(driver, ...)` fail with `PGCANON_NESTED_TRANSACTION` unless they pass `independentTransaction: true`. Partial failure inside the operation uses `tx.savepoint(fn)`, which undoes all of its own writes and nothing else: each statement belongs to the callback or savepoint that sent it, and one whose savepoint has ended is refused. If the savepoint cannot be rolled back, or `tx` is used outside it while it is open, the whole operation can no longer commit. Nesting is detected with `AsyncLocalStorage`, which never supplies an ambient connection or scope.
- **Zero AST coupling:** `asPgClient` lives in `@pgcanon/core` and `withScope` lives in `@pgcanon/tx`, both with zero runtime imports of `Graph` or `Projection`/`expr` AST modules.

---

## 4. Glass-Box SQL, Thin `PgDriver` Port & Observability

- **Pure Compiler Core:** Compiles per call lifting values to typed `$n::type` params (zero `Proxy`, zero runtime validation library — Standard Schema is type-only).
- **Hard AST Assertions:** Semantic aliases `<= 63` bytes & unique, `$n::type` on every param, `to_json(subselect)` for wide objects, `unnest` arrays for bulk writes, zero `RETURNING` on `sink` inserts, zero sibling CTE reads of sibling-written tables, and zero `UPDATE`/`DELETE`/`ON CONFLICT DO UPDATE`/`MERGE`/row-locks on `appendOnly` tables.
- **Thin `PgDriver` Port (~25 LOC):** Ships a `pg` adapter by default, pipelining-ready, reporting `envelopeRoundTrips` vs. `bodyRoundTrips` separately (trimmed via `ALTER ROLE ... SET`).
- **Observability:** `/* pgcanon:op=<name> */` SQL comments, `SET LOCAL application_name`, `sensitive: true` trace redaction, and `COMMENT ON TABLE` catalog tags.

---

## 5. No-Mock Testing Architecture

1. **Sub-Millisecond Pure Unit Tests:** `lockedTransition.decide()` with injected `now`/`newId` + pure golden `.sql` compiler snapshots.
2. **Fast Real-PG 18 Template Clones (`CREATE DATABASE ... STRATEGY FILE_COPY`):** Using PG 18 `file_copy_method = clone` (disconnecting template sessions before cloning; noting DB-level grants/`ALTER DATABASE SET` are applied cleanly per clone/role). Default isolation for DB tests; savepoint `withTestRollback` reserved strictly for single-statement read tests.
3. **Deterministic Concurrency + Negative Controls:** 2-connection schedules synchronized via `pg_blocking_pids()` on **direct connections** (PgBouncer remaps backend PIDs), **negative controls** proving unanchored variants fail, **"no `40P01` reached any client"** (retries off) as primary deadlock proof, `pg_locks` verification for `FOR SHARE` non-blocking, 50-worker smoke bursts, and a separate transaction-mode PgBouncer lane.
