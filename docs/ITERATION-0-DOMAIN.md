# Iteration 0: The "Anti-Todo" Domain & Torture Suite (PostgreSQL 18+)

Classic ORMs look effortless on `User` / `Post` CRUD and collapse under real multi-tenant, financial, visibility-sensitive, and concurrency-heavy OLTP invariants. Iteration 0 establishes a compact, non-trivial **PostgreSQL 18+** domain grounded in real production failure modes — split into **Iteration 0a** (roles, RLS matrix, envelopes, tenancy/system) and **Iteration 0b** (ledger, proposals, `MERGE`, codecs, `EXPLAIN`, PgBouncer) — and defines the **12 torture scenarios (`R1–R5`, `W0–W6`)** that serve as the executable oracle for the project.

---

## 1. Role Topology & Domain Schema (3 Modules, 17 Compact Tables)

### Database Roles (`ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC`)
- **`migrator`** (`LOGIN BYPASSRLS`) — Owns tables/indexes for DDL migrations and `pg_dump`; never used by runtime pools and never owns runtime `SECURITY DEFINER` functions.
- **`app_web`** (`LOGIN NOBYPASSRLS`) — Web/API pool; column-level `UPDATE` excluding counter columns (`owner_count`, `credited_minor`), `INSERT` (no `SELECT`) on `sink` tables, zero `EXECUTE` on worker/audit/retention definers.
- **`app_worker`** (`LOGIN NOBYPASSRLS`) — Worker/cron/webhook pool; accesses `system` tables, `sink`/`queue` draining, `EXECUTE` on `app.enter_tenant_system()` and retention definers; zero direct `INSERT` on `system_access_log`.
- **`invariant_owner`** (`NOLOGIN NOBYPASSRLS`) — Owns `app.create_tenant()`, counter maintenance triggers, and archived-parent triggers; sole holder of `UPDATE` on counter columns.
- **`audit_writer`** (`NOLOGIN NOBYPASSRLS`) — Owns `app.enter_tenant_system()` and `app.system_entry_proven()`; sole holder of `INSERT` on `system_access_log`.
- **`retention_owner`** (`NOLOGIN NOBYPASSRLS`) — Owns retention functions; sole role permitted by retention `DELETE` triggers and `FOR DELETE TO retention_owner` RLS policies.
- **`purge_owner`** (`NOLOGIN NOBYPASSRLS`) — Privileged leaf-to-root tenant offboarding role exempted by `app.forbid_mutation()`.
- **`search_owner`** (`NOLOGIN BYPASSRLS`, allowlisted) — Holds `SELECT` only on search columns for R4 non-`LEAKPROOF` GIN search, returning bounded IDs only so the outer query re-applies RLS.

*(All `SECURITY DEFINER` functions pin `search_path = pg_catalog, app, pg_temp` with `pg_temp` explicitly last. `ALTER ROLE ... SET` pins `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, `bytea_output = 'hex'`, `extra_float_digits = 1`, and default timeouts.)*

### Module A: Reference, Tenancy, Membership, Invitations & System Audit *(Iteration 0a)*
| Table | `scope` (Policy Shape) | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `currencies` | `global` (`public: true`) | `mutable` | ISO-4217 reference table (`code` PK, `minor_units`). Referenced by `ledger_accounts.currency`; exercises the `global` scope cleanly. |
| `users` | `principal` | `mutable` | Signed-in identities (`id` `uuidv7()`, `email`, `name`). Principal RLS (`id = current_user_id()` + co-members via `STABLE` definer); never exposes full directory. |
| `tenants` | `tenant` (`tenantKey: "id"`, bridge `memberUser`) | `mutable` | Tenant root (`id` PK, `name`, `created_by`, **`owner_count CHECK (owner_count >= 0)`** + **`DEFERRABLE INITIALLY IMMEDIATE` `tenants_last_owner` constraint trigger**, deferred only in `app.create_tenant()`). |
| `tenant_members` | `tenant` (bridge `memberUser`: own rows only to avoid `42P17`) | `mutable` | `PK (tenant_id, user_id)`, `role: 'owner' \| 'member' \| 'viewer'`. Composite FK to `tenants`; `invariant_owner` trigger maintains `tenants.owner_count`. |
| `tenant_invitations` | `tenant` (bridge `memberUser` on user email, `invite` token policy) | `mutable` | `PK (tenant_id, id)`, `token_hash`, `email`, `role`, `status: 'pending' \| 'accepted' \| 'revoked'`, `expires_at`, `accepted_at`, `revoked_at`. Verified via `SECURITY DEFINER app.enter_invitation(user_id, token)`; declarative `states` trigger enforces linear transitions. |
| `system_access_log` | `tenant` (zero `app_web` grants!) | **`appendOnlyWithRetention`** *(365d, `job:audit-retention`)* | `PK (tenant_id, id)`, `xid xid8`, `actor`, `reason`, `entered_at DEFAULT now()`. Written exclusively by `audit_writer` inside `app.enter_tenant_system()`, checked by `app.system_entry_proven()`. |

### Module B: Double-Entry Ledger, Outbox Queue, Receipts & Webhooks *(Iteration 0a/0b)*
| Table | `scope` (Policy Shape) | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `ledger_accounts` | `tenant` | **`softArchivable`** | `PK (tenant_id, id)`, `code`, `name`, `type`, `currency` FK → `currencies`, `archived_at`. Partial unique `(tenant_id, code) WHERE archived_at IS NULL`; `UNIQUE (tenant_id, id, currency)` for composite FK. `BEFORE INSERT` child trigger takes `FOR SHARE` rejecting posts to archived accounts. |
| `ledger_transactions` | `tenant` | **`appendOnly`** | `PK (tenant_id, id)`, `description`, `external_ref`, `entry_count CHECK (entry_count >= 2)`, `reverses_tx_id`, `recorded_by_user_id`, `recorded_by_actor`, `CHECK (num_nonnulls(recorded_by_user_id, recorded_by_actor) = 1)`. Tenant-leading uniques on `(tenant_id, external_ref)` and `(tenant_id, reverses_tx_id)`. Deferred row-level constraint trigger verifies `count(legs) = entry_count` (closing the 0-leg header loophole and sealing transactions). |
| `ledger_entries` | `tenant` | **`appendOnly`** | `PK (tenant_id, id)`, `transaction_id`, `account_id`, `amount_minor != 0`, `currency`. Composite FK `(tenant_id, account_id, currency) REFERENCES ledger_accounts (tenant_id, id, currency)`. Statement-level `AFTER INSERT REFERENCING NEW TABLE` trigger validates zero-sum per currency and `>= 2` legs immediately. |
| `outbox_messages` | `sink` (`app_web` `INSERT` only, no `RETURNING`!) | **`queue`** *(30d retention)* | `PK (tenant_id, id)`, immutable payload (`topic`, `payload_json`, `created_at DEFAULT now()`), mutable delivery columns (`status`, `attempts`, `available_at` lease, `delivered_at`) updated only by `app_worker` via `FOR NO KEY UPDATE SKIP LOCKED`, pruned past 30d by `retention_owner`. |
| `command_receipts` | `tenant` *(polymorphic `scope_kind` policy)* | **`appendOnlyWithRetention`** *(30d, `job:receipt-retention`)* | `UNIQUE NULLS NOT DISTINCT (tenant_id, scope_kind, principal_key, transition_name, idempotency_key)`, `command_fingerprint`, `fingerprint_version`, `outcome_schema_version`, `outcome_json`, `created_at DEFAULT now()`. Only committed `applied` outcomes persist receipts. |
| `webhook_events` | `system` (`app_worker` only) | **`appendOnlyWithRetention`** *(90d, `job:webhook-retention`)* | `PK (id)`, `UNIQUE (provider, event_id)`, `received_at DEFAULT now()` (`BEFORE INSERT` overwrites with `now()`). Pruneable past 90d strictly by `retention_owner`. |

### Module C: Proposals & Sealed Credit Adjustments *(Iteration 0b)*
| Table | `scope` (Policy Shape) | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `proposals` | `tenant` (`share` token policy via `app.enter_share_token()`) | `mutable` | `PK (tenant_id, id)`, `customer_code`, `title`, `notes`, `status: 'draft' \| 'sent' \| 'approved'`, `version integer`, `total_minor bigint`, **`credited_minor bigint CHECK (credited_minor <= total_minor)`** (maintained by `invariant_owner` trigger with canonical recompute SQL), `share_token_hash`. Declarative `states` trigger (`draft → sent → approved`, freezing edits after `draft`); **credits allowed on `draft \| sent`** so the W4-vs-W6 race is live. |
| `proposal_lines` | `tenant` (`share` policy on `proposal_id = app.share_proposal_id()`) | `mutable` | `PK (tenant_id, id)`, `proposal_id`, `position`, `description`, `qty_fixed4`, `unit_price_minor` (fixed-4 line-total rounding rule: half-even to minor units), `visibleTo: ["tenant:owner", "tenant:member"]` internal columns (`internal_cost_minor`, `margin_notes`). Composite FK to `proposals`; **`DEFERRABLE INITIALLY IMMEDIATE`** unique `(tenant_id, proposal_id, position)`; child trigger takes `FOR SHARE` on parent enforcing draft-only edits. |
| `export_batches` | `tenant` | `mutable` | `PK (tenant_id, id)`, `batch_code`, `sealed_at`. Trigger rejects inserting new `export_batch_items` once `sealed_at IS NOT NULL`. |
| `credit_adjustments` | `tenant` | **`appendOnly`** | `PK (tenant_id, id)`, `proposal_id`, `amount_minor`, `supersedes_id`. Composite FK `(tenant_id, proposal_id, supersedes_id) REFERENCES credit_adjustments (tenant_id, proposal_id, id)` + `UNIQUE (tenant_id, supersedes_id)`. `invariant_owner` trigger updates `proposals.credited_minor` honoring `supersedes_id`. |
| `export_batch_items` | `tenant` | **`appendOnly`** | `PK (tenant_id, id)`, `export_batch_id`, `credit_adjustment_id`, `UNIQUE (tenant_id, credit_adjustment_id)`. Keeps `credit_adjustments` strictly `appendOnly` while guaranteeing at-most-once export. |

*(Plus 1 `WITH (security_invoker = true)` summary view verified via `pg_class.reloptions`, built from the single canonical counter recompute SQL.)*

---

## 2. The 12 Torture Scenarios (`R1–R5`, `W0–W6`)

Every scenario reports `envelopeRoundTrips` separately from `bodyRoundTrips` (treating body query counts as reported metrics, never sacrificing MVCC correctness for single-statement tricks).

### Five Read Torture Scenarios (`Projection`)

| # | Scenario | Scope, Role & Tx Mode | What It Proves |
|---|---|---|---|
| **R1** | **Proposal Detail with Sibling `has-many` Branches, Aggregate & Canonical Codecs** *(0b)* | `asTenant` (`app_web`, `READ COMMITTED READ ONLY` for `lateral` / `REPEATABLE READ READ ONLY` for `batched`) | Fetches proposal + `proposal_lines` + `credit_adjustments` (joined through `export_batch_items` → `export_batches`) + `creditedMinor` / sum aggregate with zero N+1 and zero Cartesian blowup; proves identical canonical decoding of `bigint > 2^53 - 1` (`9007199254740993n`) and `YYYY-MM-DDTHH:MM:SS.ffffffZ` `PgInstant` top-level and inside nested `json_agg`, plus `.toWire()` HTTP serialization. |
| **R2** | **Customer-Safe Proposal View (`visibleTo` + Verified Share Token)** *(0b)* | `asShareToken` (`app_web`, `READ ONLY`) | Verifies share token inside `SECURITY DEFINER app.enter_share_token(token)` (setting `app.scope_kind = 'share'` + `app.share_proposal_id`, zero attacker-controlled tenant prefix); projects `proposals` + `proposal_lines` while rejecting `internal_cost_minor`/`margin_notes` statically and in compiler AST (`WHERE`/`ORDER BY`/`SUM`). |
| **R3** | **Cross-Tenant User Workspace List** *(0a)* | `asUser` (`app_web`, `READ ONLY`) | Exercises permissive `memberUser` bridges + `AS RESTRICTIVE` `scope_kind = 'user'` ceiling to list the user's own tenants, roles, and pending invitations addressed to the user's email without `22P02` empty-GUC crashes, `42P17` policy recursion, or directory leaks. |
| **R4** | **Dynamic Ledger Explorer with Soft-Archive, `search_owner` & Microsecond Keyset Pagination** *(0b)* | `asTenant` (`app_web`, `READ ONLY`) | Composes optional filters, GIN/FTS search via allowlisted `search_owner` (explicitly verifying non-`LEAKPROOF` RLS plans under `app_web`), hides archived `ledger_accounts` by default while preserving archived accounts on historical `ledger_entries`, and paginates losslessly across same-millisecond microsecond ties on `(created_at, id)`. |
| **R5** | **System Webhook Routing, Proven Audited Read, Outbox Lease Claim & Retention** *(0a)* | `asSystem` (`app_worker`; audited reads in `READ COMMITTED READ WRITE` on primary) | Reads `webhook_events` (`system`), enters **one** tenant via `app.enter_tenant_system()` (logging `xid8`, proven by `app.system_entry_proven()`; second tenant throws `PGC01`), claims `outbox_messages` via `FOR NO KEY UPDATE SKIP LOCKED` lease committed before delivery, and prunes >90d `webhook_events` strictly via `retention_owner`. |

### Seven Write Torture Scenarios (`Transition`, Operation-Owned Tx)

| # | Scenario | Tier, Lock & Role | What It Proves |
|---|---|---|---|
| **W0** | **Bootstrap Create Tenant + Initial Owner** *(0a)* | `sqlTransition` (`asUser`, `app_web`, `SECURITY DEFINER app.create_tenant()`) | Atomically creates `tenants` (`owner_count = 0` → `1` via founder member trigger) while deferring `tenants_last_owner` strictly inside `app.create_tenant()`, leaving `owner_count = 1` exact. |
| **W1** | **Demote or Remove Member (`LAST_OWNER` + 3-Owner Stale-Role Race)** *(0a)* | `sqlTransition` + **mandatory anchor pre-lock** (`SELECT 1 FROM tenants FOR NO KEY UPDATE`) + `tenants_last_owner` (`app_web`) | Pre-locking `tenants` as Statement 1 gives Statement 2 a fresh snapshot so the actor's role is current (defeating the 3-owner A→B / B→C race!) and avoids lock inversion against the `invariant_owner` counter trigger; `can(scope, target)` uses derived `owner_count - 1 >= 1` predicate. |
| **W2** | **Preview & Accept Invitation (`preview` + `apply` from 1 Spec)** *(0a)* | `sqlTransition` (`asUser(u).withInvitation(token)`, `FOR NO KEY UPDATE` on `tenant_invitations`, `app_web`) | `app.enter_invitation(user_id, token)` verifies user + token before the CTE runs; enforces linear `states` transition, inserts `tenant_members`, and inserts `outbox_messages` (**no `RETURNING` on `sink`!**). `preview()` replaces hand-written `previewInvitation`. |
| **W3** | **Post Double-Entry Ledger Transaction + Advisory Idempotency + Constraint Mapping** *(0b)* | `lockedTransition` (`FOR SHARE` on `ORDER BY id` `ledger_accounts` — or `pg_advisory_xact_lock_shared` — pure `decide`, `app_web`/`app_worker`) | `FOR SHARE` blocks archival without serializing hot cash/revenue accounts (verified via `pg_locks`); pure <1ms `decide()` with DB `now` + kernel UUIDv7 `newId`; single multi-row `INSERT` validated by statement-level zero-sum trigger + deferred header `entry_count` trigger; composite currency FK; advisory-locked applied-only idempotency (`Replayed`/`IdempotencyConflict`, codec-backed output shape); verified `onConstraint` (`DuplicateExternalRef`). |
| **W4** | **Issue Capped Credit Adjustment on Proposal (`draft \| sent`)** *(0b)* | `lockedTransition` + anchor pre-lock on `proposals` + `credited_minor <= total_minor` (`app_web`) | Pure fixed-decimal math in `decide()`, advisory-locked idempotency, `(tenant_id, proposal_id, supersedes_id)` FK, `invariant_owner` counter trigger (`credited_minor <= total_minor`) proven race-free concurrently against **W6** lowering `total_minor`; `can(scope, { proposalId })` evaluates derived availability predicate before amount input. |
| **W5** | **Seal Export Batch & Emit Outbox (Bulk `unnest` Transition)** *(0b)* | `sqlTransition` + namespaced `pg_advisory_xact_lock` anchor (`app_web`) | Anchors tenant export sealing via advisory lock, seals `export_batches`, bulk-inserts `export_batch_items` via `unnest` (keeping `credit_adjustments` `appendOnly`), emits `outbox_messages` (no `RETURNING`), records receipt. Concurrent seals of *two different* batches cleanly yield 1 sealed batch + 1 `GuardFailed("nothingToSeal")` (never `23505` or empty seal); post-seal append blocked by DB trigger. |
| **W6** | **Edit Draft Proposal & Reconcile Line Items (OCC `StaleVersion` + Scoped PG 18 `MERGE`)** *(0b)* | `lockedTransition` (`FOR NO KEY UPDATE` on `proposals`, `version: integer` CAS, scoped PG 18 `MERGE` or 3-step per 0b `EXPLAIN`, `app_web`) | Updates optional draft fields (`undefined` omitted, `null` clears `notes`, empty-patch defined, optional stable-text `CASE`), reconciles `proposal_lines` via `WHEN NOT MATCHED BY SOURCE AND t.tenant_id = $t AND t.proposal_id = $p THEN DELETE` (server-minted IDs only; unknown IDs → `InvalidInput`), swaps positions via `DEFERRABLE INITIALLY IMMEDIATE` unique, bumps `version`, recomputes `total_minor` (tripping `credited_minor <= total_minor` if lowered below active credits!), and returns `{ kind: "StaleVersion", expected, current }` on concurrent edits. |

---

## 3. Three-Tier Verification & Adversarial Suite

1. **Tier 1 — Black-Box Port Probes (Run Identically Across All 4 Rosetta Baselines):**
   - **Read & Write Cross-Tenant Enumeration:** Foreign reads return opaque `NotFound` (404); foreign PK/FK/unique writes fail uniformly via `(tenant_id, id)` PKs and composite FKs (zero `23503`/`23505` existence oracle).
   - **Role-Escalation & Audit-Bypass Probes:** `app_web` calling `set_config(...)` fails to read `webhook_events`, call `app.enter_tenant_system()`, insert `system_access_log`, call retention, or update counter columns (`owner_count`, `credited_minor`). `app_worker` calling raw `set_config('app.tenant_id', ...)` without `app.enter_tenant_system()` fails `app.system_entry_proven()`.
   - **Canonical Codec & Same-ms Cursor Probes:** `bigint > 2^53 - 1` and canonical `YYYY-MM-DDTHH:MM:SS.ffffffZ` `PgInstant` match identically top-level and nested; R4 keyset pagination handles same-millisecond ties losslessly.
   - **Deterministic 2-Connection Concurrency Schedules + Negative Controls (Direct Connections, Retries Off):**
     - Synchronized via `pg_blocking_pids()`, asserting **zero `40P01` client errors** and pairing each schedule with a **negative control** proving an unanchored variant fails: W1 (2-owner + 3-owner stale-role race), W2 (concurrent invite accepts), W3 (reverse-order account pairs + `pg_locks` `FOR SHARE` non-blocking + concurrent idempotency replay/conflict + zero-leg header & post-hoc append rejection), W4 + W6 (concurrent credit vs. `total_minor` reduction), W5 (concurrent seals of two different batches + duplicate key), W6 (`StaleVersion`, position swap, foreign line-id rejection, empty patch), and `default_transaction_isolation = 'repeatable read'` override probe.
     - Plus 50-worker smoke bursts.
   - **Skewed-Volume `EXPLAIN` & PgBouncer Transaction-Mode Lane:** Index-backed plans under `app_web` (`force_custom_plan` & `force_generic_plan`, `MERGE` vs. 3-step cost, `search_owner` R4 plan) + cross-capability GUC non-leakage and FATAL timeout (`25P03`/`25P04`) tests through PgBouncer.
2. **Tier 2 — Catalog-Drift & Planted-Violation Probes (Scored per Baseline Mechanism):**
   - Rolled-back `verifySchema(client, ...)` plants: unclassified table, missing `FORCE RLS`, extra permissive `USING (true)` policy, missing `WITH CHECK`, public `EXECUTE` on a definer, definer missing `pg_temp`-last `search_path`, `tgenabled = 'R'`, `NOT VALID` / PG 18 `NOT ENFORCED` constraint, `app_web` owning a table or holding schema `CREATE` or column `UPDATE(owner_count)`, `pg_parameter_acl` `session_replication_role` grant, view missing `security_invoker=true` in `pg_class.reloptions`, materialized view over tenant table, `ON DELETE CASCADE` into `appendOnly`, renamed mapped constraint.
   - Throwaway-clone plants: failed `CREATE INDEX CONCURRENTLY` (`indisvalid = false`).
   - Rolling-deploy compatibility: extra nullable/defaulted column and ungranted RLS table pass `mode: "compatible"`, fail `mode: "exact"`.
3. **Tier 3 — Kernel-Only Static & AST Probes (Excluded from Rosetta Cross-Baseline Pass/Fail):**
   - Static TS `appendOnly` write ban, `visibleTo` compile/AST leak ban, `sink` `RETURNING` ban, sibling-CTE read-after-write ban, 63-byte alias check, and 200-table `tsc --extendedDiagnostics` budget.
