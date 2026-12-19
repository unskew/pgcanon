# Iteration 0: The "Anti-Todo" Domain & Torture Suite (PostgreSQL 18+)

Classic ORMs look effortless on `User` / `Post` CRUD and collapse under real multi-tenant, financial, visibility-sensitive, and concurrency-heavy OLTP invariants. Iteration 0 establishes a compact, non-trivial **PostgreSQL 18+** domain grounded in real production failure modes — and defines the **12 torture scenarios (`R1–R5`, `W0–W6`)** plus deterministic concurrency schedules and negative controls that serve as the executable oracle for the entire project.

---

## 1. Role Topology & Domain Schema (3 Modules, 16 Compact Tables)

### Database Roles
- **`migrator`** (`BYPASSRLS`) — Owns all tables/functions/triggers; runs migrations, data backfills, and `pg_dump`.
- **`app_web`** (`NOBYPASSRLS`) — Web/API pool; accesses `tenant`, `principal`, `global`, token views, and `INSERT` into `sink` tables (`outbox_messages`). Zero grants on `system` tables, `app.enter_tenant_system()`, `system_access_log`, or retention functions.
- **`app_worker`** (`NOBYPASSRLS`) — Worker/cron/webhook pool; accesses `system` tables, `sink`/`queue` draining, `EXECUTE` on `SECURITY DEFINER` `app.enter_tenant_system()`, and `EXECUTE` on retention functions. `INSERT` on `system_access_log` is revoked so audit logs cannot be forged.
- **`retention_owner`** (`NOLOGIN`) — Owns `SECURITY DEFINER` retention functions (pinned `search_path`) and is the sole role permitted by retention row triggers to delete rows older than `minAgeDays`.

### Module A: Tenancy, Membership, Invitations & System Audit
| Table | `scope` | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `users` | `principal` | `mutable` | Signed-in identities (`id` `uuidv7()`, `email`, `name`). Principal RLS (self + co-members); never exposes full user directory to raw SQL. |
| `tenants` | `tenant` (`tenantKey: "id"`, bridge `memberUser`) | `mutable` | Tenant root (`id` `uuidv7()`, `name`, `created_by`, **`owner_count CHECK (owner_count >= 1)`**). Opaque 404 to non-members. |
| `tenant_members` | `tenant` (bridge `memberUser`) | `mutable` | `(tenant_id, user_id, role: 'owner' \| 'member' \| 'viewer')`. Composite FK to `tenants`; generated trigger maintains `tenants.owner_count` so `LAST_OWNER` is serialized across every writer. |
| `tenant_invitations` | `tenant` (bridge `memberUser`, `tokenPolicy`) | `mutable` | Stores `token_hash` (token format `<tenantId>.<secret>`), `email`, `role`, `status: 'pending' \| 'accepted' \| 'revoked'`, `expires_at`, `accepted_at`, `revoked_at`. Declarative `states` trigger enforces linear single-use transitions. |
| `system_access_log` | `tenant` | **`appendOnly`** | Immutable audit log written exclusively by `SECURITY DEFINER` `app.enter_tenant_system()` (`id` `uuidv7()`, `tenant_id`, `actor`, `reason`, `entered_at DEFAULT now()`). |

### Module B: Double-Entry Ledger, Outbox Queue, Receipts & Webhooks
| Table | `scope` | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `ledger_accounts` | `tenant` | **`softArchivable`** | Chart of accounts (`id` `uuidv7()`, `tenant_id`, `code`, `name`, `type`, `currency`, `archived_at`). Partial unique `(tenant_id, code) WHERE archived_at IS NULL` (`ledger_accounts_tenant_active_code_uq`). Default projections hide archived accounts; `one` joins from historical `ledger_entries` preserve them. |
| `ledger_transactions` | `tenant` | **`appendOnly`** | Immutable posting header (`id` `uuidv7()`, `tenant_id`, `description`, `external_ref`, `entry_count CHECK (entry_count >= 2)`, `reverses_tx_id`, `recorded_by_user_id` \| `recorded_by_actor`). Tenant-leading uniques on `(tenant_id, external_ref)` and `(tenant_id, reverses_tx_id)`. |
| `ledger_entries` | `tenant` | **`appendOnly`** | Immutable debit/credit legs (`amount_minor != 0`, `currency`). Composite FK `(tenant_id, account_id, currency) REFERENCES ledger_accounts (tenant_id, id, currency)` enforces currency match declaratively. Statement-level `AFTER INSERT REFERENCING NEW TABLE` trigger validates zero-sum per currency AND seals exact `entry_count` (blocking post-hoc appends to posted transactions). |
| `outbox_messages` | `sink` | **`queue`** *(30d retention)* | Immutable payload columns (`tenant_id`, `topic`, `payload_json`, `created_at DEFAULT now()`), mutable delivery-state columns (`status`, `attempts`, `available_at`, `delivered_at`) updatable only by `app_worker` via `FOR UPDATE SKIP LOCKED`, pruned past 30 days via `retention_owner`. |
| `command_receipts` | `tenant` *(polymorphic `scope_kind`)* | **`appendOnlyWithRetention`** *(30d, `job:receipt-retention`)* | `UNIQUE NULLS NOT DISTINCT (scope_kind, tenant_id, principal_key, transition_name, idempotency_key)`; stores `command_fingerprint` (SHA-256) and codec-encoded `outcome_json`. Only committed `applied` outcomes persist receipts. |
| `webhook_events` | `system` | **`appendOnlyWithRetention`** *(90d, `job:webhook-retention`)* | Provider webhook deduplication (`provider`, `event_id`, `received_at DEFAULT now()`). Reachable only by `app_worker`; backdating `received_at` rejected; pruneable past 90 days strictly by `retention_owner`. |

### Module C: Proposals & Sealed Credit Adjustments
| Table | `scope` | `lifecycle` | Key Invariants (PG 18+) |
|---|---|---|---|
| `proposals` | `tenant` (`tokenPolicy`) | `mutable` | Customer quotes/invoices (`id` `uuidv7()`, `tenant_id`, `customer_code`, `title`, `notes`, `status: 'draft' \| 'sent' \| 'approved'`, `version`, `total_minor`, **`credited_minor CHECK (credited_minor <= total_minor)`**, `share_token_hash`). Declarative `states` trigger (`draft → sent → approved`); `credited_minor` maintained by trigger so W4 and W6 share one DB-enforced cap. |
| `proposal_lines` | `tenant` | `mutable` | Line items with customer fields (`position`, `description`, `qty_fixed4`, `unit_price_minor`) and `visibleTo: ["tenant:owner", "tenant:member"]` internal columns (`internal_cost_minor`, `margin_notes`). Composite FK to `proposals`; **`DEFERRABLE`** unique `(tenant_id, proposal_id, position)` for clean W6 position swaps. *(Plus a documented 1:1 RLS companion table example for 3-layer DB secrets.)* |
| `export_batches` | `tenant` | `mutable` | Accounting export batches (`id` `uuidv7()`, `tenant_id`, `batch_code`, `sealed_at`). Once sealed, batch membership is frozen. |
| `credit_adjustments` | `tenant` | **`appendOnly`** | Immutable credit events (`id` `uuidv7()`, `tenant_id`, `proposal_id`, `amount_minor`, `supersedes_id`). `UNIQUE (tenant_id, supersedes_id)` prevents concurrent double-supersede; trigger updates `proposals.credited_minor` honoring `supersedes_id` so R1, W4, and the DB share one exact definition. |
| `export_batch_items` | `tenant` | **`appendOnly`** | Immutable assignment of a `credit_adjustment` to an `export_batch` (`UNIQUE (tenant_id, credit_adjustment_id)`), keeping `credit_adjustments` strictly `appendOnly` while guaranteeing each credit exports at most once. |

*(Plus 1 derived SQL view, `proposal_credit_balances`, created `WITH (security_invoker = true)` and verified via `pg_class.reloptions`.)*

---

## 2. The 12 Torture Scenarios (`R1–R5`, `W0–W6`)

Every scenario carries an explicit scope, role, round-trip budget (`body` queries reported separately from the `BEGIN` + `app.enter_tenant_*()` + `COMMIT` envelope), failure semantics, and deterministic verification test.

### Five Read Torture Scenarios (`Projection`, `BEGIN READ ONLY`)

| # | Scenario | Scope & Role | Body Budget | What It Proves |
|---|---|---|---|---|
| **R1** | **Proposal Detail with Sibling `has-many` Branches, Aggregate & Large `bigint` Codec** | `asTenant` (`app_web`) | 1 query (`lateral`) / 3 (`batched`) | Fetches a proposal with `proposal_lines`, `credit_adjustments` (joined via `export_batch_items` → `export_batches`), and `creditedMinor` / sum aggregate with zero N+1 and zero Cartesian blowup; proves lossless symmetric decoding of `bigint > 2^53 - 1` (`9007199254740993n`) and microsecond `PgInstant` inside nested `json_agg` arrays, plus `.toWire()` HTTP JSON serialization. |
| **R2** | **Customer-Safe Proposal View (`visibleTo` + Leak Prevention)** | `asShareToken` (`app_web`) | 1 query | Projects `proposals` + `proposal_lines` using `<tenantId>.<secret>` token policy while statically rejecting `internal_cost_minor` / `margin_notes` and verifying compiler rejection if a gated column is referenced in `WHERE`, `ORDER BY`, or `SUM`. |
| **R3** | **Cross-Tenant User Workspace List** | `asUser` (`app_web`) | 1 query | Uses declared `memberUser` bridge policies to list a user's own tenants, roles, and pending invitation counts without crashing on empty `app.tenant_id` (`22P02`) and without exposing non-member tenants or other users' emails. |
| **R4** | **Dynamic Ledger & Audit Explorer with Soft-Archive, Search & Microsecond Keyset Pagination** | `asTenant` (`app_web`) | 1 query | Composes optional filters, `expr.sql(codec)` search (explicitly verifying non-`LEAKPROOF` RLS plan behavior under `app_web`), hides archived `ledger_accounts` by default while preserving archived accounts on historical `ledger_entries`, and paginates losslessly across **same-millisecond microsecond ties** on `(created_at, id)`. |
| **R5** | **System Webhook Routing, Audited Tenant Read, Outbox Claim & Retention** | `asSystem` (`app_worker`) | 1 per op | Reads `webhook_events` (`system`), enters **one** tenant via `SECURITY DEFINER` `app.enter_tenant_system()` (writing `system_access_log`, verifying second tenant throws `TENANT_ALREADY_ENTERED`), drains `outbox_messages` via `FOR UPDATE SKIP LOCKED` (`sink`/`queue`), and prunes >90d `webhook_events` strictly via `retention_owner` (proving `app_web` cannot reach any of these). |

### Seven Write Torture Scenarios (`Transition`, Operation-Owned Tx)

| # | Scenario | Tier, Lock & Role | Body Budget | What It Proves |
|---|---|---|---|---|
| **W0** | **Bootstrap Create Tenant + Initial Owner** | `sqlTransition` (`asUser`, `app_web`) | 1 CTE | Solves tenant bootstrap cleanly: creates `tenants` (`owner_count = 1`) + initial `tenant_members` owner row atomically under user capability. |
| **W1** | **Demote or Remove Member (`LAST_OWNER` + 3-Owner Stale-Role Race)** | `sqlTransition` + counter-on-anchor `tenants.owner_count CHECK (>= 1)` (`app_web`) | 1 CTE | Re-derives actor role inside the locked SQL statement (defeating the 3-owner race where A demotes B while B attempts to demote C!) and relies on DB-authoritative `owner_count >= 1` (`onConstraint` → `GuardFailed("notLastOwner")`). Proves `can(scope, target)` enables/disables UI buttons cleanly before input. |
| **W2** | **Preview & Accept Invitation (`preview` + `apply` from 1 Spec)** | `sqlTransition` (`asInvitationToken`, `FOR NO KEY UPDATE` on `tenant_invitations`, `app_web`) | 1 CTE | `<tenantId>.<secret>` sets tenant context before the CTE runs; validates token hash, email match, linear `states` transition, inserts `tenant_members` (incrementing `owner_count` if owner), and emits `outbox_messages` (`RETURNING OLD/NEW`). `preview()` replaces hand-written `previewInvitation`. |
| **W3** | **Post Double-Entry Ledger Transaction + Idempotency + Constraint Mapping** | `lockedTransition` (`forShare` on sorted `ledger_accounts`, pure `decide`, `app_web` / `app_worker`) | Lock + proj + 1 multi-row insert + receipt | Uses **`FOR SHARE`** on `ledger_accounts` (blocking archival without serializing concurrent postings on hot cash/revenue accounts!), pure <1ms `decide()` with injected `now`/`uuidv7()`, single multi-row `INSERT` validated by statement-level `REFERENCING NEW TABLE` trigger (zero-sum + `entry_count` sealing — visible to `preview()`!), composite FK currency check, advisory-locked applied-only idempotency (`Replayed` / `IdempotencyConflict`), and verified `onConstraint` (`DuplicateExternalRef`). |
| **W4** | **Issue Capped Credit Adjustment on Proposal** | `lockedTransition` + counter-on-anchor `proposals.credited_minor CHECK (<= total_minor)` (`app_web`) | Lock + proj + insert + receipt | Pure TS fixed-decimal math in `decide()`, advisory-locked idempotency, `UNIQUE (tenant_id, supersedes_id)`, and DB-authoritative `credited_minor <= total_minor` cap — proven race-free even concurrently against **W6** lowering `proposals.total_minor`! Also proves `can(scope, { proposalId })` works before the user enters a credit amount. |
| **W5** | **Seal Export Batch & Emit Outbox (Bulk `unnest` Transition)** | `sqlTransition` + namespaced `pg_advisory_xact_lock` anchor (`app_web`) | Advisory lock + receipt check + 1 bulk CTE | Anchors tenant export sealing with `pg_advisory_xact_lock`, atomically seals `export_batches`, bulk-inserts `export_batch_items` for unbatched credits (keeping `credit_adjustments` `appendOnly`), emits `outbox_messages`, and records an idempotency receipt. Proves two concurrent seals of *different* batches never collide on `23505` or produce partial/empty seals. |
| **W6** | **Edit Draft Proposal & Reconcile Line Items (OCC `StaleVersion` + PG 18 `MERGE`)** | `lockedTransition` (`FOR NO KEY UPDATE` on `proposals`, `version` CAS, PG 18 `MERGE`, `app_web`) | Lock + proj + 1 `MERGE` + parent update | Updates optional header fields (`undefined` omitted at runtime, `null` clears `notes`, empty-patch handled, optional stable-text `CASE` SQL), reconciles `proposal_lines` via PG 18 **`MERGE ... WHEN NOT MATCHED BY SOURCE THEN DELETE ... RETURNING`** (strictly scoped by `(tenant_id, proposal_id)` so foreign line IDs cannot be hijacked), handles position swaps via `DEFERRABLE` unique, bumps `version`, recomputes `total_minor` (tripping `credited_minor <= total_minor` if lowered below active credits!), and returns `{ kind: "StaleVersion", expected, current }` on concurrent edits. |

---

## 3. Adversarial, Security, Plan & Deterministic Concurrency Suite (Shared Across Rosetta Baselines)

Running on cloned PostgreSQL 18+ template databases (plus a transaction-mode PgBouncer lane):

1. **Read & Write Cross-Tenant Enumeration Probes:** Requesting another tenant's existing ID vs. random UUID returns indistinguishable opaque `NotFound` (404) on reads, AND attempting child inserts with another tenant's parent UUID fails uniformly via tenant-composite FKs (zero cross-tenant existence oracle via `23503`/`23505`).
2. **Role-Escalation & Forgery Probes:** `app_web` executing raw `set_config('app.system_actor', ...)` fails to read `webhook_events`, fails to call `app.enter_tenant_system()`, fails to insert into `system_access_log`, and fails to call retention pruning.
3. **Deep-Join Policy, Soft-Archive & `visibleTo` Leak Probes:** Nested relations enforce `AS RESTRICTIVE` policies at every depth; archived `ledger_accounts` stay hidden in default projections while resolving on historical `ledger_entries`; gated columns fail compilation in `WHERE`/`ORDER BY`/`SUM`.
4. **Lossless Codec & Same-Millisecond Cursor Probes:** `bigint > Number.MAX_SAFE_INTEGER` and microsecond `PgInstant` round-trip identically top-level and inside nested `json_agg`; R4 keyset pagination neither skips nor duplicates rows sharing the exact same millisecond.
5. **Planted Catalog Violation Probes (in Rolled-Back Tx via `verifySchema(client, ...)`):**
   - Unclassified table; missing `FORCE RLS`; extra permissive `USING (true)` policy; missing `WITH CHECK`; replica-only trigger (`tgenabled = 'R'`); invalid concurrent index (`indisvalid = false`); `NOT VALID` or PG 18 `NOT ENFORCED` constraint; `app_web` owning a table, holding `CREATE` on schema, or receiving column-level `GRANT UPDATE (col)`; `SECURITY DEFINER` missing pinned `search_path`; view missing `security_invoker=true` in `pg_class.reloptions`; materialized view over tenant table; FK with `ON DELETE CASCADE` into `appendOnly`; renamed mapped constraint.
   - Rolling-deploy compatibility: extra nullable or defaulted column and ungranted RLS table pass `mode: "compatible"` and fail `mode: "exact"`.
6. **Deterministic 2-Connection Concurrency Schedules + Negative Controls (Retries Off):**
   - Synchronized via `pg_blocking_pids()` with `pg_stat_database.deadlocks = 0` asserted with retries **disabled**, paired with a **negative control** proving an unanchored naive variant reliably fails:
     - **W1:** 2-owner mutual demote/remove AND 3-owner stale-role race (A demotes B while B demotes C).
     - **W2:** Concurrent invitation accepts (1 applied, rest rejected).
     - **W3:** Overlapping reverse-order account pairs (zero deadlocks, concurrent postings through shared hot account not exclusively blocked under `FOR SHARE`, concurrent identical idempotency key → 1 `Applied` + 1 `Replayed`, altered payload → `IdempotencyConflict`, post-hoc append to posted `ledger_transaction` rejected).
     - **W4 + W6:** Concurrent credit issuance + draft `total_minor` reduction never violates `credited_minor <= total_minor`.
     - **W5:** Concurrent seals of *two different* batches AND concurrent duplicate-key seals of the same batch.
     - **W6:** Concurrent edits with same `expectedVersion` → 1 `Applied` + 1 `StaleVersion`; position swap; foreign line-id injection rejected; empty patch handled.
     - **Isolation-Level Trap:** Running anchored paths against a session with `default_transaction_isolation = 'repeatable read'` still enforces explicit `READ COMMITTED` without silent write skew.
   - Plus 50-worker parallel smoke bursts across all write scenarios.
7. **Realistic Skewed-Volume `EXPLAIN` & PgBouncer Pooler Probes:**
   - Seed skewed tenant data + `ANALYZE`, assert index-backed plans under `app_web` in both `force_custom_plan` and `force_generic_plan` modes (explicitly covering non-`LEAKPROOF` search behavior in R4).
   - Run cross-capability requests through transaction-mode PgBouncer reusing server connections to prove zero GUC leakage (`app.tenant_id`, `app.user_id`, `TimeZone`).

---

## 4. Iteration 0 Execution Checklist

When kicking off Iteration 0:
1. Initialize pnpm workspace (`tsconfig.base.json`, `vitest`, `biome`, `pg`) + cloned PostgreSQL 18+ template-DB harness (`migrations/`, `seedScenario`, deterministic 2-connection lock-wait helper).
2. Author PG 18+ SQL migrations: role bootstrap, 16-table schema with tenant-composite FKs and `uuidv7()`, `AS RESTRICTIVE` + bridge/token RLS policies, `app.enter_tenant_*()` / retention definers, state-machine + counter-on-anchor + statement-level ledger triggers, and `proposal_credit_balances` view.
3. Define the 12-scenario TypeScript port and author the 12 hand-written PG 18 SQL oracles in `examples/anti-todo/oracles/`.
4. Run the full functional, security, codec, `EXPLAIN`, PgBouncer, and deterministic concurrency (+ negative-control) suite until 100% green.
