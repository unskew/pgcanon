# Iteration 0: The "Anti-Todo" Domain & Torture Suite

Classic ORMs look effortless on `User` / `Post` CRUD and collapse under real multi-tenant, financial, visibility-sensitive, and concurrency-heavy OLTP invariants. Iteration 0 establishes a compact, non-trivial PostgreSQL domain grounded in real production failure modes — and defines the **11 torture scenarios (`R1–R5`, `W1–W6`)** that serve as the specification and test oracle for the entire project.

---

## 1. Domain Schema (3 Modules, 16 Compact Tables)

The domain models a **Multi-Tenant B2B Operations & Billing Platform** combining three real-world subsystems:
- **Multi-Tenant Identity, Invitations & System Audit** (inspired by `opusapps`)
- **Double-Entry Ledger, Outbox & Operational Retention** (inspired by `opusapps` & `mutualis`)
- **Proposals with Internal-vs-Customer Visibility, Draft-Edit OCC & Capped Sealed Credit Adjustments** (inspired by `jobshopquotes` & `dockslip-wholesale`)

### Module A: Tenancy, Membership & System Access
| Table | `scope` | `lifecycle` | Key Invariants |
|---|---|---|---|
| `users` | `global` | `mutable` | Signed-in identities (`id`, `email`, `name`). |
| `tenants` | `tenant` | `mutable` | Tenant root (`id`, `name`, `created_by`). Opaque 404 to non-members. |
| `tenant_members` | `tenant` | `mutable` | `(tenant_id, user_id, role: 'owner' \| 'member' \| 'viewer')`. **Invariant:** a tenant must always retain at least 1 `owner`. |
| `tenant_invitations` | `tenant` | `mutable` | Stores `token_hash` (never raw token), `email`, `role`, `expires_at`, `accepted_at`, `revoked_at`. Linear single-use state machine. |
| `system_access_log` | `tenant` | **`appendOnly`** | Immutable record of every `withSystem().enterTenant(tenantId)` call (`actor`, `reason`, `entered_at`). |

### Module B: Double-Entry Ledger, Outbox, Receipts & Webhooks
| Table | `scope` | `lifecycle` | Key Invariants |
|---|---|---|---|
| `ledger_accounts` | `tenant` | **`softArchivable`** | Chart of accounts (`id`, `tenant_id`, `code`, `name`, `type`, `currency`, `archived_at`). Partial unique `(tenant_id, code) WHERE archived_at IS NULL` (`ledger_accounts_tenant_active_code_uq`). Default projections hide archived accounts; historical `ledger_entries` joins still resolve them. |
| `ledger_transactions` | `tenant` | **`appendOnly`** | Immutable posting header (`id`, `tenant_id`, `description`, `external_ref`, `reverses_tx_id`, `recorded_by_user_id` \| `recorded_by_actor`). Named unique constraints on `(tenant_id, external_ref)` and reversal target. |
| `ledger_entries` | `tenant` | **`appendOnly`** | Immutable debit/credit legs (`amount_minor != 0`, matching currency). **Invariant:** `sum(amount_minor) = 0` per currency within each transaction, `>= 2` legs. |
| `outbox_messages` | `tenant` | `mutable` *(or retention-pruned after delivery)* | Transactional outbox rows inserted atomically by Transitions; delivery status updated by `withSystem` workers; pruned past retention floor only by `job:outbox-retention`. |
| `command_receipts` | `tenant` | **`appendOnly`** | `(tenant_id, transition_name, idempotency_key)` unique; stores `command_fingerprint` (SHA-256) and serialized `outcome_json`. |
| `webhook_events` | `system` | **`appendOnlyWithRetention`** *(90d, `job:webhook-retention`)* | Provider webhook deduplication (`provider`, `event_id`, `received_at`). Reachable **only** inside `withSystem`; immutable to normal transitions, pruneable past 90 days strictly by `job:webhook-retention`. |

### Module C: Proposals & Sealed Credit Adjustments
| Table | `scope` | `lifecycle` | Key Invariants |
|---|---|---|---|
| `proposals` | `tenant` | `mutable` | Customer quotes/invoices (`id`, `tenant_id`, `customer_code`, `title`, `notes`, `status: 'draft' \| 'sent' \| 'approved'`, `version`, `total_minor`, `share_token_hash`). Draft edits require `version` OCC match; non-drafts reject edits. |
| `proposal_lines` | `tenant` | `mutable` | Line items carrying customer-visible fields (`position`, `description`, `qty_fixed4`, `unit_price_minor`) and **internal-only columns** (`internal_cost_minor`, `margin_notes`) gated by column-level `visibleWhen`. |
| `export_batches` | `tenant` | `mutable` | Accounting export batches (`id`, `tenant_id`, `batch_code`, `sealed_at`). Once sealed, batch membership is frozen. |
| `credit_adjustments` | `tenant` | **`appendOnly`** | Immutable credit events (`id`, `tenant_id`, `proposal_id`, `amount_minor`, `supersedes_id`). **Invariant:** active net credits for a proposal must never exceed `proposals.total_minor`. |
| `export_batch_items` | `tenant` | **`appendOnly`** | Immutable assignment of a `credit_adjustment` to an `export_batch` (`UNIQUE (tenant_id, credit_adjustment_id)`), keeping `credit_adjustments` strictly append-only while guaranteeing each credit exports at most once. |

*(Plus 1 derived SQL view, `proposal_credit_balances`, created with `security_invoker = true` and verified by `verifySchema`.)*

---

## 2. The 11 Torture Scenarios

Every scenario has an explicit capability context, exact round-trip budget, failure semantics, and adversarial verification test.

### Five Read Torture Scenarios (`Projection`)

| # | Scenario | Capability | What It Proves |
|---|---|---|---|
| **R1** | **Proposal Detail with Sibling `has-many` Branches, Aggregate & Large `bigint` Codec** | `withTenant` (`owner`/`member`) | Fetches a proposal with `proposal_lines`, `credit_adjustments` (joined through `export_batch_items` to `export_batches`), and `totalCreditedMinor` aggregate in **1 single SQL query** (`LATERAL` + `jsonb_agg`), zero N+1, zero Cartesian duplication — AND proves lossless symmetric decoding of a `bigint` exceeding `Number.MAX_SAFE_INTEGER` (`9007199254740993n`) and `timestamptz` inside nested JSON arrays. |
| **R2** | **Customer-Safe Proposal View (Column-Level Visibility)** | Narrow share-token / `viewer` capability | Projects the exact same `proposals` + `proposal_lines` graph while **statically forbidding** `internal_cost_minor` and `margin_notes` from leaking — verified both at TypeScript compile time and in emitted SQL. |
| **R3** | **Cross-Tenant User Workspace List** | `withUser` | Lists a user's own tenants with role and pending invitation counts while guaranteeing zero visibility into non-member tenants or other tenants' tables. |
| **R4** | **Dynamic Ledger & Audit Explorer with Soft-Archive Scoping & Keyset Pagination** | `withTenant` | Composes optional filters (account code, date range, currency, `expr.sql<T>` search fragment), verifies `softArchivable` hides archived `ledger_accounts` by default while still resolving archived accounts on historical `ledger_entries` (and exposing them via `includeArchived: true`), and uses deterministic keyset pagination in 1 query. |
| **R5** | **System Webhook Routing + Audited Tenant Read + Retention Gate** | `withSystem` → `enterTenant` | Reads `webhook_events` (`system` scope), enters **one** tenant (recording an immutable `system_access_log` entry), reads tenant ledger state, proves entering a second tenant throws `TENANT_ALREADY_ENTERED` and rolls back, and verifies only `job:webhook-retention` can prune `webhook_events` older than 90 days. |

### Six Write Torture Scenarios (`Transition`)

| # | Scenario | Tier & Strategy | What It Proves |
|---|---|---|---|
| **W1** | **Demote or Remove Member (`LAST_OWNER` Guard)** | `sqlTransition` + `scopeLock` on `tenants` (`FOR NO KEY UPDATE`) | Enforces owner role check, `MEMBER_NOT_FOUND`, and `LAST_OWNER` aggregate invariant (`ownerCount > 1`). **50-worker race test:** two owners simultaneously attempting to demote/remove each other leaves exactly 1 owner and returns typed `GuardFailed("notLastOwner")` to the loser — proving `scopeLock` defeats Postgres single-statement MVCC write skew. Also proves `can()` drives UI disable states with zero duplicated logic. |
| **W2** | **Preview & Accept Invitation (`preview` + `apply` from 1 Spec)** | `sqlTransition` (row-local `FOR UPDATE` on `tenant_invitations`, 1 writable CTE) | Narrow token capability (no membership yet): validates token hash, email match, unaccepted/unrevoked/unexpired state, inserts `tenant_members`, marks `accepted_at`, and emits `outbox_messages` in **1 atomic CTE**. `preview()` replaces hand-written `previewInvitation` helper. **50-worker race test:** 50 parallel accepts succeed exactly once; 49 receive typed `GuardFailed` / `AlreadyMember`. |
| **W3** | **Post Double-Entry Ledger Transaction + Idempotency + Constraint Mapping** | `lockedTransition` (canonical lock order on sorted `ledger_accounts`, pure `decide`, `onConstraint`) | Pure TS decision function validates integer minor units, `>= 2` non-zero entries, zero-sum balance per currency, and account currency match; commits `ledger_transactions` + `ledger_entries` + `outbox_messages` + `command_receipts` atomically. **Tests:** identical retry returns `Replayed`; reused key with altered amount returns `IdempotencyConflict`; duplicate `external_ref` race maps verified constraint → typed `ConstraintViolation("DuplicateExternalRef")`; concurrent overlapping account pairs never deadlock thanks to canonical lock ordering; pure `decide()` unit tests run in <1ms with zero DB mocks. |
| **W4** | **Issue Capped Credit Adjustment on Proposal** | `lockedTransition` + `scopeLock` on `proposals` (`FOR NO KEY UPDATE`) + idempotency receipt | Runs fixed-decimal allowance/credit math in pure TS `decide`, checks `existingActiveCredits + newCredit <= proposal.total_minor`, appends immutable `credit_adjustments` + `command_receipts`. **50-worker race test:** 50 concurrent $60 credits against a $100 proposal allow strictly 1 ($60) and reject 49 with typed `GuardFailed("creditCapExceeded")`. |
| **W5** | **Seal Export Batch & Emit Outbox (Bulk Guarded Transition)** | `sqlTransition` (bulk guarded insert + batch seal + outbox emit + idempotency) | Seals an `export_batch`, atomically inserts `export_batch_items` for all eligible unbatched `credit_adjustments`, and emits an `export.sealed` outbox event in 1 writable CTE — keeping `credit_adjustments` strictly `appendOnly` and returning `Replayed` on retry or `GuardFailed("alreadySealed" \| "emptyBatch")` without pre-flight `SELECT`s. |
| **W6** | **Edit Draft Proposal & Reconcile Line Items (OCC `StaleVersion` + Patch Semantics)** | `lockedTransition` (row lock on `proposals` + `version` CAS + nested child reconciliation) | Updates a `draft` proposal's optional header fields (`undefined` = untouched, `null` = explicitly clear `notes`), reconciles added/updated/deleted `proposal_lines`, recomputes `total_minor`, and bumps `version = version + 1` atomically. **Tests:** concurrent editors with the same `expectedVersion` result in strictly 1 `Applied` and 1 typed `{ kind: "StaleVersion", expected, current }`; editing a `sent`/`approved` proposal returns `GuardFailed("isDraft")`; `can()` accurately drives edit-mode UI affordances. |

---

## 3. Adversarial & Meta-Verification Tests (Shared Across All Rosetta Baselines)

Beyond functional tests, every baseline must face the same adversarial suite running under non-superuser `app_user` (`NOBYPASSRLS`):

1. **Cross-Tenant Enumeration Probe:** Requesting another tenant's existing ID vs. a random UUID returns indistinguishable opaque `NotFound` (404).
2. **Deep-Join Policy & Soft-Archive Leak Probe:** Traversing foreign keys or nested relations into another tenant's rows yields zero rows at both app and RLS layers; archived `ledger_accounts` do not leak into default account queries.
3. **Nested JSON Codec Fidelity Probe:** `bigint` values `> Number.MAX_SAFE_INTEGER` and `timestamptz` columns produce bit-identical decoded values top-level and inside nested `LATERAL` + `jsonb_agg` arrays.
4. **Catalog Drift & Rolling-Deploy Probe (Planted Violations):** Adding an unclassified table, disabling `FORCE RLS`, granting `UPDATE` on an `appendOnly` table, disabling an `app_forbid_mutation` trigger, renaming a mapped constraint, dropping a required `(tenant_id, ...)` index, or creating a view without `security_invoker = true` must fail `verifySchema` — while adding an extra nullable column passes `mode: "compatible"` and fails `mode: "exact"`.
5. **Raw-SQL Immutability Probe:** Direct `UPDATE`, `DELETE`, and `TRUNCATE` against `ledger_transactions`, `ledger_entries`, `system_access_log`, `command_receipts`, `webhook_events`, `credit_adjustments`, and `export_batch_items` fail at the PostgreSQL layer even if app code is bypassed (with retention pruning on `webhook_events` permitted strictly past 90 days via `job:webhook-retention`).
6. **50-Worker Concurrency Gauntlet:** Parallel `Promise.all` bursts across separate PostgreSQL pool connections testing W1 (`scopeLock` MVCC), W2 (invitation single-accept), W3 (canonical lock ordering + `onConstraint`), W4 (credit cap), W5 (idempotency race), and W6 (OCC `StaleVersion`).

---

## 4. Iteration 0 Execution Checklist

When kicking off Iteration 0:
1. Initialize pnpm workspace + `vitest` + `pg` + real Postgres test harness (ephemeral DB per run with `migrator` and `app_user` roles).
2. Author clean SQL migrations (`0001_schema.sql` through `0004_guards_and_views.sql`).
3. Author the 11 hand-written ideal SQL oracles in `examples/anti-todo/oracles/`.
4. Run the full functional, codec, adversarial, and 50-worker concurrency suite against the oracles until 100% green — locking in the exact SQL specifications that Iterations 1–3 will compile to.
