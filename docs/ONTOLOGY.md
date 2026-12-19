# Ontology & Architecture Specification (PostgreSQL 18+)

`pgcanon` replaces the mutable Entity-Graph ORM (`Model`, `Entity`, `Repository`, `Unit of Work`) with **three algebraic primitives** over vanilla **PostgreSQL 18+**: **`Graph`**, **`Projection`**, and **`Transition`**.

Everything below is specified language-agnostically first, with TypeScript API sketches showing the reference kernel ergonomics.

---

## 1. `Graph` — Schema, Named Relations, Scopes, Lifecycles & DB-Authoritative Invariants

`Graph` is pure declarative metadata, composed cleanly across modules in phases (`defineGraph(tables).relations(...).invariants(...).policies(...)` — never forced into one monolithic literal that trips TypeScript instantiation limits). It is **never instantiated as row objects** and carries no dirty tracking.

### 1.1 Exhaustive Scope Taxonomy (5 Scopes)
Every table in application schemas must be classified in `Graph`. Unclassified tables fail `verifySchema`.

| `scope` | Security Boundary & Database Role | Notes |
|---|---|---|
| `'tenant'` | Isolated by tenant key (`tenant_id` by default, or `tenantKey: "id"` on `tenants` root) via **`AS RESTRICTIVE`** RLS policy `tenant_id = (SELECT app.current_tenant_id())`. | Supports declared bridge policies (`alsoReadableBy: "memberUser"` for cross-tenant `asUser` membership views like R3) and declared token policies (`tokenPolicy` on `token_hash = (SELECT app.current_token_hash())` using `<tenantId>.<secret>` tokens so tenant context is set before any CTE runs). |
| `'principal'` | User-scoped RLS (`id = (SELECT app.current_user_id())` plus optional co-member visibility). | Protects principal identity tables (`users`) so raw queries cannot enumerate the full user directory. |
| `'system'` | Reachable **only** by the **`app_worker`** role (`TO app_worker` policy; zero grants to `app_web`). Must not carry `tenant_id`. | Covers `webhook_events`, job coordination, and cross-tenant worker metadata. |
| `'sink'` | Tenant transitions may `INSERT` (`WITH CHECK` gated on tenant); **`app_worker`** drains cross-tenant rows and updates delivery state. | Cleanly models transactional outboxes (`outbox_messages`) without forcing per-tenant `enterTenant()` loops during dispatch. |
| `'global'` | Must declare either `public: true` (read-only lookup data) or an explicit RLS policy. | Prevents silent "unprotected catch-all" tables. |

### 1.2 Five-State Data Lifecycle
Every table declares one explicit `lifecycle`, enforced statically in TypeScript, asserted in the SQL compiler AST, and enforced in PostgreSQL:

1. **`mutable`**: Standard rows supporting guarded `insert` / `update` / `delete` through `Transition`.
2. **`softArchivable`** (`{ archivedAtColumn: "archived_at" }`):
   - Automatically weaves `archived_at IS NULL` into **root and `many`** `Projection` queries (never silently hiding historical `one` belongs-to targets by default; override via `includeArchived: true` on any projection or relation).
   - Pairs with partial unique indexes (`WHERE archived_at IS NULL`) and rejects creating new children against an archived parent.
3. **`appendOnly`**:
   - Statically omits `update`/`delete` from the table's TS write surface; compiler refuses `UPDATE`, `DELETE`, `ON CONFLICT DO UPDATE`, `MERGE`, and row-locking (`FOR ...`) AST nodes targeting it.
   - Enforced in PostgreSQL via `REVOKE UPDATE, DELETE, TRUNCATE` from app roles (`app_web`, `app_worker`) plus enabled `BEFORE UPDATE OR DELETE` row and `BEFORE TRUNCATE` statement triggers calling `app_forbid_mutation()`.
   - Foreign keys pointing into `appendOnly` tables must use `NO ACTION` or `RESTRICT` (`CASCADE` / `SET NULL` are rejected by `verifySchema` because cascaded DML fires the forbid trigger).
4. **`appendOnlyWithRetention`** (`{ minAgeDays, actor, ageColumn }`):
   - Identical immutability guarantees for `app_web` and normal transitions; `ageColumn` defaults to `now()` and rejects backdated values.
   - Pruning older than `minAgeDays` runs exclusively through a `SECURITY DEFINER` function owned by **`retention_owner`** (pinned `search_path`, `EXECUTE` granted only to `app_worker`). Its dedicated row trigger permits `DELETE` **only** when `current_user = 'retention_owner'` AND `OLD.<ageColumn> < now() - interval '<minAgeDays> days'`.
   - For high-volume operational tables, supports time-partitioned retention (`DETACH PARTITION CONCURRENTLY` + drop), with `verifySchema` understanding `relkind = 'p'` and `relispartition`.
5. **`queue`** (`{ claimable: true, retentionDays }`):
   - Immutable payload columns (`UPDATE` revoked on payload columns; column-level `UPDATE` granted to `app_worker` only on delivery-state columns, or split payload/delivery tables), claimed via `FOR UPDATE SKIP LOCKED` with attempt counts and retention pruning. (For CDC-first consumers, `pg_logical_emit_message(true, ...)` is supported as a tableless transactional outbox.)

### 1.3 First-Class DB-Authoritative Invariants (Killing Dual-Enforcement Drift)
Invariants are declared **once** on `Graph` rather than duplicated between TypeScript handlers and hand-written PL/pgSQL triggers:

1. **Tenant-Composite Foreign Keys & Tenant-Leading Unique Indexes (Mandatory on `tenant` tables):**
   - PostgreSQL FK and unique checks run as the table owner, bypassing RLS. Single-column FKs allow cross-tenant references and turn `23503`/`23505` into write-side existence oracles.
   - Every `tenant` table carries `UNIQUE (tenant_id, id)`; every tenant-to-tenant FK is composite `(tenant_id, parent_id) REFERENCES parent (tenant_id, id)`; every unique index on a `tenant` table leads with `tenant_id` (and uses `UNIQUE NULLS NOT DISTINCT` where nullable keys must conflict).
   - Declarative composite FKs eliminate whole classes of triggers (e.g., `(tenant_id, account_id, currency) REFERENCES ledger_accounts (tenant_id, id, currency)` enforces W3's currency match with zero trigger code).
2. **Declarative State Machines (`states`):**
   - `states: { column: "status", transitions: { draft: ["sent"], sent: ["approved"] } }` lets `emitCatalogGuards` emit a transition trigger raising `ERRCODE = '23514', CONSTRAINT = '<name>'` and lets TypeScript validate `from → to` transitions statically.
3. **Counter-on-Anchor + `CHECK` (Preferred Pattern for Aggregate Invariants):**
   - Aggregate invariants like `LAST_OWNER` (`tenants.owner_count CHECK (owner_count >= 1)`) and credit caps (`proposals.credited_minor CHECK (credited_minor <= total_minor)`) are modeled as maintained counter columns on the anchor row with a named `CHECK` constraint and generated maintenance trigger.
   - Under `READ COMMITTED`, PostgreSQL's `UPDATE ... SET counter = counter ± delta` automatically locks and re-applies against the newest committed version across **every** writer (W1, W4, W6 lowering `total_minor`, cascades, raw SQL), surfacing one named `23514` constraint mapped via `onConstraint` — eliminating write skew and dual-enforcement drift in one stroke.
4. **Statement-Level Transition-Table Triggers (Set-Based Invariants):**
   - Multi-row posting invariants (like W3's double-entry zero-sum per currency, `>= 2` legs, and `entry_count` ledger sealing so no one can append a later pair to a posted transaction) insert all legs in **one multi-row `INSERT`** validated by a statement-level `AFTER INSERT` trigger (`REFERENCING NEW TABLE`).
   - Because it fires immediately at statement completion (not deferred to `COMMIT`), both `apply()` and `preview()` observe violations identically.
5. **Graph Aggregate Footprints (For Non-Materializable Invariants):**
   - Invariants that cannot be reduced to a counter (e.g., W5 export batch sealing across unbatched credits) declare `{ anchor, covers, errorCode }` on `Graph`. The compiler enforces that every `Transition` writing a covered table acquires the declared anchor lock (row anchor or namespaced `pg_advisory_xact_lock`) under explicit `READ COMMITTED`.
6. **Named Constraints & Index Contracts:**
   - Every constraint mapped by `Transition.onConstraint` is declared on `Graph` (including `deferrable: true` metadata, e.g., on `(tenant_id, proposal_id, position)` for W6 line swaps — preventing deferrable uniques from being used as `ON CONFLICT` arbiters).
   - Required indexes (tenant-leading composites, FK-side `(tenant_id, parent_id, sort...)` for `many` relations, keyset sort keys, partial uniques) are declared on `Graph` and verified by `verifySchema`.

### 1.4 Named Relations & Type-Level Column Visibility (`visibleTo`)
- **Explicitly named relations on the source table** (never keyed only by target table name), cleanly supporting multiple FKs to the same target (`createdBy` / `approvedBy`) and self-relations (`reversesTx`, `supersedes`).
- **Sound `one` nullability:** `one` over a `NOT NULL` tenant-composite FK whose target policy is implied by the parent compiles to `INNER JOIN` and non-null `T`; every other `one` relation compiles to `LEFT JOIN` and `T | null`.
- **Column-level visibility as type-level data:**
  - Columns declare `visibleTo: ["tenant:owner", "tenant:member"] as const` (not opaque runtime JS closures) and optional `sensitive: true` (automatically redacting values from SQL traces).
  - **Honest 2-layer boundary:** PostgreSQL RLS filters rows, not columns. `visibleTo` enforces two layers: (1) static TypeScript rejection on distinct capability kinds (e.g., `ShareTokenScope`) or after explicit role narrowing (`requireRole("owner")`), and (2) compiler AST rejection forbidding any gated column in `WHERE`, `ORDER BY`, `GROUP BY`, aggregates, join keys, cursors, or unmasked `SELECT`s (preventing value-oracle leaks).
  - When **3-layer DB-enforced** isolation against raw SQL is required (e.g., true secrets or segregated cost sheets), split sensitive columns into a 1:1 companion table (`proposal_line_internals`) with its own role-gated RLS policy.

### 1.5 PostgreSQL Role Topology & Honest Threat Model
`pgcanon` separates database trust tiers with **real PostgreSQL roles**, because custom GUCs (`app.tenant_id`, `app.system_actor`) are user-settable by any SQL running in a role:

| Role | Privileges & Purpose |
|---|---|
| **`app_web`** (`NOBYPASSRLS`) | Web/API connection pool. Accesses `tenant`, `principal`, `global`, token-scoped views, and `INSERT` into `sink` tables (`outbox_messages`). **Zero** grants on `system` tables, `app.enter_tenant()`, `system_access_log`, or retention functions. |
| **`app_worker`** (`NOBYPASSRLS`) | Worker/cron/webhook pool. Granted `system` tables, `sink`/`queue` draining, `EXECUTE` on `SECURITY DEFINER` `app.enter_tenant()`, and `EXECUTE` on retention functions. Cannot forge `system_access_log` rows directly (`INSERT` revoked; written only inside `app.enter_tenant()`). |
| **`retention_owner`** (`NOLOGIN`) | Owns `SECURITY DEFINER` retention functions (pinned `search_path`) and is the sole role exempted by the age-enforcing retention trigger. |
| **`migrator`** (`BYPASSRLS`) | Owns schema objects; runs DDL migrations, data backfills, and `pg_dump`. Never used by runtime app pools. |

- **Honest Threat Model:** Roles make web vs. worker vs. audit-log vs. retention boundaries **unforgeable even under raw SQL injection in web code**. *Within* `app_web`, GUC-keyed `AS RESTRICTIVE` RLS defends against forgotten predicates under a trusted capability envelope — not arbitrary hostile SQL executing inside `app_web`.
- **Safe Context Accessors (No `22P02` Crashes):** Every policy uses stable accessors wrapped in an InitPlan:
  - `app.current_tenant_id()` → `nullif(current_setting('app.tenant_id', true), '')::uuid`
  - `app.current_user_id()` → `nullif(current_setting('app.user_id', true), '')::uuid`
  - `app.current_token_hash()` → `nullif(current_setting('app.token_hash', true), '')`
  - Policy predicate: `tenant_id = (SELECT app.current_tenant_id())` (evaluated once per query as an InitPlan, not per row).
  - Single-call envelope entry: `SELECT app.enter_tenant_user($1, $2)` (or `app.enter_tenant_system($1, $2, $3)`) sets transaction-local GUCs (`set_config(..., true)`), pins `TimeZone = 'UTC'`, `DateStyle = 'ISO, YMD'`, `IntervalStyle = 'iso_8601'`, sets timeouts and `application_name`, verifies membership / logs `system_access_log`, and enforces the 1-tenant-per-transaction pin in Postgres itself.

### 1.6 Hardened `emitCatalogGuards` & `verifySchema`
- **`emitCatalogGuards(graph)`** emits an **idempotent, re-runnable SQL script** (`DROP POLICY IF EXISTS` + `CREATE POLICY ... AS RESTRICTIVE`, `CREATE OR REPLACE TRIGGER`, `REVOKE`/`GRANT`, `COMMENT ON TABLE ... IS 'pgcanon:scope=... lifecycle=...'` for DBA/non-TS visibility, plus state-machine and counter-on-anchor invariant guards).
- **`verifySchema(clientOrPool, graph, { mode })`** accepts either a pool or single client (enabling rolled-back planted-violation self-tests) and introspects `pg_catalog`:
  1. **Classification & Partitions:** Every non-excluded table (handling `relkind = 'p'` and `relispartition` cleanly) is declared in `Graph`; forbids materialized views over tenant tables (cannot carry RLS).
  2. **Exact RLS Policy Verification:** Compares the complete policy set (`polpermissive`, `polcmd`, `polroles`, deparsed `polqual` and `polwithcheck`) against `emitCatalogGuards` — catching extra `USING (true)` permissive policies or missing `WITH CHECK` clauses.
  3. **Privilege, Ownership & Definer Audit:** Checks `has_table_privilege` and `has_any_column_privilege` (covering `PUBLIC`, column grants, and role inheritance), verifies `relowner` is `migrator` (not `app_web`/`app_worker`, nor inherited via `pg_has_role`), `NOT rolbypassrls` on runtime roles, no `CREATE` privilege on app schemas for app roles, and inventories every `SECURITY DEFINER` function verifying pinned `proconfig` (`search_path`).
  4. **Triggers, Constraints & Indexes (PG 18+ Aware):** Requires `tgenabled IN ('O', 'A')` (rejecting replica-only `'R'` and disabled `'D'`), `indisvalid AND indisready` plus exact index definition (`pg_get_indexdef`), `convalidated` and PG 18 `conenforced`, PG 18 `NOT NULL` (`contype = 'n'`), tenant-composite FKs (`conkey`/`confkey`), `confdeltype` (`NO ACTION`/`RESTRICT` into `appendOnly`), and tenant-leading unique indexes.
  5. **Views:** Checks `pg_class.reloptions` (not `pg_views`) for `security_invoker=true`.
  6. **Modes (`exact` vs. `compatible`):**
     - `mode: "exact"` *(CI & tests)*: Zero tolerance for any catalog drift, unclassified table, or extra column.
     - `mode: "compatible"` *(production readiness)*: Fails startup **only** on security classes (RLS, lifecycles, privileges, mapped constraints) and reports non-security drift as metrics/warnings; tolerates extra nullable/defaulted columns, new enum labels, and new tables with `FORCE RLS` and no `app_web`/`app_worker` grants.

### 1.7 Offboarding & Erasure Under `appendOnly`
Because `appendOnly` tables carry FKs to `users` and `tenants`, hard-deleting principals breaks referential integrity. `pgcanon` sanctions two explicit paths:
1. **Principal erasure:** Anonymize `users` PII in place (preserving immutable ledger/audit referential integrity).
2. **Tenant purge:** Privileged `migrator`-tier purge procedure operating out-of-band outside runtime app roles.

---

## 2. `Projection` — Nested Read Algebra & Lossless Symmetric Codecs

A `Projection` describes an ephemeral, deeply readonly nested read tree over `Graph` with zero entity classes and zero hand-written DTOs. Every `Projection` runs inside **`BEGIN READ ONLY`** (DB-enforcing read-only execution and enabling read-replica routing).

### 2.1 Execution Strategies & Planner Realism
1. **Default `strategy: "lateral"` (`json_agg`, 1 body query):**
   - Uses `json_agg` (skipping JSONB binary overhead and preserving declared key order) inside `LEFT JOIN LATERAL (...)` subqueries, preventing sibling `has-many` Cartesian blowups.
   - Wraps root `ORDER BY ... LIMIT` in a subquery **before** joining laterals so laterals never execute for dropped rows.
   - Requires a root `limit` on list projections (plus optional nested array cap) to prevent accidental unbounded primary-CPU spikes.
   - Splits wide JSON objects (> 50 fields / 100 `json_build_object` arguments) cleanly via `jsonb` concatenation or segmented encoding when needed.
2. **Opt-in `strategy: "batched"` (Wide Fan-Out / Export Relief):**
   - Runs 1 root query + 1 batched `WHERE parent_id = ANY($1::uuid[])` query per child branch, stitched in JS through the exact same symmetric codecs — keeping primary CPU flat on large fan-outs.
3. **Mandatory Policy & Soft-Archive Weaving:**
   - Injects `readPolicy` at root and every nested subquery, and `archived_at IS NULL` on root and `many` branches for `softArchivable` tables (`one` preserves historical targets unless opted out).
4. **Keyset Pagination & Non-`LEAKPROOF` RLS Awareness:**
   - Keyset cursors preserve lossless microsecond text (and PG 18 `uuidv7()` enables single-column id-only cursors where appropriate) and expand predicates properly for nullable or mixed-direction sort keys.
   - Non-`LEAKPROOF` operators (`@@`, `LIKE`, `jsonb @>`) cannot be pushed into index conditions under RLS for `app_web`; plans are explicitly verified under `app_web` after `ANALYZE` (both `force_custom_plan` and `force_generic_plan`), using a `SECURITY DEFINER` search helper that embeds the tenant predicate when GIN/GiST index pushdown is required.

### 2.2 Lossless Symmetric Codecs & Auto-Derived `.toWire()`
Every column, aggregate, and `expr.sql(codec)` fragment uses a **whitelist codec** defining `{ sqlJsonExpr, decode, encode, toWire }`:

- **Per-driver `types` override** (never global `pg.types.setTypeParser`): returns raw PostgreSQL text at top level, and JSON expressions emit lossless text inside `json_build_object` (`col::text` for `bigint`/`numeric`, PG native ISO-8601 UTC microseconds for `timestamptz`, hex/unwrapped base64 for `bytea`) — so **one identical decoder** runs at root and arbitrary nesting depth.
- **Domain runtime types:**
  - `col.bigint()` → native `bigint` (exact arithmetic in `decide()`).
  - `col.timestamptz()` → lossless microsecond ISO-8601 UTC branded string (`PgInstant`) — zero ms truncation, exact keyset cursors, JSON-safe (`toDate()` helper available for UI edges).
  - `col.numeric()` → branded decimal string (`PgNumeric`, rejecting `NaN`/`±Infinity` unless opted in).
  - **Honest aggregate codecs:** `sum(bigint)` → `PgNumeric | null` (or explicit overflow-checked `bigint` cast codec); `count()` → `bigint`, with ergonomic **`count({ as: "number" })`** asserting `<= Number.MAX_SAFE_INTEGER`.
- **Auto-derived `.toWire(value)`:** Every `Projection` and `Transition` derives a wire serializer converting `bigint` → string (and preserving `PgInstant`/`PgNumeric`) so HTTP responses (`res.json(proj.toWire(data))`) and `command_receipts` storage require zero hand-written DTO mappers.
- **Encode side:** Explicit `encode` handles JS arrays for `jsonb` parameters (avoiding `pg`'s array-literal footgun) and always emits typed `$n::type` casts (preventing PostgreSQL `42P18` ambiguous-parameter errors).

---

## 3. `Transition` — Operation-Owned Atomic Write Algebra

### 3.1 Operation-Owned Transactions & Scope Descriptors
Capabilities (`asUser`, `asTenant`, `asSystem`, `asInvitationToken`, `asShareToken`) are **pure immutable scope descriptors** branded via a module-private `WeakSet` (never `Symbol.for`). They hold no open connection or transaction.

- **`run(projection, scope, params)`** / **`can(transition, scope, target)`** / **`canApply(transition, scope, input)`** open `BEGIN READ ONLY`, apply the capability envelope, run, and commit (replica-routable).
- **`apply(transition, scope, input)`** owns the full `BEGIN ... COMMIT` lifecycle:
  - sets `SET LOCAL lock_timeout`, `statement_timeout`, `transaction_timeout` (PG 18), and `idle_in_transaction_session_timeout`;
  - runs bounded retry loops on `40001`/`40P01` cleanly from `BEGIN`;
  - maps **both** statement-time and commit-time errors (`onConstraint`) cleanly without ever leaving a caller holding an aborted `25P02` transaction;
  - rejects concurrent or post-commit reuse on internal tx handles.
- **`atomic(scope, [step1, step2, ...])`** composes multiple transitions in one atomic transaction with one retry loop and an optional shared idempotency receipt.
- **`withReadSnapshot(scope, fn)`** runs multiple Projections under one `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` snapshot.
- **`unsafeSql(scope, sql, codec)`** provides an auditable, traced write escape hatch inside the capability envelope so teams never grab a raw unscoped pool.

### 3.2 Universal Outcome Type, Operational Faults & Verified `onConstraint`
```ts
export type TransitionResult<
  TValue,
  TGuard extends string,
  TConstraint extends string = never,
> =
  | { status: "applied"; value: TValue; receiptId?: string }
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
  | { kind: "TimedOut"; code: "57014" | "57015" }
  | { kind: "CommitUnknown" };
```

- **Fixed Guard Precedence:** Capability → `NotFound` → `Forbidden` → `StaleVersion` → named guards in declared order.
- **Operational Faults as Typed Outcomes:** Retry exhaustion (`40001`/`40P01`), `lock_timeout` (`55P03`), `statement_timeout`/`transaction_timeout` (`57014`/`57015`), and connection drop during `COMMIT` (`08006` → `CommitUnknown`; retried automatically **only** when the transition carries an idempotency key) are typed operational rejections, never unhandled 500s.
- **Verified `onConstraint`:** Maps `(schema, table, constraint)` verified in `pg_constraint` / `pg_index` for `23505`, `23503`, `23514`, and `23P01`. Generated and custom guard triggers raise `RAISE EXCEPTION ... USING ERRCODE = '23514', CONSTRAINT = '<name>'` instead of ambiguous bare `P0001`.

### 3.3 Concurrency-Safe Idempotency Protocol (Applied-Only, Principal-Scoped)
When a `Transition` declares `idempotency: { key, fingerprint, scope?: "principal" | "tenant" | "system" }`:
1. **Statement 1:** Acquires `pg_advisory_xact_lock(hashtextextended(namespace || ':' || key, 0))` (pooler-safe, zero heap WAL, zero privilege coupling).
2. **Statement 2 (fresh `READ COMMITTED` snapshot):** Looks up `command_receipts` (`appendOnlyWithRetention`, `UNIQUE NULLS NOT DISTINCT` over `(scope_kind, tenant_id, principal_key, transition_name, idempotency_key)`).
   - Found + matching canonical SHA-256 fingerprint → returns `{ status: "replayed", value: decodeWire(receipt.outcome_json) }` with zero duplicate mutations.
   - Found + mismatched fingerprint → returns `{ status: "rejected", reason: { kind: "IdempotencyConflict", key } }`.
3. **Not found:** Executes the transition.
   - **`applied`:** Atomically inserts the `toWire()`-encoded receipt row before `COMMIT`.
   - **`rejected`:** Rolls back cleanly **without burning the key**, so clients can fix preconditions and retry with the same key.
- Keys include `principal` by default (preventing Member B from replaying Member A's cached outcome), with explicit `scope: "tenant" | "system"` opt-in for shared webhook/worker deduplication.

### 3.4 Four Derived Verbs from One Spec
1. **`apply(transition, scope, input)`** — Full atomic execution with locks, idempotency, guards, and constraint mapping.
2. **`can(transition, scope, target)`** — `BEGIN READ ONLY` evaluation of capability, policy, and **availability guards** (actor + current entity state, before the user types amounts/fields — built for UI button enablement).
3. **`canApply(transition, scope, input)`** — `BEGIN READ ONLY` evaluation of capability, policy, input validation, and all guards (returns `TransitionFailure[]`).
4. **`preview(transition, scope, input)`** — Executes under a `SAVEPOINT` with `lock_timeout`, runs **`SET CONSTRAINTS ALL IMMEDIATE`** before rolling back (`ROLLBACK TO SAVEPOINT`), skips inserting a receipt (reporting a would-be `replayed` if an existing receipt matches), and returns the exact hypothetical `TransitionResult` plus emitted rows/events.
- **Honest Agreement Contract:** On a quiescent fixture, `can`/`canApply` agrees with `apply` for capability, policy, and guards; `preview` agrees with `apply` for all outcomes including deferred constraints.

### 3.5 Two-Tier Write Compilation & Lock Discipline
#### Tier 1: `sqlTransition` (Pure-SQL Atomic Writes)
- **Row-Local Fast Path:** 4-stage writable CTE (`target FOR NO KEY UPDATE` → `evaluated` re-deriving actor role from `tenant_members` inside the locked statement → `applied` + atomic `appendOnly` effects via PG 18 `RETURNING OLD/NEW` → diagnostic `SELECT`). Every locking CTE is asserted to be fully consumed.
- **Anchored Aggregate Path (`scopeLock` or Advisory Anchor):** Explicitly emits **`BEGIN ISOLATION LEVEL READ COMMITTED`** (preventing silent `REPEATABLE READ` write skew), acquires the anchor lock as Statement 1 (`SELECT id FROM ... FOR NO KEY UPDATE` asserting exactly 1 row, or `pg_advisory_xact_lock`), and runs the 4-stage writable CTE as Statement 2 on a fresh post-lock snapshot. Never mixes `serializable` and `READ COMMITTED` writers on the same invariant.
- **Bulk Writes:** Uses array parameters (`unnest($1::uuid[], ...)`) to avoid the 65,535 bind-parameter ceiling and locks targets in deterministic `ORDER BY` order.

#### Tier 2: `lockedTransition` (Pure Host-Language Compute Under Declarative Locks)
1. Validate input & run advisory-locked idempotency check.
2. **Acquire Declarative Locks in FK/Anchor Topological Order** (anchors first, then `ORDER BY key COLLATE "C"` per table in SQL — never alphabetical `(table, key)`).
   - **Explicit Lock Strength Vocabulary:** `forNoKeyUpdate` (default for non-key updates), `forUpdate` (deletes or key modifications only), **`forShare`** (prevents archival/mutation without serializing concurrent readers like hot ledger accounts in W3), `forKeyShare`, `nowait`, `skipLocked`.
   - Compiler forbids locking any `appendOnly` / `appendOnlyWithRetention` table (`42501` privilege failure).
3. Load typed `Projection` under held locks (re-verifying actor role inside the transaction).
4. Invoke **pure, deterministic, synchronous `decide({ state, input, actor, now, newId }) → Ok(effects) | Err(reason)`** (time and `uuidv7()` IDs injected so `preview`, `apply`, and retries stay 100% deterministic).
5. Commit effects atomically in key order + `appendOnly` inserts + receipt, mapping `onConstraint`.

### 3.6 Guarded Draft Edits, PG 18 `MERGE` Reconciliation & Patch Semantics
- **OCC (`version` CAS):** `version: { column: "version", expected: input.expectedVersion }` checks `target.version = expected` on the locked row, increments `version = version + 1`, and returns `{ kind: "StaleVersion", expected, current }` read directly from the locked row.
- **Unambiguous Patch Semantics (Independent of Consumer TS Flags):** Runtime skips `undefined` (omit), asserts zero `undefined` values ever reach driver bind parameters (where `pg` coerces `undefined` to SQL `NULL`), maps explicit `null` to SQL `NULL` on nullable columns, defines empty-patch behavior (no-op or version-check only), and offers stable-text SQL (`SET notes = CASE WHEN $3::bool THEN $4::text ELSE notes END`) to prevent `2^n` `pg_stat_statements` bloat.
- **Child Reconciliation (PG 18):** Compiles nested line-item upsert/delete inside the parent draft lock using PG 18 **`MERGE ... WHEN NOT MATCHED BY SOURCE THEN DELETE ... RETURNING`** (scoped strictly by `(tenant_id, proposal_id)` so client-supplied IDs can never hijack another proposal's line), paired with a `DEFERRABLE` unique on `(tenant_id, proposal_id, position)` for clean position swaps and atomic recomputation of `total_minor` (which automatically checks `credited_minor <= total_minor`!).

---

## 4. Glass-Box SQL, Thin `PgDriver` Port & Observability

- **Pure Compiler Core:** Compiles per call lifting runtime values to typed `$n::type` parameters (zero `Proxy` magic, 100% Standard Schema compatible).
- **Hard SQL Emission Assertions:** Semantic identifiers only (asserting `<= 63` byte length and uniqueness), `$n::type` on every param, `json_build_object` arg splitting past 100 args, `unnest` arrays for bulk writes, and zero `UPDATE`/`DELETE`/`ON CONFLICT DO UPDATE`/`MERGE` on `appendOnly` tables.
- **Thin `PgDriver` Port (~25 LOC):** Ships a `pg` adapter by default while allowing pipelining drivers to collapse envelope round trips cleanly.
- **Honest Tracing & Observability:** Every query carries `/* pgcanon:op=<name> */` SQL comments and `SET LOCAL application_name` for `pg_stat_activity` attribution, redacts `sensitive: true` params by default, and reports **`envelopeRoundTrips` vs. `bodyRoundTrips`** separately.

---

## 5. No-Mock Testing Architecture

1. **Sub-Millisecond Pure Unit Tests:** Test `lockedTransition.decide()` directly with injected `now`/`newId` and plain JS values.
2. **Pure Golden SQL Snapshots:** Test `compileProjection` / `compileTransition` with zero DB connection.
3. **Cloned Real-PostgreSQL 18+ Template Databases (`CREATE DATABASE ... TEMPLATE`):** Default isolation for DB integration tests — real commits, real `now()` progression, real deferred constraints, real `app_web`/`app_worker`/`retention_owner` roles, and zero `SET LOCAL` leakage (reserving `withTestRollback` savepoints strictly for single-statement read tests).
4. **Deterministic Concurrency Tests + Negative Controls:** Every concurrency invariant is proven by a deterministic 2-connection schedule synchronized via `pg_blocking_pids()` (plus a **negative control** proving an unanchored variant reliably fails) and `pg_stat_database.deadlocks = 0` with retries **off**, alongside 50-worker smoke bursts and a transaction-mode PgBouncer lane.
