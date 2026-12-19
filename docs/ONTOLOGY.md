# Ontology & Architecture Specification

`pgcanon` replaces the mutable Entity-Graph ORM (`Model`, `Entity`, `Repository`, `Unit of Work`) with **three algebraic primitives** over vanilla PostgreSQL: **`Graph`**, **`Projection`**, and **`Transition`**.

Everything below is specified language-agnostically first, with TypeScript API sketches showing the reference kernel ergonomics.

---

## 1. `Graph` — Schema, Relations, Lifecycles, Contracts & Defense-in-Depth

`Graph` is pure declarative metadata. It is **never instantiated as row objects** and carries no lifecycle hooks or dirty tracking.

### 1.1 Exhaustive Table Classification & 4-State Data Lifecycle
Every table in the application schema must be explicitly classified in `Graph`. Unclassified tables fail schema verification.

| Field | Values | Meaning |
|---|---|---|
| `scope` | `'tenant' \| 'system' \| 'global'` | Security boundary governing which execution capabilities can reach the table. |
| `lifecycle` | `'mutable' \| 'softArchivable' \| 'appendOnly' \| 'appendOnlyWithRetention'` | Explicit mutation and retention contract enforced both in TypeScript types and in the PostgreSQL catalog. |
| `visibility` | `'opaque' \| 'explicitForbidden'` | Controls whether unauthorized access collapses to `NotFound` (404 anti-enumeration) or surfaces `Forbidden` (403). |
| `columns` | typed codecs + optional `visibleWhen` | Symmetric top-level & nested codecs plus column-level visibility gates. |
| `relations` | `one(...)` / `many(...)` with explicit join keys | Single source of truth for join paths and cardinality. |
| `constraints` | named `unique` / `fk` / `check` / `exclude` refs | Verified against `pg_constraint` / `pg_index` and referenced by `Transition.onConstraint`. |
| `indexes` | required index contracts | Verified against `pg_index` (tenant-leading composite indexes, partial uniques, keyset sort keys). |
| `readPolicy` | `(actor, row) => BoolExpr` (mandatory unless `scope: 'global'` with `public: true`) | Fail-closed predicate compiled into every root and nested query. |

#### The Four Table Lifecycles
1. **`mutable`**: Standard rows supporting guarded `insert` / `update` / `delete` through `Transition`.
2. **`softArchivable`** (`{ archivedAtColumn: "archived_at" }`):
   - Automatically weaves `archived_at IS NULL` into root and nested `Projection` queries unless explicitly opted out via `includeArchived: true` (or when traversing a historical FK like `ledger_entries -> ledger_accounts`).
   - Pairs cleanly with partial unique indexes (`WHERE archived_at IS NULL`) verified by `verifySchema`.
3. **`appendOnly`**:
   - Statically forbids `.update()` and `.delete()` at the TypeScript type level.
   - Enforced in Postgres via `REVOKE UPDATE, DELETE, TRUNCATE` on `app_user` plus enabled `BEFORE UPDATE OR DELETE` row and `BEFORE TRUNCATE` statement triggers calling `app_forbid_mutation()`.
4. **`appendOnlyWithRetention`** (`{ minAgeDays, actor, ageColumn }`):
   - Immutable to all normal transitions and to `app_user` (identical static TS guarantee to `appendOnly`).
   - Permits pruning rows strictly older than `minAgeDays` **only** via a named `withSystem` retention actor (e.g., `job:webhook-retention`) backed by an explicit DB retention function/grant verified in `verifySchema`.

```ts
export const graph = defineGraph({
  tables: {
    ledgerAccounts: table("ledger_accounts", {
      scope: "tenant",
      lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
      columns: {
        id: col.uuid().primaryKey(),
        tenantId: col.uuid("tenant_id"),
        code: col.text(),
        name: col.text(),
        currency: col.text(),
        archivedAt: col.timestamptz("archived_at").nullable(),
      },
      constraints: {
        uqTenantActiveCode: constraint.unique("ledger_accounts_tenant_active_code_uq"),
      },
      indexes: [
        index("ledger_accounts_tenant_id_idx", ["tenant_id", "id"]),
      ],
      readPolicy: (actor, row) => eq(row.tenantId, actor.tenantId),
    }),

    ledgerEntries: table("ledger_entries", {
      scope: "tenant",
      lifecycle: { kind: "appendOnly" }, // update() and delete() do not exist on this table
      columns: {
        id: col.uuid().primaryKey(),
        tenantId: col.uuid("tenant_id"),
        transactionId: col.uuid("transaction_id"),
        accountId: col.uuid("account_id"),
        amountMinor: col.bigint("amount_minor"),
        currency: col.text(),
      },
      readPolicy: (actor, row) => eq(row.tenantId, actor.tenantId),
    }),

    webhookEvents: table("webhook_events", {
      scope: "system",
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 90,
        actor: "job:webhook-retention",
        ageColumn: "received_at",
      },
      columns: {
        id: col.uuid().primaryKey(),
        provider: col.text(),
        eventId: col.text("event_id"),
        receivedAt: col.timestamptz("received_at"),
      },
      readPolicy: (actor) => actor.kind === "system",
    }),

    proposalLines: table("proposal_lines", {
      scope: "tenant",
      lifecycle: { kind: "mutable" },
      columns: {
        id: col.uuid().primaryKey(),
        tenantId: col.uuid("tenant_id"),
        proposalId: col.uuid("proposal_id"),
        description: col.text(),
        unitPriceMinor: col.bigint("unit_price_minor"),
        internalCostMinor: col.bigint("internal_cost_minor").visibleWhen(
          (a) => a.kind === "tenant" && (a.role === "owner" || a.role === "member"),
        ),
      },
      readPolicy: (actor, row) => eq(row.tenantId, actor.tenantId),
    }),
  },
  relations: {
    // Declared once, used safely by every Projection and Transition
  },
});
```

### 1.2 Typed Execution Capabilities (No Bare `db` Handles)
Application code never runs queries against a raw unscoped pool. Every entry point creates a transaction-scoped capability using `set_config(..., true)` (`SET LOCAL`), guaranteeing zero state leakage across transaction-mode poolers (PgBouncer / Supavisor):

1. **`withUser({ userId }, fn)`**
   - Sets `app.tenant_id = ''`, `app.user_id = userId`.
   - Tenant-scoped tables return zero rows; global tables and the user's own memberships/tenants are readable.
2. **`withTenant({ tenantId, userId }, fn)`**
   - Rejects malformed UUIDs before hitting the DB, sets `app.tenant_id` and `app.user_id`, verifies active membership in `tenant_members`, and surfaces opaque `TenantAccessDenied` (404) for non-members, unknown tenants, and bad IDs alike.
   - Passes a typed `TenantCapability` carrying `{ tenantId, userId, role }` into `Projection` and `Transition` runners.
3. **`withSystem({ actor, reason }, fn)`**
   - For webhooks, background jobs, and operational scripts with no human user (`app.user_id` unset, `app.system_actor = actor` validated against `^(webhook|job|script):[a-z0-9-]+$`, non-empty `reason`).
   - Before entering a tenant, only `system` tables are reachable.
   - Exposes **`enterTenant(tenantId)`**, which:
     - verifies the tenant exists (opaque `TenantAccessDenied` otherwise),
     - pins the transaction to **at most one tenant** (entering a second distinct tenant throws `TENANT_ALREADY_ENTERED` and rolls back),
     - sets `app.tenant_id = tenantId`,
     - and atomically inserts an immutable audit row into `system_access_log`.
4. **Scoped Narrow Capabilities** (e.g., token-authenticated invitation preview/acceptance or customer-safe proposal share links)
   - Declared explicitly via `Transition` / `Projection` capability requirements rather than leaking raw unscoped `tx` handles into app code.

### 1.3 Unified App + PostgreSQL Defense-in-Depth (`verifySchema` & `emitCatalogGuards`)
App-side policy compilation and database-side RLS are **complementary layers** driven from the same `Graph`:
- **App-side compiled predicates** deliver index-friendly SQL, exact `can()` / `preview()` evaluation, column-level visibility, soft-archive scoping, and `explicitForbidden` vs. `opaque` discrimination.
- **Database-side catalog enforcement** guarantees that even an app bug, a raw SQL escape hatch, or another service running as `app_user` cannot leak cross-tenant rows or mutate immutable tables.

- **`emitCatalogGuards(graph)`** generates deterministic SQL DDL for:
  - `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` + policies gated on `app.tenant_id` (`tenant` tables) and `app.system_actor` (`system` tables).
  - `REVOKE UPDATE, DELETE, TRUNCATE ON <table> FROM <appRole>` + enabled `BEFORE UPDATE OR DELETE` row and `BEFORE TRUNCATE` statement triggers calling `app_forbid_mutation()` on every `appendOnly` and `appendOnlyWithRetention` table (plus scoped retention helper grants for `appendOnlyWithRetention`).
  - `WITH (security_invoker = true)` on declared SQL views.
- **`verifySchema(pool, graph, { mode })`** introspects PostgreSQL's `pg_catalog` (`pg_class`, `pg_attribute`, `pg_constraint`, `pg_index`, `pg_policy`, `pg_trigger`, `pg_views`) and checks:
  1. **Classification:** Every table in app schemas is declared in `Graph`.
  2. **RLS:** Every `tenant` table has `tenant_id`, `relrowsecurity`, `relforcerowsecurity`, and a tenant-gated policy; every `system` table has no `tenant_id`, `FORCE RLS`, and policies gated on `app.system_actor`.
  3. **Lifecycles:** Every `appendOnly` / `appendOnlyWithRetention` table has revoked DML privileges + active row/truncate forbid triggers (and no unregistered table carries the forbid trigger); every `softArchivable` table carries its `archived_at` column.
  4. **Constraints & Indexes:** Every named constraint referenced by `Graph` / `Transition.onConstraint` exists in `pg_constraint` (or unique `pg_index`), every `Transition.dbGuards` trigger exists and is enabled, and every declared index contract (including `(tenant_id, ...)` policy indexes and keyset sort indexes) exists in `pg_index`.
  5. **Views:** Every application view has `security_invoker = true`.
  6. **Columns & Nullability:** Declared columns, types, and nullability match live Postgres.

#### Exact vs. Rolling-Deploy (`expand/contract`) Verification Modes
- **`mode: "exact"`** *(CI & tests)*: Fails on any unclassified table, undeclared column, or catalog drift.
- **`mode: "compatible"`** *(production startup / rolling deploy)*: Permits forward-compatible extra nullable columns introduced by an expand migration while **still failing hard** on missing required columns, loosened RLS, broken lifecycle guards, dropped mapped constraints, or missing required indexes.

### 1.4 Derived Projections & Versioning
Tables or views populated by projecting `appendOnly` event/ledger streams declare `derivedFrom: { source, version }`:
- Views are verified to carry `security_invoker = true`.
- Materialized/table-backed projections carry an explicit schema version so rebuilds and projection drift checks are first-class metadata.

---

## 2. `Projection` — Nested Read Algebra → 1 Readable SQL Query

A `Projection` describes the exact nested shape a read operation needs over `Graph`. There are **no entity classes and no DTO mappers** — every `Projection` infers its own ephemeral, deeply readonly TypeScript return type directly from the query shape.

### 2.1 Compilation Rules
1. **Single round trip, zero Cartesian fan-out:**
   - Every `many` sub-projection compiles to a `LEFT JOIN LATERAL (...)` subquery aggregating rows with `coalesce(jsonb_agg(...), '[]'::jsonb)`.
   - Sibling `has-many` branches (e.g., `proposals` → `proposal_lines` AND `proposals` → `credit_adjustments`) never multiply row counts against each other.
   - `one` relations compile to clean `LEFT JOIN` / `INNER JOIN` or correlated lateral subqueries depending on policy/limit needs.
2. **Mandatory policy & soft-archive weaving at every level:**
   - The compiler injects the target table's `readPolicy(actor, row)` (and `archived_at IS NULL` for `softArchivable` tables unless `includeArchived: true`) into the root `WHERE` clause **and** inside every nested `LATERAL` subquery.
3. **Column-level visibility:**
   - Selecting a column with a `visibleWhen` predicate either requires the capability's actor type to statically satisfy the predicate (compile-time error when building a customer-safe projection that selects `internalCostMinor`), or explicitly projects it as `T | null` via `CASE WHEN <visibleWhen> THEN col ELSE NULL END`.
4. **Composable dynamic queries & escape hatch:**
   - Optional filters, sort keys, aggregates (`count`, `sum`, `min`, `max`), **keyset pagination** (`after: cursor`), and parameterized `expr.sql<T>` fragments compose algebraically without string concatenation.

### 2.2 Symmetric Codec Fidelity (Top-Level Rows AND Nested `jsonb_agg`)
A major silent failure mode in Postgres `jsonb_agg` builders is codec asymmetry: top-level columns pass through `pg`'s OID parsers, while nested columns pass through PostgreSQL's JSON serializer + JS `JSON.parse`. In particular, a Postgres `bigint` (`int8`) serialized as a JSON number silently loses precision past `2^53 - 1`, and `timestamptz`/`numeric`/`bytea` deserialize into mismatched JS types.

**Compiler Invariant:** Every column codec in `pgcanon` defines both a `sqlJsonExpr(colSql)` serializer and a `decode(raw)` decoder:
- Inside `jsonb_build_object(...)`, precision-sensitive and structured types emit lossless text representations (`col::text` for `bigint` and `numeric`, ISO-8601 UTC text for `timestamptz`, base64/hex for `bytea`).
- The exact same decoder runs at both root and arbitrary nesting depth, guaranteeing identical runtime types (`bigint`, branded decimal string, `Date`/`Instant`, `Uint8Array`) whether a column is fetched top-level or three levels deep inside a `LATERAL` sub-projection.

```ts
const proposalDetail = defineProjection(graph, "proposals", {
  params: z.object({ proposalId: z.uuid() }),
  where: (p, { params }) => eq(p.id, params.proposalId),
  select: (p) => ({
    id: p.id,
    version: p.version,
    status: p.status,
    // Sibling has-many #1 (LATERAL + jsonb_agg with lossless bigint::text codec)
    lines: p.many("proposalLines", {
      orderBy: (l) => [asc(l.position)],
      select: (l) => ({
        id: l.id,
        description: l.description,
        unitPriceMinor: l.unitPriceMinor, // decoded as exact bigint at any depth
        // internalCostMinor statically disallowed under CustomerCapability
      }),
    }),
    // Sibling has-many #2 (zero Cartesian blowup with lines)
    credits: p.many("creditAdjustments", {
      orderBy: (c) => [desc(c.createdAt)],
      select: (c) => ({
        id: c.id,
        amountMinor: c.amountMinor,
        exportBatchCode: c.one("exportBatchItem").one("exportBatch").batchCode,
      }),
    }),
    totalCreditedMinor: p.many("creditAdjustments").sum((c) => c.amountMinor),
  }),
});
```

---

## 3. `Transition` — Two-Tier Guarded Atomic Write Algebra

Writes are **never** "mutate an entity object and call `save()`." Every write is a named, typed `Transition` with explicit input validation, capability requirements, concurrency semantics, idempotency, constraint mapping, and typed outcomes.

### 3.1 Universal Outcome Type, Idempotency & Constraint Mapping
Every `Transition` returns a discriminated union — never silent `0 rows updated` and never raw SQL constraint error strings:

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
  | { kind: "IdempotencyConflict"; key: string };
```

#### First-Class Idempotency & Command Receipts
When a `Transition` declares `idempotency: { key, fingerprint }`:
- The runtime computes a canonical SHA-256 hash of `fingerprint(input)`.
- Inside the atomic transaction, it inserts into the `appendOnly` `command_receipts` table with `ON CONFLICT (tenant_id, transition_name, idempotency_key) DO NOTHING`:
  - **Fresh key:** commits mutations + receipt atomically → returns `{ status: "applied", value }`.
  - **Existing key + matching fingerprint:** performs zero duplicate mutations → returns `{ status: "replayed", value: storedReceipt.value }`.
  - **Existing key + different fingerprint:** aborts → returns `{ status: "rejected", reason: { kind: "IdempotencyConflict", key } }`.

#### Declarative Constraint-to-Domain-Error Mapping (`onConstraint`)
Instead of fragile `err.code === "23505" && err.constraint === "..."` switches scattered across handlers, a `Transition` maps verified `Graph` constraints directly into typed domain failure codes:
```ts
onConstraint: {
  uqTenantActiveCode: "DuplicateAccountCode", // verified against pg_constraint / pg_index
  uqLedgerExternalRef: "DuplicateExternalRef",
}
```
Handles PostgreSQL `23505` (unique), `23503` (foreign key), `23514` (check), `23P01` (exclusion), and `P0001` (named trigger `dbGuard` exceptions). If a migration renames a mapped constraint, `verifySchema` fails CI immediately instead of leaking an HTTP 500 in production.

### 3.2 Three Derived Verbs from One Spec
Every `Transition` automatically derives three methods from a single declaration:

1. **`transition.apply(cap, input)`** — executes with full locking, idempotency, guards, constraint mapping, and atomic commit.
2. **`transition.can(cap, input)`** — read-only evaluation of capability, policy, and all named guards (no locks, no writes). Returns `{ allowed: true }` or `{ allowed: false, reasons: [...] }` so APIs and UIs never duplicate business rules.
3. **`transition.preview(cap, input)`** — runs the full transition inside a `SAVEPOINT` and rolls back (`ROLLBACK TO SAVEPOINT`), returning the exact hypothetical `TransitionResult` plus the rows/events that *would* be emitted.

### 3.3 Tier 1: `sqlTransition` (Pure-SQL Atomic Writes)
Use `sqlTransition` when guards and mutations are expressible directly in SQL.

- **Row-Local Fast Path → 1 Standalone Writable CTE:**
  Compiles to a 4-stage `WITH` statement: `target` (`FOR UPDATE`, re-evaluated under `READ COMMITTED` via Postgres `EvalPlanQual`) → `evaluated` (policy + named guard booleans) → `applied` + atomic `appendOnly` effects (`RETURNING`) → diagnostic `SELECT`.
- **Scoped Aggregate Invariant Path (`scopeLock`):**
  **Critical PostgreSQL MVCC Rule:** Inside a single SQL statement under `READ COMMITTED`, all CTEs share one starting snapshot. Blocking on `FOR NO KEY UPDATE` in `cte1` does *not* refresh `cte2`'s snapshot for sibling tables/rows, which causes write skew on aggregate checks (`ownerCount > 1`, `sum(credits) <= total`).
  When `scopeLock` is declared, the compiler emits a **2-statement atomic transaction**:
  1. `SELECT 1 FROM <scope_table> WHERE <scope_key> FOR NO KEY UPDATE` (acquires serialization anchor first).
  2. The 4-stage writable CTE (guaranteed to take a fresh MVCC snapshot *after* the lock is held).
  *(Or callers may opt into `isolation: "serializable"` with bounded `40001` retry.)*

### 3.4 Tier 2: `lockedTransition` (Pure Host-Language Compute Under Declarative Locks)
Accommodates real host-language compute (fixed-decimal credit rounding, double-entry currency/balance assembly, cryptographic token hashing, domain calculators) without ejecting out of the ontology:

1. **Validate** input + verify capability.
2. **Short-circuit Idempotency** (check existing receipt, re-verified atomically on commit).
3. **Acquire Declarative Locks in Canonical Order:** Lock targets are **sorted canonically by `(table, key)`** before issuing `FOR UPDATE` / `FOR NO KEY UPDATE` to prevent lock-inversion deadlocks, with declarative bounded retry on `40001` / `40P01`.
4. **Load Typed `Projection` Under Lock** (automatically inheriting all `Graph` policies and symmetric codecs).
5. **Run Pure Decision Function:** `decide({ state, input, actor }) → Ok(effects) | Err(reason)` — synchronous, DB-free, unit-testable in microseconds.
6. **Commit Effects Atomically:** Applies mutations + `appendOnly` inserts + idempotency receipt in the same transaction; maps declared `onConstraint` violations cleanly.

### 3.5 Guarded Draft Edits, Patch Semantics & Optimistic Concurrency (`StaleVersion`)
Everyday mutable-aggregate edits (like updating a `draft` proposal and reconciling its `proposal_lines`) follow the same `Transition` ontology without falling back to `entity.save()` or `accepts_nested_attributes_for`:

- **Explicit OCC (`version` CAS):** Declaring `version: { column: "version", expected: input.expectedVersion }` checks `target.version = expected`, increments `version = version + 1` on apply, and distinguishes `{ kind: "StaleVersion", expected, current }` from `NotFound`, `Forbidden`, or `GuardFailed("isDraft")` — all without pre-flight `SELECT`s.
- **Unambiguous Patch Semantics (`undefined` vs. `null`):**
  - `undefined` → **omit** (leave existing column untouched in `SET`).
  - `null` → **explicitly set SQL `NULL`** (permitted only on nullable columns at the TypeScript type level).
- **Guarded Child Reconciliation:** Child-table diffs (upsert/delete lines by ID within the parent scope) execute inside the same atomic transition gated by the parent's `status = 'draft'` and `version` lock, atomically recomputing parent derived totals (e.g., `total_minor`) in the same commit.

### 3.6 Closing Dual-Enforcement Drift (`dbGuards`)
For high-stakes invariants (`LAST_OWNER`, double-entry zero-sum per currency, invitation linearity), a `Transition` may declare `dbGuards: ["tenant_members_require_owner", ...]`. `verifySchema(pool)` verifies every referenced PostgreSQL trigger/constraint exists and is enabled (`tgenabled != 'D'`).

---

## 4. Glass-Box SQL Compiler Contract

Readability of generated SQL is a non-negotiable invariant of the kernel:
- **Semantic identifiers only:** CTEs and aliases mirror domain names (`target_member`, `evaluated`, `guard_not_last_owner`, `applied_member`, `proposal_lines`) — never `t0_c1` or random suffixes.
- **Deterministic formatting:** Consistent indentation and clause ordering so generated SQL can be snapshot-tested directly against Iteration 0's hand-written SQL oracles.
- **Zero hidden queries:** Every `Projection` runs **1 SQL query**; every `sqlTransition` runs **1 query** (row-local) or **2 statements in 1 tx** (`scopeLock`); every execution emits a structured trace event (`{ op, name, sql, params, durationMs, roundTrips }`) so tests can assert exact round-trip budgets.

---

## 5. No-Mock Testing Ergonomics

Testing without fragile repository mocks is a first-class design requirement of `pgcanon`:

1. **Sub-Millisecond Pure Domain Tests:** Every `lockedTransition` exposes its pure `decide(state, input, actor)` function directly, allowing exhaustive edge-case testing with plain JS values and zero DB overhead.
2. **Savepoint-Isolated DB Integration (`withTestRollback`):** Single-connection tests run inside an outer `BEGIN ... ROLLBACK` (with inner `SAVEPOINT`s for `withTenant`/`withSystem` and `preview()`), giving real-PostgreSQL RLS/trigger/SQL verification at near unit-test speed.
3. **Speculative Verification (`preview()`):** Any transition can be asserted against live Postgres state without mutating fixtures.
4. **Invariant-Respecting Scenario Builders:** Typed test helpers seed fixtures through real capabilities (`withSystem` / Transitions) rather than bypassing `FORCE RLS` or `appendOnly` triggers — ensuring test fixtures cannot drift into impossible database states.
5. **Dedicated Multi-Connection Concurrency Harness:** Multi-worker race tests run against ephemeral PostgreSQL databases/schemas across separate pool connections to truly exercise row locks, `scopeLock`, `EvalPlanQual`, and deadlock freedom.
