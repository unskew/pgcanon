# Ontology & Architecture Specification

`antiorm` replaces the mutable Entity-Graph ORM (`Model`, `Entity`, `Repository`, `Unit of Work`) with **three algebraic primitives** over vanilla PostgreSQL: **`Graph`**, **`Projection`**, and **`Transition`**.

Everything below is specified language-agnostically first, with TypeScript API sketches showing the reference kernel ergonomics.

---

## 1. `Graph` — Schema, Relations, Classification & Defense-in-Depth

`Graph` is pure declarative metadata. It is **never instantiated as row objects** and carries no lifecycle hooks or dirty tracking.

### 1.1 Exhaustive Table Classification
Every table in the application schema must be explicitly classified in `Graph`. Unclassified tables are a schema verification error.

| Field | Values | Meaning |
|---|---|---|
| `scope` | `'tenant' \| 'system' \| 'global'` | Security boundary governing which execution capabilities can reach the table. |
| `appendOnly` | `true \| false` (default `false`) | Marks immutable ledger, audit, event, receipt, and outbox tables. Statically forbids `update`/`delete` at the type level and enforces DB-level immutability. |
| `visibility` | `'opaque' \| 'explicitForbidden'` | Controls whether unauthorized access collapses to `NotFound` (404 anti-enumeration) or surfaces `Forbidden` (403). |
| `columns` | typed column definitions + optional `visibleWhen` | Supports column-level visibility gates (e.g., internal cost/margin columns hidden from external/customer roles). |
| `relations` | `one(...)` / `many(...)` with explicit join keys | Single source of truth for join paths and cardinality. |
| `readPolicy` | `(actor, row) => BoolExpr` (mandatory unless `scope: 'global'` with `public: true`) | Fail-closed predicate compiled into every root and nested query. |

```ts
export const graph = defineGraph({
  tables: {
    tenants: table("tenants", {
      scope: "tenant",
      visibility: "opaque",
      columns: {
        id: col.uuid().primaryKey(),
        name: col.text(),
        createdBy: col.uuid("created_by"),
        createdAt: col.timestamptz("created_at"),
      },
      readPolicy: (actor, row) =>
        actor.kind === "tenant"
          ? eq(row.id, actor.tenantId)
          : exists("tenant_members", (m) =>
              and(eq(m.tenantId, row.id), eq(m.userId, actor.userId)),
            ),
    }),

    ledgerEntries: table("ledger_entries", {
      scope: "tenant",
      appendOnly: true, // update() and delete() do not exist on this table's write surface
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

    proposalLines: table("proposal_lines", {
      scope: "tenant",
      columns: {
        id: col.uuid().primaryKey(),
        tenantId: col.uuid("tenant_id"),
        proposalId: col.uuid("proposal_id"),
        description: col.text(),
        unitPriceMinor: col.bigint("unit_price_minor"),
        internalCostMinor: col.bigint("internal_cost_minor").visibleWhen((a) =>
          a.kind === "tenant" && (a.role === "owner" || a.role === "member"),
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
App-side policy compilation and database-side RLS are **not competing choices** — they solve different halves of the problem:
- **App-side compiled predicates** give you index-friendly SQL, exact `can()` / `preview()` evaluation, column-level visibility, and `explicitForbidden` vs. `opaque` discrimination.
- **Database-side catalog enforcement** guarantees that even a bug in application code, a raw SQL escape hatch, or another service using the `app_user` role cannot leak cross-tenant data or mutate append-only ledgers.

`antiorm` unifies both from the single `Graph` declaration:

- **`emitCatalogGuards(graph)`** generates deterministic SQL DDL for:
  - `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` + policies gated on `app.tenant_id` (for `tenant` tables) and `app.system_actor` (for `system` tables).
  - `REVOKE UPDATE, DELETE, TRUNCATE ON <table> FROM <appRole>` + `BEFORE UPDATE OR DELETE` row trigger + `BEFORE TRUNCATE` statement trigger calling `app_forbid_mutation()` on every `appendOnly: true` table.
  - `WITH (security_invoker = true)` on declared SQL views.
- **`verifySchema(pool, graph)`** introspects PostgreSQL's `pg_catalog` (`pg_class`, `pg_attribute`, `pg_constraint`, `pg_index`, `pg_policy`, `pg_trigger`, `pg_views`) at test/CI/startup time and fails fast if:
  - any table in app schemas is missing from `Graph` (catching newly migrated tables automatically);
  - any `tenant` table lacks `tenant_id`, `relrowsecurity`, `relforcerowsecurity`, or a tenant-gated policy;
  - any `system` table has a `tenant_id` column, lacks `FORCE RLS`, or has a policy not gated on `app.system_actor`;
  - any `appendOnly` table lacks the `REVOKE` or active `BEFORE UPDATE/DELETE/TRUNCATE` triggers, OR any table carrying the forbid trigger is unregistered in `Graph`;
  - any declared column, nullability, FK, view `security_invoker` flag, or required policy/cursor index has drifted;
  - any `Transition` referencing a named `dbGuard` trigger/constraint is missing or disabled in Postgres.

This completely replaces hundreds of lines of hand-written catalog meta-tests while preserving planted-violation self-tests for the verifier itself.

### 1.4 Derived Projections & Versioning
Tables or views populated by projecting `appendOnly` event/ledger streams can be declared with `derivedFrom: { source, version }`:
- Views are verified to carry `security_invoker = true`.
- Materialized/table-backed projections declare an explicit schema version so rebuilds and projection drift checks are first-class metadata rather than ad-hoc conventions.

---

## 2. `Projection` — Nested Read Algebra → 1 Readable SQL Query

A `Projection` describes the exact nested shape a read operation needs over `Graph`. There are **no entity classes and no DTO mappers** — every `Projection` infers its own ephemeral, deeply readonly TypeScript return type directly from the query shape.

### 2.1 Compilation Rules
1. **Single round trip, zero Cartesian fan-out:**
   - Every `many` sub-projection compiles to a `LEFT JOIN LATERAL (...)` subquery aggregating rows with `coalesce(jsonb_agg(...), '[]'::jsonb)`.
   - Sibling `has-many` branches (e.g., `orders` → `line_items` AND `orders` → `approvals`) never multiply row counts against each other.
   - `one` relations compile to clean `LEFT JOIN` / `INNER JOIN` or correlated scalar/JSON lateral subqueries depending on policy/limit needs.
2. **Mandatory policy weaving at every level:**
   - The compiler injects the target table's `readPolicy(actor, row)` into the root `WHERE` clause **and** inside every nested `LATERAL` subquery. You cannot traverse a relation without enforcing its visibility rules.
3. **Column-level visibility:**
   - Selecting a column with a `visibleWhen` predicate either:
     - requires the capability's actor type to statically satisfy the visibility constraint (compile-time error when building a customer-safe projection that accidentally selects `internalCostMinor`), or
     - explicitly projects it as `T | null` via `CASE WHEN <visibleWhen> THEN col ELSE NULL END`.
4. **Composable dynamic queries:**
   - Optional filters, sort keys, aggregates (`count`, `sum`, `min`, `max`), and **keyset pagination** (`after: cursor`) compose algebraically without string concatenation.
5. **Typed SQL escape hatch (`expr.sql<T>`):**
   - Anywhere an expression is expected (filter, computed field, order key), callers can embed parameterized PostgreSQL fragments (`sql<boolean>` with typed column refs) so PostGIS, `tsvector`, `date_trunc`, or `jsonb` operators never hit an abstraction ceiling.

```ts
const proposalDetail = defineProjection(graph, "proposals", {
  params: z.object({ proposalId: z.uuid() }),
  where: (p, { params }) => eq(p.id, params.proposalId),
  select: (p) => ({
    id: p.id,
    status: p.status,
    // Sibling has-many #1 (compiles to LATERAL + jsonb_agg)
    lines: p.many("proposalLines", {
      orderBy: (l) => [asc(l.position)],
      select: (l) => ({
        id: l.id,
        description: l.description,
        unitPriceMinor: l.unitPriceMinor,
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
    // Aggregate subquery
    totalCreditedMinor: p.many("creditAdjustments").sum((c) => c.amountMinor),
  }),
});
```

---

## 3. `Transition` — Two-Tier Guarded Atomic Write Algebra

Writes are **never** "mutate an entity object and call `save()`." Every write is a named, typed `Transition` with explicit input validation, capability requirements, concurrency semantics, idempotency, and typed outcomes.

### 3.1 Universal Outcome Type & First-Class Idempotency
Every `Transition` returns a discriminated union — never silent `0 rows updated` and never raw SQL constraint error strings:

```ts
export type TransitionResult<TValue, TGuard extends string> =
  | { status: "applied"; value: TValue; receiptId?: string }
  | { status: "replayed"; value: TValue; receiptId: string }
  | { status: "rejected"; reason: TransitionFailure<TGuard> };

export type TransitionFailure<TGuard extends string> =
  | { kind: "InvalidInput"; issues: ValidationIssue[] }
  | { kind: "NotFound" }
  | { kind: "Forbidden"; policy?: string }
  | { kind: "GuardFailed"; guard: TGuard; detail?: string }
  | { kind: "IdempotencyConflict"; key: string };
```

When a `Transition` declares `idempotency: { key, fingerprint }`:
- The runtime computes a canonical SHA-256 hash of `fingerprint(input)`.
- Inside the atomic transaction, it inserts into the `appendOnly` `command_receipts` table with `ON CONFLICT (tenant_id, transition_name, idempotency_key) DO NOTHING`:
  - **Fresh key:** commits mutations + receipt atomically → returns `{ status: "applied", value }`.
  - **Existing key + matching fingerprint:** performs zero duplicate mutations → returns `{ status: "replayed", value: storedReceipt.value }`.
  - **Existing key + different fingerprint:** aborts → returns `{ status: "rejected", reason: { kind: "IdempotencyConflict", key } }`.

### 3.2 Three Derived Verbs from One Spec
Every `Transition` automatically derives three methods from a single declaration:

1. **`transition.apply(cap, input)`** — executes with full locking, idempotency, guards, and atomic commit.
2. **`transition.can(cap, input)`** — read-only evaluation of capability, policy, and all named guards (no locks, no writes). Returns `{ allowed: true }` or `{ allowed: false, reasons: [...] }` so APIs and UIs know whether an action is available *and why not* with zero duplicated business rules.
3. **`transition.preview(cap, input)`** — runs the full transition inside a `SAVEPOINT` and rolls back (`ROLLBACK TO SAVEPOINT`), returning the exact hypothetical `TransitionResult` plus the list of rows/events that *would* be emitted.

### 3.3 Tier 1: `sqlTransition` (Pure-SQL Atomic Writes)
Use `sqlTransition` when guards and mutations are expressible directly in SQL.

#### Fast Path: Row-Local Guards → 1 Standalone Writable CTE
Compiles to a single 4-stage PostgreSQL `WITH` statement:
1. **`target`** — locates & locks target row(s) (`SELECT ... FROM ... WHERE ... FOR UPDATE`). Under `READ COMMITTED`, Postgres `EvalPlanQual` (EPQ) re-fetches the latest committed tuple if another transaction held the lock.
2. **`evaluated`** — computes `allowed` (policy) and each named guard boolean (`guard_is_open`, `guard_not_expired`, etc.) over the post-EPQ `target` tuple.
3. **`applied` + `effects`** — mutates target rows and inserts downstream `appendOnly` rows (audit/outbox/receipts) strictly `WHERE allowed AND guard_1 AND guard_2 ...`, wiring data via `RETURNING`.
4. **Final `SELECT`** — returns either the `applied` payload or the exact failure flags (`found`, `allowed`, `guard_*`) to map cleanly into `TransitionResult`.

#### Scoped Aggregate Invariant Path (`scopeLock`)
**Critical PostgreSQL MVCC Rule:** Inside a single SQL statement under `READ COMMITTED`, all CTEs share the statement's starting snapshot. Even if `cte1` blocks on `SELECT ... FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, a sibling `cte2` running `SELECT count(*) FROM tenant_members ...` will **not** observe rows committed while `cte1` waited — creating classic write skew.

`antiorm` makes this concurrency boundary explicit and impossible to accidentally botch:
- When a `sqlTransition` declares `scopeLock` (e.g., locking the parent `tenant` or `proposal` row before evaluating an aggregate guard like `ownerCount > 1` or `sum(credits) + delta <= total`), the compiler emits a **2-statement atomic transaction**:
  1. `SELECT 1 FROM <scope_table> WHERE <scope_key> FOR NO KEY UPDATE` (acquires the serialization anchor first).
  2. The 4-stage writable CTE (guaranteed to take a fresh MVCC snapshot *after* the scope lock is held).
- Alternatively, callers can opt into `isolation: "serializable"` with automatic bounded retry on SQLSTATE `40001`.

### 3.4 Tier 2: `lockedTransition` (Pure Host-Language Compute Under Declarative Locks)
Real OLTP systems routinely need host-language computation that does not belong in brittle SQL expressions — fixed-4 decimal rounding, double-entry currency/balance validation, cryptographic token hashing, or complex domain rules. Rather than ejecting developers back to raw transactions, `lockedTransition` keeps compute inside the ontology:

1. **Validate** input + verify capability.
2. **Short-circuit Idempotency** (check existing receipt before heavy work, re-verified atomically on commit).
3. **Acquire Declarative Locks in Canonical Order:**
   - Lock declarations (single row, parent scope row, or multi-row set like `[accountA, accountB]`) are **sorted canonically by `(table, key)`** before issuing `FOR UPDATE` / `FOR NO KEY UPDATE`, eliminating lock-inversion deadlocks by construction.
   - Supports declarative retry policy for `40001` (serialization failure) and `40P01` (deadlock detected) with jittered backoff and bounded attempts.
4. **Load Typed `Projection` Under Lock** (automatically inheriting all `Graph` policies).
5. **Run Pure Decision Function:**
   - `decide({ state, input, actor }) → Ok(effects) | Err(reason)`
   - Synchronous, side-effect-free, zero DB handles — unit-testable in microseconds.
6. **Commit Effects Atomically:**
   - Applies declarative mutations + `appendOnly` inserts (ledger transactions/entries, outbox messages, audit logs) + idempotency receipt in the same transaction.
   - Type system forbids `update`/`delete` effects against any `appendOnly: true` table.

### 3.5 Closing Dual-Enforcement Drift
For high-stakes invariants (e.g., `LAST_OWNER`, double-entry balance per currency, invitation linearity), teams often still want PostgreSQL triggers/constraints as a safety net against direct SQL or migrations. `Transition` supports an optional `dbGuards: ["tenant_members_require_owner", ...]` declaration:
- `verifySchema(pool)` verifies every referenced trigger/constraint exists and is enabled (`tgenabled != 'D'`).
- The Rosetta suite tests both app-level `Transition` rejection *and* raw-SQL bypass rejection against the DB guard, ensuring neither layer silently drifts out of sync.

---

## 4. Glass-Box SQL Compiler Contract

Readability of generated SQL is a non-negotiable invariant of the kernel:

- **Semantic identifiers only:** CTEs and aliases mirror domain names (`target_member`, `evaluated`, `guard_not_last_owner`, `applied_member`, `proposal_lines`) — never `t0_c1` or random suffixes.
- **Deterministic formatting:** Consistent indentation and clause ordering so generated SQL can be snapshot-tested directly against Iteration 0's hand-written SQL oracles.
- **Zero hidden queries:** Every `Projection` execution runs **1 SQL query**; every `sqlTransition` runs **1 query** (row-local) or **2 statements in 1 tx** (`scopeLock`); every query emits a structured trace event (`{ op, name, sql, params, durationMs, roundTrips }`) so tests can assert exact round-trip counts.
