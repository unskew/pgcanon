# Rosetta Report — 4-Way Anti-Todo Cost-to-Pass Evaluation

This report records the empirical, side-by-side evaluation of **four complete implementations** of the exact same 12-scenario `AntiTodoPort` (`R1–R5`, `W0–W6`) over the shared 17-table PostgreSQL 18.7 schema (`examples/anti-todo/sql/0001..0004`).

Every baseline is held to a **zero-strawman** engineering bar:
- All four run against real cloned PostgreSQL 18.7 template databases (`STRATEGY FILE_COPY`), under non-superuser `app_web` and `app_worker` roles with `FORCE ROW LEVEL SECURITY` and `NOBYPASSRLS`.
- All four use real production libraries (`typeorm` 0.3.28 for `classic-orm`, `drizzle-orm` 0.45.4 for `drizzle-triggers`, raw `pg` for `raw-pg`, and `@pgcanon/kernel` for `pgcanon`).
- All four implement full optimistic concurrency (`StaleVersion`), anchor pre-locking (`FOR NO KEY UPDATE` / `FOR SHARE`), canonical deterministic multi-row locking (`ORDER BY ... FOR ...`), advisory-locked applied-only idempotency receipts (`W3`), microsecond-exact `PgInstant` formatting, lossless `bigint` money, and `visibleTo` column-leak prevention (`R1`).

Reproduce these exact metrics anytime via:
```bash
pnpm test
pnpm rosetta:metrics
```
Or in an isolated PostgreSQL 18 + PgBouncer environment via:
```bash
docker compose up --build --abort-on-container-exit --exit-code-from rosetta
```

---

## 1. Three-Tier Partitioned Test Results

| Test Tier | `classic-orm` (TypeORM) | `drizzle-triggers` (Drizzle + meta-test) | `raw-pg` (Hand-written SQL) | `pgcanon` (`@pgcanon/kernel`) |
|---|---|---|---|---|
| **Tier 1:** Black-box `R1–R5`, `W0–W6`, cross-tenant isolation, `visibleTo` leak check, lossless `bigint > 2^53-1` & `PgInstant` microseconds, deterministic 2-connection `pg_blocking_pids()` concurrency (`W1`, `W3 FOR SHARE pg_locks`, `W4 vs W6`, `W5`, zero `40P01` with retries disabled) | **PASS** | **PASS** | **PASS** | **PASS** |
| **Tier 2 (Clean DB):** Catalog verifier produces zero false positives on an unmodified migrated database | **PASS** | **PASS** | **PASS** | **PASS** |
| **Tier 2 (Planted Faults):** Detected faults out of 5 real production catalog regressions | **0 / 5** | **3 / 5** | **2 / 5** | **5 / 5** |
| **Tier 3 (`pgcanon`-only, excluded from Tier 1 scoring):** Compile-time / AST static probes (`PGCANON_VISIBLE_TO_FORBIDDEN`, `PGCANON_UNDECLARED_DEFINER_FN`, sibling-CTE read guard) | N/A | N/A | N/A | **PASS** |

### Tier 2 Planted Catalog-Drift Detection Matrix

Each probe clones the real template DB, applies one realistic migration/ops regression as `admin`, and runs each baseline's own catalog verification mechanism (`rosetta/suite/test/rosetta-3tier.test.ts`):

| Planted Production Fault | `classic-orm` (EntitySchema metadata) | `drizzle-triggers` (Hand-written RLS + trigger + `search_path` + constraint meta-test) | `raw-pg` (Typical RLS + constraint check) | `pgcanon` (`verifySchema(..., { mode: "exact" })`) |
|---|---|---|---|---|
| **F1:** `ALTER TABLE proposals NO FORCE ROW LEVEL SECURITY` | Missed | Caught | Caught | **Caught** |
| **F2:** `ALTER TABLE tenants RENAME CONSTRAINT tenants_last_owner TO tenants_last_owner_renamed` | Missed | Caught | Caught | **Caught** |
| **F3:** `ALTER TABLE credit_adjustments DISABLE TRIGGER credit_adjustments_sync_credited_minor` | Missed | Caught | Missed | **Caught** |
| **F4:** `GRANT EXECUTE ON FUNCTION app.create_tenant(uuid, text) TO PUBLIC` | Missed | Missed | Missed | **Caught** |
| **F5:** `GRANT UPDATE (owner_count) ON tenants TO app_web` | Missed | Missed | Missed | **Caught** |
| **Total Caught** | **0 / 5** | **3 / 5** | **2 / 5** | **5 / 5** |

> **Honest self-audit note:** While building Tier 2 `F2`, our planted constraint-rename probe initially slipped past `pgcanon`'s own `verifySchema` because `tenants_last_owner` was declared under `graph.spec.invariants` (`counterOnAnchor.constraintName`) rather than `tables.tenants.checks`. The Tier 2 test immediately exposed that bug, which was fixed in `packages/kernel/src/verify-checks-integrity.ts` so `verifySchema` now verifies every declared `counterOnAnchor`, `states`, and `setInvariant` constraint and trigger name.

---

## 2. Live PostgreSQL 18.7 Network Round-Trips (`envelopeRoundTrips` + `bodyRoundTrips`)

Measured live against PostgreSQL 18.7 via `rosetta/suite/src/benchmark-metrics.ts` (`env` = `BEGIN`, `app.enter_*`, advisory lock / `SET CONSTRAINTS`, `COMMIT`/`ROLLBACK`; `body` = domain SQL queries/DML statements):

| Scenario | `classic-orm` (env + body = total) | `drizzle-triggers` (env + body = total) | `raw-pg` (env + body = total) | `pgcanon` (env + body = total) |
|---|---|---|---|---|
| `R1` Proposal detail (nested lines + credits + `visibleTo`) | 3 + 3 = **6** | 3 + 3 = **6** | 3 + 1 = **4** | 3 + 1 = **4** |
| `R2` Shared proposal (token scope, no tenant) | 3 + 2 = **5** | 3 + 2 = **5** | 3 + 1 = **4** | 3 + 1 = **4** |
| `R3` User workspaces (cross-tenant principal read) | 3 + 3 = **6** | 3 + 3 = **6** | 3 + 1 = **4** | 3 + 1 = **4** |
| `R4` Ledger explorer (keyset + FTS + aggregates) | 3 + 3 = **6** | 3 + 3 = **6** | 3 + 2 = **5** | 3 + 2 = **5** |
| `R5` System overview (`asSystem` + pre-committed audit, `READ ONLY`) | 4 + 3 = **7** | 4 + 3 = **7** | 4 + 1 = **5** | 4 + 1 = **5** |
| `W0` Create tenant (`definerTransition`) | 3 + 1 = **4** | 3 + 1 = **4** | 3 + 1 = **4** | 3 + 1 = **4** |
| `W1` Change member role (anchor lock + last-owner guard) | 3 + 4 = **7** | 3 + 4 = **7** | 3 + 2 = **5** | 3 + 2 = **5** |
| `W2` Preview accept invitation (`ROLLBACK` after `SET CONSTRAINTS ALL IMMEDIATE`) | 4 + 5 = **9** | 4 + 5 = **9** | 5 + 2 = **7** | 5 + 2 = **7** |
| `W2` Apply accept invitation (token + membership + audit) | 3 + 5 = **8** | 3 + 5 = **8** | 3 + 2 = **5** | 3 + 2 = **5** |
| `W3` Post balanced ledger tx (`FOR SHARE` + receipt + `unnest`) | 4 + 5 = **9** | 4 + 5 = **9** | 4 + 5 = **9** | 4 + 5 = **9** |
| `W4` Issue credit adjustment (credit-cap anchor + shared `export_seal` lock + outbox sink) | 3 + 2 = **5** | 3 + 2 = **5** | 3 + 2 = **5** | 3 + 3 = **6** |
| `W5` Seal export batch (sorted `ORDER BY` locks + `unnest`) | 3 + 6 = **9** | 3 + 6 = **9** | 3 + 5 = **8** | 3 + 5 = **8** |
| `W6` Edit draft proposal (OCC + 3-step line reconcile + audit) | 3 + 7 = **10** | 3 + 7 = **10** | 3 + 7 = **10** | 3 + 7 = **10** |
| **Total across all 13 operations** | **42 + 49 = 91** | **42 + 49 = 91** | **43 + 32 = 75** | **43 + 33 = 76** |

**Key findings:**
1. **Parity with hand-written SQL (plus one explicit custody lock on `W4`):** `pgcanon` matches `raw-pg` on 12 of 13 operations (**43 envelope round-trips** each; **33 vs. 32 body round-trips**). The single +1 body round-trip on `W4` is the shared `pgcanon:export_seal` advisory anchor lock closing the `W4` vs. `W5` phantom race.
2. **2-step rollback-proof system audit (`R5`):** All four baselines now call pre-`BEGIN` `app.issue_system_audit()` followed by `READ ONLY`-safe `app.attach_system_audit()` inside `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY` (replacing the removed single-transaction `app.enter_tenant_system()`, which forced `READ WRITE` and lost its audit row on `ROLLBACK`). This adds **+1 envelope round-trip** on `R5` across every baseline (`env`: `3 → 4`), with no protocol probe round-trip.
3. **48.5% more body SQL round-trips in `classic-orm` and `drizzle-triggers` than `pgcanon` (49 vs. 33; 53.1% more than `raw-pg` at 32):** Without compiled single-query `LATERAL` + `json_agg` projections and declarative CTE transitions, idiomatic TypeORM and Drizzle implementations split nested reads (`R1–R5`) and multi-table mutations (`W1`, `W2`, `W5`) into sequential queries.
4. **Why `W2_preview` has 5 envelope round-trips in `raw-pg`/`pgcanon` vs. 4 in `classic-orm`/`drizzle-triggers`:** `raw-pg` and `pgcanon` explicitly emit `SET CONSTRAINTS ALL IMMEDIATE` before `ROLLBACK` so deferred constraint triggers are proven inside preview transactions, whereas `classic-orm` and `drizzle-triggers` rely on rollback alone.

---

## 3. Code Volume (LOC), Invariant Authorship Sites & `tsc --noEmit` Cost

All four baselines share the exact same **3,892 lines** of PostgreSQL 18 SQL migrations (`examples/anti-todo/sql/0001..0004`). TypeScript line counts (`wc -l`) and uncached `tsc --composite false --incremental false --noEmit --extendedDiagnostics` measurements:

| Metric | `classic-orm` (TypeORM) | `drizzle-triggers` (Drizzle) | `raw-pg` (Hand-written SQL) | `pgcanon` (`@pgcanon/kernel`) |
|---|---|---|---|---|
| **Schema / Contract / Policy Graph (TS LOC)** | 281 (`entities.ts`) | 278 (`schema.ts`) | 0 (implicit in SQL strings) | **1,897** (`examples/anti-todo/src/graph/*`: 17 tables + full RLS matrix + grants + definers + invariants) |
| **Envelope / Tx / Retries / Scope Glue (TS LOC)** | 331 (`envelope.ts`) | 336 (`envelope.ts`) | 529 (`envelope.ts` + `receipts.ts`) | **0** (owned by `@pgcanon/kernel`) |
| **Reads `R1–R5` (TS LOC)** | 691 (`reads.ts`) | 699 (`reads.ts`) | 1,291 (`oracles/r1..r5.ts`) | **553** (`projections/read-projections.ts`) |
| **Writes `W0–W6` (TS LOC)** | 1,365 (`writes.ts`) | 1,375 (`writes.ts`) | 2,518 (`oracles/w0..w6.ts`) | **1,842** (`transitions/*.ts`) |
| **Port Adapter + Catalog Verifier (TS LOC)** | 108 (`index.ts`) | 155 (`index.ts`) | 147 (`oracles/index.ts` + `rosetta/raw-pg/src/index.ts`) | **328** (`rosetta/pgcanon/src/index.ts`) |
| **Operational TS LOC (excl. declarative Graph)** | 2,495 | 2,565 | 4,485 | **2,723** |
| **Total TS LOC (incl. declarative Graph)** | 2,776 | 2,843 | 4,485 | **4,620** |
| **Invariant Authorship Sites** | **3** (PG SQL + TS pre-checks/locks + TS error switches) | **3** (PG SQL + TS pre-checks/locks + TS meta-test) | **2–3** (PG SQL + manual TS SQL/locks + ad-hoc check) | **2, machine-checked** (PG SQL + single `Graph` verified by `verifySchema` & `emitCatalogGuards`) |
| **Uncached `tsc` Instantiations** | 5,156 (`0.23s` check) | **101,100** (`0.50s` check) | 316 adapter (`0.03s` check; shared in `examples/anti-todo`) | **4,829** adapter + **55,959** full `examples/anti-todo` (`0.11s` + `0.84s` check) |

**Honest engineering trade-off:**
- `pgcanon` does **not** win by hiding code behind reflection magic: its upfront `Graph` declaration is **1,897** LOC (down **-924** LOC from `2,821` after Wave A policy synthesizers shrunk `examples/anti-todo/src/graph/policies.ts` from `1,216` to **`292`** LOC), bringing total TS LOC to **4,620** — just **+135** lines above `raw-pg` (`4,485`) while explicitly encoding RLS, grants, definer signatures, and invariants that bare EntitySchema/Drizzle schemas omit.
- In return, `pgcanon` eliminates **100% of hand-written transaction/scope/retry/receipt envelope glue**, reduces operational read LOC (`553` vs. `691`–`1,291`), achieves **5/5** catalog-drift detection (vs. `0/5`–`3/5`), catches undeclared security-definer calls, `visibleTo` leaks, and `counterOnAnchor` writes before runtime, matches hand-written SQL round-trip parity (`76` with the explicit `W4` `export_seal` lock vs. `75` raw / `91` ORMs), and stays at **60.1% of Drizzle's TypeScript instantiations** even when counting the entire `examples/anti-todo` workspace (`60,788` vs. `101,100`).

---

## 4. Concrete Friction Discovered Implementing Fair ORM & Query-Builder Baselines

Building all four baselines without shortcuts exposed four concrete failure modes that explain why "post-ORM" teams still drift back to raw SQL glue:

1. **Drizzle 0.45.4 + Column-Level `INSERT` Grants (`42501 permission denied`):**
   Calling `db.insert(outboxMessages).values({ tenantId, topic, payloadJson })` emits **every table column** in the `INSERT` target list with `default` placeholders (`("tenant_id", "id", "topic", "payload_json", "status", ...)`). PostgreSQL evaluates column-level `INSERT` privileges against every listed column — even `DEFAULT` ones — throwing `42501` for `app_web` on `scope: 'sink'` tables with restricted column grants. `rosetta/drizzle-triggers` had to drop to a hand-written raw SQL 3-column `INSERT` for `outbox_messages`.
2. **TypeORM Timestamp Precision Loss, `UPDATE ... RETURNING` Tuple Unwrapping & Schema-Qualified Join Parsing:**
   - Default `pg`/TypeORM `timestamptz` hydration converts timestamps into millisecond-precision JS `Date` objects, silently destroying microsecond keyset cursors (`R4`) and `PgInstant` round-trip fidelity — forcing `rosetta/classic-orm` to bypass ORM hydration with explicit `app.canonical_instant(...)` SQL expressions.
   - `QueryRunner.query()` returns `[rows[], affectedCount]` on `UPDATE ... RETURNING` (unlike `SELECT`), requiring manual tuple unwrapping in `ormR5ClaimOutbox`.
   - `QueryBuilder.leftJoin("public.table", ...)` interprets the dot as `<alias>.<relation>`, throwing runtime metadata errors unless stripped to bare table names.
3. **Compile-Time / Load-Time Error Catching:**
   During Rosetta implementation, a typo referencing `app.prune_expired_webhooks` (real PG function: `app.prune_webhook_events`) failed **immediately at module load** in `rosetta/pgcanon` with `PGCANON_UNDECLARED_DEFINER_FN`, whereas `rosetta/drizzle-triggers` and `rosetta/classic-orm` both passed `tsc` cleanly and only failed later when hitting PostgreSQL (`42883`).
4. **Transaction & RLS Envelope Duplication:**
   Neither TypeORM nor Drizzle provides first-class operation-owned `BEGIN ISOLATION LEVEL ...`, `app.enter_*()` session-context binding, `40001`/`40P01` exponential retries, `25P02` rollback guards, or `57014`/`25P03`/`25P04` timeout classification. Both baselines had to hand-author ~260 lines of nearly identical `envelope.ts` plumbing around the library.
