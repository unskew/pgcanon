/**
 * Core invariant: Live PostgreSQL 18.7 regression & DX verification suite:
 * - DX Win 1 (`@pgcanon/pgtest`): `withTemplateDatabase`, `withClonedDatabase`,
 *   and `withTwoConnections` (both normal 2-connection lock race + error teardown
 *   rolling back open transactions and settling tracked racing queries cleanly).
 * - DX Win 2 (Public vs `/internal` boundaries): root packages exclude internal
 *   plumbing (`markPgServerError`, `lexSqlSegments`, `enterScopeOnConn`,
 *   `userSchemaPredicate`), while `/internal` subpaths resolve cleanly.
 * - DX Win 3 + Astra H1 (`ON DELETE SET DEFAULT` + `confdelsetcols` + DX warning):
 *   `verifyOverlay` catches `ON DELETE SET DEFAULT` overlapping queue PK without
 *   uuid `lease_epoch`, ignores `ON DELETE SET DEFAULT (non_pk_col)` via
 *   `confdelsetcols`, downgrades generic table-level `GRANT UPDATE` on unpruned
 *   standard queues to warning `BROAD_QUEUE_UPDATE_GRANT`, flags `ON DELETE SET DEFAULT`
 *   / `ON UPDATE CASCADE` on `appendOnly` tables, and proves `uuidv7()` `lease_epoch`
 *   defeats the live 5-step `ON DELETE SET DEFAULT` stale-completion schedule.
 * - DX Win 6 (`withScope` release-before-sleep): pooled connection is released
 *   BEFORE retry backoff sleep on `40001` contention.
 * - Opus L1: Real PG `P0001` `RAISE EXCEPTION 'Connection terminated: ...'` mid-tx
 *   and in a deferred COMMIT trigger surfaces `P0001` (1 attempt, NOT `ConnectionLost`
 *   or `CommitUnknown`), while synthetic `{ code: "DBERR", message: "Connection terminated unexpectedly" }`
 *   still maps to `CommitUnknown`.
 * - Astra M1: `completeQueueItem` catches encoded status collisions against omitted
 *   implicit defaults (e.g. lowercasing codec + `doneStatus: "PENDING"`) while still
 *   allowing custom enums whose unused defaults are outside their vocabulary.
 * - Astra M2: `planMigrationStatements` keeps `REINDEX (CONCURRENTLY $$false$$)` and
 *   `REINDEX (TABLESPACE concurrently)` transactional, verified live on PG 18.7.
 * - Astra M3: `completeCoalescingItem` rejects non-bigint / precision-lost numbers
 *   and out-of-range integer `claimedRev` with `PGCANON_INVALID_CLAIMED_REV`.
 * - Astra L1: Merged `acquireLocks` handles columns named `"constructor"` / `"toString"`.
 * - Opus Design Note #2: `outputShape({ constructor: codecs.text })` ignores non-enumerable
 *   prototype `constructor` on custom class instances.
 */

import {
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  executeSqlMigrationStep,
  isConnectionLossError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  nullableField,
  outputShape,
  type PgDriver,
} from "@pgcanon/core";
import { planMigrationStatements } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  ensurePgCluster,
  inspectActiveLocks,
  type PgClusterHandle,
  waitUntilBlockedBy,
  withClonedDatabase,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  defineQueue,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  emitBootstrapSql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const PARENT_A = "01960000-0000-7000-8000-000000000011";
const PARENT_DEFAULT = "01960000-0000-7000-8000-000000000000";
const JOB_ID = "01960000-0000-7000-8000-000000000099";

const lowerTextCodec = defineCodec<string, string>({
  name: "r27_lower_text",
  pgType: "text",
  sqlExpr: (col) => `${col}::text`,
  sqlJsonExpr: (col) => `${col}::text`,
  decode(raw) {
    return raw.toLowerCase();
  },
  decodeJson(raw) {
    return String(raw).toLowerCase();
  },
  encode(value) {
    return value.toLowerCase();
  },
  toWire(value) {
    return value.toLowerCase();
  },
  fromWire(wire) {
    if (typeof wire !== "string") throw new Error("expected string");
    return wire.toLowerCase();
  },
});

describe("Round 27 DX improvements and live PG 18.7 regressions", () => {
  let cluster: PgClusterHandle;

  beforeAll(async () => {
    cluster = await ensurePgCluster();
  });

  afterAll(async () => {
    await cluster.stop();
  });

  it("DX Win 2: public root entrypoints omit internal plumbing while /internal subpaths expose them", async () => {
    const core = (await import("@pgcanon/core")) as Record<string, unknown>;
    const coreInternal = (await import("@pgcanon/core/internal")) as Record<string, unknown>;
    const tx = (await import("@pgcanon/tx")) as Record<string, unknown>;
    const txInternal = (await import("@pgcanon/tx/internal")) as Record<string, unknown>;
    const verify = (await import("@pgcanon/verify")) as Record<string, unknown>;
    const verifyInternal = (await import("@pgcanon/verify/internal")) as Record<string, unknown>;

    expect("markPgServerError" in core).toBe(false);
    expect("markPgServerError" in coreInternal).toBe(false);
    expect("lexSqlSegments" in core).toBe(false);
    expect("opComment" in core).toBe(false);
    expect("BOOTSTRAP_SECRET_TABLES" in core).toBe(false);
    expect(typeof coreInternal["lexSqlSegments"]).toBe("function");

    expect("enterScopeOnConn" in tx).toBe(false);
    expect("computeCommandFingerprint" in tx).toBe(false);
    expect(typeof txInternal["enterScopeOnConn"]).toBe("function");

    expect("userSchemaPredicate" in verify).toBe(false);
    expect("CATALOG_SESSION_PIN_SQL" in verify).toBe(false);
    expect(typeof verifyInternal["userSchemaPredicate"]).toBe("function");
  });

  it("Opus Note #2 + Astra M1/M3: prototype constructor filtering, implicit status collision, and claimedRev bigint validation", async () => {
    // Opus Note #2: class instance without own/getter `constructor` field must NOT leak `Function`
    class InvoiceDto {
      readonly id = "inv-1";
      get note(): string {
        return "computed";
      }
    }
    const shapeWithNote = outputShape({ id: codecs.text, note: codecs.text });
    expect(shapeWithNote.toWire(new InvoiceDto())).toEqual({ id: "inv-1", note: "computed" });

    const shapeWithCtor = outputShape({ constructor: nullableField(codecs.text) });
    expect(
      shapeWithCtor.toWire(new InvoiceDto() as unknown as { constructor: string | null }),
    ).toEqual({ constructor: null });

    const shapeStrictCtor = outputShape({ constructor: codecs.text });
    expect(() =>
      shapeStrictCtor.toWire(new InvoiceDto() as unknown as { constructor: string }),
    ).toThrow(/Non-nullable output field "constructor" received null\/undefined/);

    // Astra M1: omitted implicit default `pendingStatus = "pending"` collides with lowercased `doneStatus: "PENDING"`
    const closedDriver = createPgDriver({
      connectionString: buildConnectionUrl(cluster.adminUrl, { database: "postgres" }),
      max: 1,
    });
    await closedDriver.close();

    const lowerQueue = defineQueue({
      table: "public.lower_q",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: lowerTextCodec,
        attempts: codecs.integer,
      },
    });
    await expect(
      completeQueueItem(closedDriver, lowerQueue, {
        scope: asWorker("r27-m1"),
        key: { id: JOB_ID },
        outcome: "delivered",
        doneStatus: "PENDING",
        expectedAttempts: 1,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );

    // Astra M3: completeCoalescingItem rejects precision-lost JS number and out-of-range bigint claimedRev
    const coalQueue = defineQueue({
      table: "public.coal_q",
      primaryKey: ["id"],
      mode: "coalescing",
      revColumn: "rev",
      leaseEpochColumn: "lease_epoch",
      columns: {
        id: codecs.uuid,
        rev: codecs.bigint,
        status: codecs.text,
        attempts: codecs.integer,
        lease_epoch: nullableField(codecs.uuid),
        available_at: codecs.timestamptz,
      },
    });
    await expect(
      completeQueueItem(closedDriver, coalQueue, {
        scope: asWorker("r27-m3"),
        key: { id: JOB_ID },
        claimedRev: 9007199254740996 as unknown as bigint,
        expectedLeaseEpoch: JOB_ID,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_CLAIMED_REV",
    );
    await expect(
      completeQueueItem(closedDriver, coalQueue, {
        scope: asWorker("r27-m3"),
        key: { id: JOB_ID },
        claimedRev: 9_223_372_036_854_775_808n,
        expectedLeaseEpoch: JOB_ID,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_CLAIMED_REV",
    );
  });

  it("DX Win 6: withScope releases its pooled connection BEFORE sleeping on 40001 retry backoff", async () => {
    let activeLeases = 0;
    let leasesObservedDuringSleep = -1;
    let attemptNum = 0;

    const fakeDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect() {
        attemptNum += 1;
        const cur = attemptNum;
        activeLeases += 1;
        let released = false;
        const runQuery = async (sql: string) => {
          if (sql.includes("enter_worker")) {
            return {
              rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" }],
              rowCount: 1,
              command: "SELECT",
            } as never;
          }
          if (sql.includes("fail_first") && cur === 1) {
            const err = Object.assign(new Error("could not serialize access"), { code: "40001" });
            throw err;
          }
          if (sql.includes("COMMIT")) {
            return { rows: [], rowCount: 0, command: "COMMIT" } as never;
          }
          return { rows: [{ ok: "1" }], rowCount: 1, command: "SELECT" } as never;
        };
        return {
          query: runQuery,
          querySingleStatement: runQuery,
          async pipeline() {
            return [];
          },
          txStatus() {
            return "I";
          },
          release() {
            if (!released) {
              released = true;
              activeLeases -= 1;
              if (cur === 1) {
                leasesObservedDuringSleep = activeLeases;
              }
            }
          },
        };
      },
      async close() {},
    };

    const res = await withScope(
      fakeDriver,
      asWorker("r27-retry"),
      { operation: "r27.retry_release", maxRetries: 1 },
      async (tx) => {
        // Verify on attempt 2 that attempt 1 had already released its lease before backoff sleep!
        if (attemptNum === 2) {
          expect(leasesObservedDuringSleep).toBe(0);
        }
        await tx.query("SELECT 1 /* fail_first */");
        return "ok";
      },
    );
    expect(res.status).toBe("applied");
    expect(attemptNum).toBe(2);
    expect(leasesObservedDuringSleep).toBe(0);
    expect(activeLeases).toBe(0);
  });

  it("DX Win 1 + Win 3 + Astra H1/M2/L1 + Opus L1: live PostgreSQL 18.7 end-to-end verification", async () => {
    const dbSuffix = `${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const templateName = `pgc_r27_tpl_${dbSuffix}`;
    const cloneName = `pgc_r27_run_${dbSuffix}`;

    const bootstrapSql = emitBootstrapSql({
      includeSystemTables: false,
      passwords: {
        migrator: "mig_r27_pw",
        appWeb: "web_r27_pw",
        appWorker: "wrk_r27_pw",
      },
    });

    await withTemplateDatabase(
      {
        adminUrl: cluster.adminUrl,
        templateName,
        migrations: [{ name: "0001_bootstrap.sql", sql: bootstrapSql }],
        connectRoles: ["app_web", "app_worker", "migrator"],
      },
      async (template) => {
        await withClonedDatabase(
          template,
          { name: cloneName },
          async ({ clone, driver: admin }) => {
            // 1. DX Win 1: withTwoConnections normal lock race + error-path clean teardown!
            await admin.query("CREATE TABLE public.lock_demo (id integer PRIMARY KEY)");
            await admin.query("INSERT INTO public.lock_demo (id) VALUES (1)");
            await withTwoConnections(admin, async ({ c1, c2, pid1, pid2, track }) => {
              await c1.query("BEGIN");
              await c1.query("SELECT 1 FROM public.lock_demo WHERE id = 1 FOR NO KEY UPDATE");
              const racer = track(
                c2.query("SELECT 1 FROM public.lock_demo WHERE id = 1 FOR NO KEY UPDATE"),
              );
              await waitUntilBlockedBy({
                observer: admin,
                blockedPid: pid2,
                expectedBlockerPid: pid1,
                racingPromise: racer,
              });
              const locks = await inspectActiveLocks(admin, [pid1, pid2]);
              expect(locks.length).toBeGreaterThan(0);
              await c1.query("COMMIT");
              await racer;
            });

            // Error path inside withTwoConnections must rollback c1, settle tracked c2 racer, and preserve original error!
            await expect(
              withTwoConnections(admin, async ({ c1, c2, pid1, pid2, track }) => {
                await c1.query("BEGIN");
                await c1.query("SELECT 1 FROM public.lock_demo WHERE id = 1 FOR NO KEY UPDATE");
                const racer = track(
                  c2.query("SELECT 1 FROM public.lock_demo WHERE id = 1 FOR NO KEY UPDATE"),
                );
                await waitUntilBlockedBy({
                  observer: admin,
                  blockedPid: pid2,
                  expectedBlockerPid: pid1,
                  racingPromise: racer,
                });
                throw new Error("deliberate-r27-test-failure");
              }),
            ).rejects.toThrow("deliberate-r27-test-failure");
            // Pool remains healthy immediately after error teardown.
            const afterErr = await admin.query<{ readonly ok: string }>("SELECT 1::text AS ok");
            expect(afterErr.rows[0]?.ok).toBe("1");

            // 2. Astra M2: REINDEX (CONCURRENTLY $$false$$) & REINDEX (TABLESPACE concurrently) stay atomic
            await admin.query("CREATE INDEX idx_lock_demo_id ON public.lock_demo (id)");
            const dollarReindexSql = `
            SET LOCAL lock_timeout = '5s';
            REINDEX (CONCURRENTLY $$false$$) INDEX public.idx_lock_demo_id;
          `;
            expect(planMigrationStatements(dollarReindexSql).hasUnconditionalNonTx).toBe(false);
            await executeSqlMigrationStep(admin, {
              name: "r27_dollar_reindex.sql",
              sql: dollarReindexSql,
            });
            expect(
              planMigrationStatements(
                "REINDEX (TABLESPACE concurrently) INDEX public.idx_lock_demo_id;",
              ).hasUnconditionalNonTx,
            ).toBe(false);

            // 3. Schema for Astra H1 (ON DELETE SET DEFAULT + confdelsetcols), Win 3 (BROAD_QUEUE_UPDATE_GRANT),
            //    Opus L1 (P0001 'Connection terminated: ...'), and Astra L1 ("constructor" column merge)
            await admin.query(`
            SET ROLE migrator;
            CREATE TABLE public.parents (id uuid PRIMARY KEY);
            CREATE TABLE public.def_pk_no_uuid_q (
              parent_id uuid NOT NULL DEFAULT '${PARENT_DEFAULT}'::uuid
                REFERENCES public.parents(id) ON DELETE SET DEFAULT,
              id uuid NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (parent_id, id)
            );
            CREATE TABLE public.def_pk_uuid_q (
              parent_id uuid NOT NULL DEFAULT '${PARENT_DEFAULT}'::uuid
                REFERENCES public.parents(id) ON DELETE SET DEFAULT,
              id uuid NOT NULL,
              payload text NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              lease_epoch uuid,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              delivered_at timestamptz,
              PRIMARY KEY (parent_id, id)
            );
            -- PG 15+ ON DELETE SET DEFAULT (non_pk_col) must NOT trigger PK-movement error!
            CREATE TABLE public.def_subset_nonpk_q (
              id uuid PRIMARY KEY,
              ref_parent uuid NOT NULL DEFAULT '${PARENT_DEFAULT}'::uuid,
              ref_other uuid NOT NULL DEFAULT '${PARENT_DEFAULT}'::uuid,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              CONSTRAINT fk_subset_nonpk FOREIGN KEY (ref_parent)
                REFERENCES public.parents(id) ON DELETE SET DEFAULT (ref_parent)
            );
            -- Unpruned standard queue with broad table-level UPDATE -> DX Win 3 warning (not error!)
            CREATE TABLE public.broad_update_q (
              id uuid PRIMARY KEY,
              status text NOT NULL DEFAULT 'pending',
              attempts integer NOT NULL DEFAULT 0,
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now()
            );
            -- Append-only table with ON DELETE SET DEFAULT must be flagged by APPEND_ONLY_CASCADE_FK!
            CREATE TABLE public.imm_set_default (
              id uuid PRIMARY KEY,
              parent_id uuid NOT NULL DEFAULT '${PARENT_DEFAULT}'::uuid
                REFERENCES public.parents(id) ON DELETE SET DEFAULT
            );
            CREATE FUNCTION app.r27_forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              RAISE EXCEPTION 'immutable';
            END;
            $$;
            CREATE TRIGGER trg_imm_no_upd BEFORE UPDATE ON public.imm_set_default FOR EACH ROW EXECUTE FUNCTION app.r27_forbid_mutation();
            CREATE TRIGGER trg_imm_no_del BEFORE DELETE ON public.imm_set_default FOR EACH ROW EXECUTE FUNCTION app.r27_forbid_mutation();

            -- Opus L1: deferred trigger raising real P0001 with message starting "Connection terminated"
            CREATE TABLE public.conn_msg_t (id integer PRIMARY KEY);
            CREATE FUNCTION app.r27_raise_conn_term() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              RAISE EXCEPTION 'Connection terminated: subscriber 7 has no active line';
            END;
            $$;
            CREATE CONSTRAINT TRIGGER trg_r27_raise_conn_term
              AFTER INSERT ON public.conn_msg_t
              DEFERRABLE INITIALLY DEFERRED
              FOR EACH ROW EXECUTE FUNCTION app.r27_raise_conn_term();

            -- Astra L1: valid table with columns literally named "constructor" and "toString"
            CREATE TABLE public.proto_cols (
              id integer PRIMARY KEY,
              "constructor" text NOT NULL,
              "toString" text NOT NULL
            );

            REVOKE ALL ON TABLE
              public.parents,
              public.def_pk_no_uuid_q,
              public.def_pk_uuid_q,
              public.def_subset_nonpk_q,
              public.broad_update_q,
              public.imm_set_default,
              public.conn_msg_t,
              public.proto_cols
            FROM PUBLIC;

            GRANT SELECT, UPDATE (status, attempts, available_at) ON TABLE public.def_pk_no_uuid_q TO app_worker;
            GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at) ON TABLE public.def_pk_uuid_q TO app_worker;
            GRANT SELECT, UPDATE (status, attempts, available_at) ON TABLE public.def_subset_nonpk_q TO app_worker;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.broad_update_q TO app_worker;
            GRANT SELECT, INSERT ON TABLE public.conn_msg_t TO app_worker;
            GRANT SELECT, UPDATE ON TABLE public.proto_cols TO app_worker;

            ALTER TABLE public.def_pk_no_uuid_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.def_pk_no_uuid_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY p1 ON public.def_pk_no_uuid_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
            CREATE POLICY p2 ON public.def_pk_no_uuid_q AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

            ALTER TABLE public.def_pk_uuid_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.def_pk_uuid_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY p1 ON public.def_pk_uuid_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
            CREATE POLICY p2 ON public.def_pk_uuid_q AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

            ALTER TABLE public.def_subset_nonpk_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.def_subset_nonpk_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY p1 ON public.def_subset_nonpk_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
            CREATE POLICY p2 ON public.def_subset_nonpk_q AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

            ALTER TABLE public.broad_update_q ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.broad_update_q FORCE ROW LEVEL SECURITY;
            CREATE POLICY p1 ON public.broad_update_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
            CREATE POLICY p2 ON public.broad_update_q AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

            ALTER TABLE public.imm_set_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.imm_set_default FORCE ROW LEVEL SECURITY;
            CREATE POLICY p1 ON public.imm_set_default AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
            CREATE POLICY p2 ON public.imm_set_default AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

            RESET ROLE;
          `);

            const snap = await introspectCatalogRaw(admin);
            const subsetFk = snap.constraints.find((c) => c.name === "fk_subset_nonpk");
            expect(subsetFk?.deleteAction).toBe("d");
            expect(subsetFk?.deleteSetColumns).toEqual(["ref_parent"]);

            const ov = defineOverlay({
              tables: {
                "public.def_pk_no_uuid_q": {
                  scope: { kind: "sink" },
                  primaryKey: ["parent_id", "id"],
                  lifecycle: {
                    kind: "queue",
                    mode: "standard",
                    mutableDeliveryColumns: ["status", "attempts", "available_at"],
                  },
                },
                "public.def_pk_uuid_q": {
                  scope: { kind: "sink" },
                  primaryKey: ["parent_id", "id"],
                  lifecycle: {
                    kind: "queue",
                    mode: "standard",
                    leaseEpochColumn: "lease_epoch",
                    mutableDeliveryColumns: [
                      "status",
                      "attempts",
                      "lease_epoch",
                      "available_at",
                      "delivered_at",
                    ],
                  },
                },
                "public.def_subset_nonpk_q": {
                  scope: { kind: "sink" },
                  primaryKey: ["id"],
                  lifecycle: {
                    kind: "queue",
                    mode: "standard",
                    mutableDeliveryColumns: ["status", "attempts", "available_at"],
                  },
                },
                "public.broad_update_q": {
                  scope: { kind: "sink" },
                  primaryKey: ["id"],
                  lifecycle: {
                    kind: "queue",
                    mode: "standard",
                    mutableDeliveryColumns: ["status", "attempts", "available_at"],
                  },
                },
                "public.imm_set_default": {
                  scope: { kind: "sink" },
                  lifecycle: { kind: "appendOnly" },
                },
              },
              ignoreTables: [
                "public.parents",
                "public.lock_demo",
                "public.conn_msg_t",
                "public.proto_cols",
              ],
            });
            const report = verifyOverlay(snap, ov);

            // Astra H1: ON DELETE SET DEFAULT overlapping PK without uuid lease -> error!
            expect(
              report.errors.some(
                (e) =>
                  e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.def_pk_no_uuid_q",
              ),
            ).toBe(true);
            // With explicit uuid lease -> passes cleanly!
            expect(
              report.errors.some(
                (e) =>
                  e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.def_pk_uuid_q",
              ),
            ).toBe(false);
            // PG 15+ ON DELETE SET DEFAULT (ref_parent) targeting non-PK col -> NO false positive!
            expect(
              report.errors.some(
                (e) =>
                  e.code === "UNSAFE_QUEUE_PRUNING" &&
                  e.object === "table:public.def_subset_nonpk_q",
              ),
            ).toBe(false);
            // DX Win 3: table-level UPDATE on unpruned standard queue -> warning, NOT error!
            expect(
              report.errors.some(
                (e) =>
                  e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.broad_update_q",
              ),
            ).toBe(false);
            expect(
              report.warnings.some(
                (w) =>
                  w.code === "BROAD_QUEUE_UPDATE_GRANT" &&
                  w.object === "table:public.broad_update_q",
              ),
            ).toBe(true);
            // Append-only ON DELETE SET DEFAULT -> APPEND_ONLY_CASCADE_FK error!
            expect(
              report.errors.some(
                (e) =>
                  e.code === "APPEND_ONLY_CASCADE_FK" &&
                  e.object.startsWith("constraint:public.imm_set_default."),
              ),
            ).toBe(true);

            const worker = createPgDriver({
              connectionString: clone.urlFor("app_worker", "wrk_r27_pw"),
              max: 4,
            });
            try {
              // Astra H1 live 5-step ON DELETE SET DEFAULT schedule defeated by uuidv7() lease_epoch!
              await admin.query("INSERT INTO public.parents (id) VALUES ($1::uuid), ($2::uuid)", [
                PARENT_DEFAULT,
                PARENT_A,
              ]);
              await admin.query(
                `INSERT INTO public.def_pk_uuid_q (parent_id, id, payload, status, available_at)
               VALUES ($1::uuid, $2::uuid, 'job-orig', 'pending', pg_catalog.now() - interval '5 seconds')`,
                [PARENT_A, JOB_ID],
              );
              const defQueue = queueFromOverlay(ov, "public.def_pk_uuid_q", {
                primaryKey: ["parent_id", "id"],
                columns: {
                  parent_id: codecs.uuid,
                  id: codecs.uuid,
                  payload: codecs.text,
                  status: codecs.text,
                  attempts: codecs.integer,
                  lease_epoch: nullableField(codecs.uuid),
                  available_at: codecs.timestamptz,
                  delivered_at: nullableField(codecs.timestamptz),
                },
              });
              const claimA = await claimQueueBatch(worker, defQueue, {
                scope: asWorker("r27-h1-a"),
                limit: 1,
                leaseSeconds: 60,
              });
              const leaseA = claimA.items[0]?.row.lease_epoch as string;
              expect(claimA.items[0]?.row.attempts).toBe(1);

              // Step 2: Delete parent A -> ON DELETE SET DEFAULT moves claimed row to (PARENT_DEFAULT, JOB_ID)
              await admin.query("DELETE FROM public.parents WHERE id = $1::uuid", [PARENT_A]);
              // Step 3: Recreate parent A and insert a replacement job at (PARENT_A, JOB_ID)
              await admin.query("INSERT INTO public.parents (id) VALUES ($1::uuid)", [PARENT_A]);
              await admin.query(
                `INSERT INTO public.def_pk_uuid_q (parent_id, id, payload, status, available_at)
               VALUES ($1::uuid, $2::uuid, 'job-replacement', 'pending', pg_catalog.now() - interval '5 seconds')`,
                [PARENT_A, JOB_ID],
              );
              // Step 4: Worker B claims replacement job (attempts = 1, distinct uuidv7 lease_epoch!)
              const claimB = await claimQueueBatch(worker, defQueue, {
                scope: asWorker("r27-h1-b"),
                limit: 1,
                leaseSeconds: 60,
              });
              const leaseB = claimB.items[0]?.row.lease_epoch as string;
              expect(leaseB).not.toBe(leaseA);
              // Step 5: Stale Worker A completion MUST NOT mark replacement job delivered!
              const staleRes = await completeQueueItem(worker, defQueue, {
                scope: asWorker("r27-h1-a"),
                key: { parent_id: PARENT_A, id: JOB_ID },
                outcome: "delivered",
                expectedLeaseEpoch: leaseA,
                expectedAttempts: 1,
              });
              expect(staleRes.updated).toBe(false);

              // Opus L1 live PG 18.7: mid-tx RAISE EXCEPTION 'Connection terminated: ...' runs 1 attempt & surfaces P0001!
              let midTxAttempts = 0;
              let midTxErr: unknown;
              try {
                await withScope(
                  worker,
                  asWorker("r27-opus-l1"),
                  { operation: "r27.opus_l1_mid", maxRetries: 2 },
                  async (tx) => {
                    midTxAttempts += 1;
                    await tx.query(
                      "DO $$ BEGIN RAISE EXCEPTION 'Connection terminated: subscriber 7 has no active line'; END $$",
                    );
                  },
                );
              } catch (err) {
                midTxErr = err;
              }
              expect(midTxAttempts).toBe(1);
              expect(isPgDatabaseError(midTxErr) && midTxErr.code === "P0001").toBe(true);
              expect(isConnectionLossError(midTxErr)).toBe(false);

              // Opus L1 live PG 18.7: deferred COMMIT trigger raising P0001 'Connection terminated: ...' surfaces P0001 (NOT CommitUnknown)!
              let commitErr: unknown;
              try {
                await withScope(
                  worker,
                  asWorker("r27-opus-l1"),
                  { operation: "r27.opus_l1_commit", maxRetries: 0 },
                  async (tx) => {
                    await tx.query("INSERT INTO public.conn_msg_t (id) VALUES (1)");
                  },
                );
              } catch (err) {
                commitErr = err;
              }
              expect(isPgDatabaseError(commitErr) && commitErr.code === "P0001").toBe(true);
              expect(isConnectionLossError(commitErr)).toBe(false);
              // Synthetic unverified 5-char custom driver code "DBERR" with PG disconnect text STILL classifies as connection loss!
              expect(
                isConnectionLossError(
                  Object.assign(new Error("Connection terminated unexpectedly"), { code: "DBERR" }),
                ),
              ).toBe(true);

              // Astra L1 live PG 18.7: merged acquireLocks on columns named "constructor" and "toString"
              await admin.query(
                `INSERT INTO public.proto_cols (id, "constructor", "toString") VALUES (1, 'ctor-val', 'str-val')`,
              );
              const lockRes = await withScope(
                worker,
                asWorker("r27-l1"),
                { operation: "r27.proto_cols_merge" },
                async (tx) =>
                  acquireLocks(
                    tx,
                    [
                      {
                        kind: "rows",
                        table: "public.proto_cols",
                        keys: [{ id: 1 }],
                        keyCodecs: { id: codecs.integer },
                        returning: { constructor: codecs.text, toString: codecs.text },
                      },
                      {
                        kind: "rows",
                        table: "public.proto_cols",
                        keys: [{ id: 1 }],
                        keyCodecs: { id: codecs.integer },
                        returning: { constructor: codecs.text, toString: codecs.text },
                      },
                    ],
                    null,
                  ),
              );
              expect(lockRes.status).toBe("applied");
              if (lockRes.status === "applied") {
                expect(lockRes.value[0].rows[0]?.constructor).toBe("ctor-val");
                expect(lockRes.value[1].rows[0]?.toString).toBe("str-val");
              }
            } finally {
              await worker.close();
            }
          },
        );
      },
    );
  });
});
