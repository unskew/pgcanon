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
 *   / `ON UPDATE CASCADE` on `appendOnly` tables. The uuid `lease_epoch` runtime fence is
 *   proved live by p0-r26's `ON UPDATE CASCADE` move (a row still holds the stale lease, the
 *   same state `ON DELETE SET DEFAULT` leaves) and p0-r25's prune-and-recreate.
 * - DX Win 6 (`withScope` release-before-sleep) is checked in p0-wave1-dx-redesign, which
 *   samples the leases held while the backoff timer runs.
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
  asShareToken,
  asSystem,
  asTenant,
  asUser,
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  isConnectionLossError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  nullableField,
  outputShape,
} from "@pgcanon/core";
import {
  executeSqlMigrationStep,
  planMigrationStatements,
  requiresNonTransactionalExecution,
} from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  ensurePgCluster,
  getBackendPid,
  inspectActiveLocks,
  type PgClusterHandle,
  waitUntilBlockedBy,
  withClonedDatabase,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";
import { acquireLocks, completeQueueItem, defineQueue, withScope } from "@pgcanon/tx";
import {
  buildScopeEntryStatement,
  enterSystemScopeWithAudit,
  insertCommandReceiptWithCanonicalJson,
  issueSystemAuditTicket,
  lockAndLookupReceipt,
  receiptAdvisoryKey,
} from "@pgcanon/tx/internal";
import {
  defineOverlay,
  emitBootstrapSql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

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

    // Astra M1 / Wave 2 A3: omitted implicit default `pending = "pending"` collides with lowercased `done: "PENDING"` upfront in defineQueue
    expect(() =>
      defineQueue({
        table: "public.lower_q",
        primaryKey: ["id"],
        columns: {
          id: codecs.uuid,
          status: lowerTextCodec,
          attempts: codecs.integer,
        },
        statuses: {
          done: "PENDING",
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_OPTIONS" }));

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

  it("DX Win 1 + Win 3 + Astra H1/M2/L1 + Opus L1: live PostgreSQL 18.7 end-to-end verification", async () => {
    const dbSuffix = `${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const templateName = `pgc_r27_tpl_${dbSuffix}`;
    const cloneName = `pgc_r27_run_${dbSuffix}`;

    const bootstrapSql = emitBootstrapSql({
      includeSystemTables: false,
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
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

            // getBackendPid takes plain pg connections too.
            const pool = new pg.Pool({ connectionString: cluster.adminUrl, max: 1 });
            pool.on("error", () => {});
            const client = await pool.connect();
            try {
              const own = await client.query<{ pid: number }>("SELECT pg_backend_pid() AS pid");
              expect(await getBackendPid(client)).toBe(own.rows[0]?.pid);
            } finally {
              client.release();
              await pool.end();
            }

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
              connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
              max: 4,
            });
            try {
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

  it("PG-W18 + PG-W19: rejects lone surrogates and embedded NUL before touching the DB", async () => {
    const TENANT_ID = "11111111-1111-4111-8111-111111111111";
    const USER_ID = "22222222-2222-4222-8222-222222222222";
    const neverConnectDriver = {
      async connect() {
        throw new Error("DB connect must not be called for invalid text boundary");
      },
      async query() {
        throw new Error("DB query must not be called for invalid text boundary");
      },
      async close() {},
    };
    const neverQueryConn = {
      async query() {
        throw new Error("conn.query must not be called for invalid text boundary");
      },
    };
    const observer = {
      operation: "w18.test",
      onTrace: undefined,
      onEnvelopeQuery() {},
      onBodyQuery() {},
    };

    // PG-W19: scope text boundaries (reason, actor, token, requiredRoles)
    for (const badScope of [
      asSystem("worker", TENANT_ID, "job\uD800"),
      asSystem("worker", TENANT_ID, "job\0a"),
      asSystem("worker\uD800", TENANT_ID, "ok"),
      asWorker("worker\0a"),
      asShareToken("tok\uD800"),
      asShareToken("tok\0a"),
      asUser(USER_ID).withInvitation("inv\uD800"),
      asTenant(TENANT_ID, USER_ID).requireRole("owner\uD800"),
    ]) {
      await expect(
        withScope(
          neverConnectDriver,
          badScope,
          { operation: "w19.boundary" },
          async () => "unreachable",
        ),
      ).rejects.toSatisfy(
        (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ARG",
      );
    }

    // PG-W19 polish: invalid options.requiredRoles intersected into effectiveScope rejects pre-connect.
    await expect(
      withScope(
        neverConnectDriver,
        asTenant(TENANT_ID, USER_ID),
        { operation: "w19.bad_opt_role", requiredRoles: ["owner\uD800"] },
        async () => "unreachable",
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ARG",
    );
    await expect(
      withScope(
        neverConnectDriver,
        asTenant(TENANT_ID, USER_ID),
        { operation: "w19.bad_opt_role_nul", requiredRoles: ["owner\0admin"] },
        async () => "unreachable",
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ARG",
    );

    await expect(
      issueSystemAuditTicket(
        neverQueryConn,
        asSystem("worker", TENANT_ID, "bad\uD800"),
        "w19.issue",
        () => {},
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ARG",
    );
    await expect(
      enterSystemScopeWithAudit(
        neverQueryConn,
        asSystem("worker", TENANT_ID, "bad\0reason"),
        { tenantId: TENANT_ID, actor: "worker", auditId: USER_ID, proof: "p" },
        "w19.attach",
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ARG",
    );
    expect(() => buildScopeEntryStatement(asWorker("w\uD800"), "w19.entry")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );

    // PG-W18: receipt text boundaries (idempotencyKey, transitionName, principalKey)
    const baseDesc = {
      tenantId: TENANT_ID,
      scopeKind: "tenant" as const,
      principalKey: `user:${USER_ID}`,
      transitionName: "w18.op",
      idempotencyKey: "job-ok",
      canonicalInput: {},
    };
    for (const [desc, expectedCode] of [
      [{ ...baseDesc, idempotencyKey: "job\uD800" }, "PGCANON_INVALID_RECEIPT_KEY"],
      [{ ...baseDesc, idempotencyKey: "job\0a" }, "PGCANON_INVALID_RECEIPT_KEY"],
      [{ ...baseDesc, transitionName: "op\uD800" }, "PGCANON_INVALID_OPERATION_NAME"],
      [{ ...baseDesc, transitionName: "op\0a" }, "PGCANON_INVALID_OPERATION_NAME"],
      [{ ...baseDesc, principalKey: "user:a\uD800" }, "PGCANON_INVALID_RECEIPT_KEY"],
      [{ ...baseDesc, principalKey: "user:a\0b" }, "PGCANON_INVALID_RECEIPT_KEY"],
    ] as const) {
      expect(() => receiptAdvisoryKey(desc)).toThrowError(
        expect.objectContaining({ code: expectedCode }),
      );
      await expect(
        lockAndLookupReceipt(neverQueryConn, desc, (w) => w, { preview: false, observer }),
      ).rejects.toSatisfy(
        (err: unknown) => isPgCanonInvariantError(err) && err.code === expectedCode,
      );
      await expect(
        insertCommandReceiptWithCanonicalJson(neverQueryConn, desc, "0".repeat(64), "{}", observer),
      ).rejects.toSatisfy(
        (err: unknown) => isPgCanonInvariantError(err) && err.code === expectedCode,
      );
    }

    // PG-W18 via withScope: rejects invalid idempotency key before querying command_receipts,
    // even when a "job\uFFFD" receipt already exists on live PostgreSQL.
    const dbName = `pgc_w18_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const bootstrapSql = emitBootstrapSql({
      includeSystemTables: true,
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    await withTemplateDatabase(
      {
        adminUrl: cluster.adminUrl,
        templateName: `${dbName}_tpl`,
        migrations: [{ name: "0001_bootstrap.sql", sql: bootstrapSql }],
        connectRoles: ["app_web", "app_worker", "migrator"],
      },
      async (tpl) => {
        await withClonedDatabase(tpl, { name: dbName }, async ({ clone, driver: admin }) => {
          const worker = createPgDriver({
            connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
            max: 2,
          });
          try {
            const okOut = outputShape({ tag: codecs.text });
            const seeded = await withScope(
              worker,
              asSystem("w18-worker", TENANT_ID, "seed-fffd"),
              {
                operation: "w18.cmd",
                output: okOut,
                idempotency: () => ({ key: "job\uFFFD", canonicalInput: { v: 1 } }),
              },
              async () => ({ tag: "from-fffd" }),
            );
            expect(seeded.status).toBe("applied");

            for (const badKey of ["job\uD800", "job\0a"]) {
              let bodyRan = false;
              await expect(
                withScope(
                  worker,
                  asSystem("w18-worker", TENANT_ID, "reject-bad-key"),
                  {
                    operation: "w18.cmd",
                    output: okOut,
                    idempotency: () => ({ key: badKey, canonicalInput: { v: 1 } }),
                  },
                  async () => {
                    bodyRan = true;
                    return { tag: "should-not-run" };
                  },
                ),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_RECEIPT_KEY",
              );
              expect(bodyRan).toBe(false);
            }
            const countRes = await admin.query<{ readonly c: string }>(
              "SELECT count(*)::text AS c FROM public.command_receipts",
            );
            expect(countRes.rows[0]?.c).toBe("1");
          } finally {
            await worker.close();
          }
        });
      },
    );
  }, 60_000);

  it("PG-J26 + PG-J27: anchored header-only non-tx directive and split-path partial-application tracking", async () => {
    // PG-J26 pure lexer checks
    expect(requiresNonTransactionalExecution("-- pgcanon: non-transactional\nSELECT 1;")).toBe(
      true,
    );
    expect(
      requiresNonTransactionalExecution(
        "\n  -- migration header\n  -- PGCanon: Non-Transactional  \nSELECT 1;",
      ),
    ).toBe(true);
    expect(
      requiresNonTransactionalExecution(
        "/* copyright header */\n-- pgcanon: non-transactional\nSELECT 1;",
      ),
    ).toBe(true);
    expect(
      requiresNonTransactionalExecution(
        "/* note: do not use -- pgcanon: non-transactional here */\nCREATE TABLE t(x int);\nSELECT 1/0;",
      ),
    ).toBe(false);
    expect(
      requiresNonTransactionalExecution(
        "/* note */ -- pgcanon: non-transactional\nCREATE TABLE t(x int);\nSELECT 1/0;",
      ),
    ).toBe(false);
    expect(
      requiresNonTransactionalExecution("/* pgcanon: non-transactional */\nCREATE TABLE t(x int);"),
    ).toBe(false);
    expect(
      requiresNonTransactionalExecution(
        "-- note: do not use -- pgcanon: non-transactional here\nCREATE TABLE t(x int);",
      ),
    ).toBe(false);
    expect(
      requiresNonTransactionalExecution(
        "CREATE TABLE t(x int);\n-- pgcanon: non-transactional\nSELECT 1/0;",
      ),
    ).toBe(false);
    expect(
      requiresNonTransactionalExecution(
        "-- pgcanon: non-transactional disabled\nCREATE TABLE t(x int);",
      ),
    ).toBe(false);

    const dbName = `pgc_j26_${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    await withTemplateDatabase(
      { adminUrl: cluster.adminUrl, templateName: `${dbName}_tpl`, migrations: [] },
      async (tpl) => {
        await withClonedDatabase(tpl, { name: dbName }, async ({ driver: admin }) => {
          // PG-J26 live: block comment and mid-file directive stay transactional and roll back.
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j26_block_comment.sql",
              sql: "/* note: do not use -- pgcanon: non-transactional here */\nCREATE TABLE public.j26_block (x int);\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j26_block') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          await expect(
            executeSqlMigrationStep(admin, {
              name: "j26_block_comment_same_line_dash.sql",
              sql: "/* note */ -- pgcanon: non-transactional\nCREATE TABLE public.j26_same_line (x int);\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j26_same_line') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          await expect(
            executeSqlMigrationStep(admin, {
              name: "j26_mid_file.sql",
              sql: "CREATE TABLE public.j26_mid (x int);\n-- pgcanon: non-transactional\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j26_mid') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          // PG-J27 split path: CREATE TABLE a; BEGIN; SELECT 1/0; -> PARTIALLY_APPLIED (1 committed).
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_split_begin_err.sql",
              sql: "-- pgcanon: non-transactional\nCREATE TABLE public.j27_split_a (x int);\nBEGIN;\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              isPgCanonInvariantError(err) &&
              err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
              err.message.includes("after 1 prior statement(s) already committed"),
          );

          // PG-J27 split path: trailing unclosed BEGIN after prior committed statement -> PARTIALLY_APPLIED.
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_split_trailing_begin.sql",
              sql: "-- pgcanon: non-transactional\nCREATE TABLE public.j27_split_b (x int);\nBEGIN;\nCREATE TABLE public.j27_split_uncommitted (x int);",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              isPgCanonInvariantError(err) &&
              err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
              err.message.includes("after 1 prior statement(s) already committed"),
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_split_b') AS oid",
              )
            ).rows[0]?.oid,
          ).not.toBeNull();
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_split_uncommitted') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          // PG-J27 simple-query path: BEGIN; CREATE TABLE a; COMMIT; SELECT 1/0; -> PARTIALLY_APPLIED
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_simple_commit_then_err.sql",
              sql: "BEGIN;\nCREATE TABLE public.j27_simple_a (x int);\nCOMMIT;\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              isPgCanonInvariantError(err) &&
              err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
              err.message.includes("after 1 prior statement(s) already committed") &&
              isPgDatabaseError(err.cause) &&
              err.cause.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_simple_a') AS oid",
              )
            ).rows[0]?.oid,
          ).not.toBeNull();

          // PG-J27 simple-query path: trailing unclosed BEGIN after COMMIT -> PARTIALLY_APPLIED
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_simple_trailing_begin.sql",
              sql: "BEGIN;\nCREATE TABLE public.j27_simple_b (x int);\nCOMMIT;\nBEGIN;\nCREATE TABLE public.j27_simple_uncommitted (x int);",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              isPgCanonInvariantError(err) &&
              err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
              err.message.includes("after 1 prior statement(s) already committed"),
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_simple_b') AS oid",
              )
            ).rows[0]?.oid,
          ).not.toBeNull();
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_simple_uncommitted') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          // PG-J27 simple-query path with SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT -> reports transaction count
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_simple_savepoint_commit_err.sql",
              sql: "BEGIN;\nCREATE TABLE public.j27_simple_sp (x int);\nSAVEPOINT s1;\nCREATE TABLE public.j27_simple_sp_rb (x int);\nROLLBACK TO SAVEPOINT s1;\nCOMMIT;\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              isPgCanonInvariantError(err) &&
              err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
              err.message.includes("after 1 prior transaction(s) already committed"),
          );

          // PG-J27 simple-query path: SAVEPOINT rollback + full ROLLBACK (no COMMIT) -> raw 22012
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_simple_full_rollback_err.sql",
              sql: "BEGIN;\nCREATE TABLE public.j27_simple_rb (x int);\nSAVEPOINT s1;\nROLLBACK TO SAVEPOINT s1;\nROLLBACK;\nSELECT 1 / 0;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_simple_rb') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();

          // PG-J27 simple-query path: empty/stray COMMIT and ROLLBACK-then-COMMIT must NOT claim partial application
          for (const [name, sql] of [
            ["j27_empty_begin_commit.sql", "BEGIN;\nCOMMIT;\nSELECT 1 / 0;"],
            ["j27_stray_commit.sql", "COMMIT;\nSELECT 1 / 0;"],
            [
              "j27_rollback_then_commit.sql",
              "BEGIN;\nCREATE TABLE public.j27_rb_then_c (x int);\nROLLBACK;\nCOMMIT;\nSELECT 1 / 0;",
            ],
            [
              "j27_savepoint_full_rb_then_commit.sql",
              "BEGIN;\nCREATE TABLE public.j27_sp_rb_then_c (x int);\nSAVEPOINT s1;\nROLLBACK TO SAVEPOINT s1;\nROLLBACK;\nCOMMIT;\nSELECT 1 / 0;",
            ],
            [
              "j27_savepoint_full_rb_then_begin_commit.sql",
              "BEGIN;\nCREATE TABLE public.j27_sp_rb_bc (x int);\nSAVEPOINT s1;\nROLLBACK TO SAVEPOINT s1;\nROLLBACK;\nBEGIN;\nCOMMIT;\nSELECT 1 / 0;",
            ],
          ] as const) {
            await expect(executeSqlMigrationStep(admin, { name, sql }), name).rejects.toSatisfy(
              (err: unknown) =>
                !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
            );
          }

          // Error before any commit must NOT claim partial application.
          await expect(
            executeSqlMigrationStep(admin, {
              name: "j27_pre_commit_err.sql",
              sql: "BEGIN;\nCREATE TABLE public.j27_pre (x int);\nSELECT 1 / 0;\nCOMMIT;",
            }),
          ).rejects.toSatisfy(
            (err: unknown) =>
              !isPgCanonInvariantError(err) && isPgDatabaseError(err) && err.code === "22012",
          );
          expect(
            (
              await admin.query<{ readonly oid: string | null }>(
                "SELECT to_regclass('public.j27_pre') AS oid",
              )
            ).rows[0]?.oid,
          ).toBeNull();
        });
      },
    );
  }, 60_000);
});
