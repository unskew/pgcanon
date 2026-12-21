/**
 * Round 26 pre-publish audit regression tests (live PostgreSQL 18.7):
 * - Astra H1: `verifyOverlay` rejects queues that rely on an implicit physical `lease_epoch uuid`
 *   without explicitly declaring `lifecycle.leaseEpochColumn` in the `SemanticOverlay`, AND
 *   `claimQueueBatch` fails closed before `COMMIT` (`PGCANON_UNBOUND_LEASE_EPOCH_COLUMN`) if
 *   PostgreSQL has a physical `lease_epoch` column omitted from the runtime queue descriptor.
 * - Astra H2: `introspectCatalogRaw` captures `pg_constraint.confupdtype` (`updateAction`);
 *   `verifyOverlay` rejects queues with PK-mutating `ON UPDATE CASCADE`/`SET NULL`/`SET DEFAULT`
 *   or runtime PK `UPDATE` grants unless fenced by an explicitly declared `uuid` `leaseEpochColumn`,
 *   verified live on PG 18.7 with an `ON UPDATE CASCADE` identity move + stale completion.
 * - Astra H3 & L4 / Opus L2: Exact bounded DP catches joint intermediate multi-column tuple-width
 *   regressions (live PG 18.7 proof: 3 x `varchar(1500) STORAGE PLAIN` + `bigint DEFAULT 0` breaks
 *   real `INSERT` with `54000` and is rejected in `compatible` mode), and dropped-column remediation
 *   never falsely recommends `VACUUM FULL`.
 * - Astra M1: Arbitrary driver-synthesized 5-char codes (`code: "DBERR"`) with or without
 *   connection-loss messages classify as `CommitUnknown` on dispatched `COMMIT`, while real
 *   PostgreSQL server errors (including custom `RAISE EXCEPTION USING ERRCODE = 'MYAPP'` in a
 *   deferred trigger!) are branded at the wire boundary and classify as definitive rollbacks.
 * - Astra M2: Lifecycle status distinctness checks codec-canonicalized encoded values (e.g.
 *   uppercase vs lowercase UUID status spellings collide and fail closed before connecting).
 * - Astra M3: `splitTopLevelSqlStatements` / `planMigrationStatements` trim strictly PostgreSQL
 *   ASCII whitespace, preserving U+00A0 NBSP in unquoted PostgreSQL identifiers byte-for-byte
 *   (verified live on PG 18.7 comparing verbatim vs split execution).
 * - Astra L1 & Opus L1: `defineQueue` and `compileOverlayLock` reject non-enumerable codec-map
 *   properties; `outputShape` / `shape.object` preserve inherited custom class-instance DTO getters
 *   while refusing `Object.prototype` leakage.
 * - Astra L2: Materialized view `referencedTables` traverses >32 nested views (live 36-view chain
 *   on PG 18.7) via deduplicated `UNION` without silent depth truncation.
 */

import {
  asSystem,
  codecs,
  createPgDriver,
  executeSqlMigrationStep,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  shape,
} from "@pgcanon/core";
import { planMigrationStatements } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  claimQueueBatch,
  compileOverlayLock,
  completeQueueItem,
  defineQueue,
  queueFromOverlay,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const TENANT_A = "01960000-0000-7000-8000-0000000000a1";
const TENANT_B = "01960000-0000-7000-8000-0000000000b2";
const JOB_ID = "01960000-0000-7000-8000-0000000000d1";

function makeCommitErrDriver(commitErr: Error): {
  readonly driver: PgDriver;
  readonly destroyed: boolean[];
} {
  const destroyed: boolean[] = [];
  const driver: PgDriver = {
    async connect(): Promise<PgLeasedConnection> {
      return {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          if (sql.includes("issue_system_audit")) {
            return {
              rows: [{ audit_id: "01960000-0000-7000-8000-000000000999", proof: "sig" }] as TRow[],
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.includes("attach_system_audit")) {
            return {
              rows: [
                {
                  now_utc: "2026-01-01T00:00:00.000000Z",
                  tenant_id: params?.[0],
                  actor: params?.[1],
                  audit_id: params?.[2],
                },
              ] as TRow[],
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.trim() === "COMMIT") {
            throw commitErr;
          }
          return { rows: [], rowCount: 0, command: "OK" };
        },
        release(destroy?: boolean) {
          destroyed.push(destroy === true);
        },
      };
    },
    async query() {
      return { rows: [], rowCount: 0, command: "OK" };
    },
    async close() {},
  };
  return { driver, destroyed };
}

describe("P0 Round 26 pre-publish audit regressions (live PG 18.7)", () => {
  let template: TemplateDatabaseHandle;
  let adminUrl: string;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgcanon_tpl_r26_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_bootstrap.sql",
          sql: emitKernelBootstrapSql({
            includeSystemTables: true,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
          runAs: "admin",
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    if (template !== undefined) {
      await template.drop().catch(() => {});
    }
  });

  it("Astra M1, M2, M3, L1 & Opus L1 (pure & driver-level): DBERR CommitUnknown, encoded status distinctness, NBSP migration preservation, strict codec maps, and DTO getter preservation", async () => {
    // 1. Astra M1: arbitrary 5-char driver error codes (`DBERR`) fail closed as CommitUnknown
    //    BOTH with connection-loss messages AND without!
    const dberrConnLost = Object.assign(new Error("Connection terminated unexpectedly"), {
      code: "DBERR",
    });
    const dberrOpaque = Object.assign(new Error("custom driver failure"), {
      code: "DBERR",
    });
    expect(isConnectionLossError(dberrConnLost)).toBe(true);

    for (const err of [dberrConnLost, dberrOpaque]) {
      const mock = makeCommitErrDriver(err);
      const res = await withScope(
        mock.driver,
        asSystem("r26-m1").forTenant(TENANT_A, "r26_m1"),
        { operation: "r26.dberr_commit", maxRetries: 2 },
        async () => "ok",
      );
      expect(res.status).toBe("rejected");
      if (res.status === "rejected") {
        expect(res.reason.kind).toBe("CommitUnknown");
      }
      expect(mock.destroyed[mock.destroyed.length - 1]).toBe(true);

      const q = defineQueue({
        table: "public.q_m1",
        primaryKey: ["id"],
        columns: {
          id: codecs.uuid,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
        },
      });
      const qMock = makeCommitErrDriver(err);
      await expect(
        completeQueueItem(qMock.driver, q, {
          scope: asSystem("r26-m1").forTenant(TENANT_A, "r26_m1_q"),
          key: { id: JOB_ID },
          outcome: "delivered",
          expectedAttempts: 1,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonCommitUnknownError(e) && e.code === "PGCANON_COMMIT_UNKNOWN",
      );
      expect(qMock.destroyed[qMock.destroyed.length - 1]).toBe(true);
    }

    // 2. Astra M2: canonicalizing status codec (codecs.uuid uppercase vs lowercase) fails closed!
    const uuidStatusQueue = defineQueue({
      table: "public.q_uuid_status",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.uuid,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
      },
    });
    const unusedDriver: PgDriver = {
      async connect() {
        throw new Error("should not connect");
      },
      async query() {
        throw new Error("should not query");
      },
      async close() {},
    };
    const statusLower = "01960000-0000-7000-8000-0000000000aa";
    const statusUpper = "01960000-0000-7000-8000-0000000000AA";
    const statusOther1 = "01960000-0000-7000-8000-0000000000bb";
    const statusOther2 = "01960000-0000-7000-8000-0000000000cc";

    await expect(
      claimQueueBatch(unusedDriver, uuidStatusQueue, {
        scope: asSystem("r26-m2"),
        limit: 1,
        leaseSeconds: 30,
        pendingStatus: statusLower,
        processingStatus: statusUpper,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );
    await expect(
      completeQueueItem(unusedDriver, uuidStatusQueue, {
        scope: asSystem("r26-m2"),
        key: { id: JOB_ID },
        outcome: "delivered",
        pendingStatus: statusLower,
        doneStatus: statusUpper,
        processingStatus: statusOther1,
        failedStatus: statusOther2,
        expectedAttempts: 1,
      }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );

    // 3. Astra M3: NBSP (`\u00a0`) is preserved inside unquoted PostgreSQL identifiers during splitting!
    const nbspSql =
      "ALTER TABLE public.nbsp_t RENAME COLUMN a TO total\u00a0; VACUUM public.nbsp_t;";
    const plan = planMigrationStatements(nbspSql);
    expect(plan.statements).toHaveLength(2);
    expect(plan.statements[0]).toBe("ALTER TABLE public.nbsp_t RENAME COLUMN a TO total\u00a0");
    expect(plan.statements[1]).toBe("VACUUM public.nbsp_t");

    // 4. Astra L1: non-enumerable properties on defineQueue columns and compileOverlayLock returning/orderByCodecs fail closed!
    const colsWithHidden = { id: codecs.uuid, amount: codecs.bigint };
    Object.defineProperty(colsWithHidden, "amount", { enumerable: false });
    expect(() =>
      defineQueue({
        table: "public.q_hidden",
        primaryKey: ["id"],
        columns: colsWithHidden,
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_SPEC" }));

    expect(() =>
      compileOverlayLock({
        kind: "rows",
        table: "public.wallets",
        keys: [{ id: JOB_ID }],
        keyCodecs: { id: codecs.uuid },
        returning: colsWithHidden,
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_LOCK_KEY" }));

    // 5. Opus L1: outputShape & shape.object preserve custom class-instance DTO getters
    //    while STILL rejecting Object.prototype leakage (`toString`, `__proto__`)!
    class InvoiceView {
      constructor(readonly cents: number) {}
      get note(): string {
        return `total=${this.cents}`;
      }
      get tag(): string {
        return "paid";
      }
    }
    const invoiceOut = outputShape({
      cents: codecs.integer,
      note: nullableField(codecs.text),
      tag: codecs.text,
    });
    const wire = invoiceOut.toWire(new InvoiceView(4200));
    expect(wire).toEqual({ cents: 4200, note: "total=4200", tag: "paid" });

    const nestedInvoice = shape.object({
      note: nullableField(codecs.text),
      tag: codecs.text,
    });
    expect(nestedInvoice.toWire(new InvoiceView(9900))).toEqual({
      note: "total=9900",
      tag: "paid",
    });

    const protoLeakOut = outputShape({ toString: codecs.text });
    expect(() => protoLeakOut.toWire({} as unknown as { readonly toString: string })).toThrowError(
      expect.objectContaining({ code: "PGCANON_OUTPUT_NULL" }),
    );
  });

  it("Astra H1, H2 & M1 wire provenance (live PG 18.7): explicit overlay leaseEpochColumn, unbound physical lease_epoch runtime rollback, ON UPDATE CASCADE identity move, and real custom ERRCODE deferred trigger", async () => {
    const clone = await cloneTemplateDatabase(template, `pgc_r26_q_${process.pid}`);
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 4,
    });
    try {
      await admin.execScript?.(`
        SET ROLE migrator;

        CREATE TABLE public.parents (
          id uuid PRIMARY KEY
        );

        -- H1: cascading queue WITH physical lease_epoch uuid (overlay omits leaseEpochColumn -> MUST fail verifyOverlay,
        --     AND omitting lease_epoch from defineQueue -> MUST roll back in claimQueueBatch!)
        CREATE TABLE public.casc_uuid_q (
          parent_id uuid NOT NULL REFERENCES public.parents(id) ON DELETE CASCADE,
          id uuid NOT NULL,
          status text NOT NULL DEFAULT 'pending',
          attempts integer NOT NULL DEFAULT 0,
          lease_epoch uuid,
          available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
          delivered_at timestamptz,
          PRIMARY KEY (parent_id, id)
        );

        -- H2: permanent queue with ON UPDATE CASCADE on parent_id (NO uuid lease -> MUST fail verifyOverlay;
        --     WITH explicit uuid lease -> passes verifyOverlay AND defeats live ON UPDATE CASCADE stale completion!)
        CREATE TABLE public.upd_casc_no_uuid_q (
          parent_id uuid NOT NULL REFERENCES public.parents(id) ON UPDATE CASCADE ON DELETE RESTRICT,
          id uuid NOT NULL,
          status text NOT NULL DEFAULT 'pending',
          attempts integer NOT NULL DEFAULT 0,
          available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
          PRIMARY KEY (parent_id, id)
        );
        CREATE TABLE public.upd_casc_uuid_q (
          parent_id uuid NOT NULL REFERENCES public.parents(id) ON UPDATE CASCADE ON DELETE RESTRICT,
          id uuid NOT NULL,
          payload text NOT NULL,
          status text NOT NULL DEFAULT 'pending',
          attempts integer NOT NULL DEFAULT 0,
          lease_epoch uuid,
          available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
          delivered_at timestamptz,
          PRIMARY KEY (parent_id, id)
        );

        -- M1 live PG wire-provenance proof: deferred constraint trigger raising custom ERRCODE = 'MYAPP' on COMMIT!
        CREATE TABLE public.custom_err_t (
          id int PRIMARY KEY
        );
        CREATE FUNCTION app.fail_commit_myapp() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'custom deferred rejection' USING ERRCODE = 'MYAPP';
        END;
        $$;
        CREATE CONSTRAINT TRIGGER trg_fail_commit_myapp
          AFTER INSERT ON public.custom_err_t
          DEFERRABLE INITIALLY DEFERRED
          FOR EACH ROW EXECUTE FUNCTION app.fail_commit_myapp();

        REVOKE ALL ON TABLE
          public.parents,
          public.casc_uuid_q,
          public.upd_casc_no_uuid_q,
          public.upd_casc_uuid_q,
          public.custom_err_t
        FROM PUBLIC;

        GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at)
          ON TABLE public.casc_uuid_q TO app_worker;
        GRANT SELECT, UPDATE (status, attempts, available_at)
          ON TABLE public.upd_casc_no_uuid_q TO app_worker;
        GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at)
          ON TABLE public.upd_casc_uuid_q TO app_worker;
        GRANT SELECT, INSERT ON TABLE public.custom_err_t TO app_worker;

        ALTER TABLE public.casc_uuid_q ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.casc_uuid_q FORCE ROW LEVEL SECURITY;
        CREATE POLICY casc_uuid_q_allow ON public.casc_uuid_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
        CREATE POLICY casc_uuid_q_ceil ON public.casc_uuid_q AS RESTRICTIVE FOR ALL TO app_worker
          USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

        ALTER TABLE public.upd_casc_no_uuid_q ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.upd_casc_no_uuid_q FORCE ROW LEVEL SECURITY;
        CREATE POLICY upd_no_uuid_allow ON public.upd_casc_no_uuid_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
        CREATE POLICY upd_no_uuid_ceil ON public.upd_casc_no_uuid_q AS RESTRICTIVE FOR ALL TO app_worker
          USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

        ALTER TABLE public.upd_casc_uuid_q ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.upd_casc_uuid_q FORCE ROW LEVEL SECURITY;
        CREATE POLICY upd_uuid_allow ON public.upd_casc_uuid_q AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
        CREATE POLICY upd_uuid_ceil ON public.upd_casc_uuid_q AS RESTRICTIVE FOR ALL TO app_worker
          USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');

        RESET ROLE;
      `);

      const snap = await introspectCatalogRaw(admin);
      const updConstraint = snap.constraints.find(
        (c) => c.table === "upd_casc_no_uuid_q" && c.type === "f",
      );
      expect(updConstraint?.updateAction).toBe("c");

      // H1: overlay omitting `leaseEpochColumn` on cascading queue fails verifyOverlay EVEN THOUGH
      //     PostgreSQL has a physical `lease_epoch uuid` column!
      const ovImplicit = defineOverlay({
        tables: {
          "public.casc_uuid_q": {
            scope: { kind: "sink" },
            primaryKey: ["parent_id", "id"],
            lifecycle: {
              kind: "queue",
              mode: "standard",
              mutableDeliveryColumns: [
                "status",
                "attempts",
                "lease_epoch",
                "available_at",
                "delivered_at",
              ],
            },
          },
          "public.upd_casc_no_uuid_q": {
            scope: { kind: "sink" },
            primaryKey: ["parent_id", "id"],
            lifecycle: {
              kind: "queue",
              mode: "standard",
              mutableDeliveryColumns: ["status", "attempts", "available_at"],
            },
          },
          "public.upd_casc_uuid_q": {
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
        },
      });
      const ovRep = verifyOverlay(snap, ovImplicit);
      // H1 caught: implicit physical lease_epoch omitted from overlay!
      expect(
        ovRep.errors.some(
          (e) => e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.casc_uuid_q",
        ),
      ).toBe(true);
      // H2 caught: ON UPDATE CASCADE without uuid lease_epoch!
      expect(
        ovRep.errors.some(
          (e) =>
            e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.upd_casc_no_uuid_q",
        ),
      ).toBe(true);
      // Explicit leaseEpochColumn + uuid passes cleanly!
      expect(
        ovRep.errors.some(
          (e) => e.code === "UNSAFE_QUEUE_PRUNING" && e.object === "table:public.upd_casc_uuid_q",
        ),
      ).toBe(false);

      // H1 runtime defense-in-depth: hand-written descriptor omitting physical `lease_epoch`
      // fails closed in claimQueueBatch BEFORE COMMIT (`PGCANON_UNBOUND_LEASE_EPOCH_COLUMN`)!
      await admin.query("INSERT INTO public.parents (id) VALUES ($1::uuid)", [TENANT_A]);
      await admin.query(
        `INSERT INTO public.casc_uuid_q (parent_id, id, status, available_at)
         VALUES ($1::uuid, $2::uuid, 'pending', pg_catalog.now() - interval '5 seconds')`,
        [TENANT_A, JOB_ID],
      );
      const omittingDesc = defineQueue({
        table: "public.casc_uuid_q",
        primaryKey: ["parent_id", "id"],
        columns: {
          parent_id: codecs.uuid,
          id: codecs.uuid,
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
        },
      });
      await expect(
        claimQueueBatch(worker, omittingDesc, {
          scope: asSystem("r26-h1"),
          limit: 1,
          leaseSeconds: 60,
        }),
      ).rejects.toSatisfy(
        (e: unknown) =>
          isPgCanonInvariantError(e) && e.code === "PGCANON_UNBOUND_LEASE_EPOCH_COLUMN",
      );
      // Confirm lease was rolled back cleanly (row still pending with attempts = 0)!
      const rowAfterRollback = await admin.query<{
        readonly status: string;
        readonly attempts: string;
      }>("SELECT status, attempts::text AS attempts FROM public.casc_uuid_q WHERE id = $1::uuid", [
        JOB_ID,
      ]);
      expect(rowAfterRollback.rows[0]).toEqual({ status: "pending", attempts: "0" });

      // Clean up casc_uuid_q test row before exercising ON UPDATE CASCADE on public.parents
      await admin.query("DELETE FROM public.casc_uuid_q WHERE parent_id = $1::uuid", [TENANT_A]);

      // H2 live PG 18.7 proof: ON UPDATE CASCADE moves claimed row K1 -> K2, new job inserted at K1 & claimed
      // with attempts = 1 -> Worker A's stale completion carrying old uuid lease_epoch MUST NOT touch new K1!
      const updUuidQueue = queueFromOverlay(ovImplicit, "public.upd_casc_uuid_q", {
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
      await admin.query(
        `INSERT INTO public.upd_casc_uuid_q (parent_id, id, payload, status, available_at)
         VALUES ($1::uuid, $2::uuid, 'job-orig', 'pending', pg_catalog.now() - interval '5 seconds')`,
        [TENANT_A, JOB_ID],
      );
      const claimOrig = await claimQueueBatch(worker, updUuidQueue, {
        scope: asSystem("r26-h2-a"),
        limit: 1,
        leaseSeconds: 60,
      });
      const leaseOrig = claimOrig.items[0]?.lease_epoch as string;
      expect(claimOrig.items[0]?.attempts).toBe(1);

      // Parent PK update cascades TENANT_A -> TENANT_B on the claimed row!
      await admin.query("UPDATE public.parents SET id = $2::uuid WHERE id = $1::uuid", [
        TENANT_A,
        TENANT_B,
      ]);
      // Re-create parent TENANT_A and insert a NEW job at (TENANT_A, JOB_ID)!
      await admin.query("INSERT INTO public.parents (id) VALUES ($1::uuid)", [TENANT_A]);
      await admin.query(
        `INSERT INTO public.upd_casc_uuid_q (parent_id, id, payload, status, available_at)
         VALUES ($1::uuid, $2::uuid, 'job-replacement', 'pending', pg_catalog.now() - interval '5 seconds')`,
        [TENANT_A, JOB_ID],
      );
      const claimRepl = await claimQueueBatch(worker, updUuidQueue, {
        scope: asSystem("r26-h2-b"),
        limit: 1,
        leaseSeconds: 60,
      });
      const leaseRepl = claimRepl.items[0]?.lease_epoch as string;
      expect(claimRepl.items[0]?.attempts).toBe(1);
      expect(leaseRepl).not.toBe(leaseOrig);

      // Stale Worker A tries to complete (TENANT_A, JOB_ID) with attempts=1 + leaseOrig -> MUST return updated: false!
      const staleDone = await completeQueueItem(worker, updUuidQueue, {
        scope: asSystem("r26-h2-a"),
        key: { parent_id: TENANT_A, id: JOB_ID },
        outcome: "delivered",
        expectedLeaseEpoch: leaseOrig,
        expectedAttempts: 1,
      });
      expect(staleDone.updated).toBe(false);

      // Worker B completes the replacement job cleanly with leaseRepl!
      const replDone = await completeQueueItem(worker, updUuidQueue, {
        scope: asSystem("r26-h2-b"),
        key: { parent_id: TENANT_A, id: JOB_ID },
        outcome: "delivered",
        expectedLeaseEpoch: leaseRepl,
        expectedAttempts: 1,
      });
      expect(replDone.updated).toBe(true);

      // M1 live PG wire-provenance proof: real PostgreSQL deferred trigger raising custom ERRCODE = 'MYAPP'
      // during COMMIT is branded at the pg wire boundary and throws as a definitive PG error (NOT CommitUnknown)!
      await expect(
        withScope(
          worker,
          asSystem("r26-m1-live"),
          { operation: "r26.custom_errcode_commit", maxRetries: 0 },
          async (tx) => {
            await tx.query("INSERT INTO public.custom_err_t (id) VALUES (1)");
            return "unreachable";
          },
        ),
      ).rejects.toMatchObject({ code: "MYAPP" });
    } finally {
      await Promise.allSettled([worker.close(), admin.close()]);
      await clone.drop();
    }
  }, 60_000);

  it("Astra H3, M3, L2, L4 & Opus L2 (live PG 18.7): 3-column varchar(1500) PLAIN joint DP, NBSP migration fidelity, 36-deep matview dependency chain, and non-VACUUM-FULL remediation", async () => {
    const refClone = await cloneTemplateDatabase(template, `pgc_r26_ref_${process.pid}`);
    const liveClone = await cloneTemplateDatabase(template, `pgc_r26_live_${process.pid}`);
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // 1. Astra H3 live PG 18.7 counterexample: 3 nullable varchar(1500) STORAGE PLAIN + bigint DEFAULT 0
      const baseDdl = `
        CREATE TABLE public.three_plain (
          c1 varchar(1500),
          c2 varchar(1500),
          c3 varchar(1500)
        );
        ALTER TABLE public.three_plain
          ALTER COLUMN c1 SET STORAGE PLAIN,
          ALTER COLUMN c2 SET STORAGE PLAIN,
          ALTER COLUMN c3 SET STORAGE PLAIN;

        CREATE TABLE public.small_plain (
          c1 varchar(10),
          c2 varchar(10),
          c3 varchar(10)
        );
        ALTER TABLE public.small_plain
          ALTER COLUMN c1 SET STORAGE PLAIN,
          ALTER COLUMN c2 SET STORAGE PLAIN,
          ALTER COLUMN c3 SET STORAGE PLAIN;

        -- Dropped-slot remediation test (L4 / Opus L2)
        CREATE TABLE public.drop_only (
          payload text NOT NULL
        );
        ALTER TABLE public.drop_only ALTER COLUMN payload SET STORAGE PLAIN;
      `;
      await refAdmin.execScript?.(baseDdl);
      await liveAdmin.execScript?.(baseDdl);

      await liveAdmin.execScript?.(`
        ALTER TABLE public.three_plain ADD COLUMN e1 bigint DEFAULT 0;
        ALTER TABLE public.small_plain ADD COLUMN e1 bigint DEFAULT 0;
        ALTER TABLE public.drop_only
          ADD COLUMN d1 int, ADD COLUMN d2 int, ADD COLUMN d3 int, ADD COLUMN d4 int,
          ADD COLUMN d5 int, ADD COLUMN d6 int, ADD COLUMN d7 int, ADD COLUMN d8 int;
        ALTER TABLE public.drop_only
          DROP COLUMN d1, DROP COLUMN d2, DROP COLUMN d3, DROP COLUMN d4,
          DROP COLUMN d5, DROP COLUMN d6, DROP COLUMN d7, DROP COLUMN d8;
      `);

      // Live PG 18.7 proof of the exact 3 x 677 4-byte UTF-8 character row (8,160B ref -> 8,168B live -> 54000)!
      const val677 = "😀".repeat(677);
      await refAdmin.query(
        "INSERT INTO public.three_plain (c1, c2, c3) VALUES ($1::text, $1::text, $1::text)",
        [val677],
      );
      await expect(
        liveAdmin.query(
          "INSERT INTO public.three_plain (c1, c2, c3) VALUES ($1::text, $1::text, $1::text)",
          [val677],
        ),
      ).rejects.toMatchObject({ code: "54000" });

      // 2. Astra M3 live PG 18.7 proof: verbatim vs split migration creates IDENTICAL `total\u00a0` column name!
      await refAdmin.query("CREATE TABLE public.nbsp_t (a int)");
      await liveAdmin.query("CREATE TABLE public.nbsp_t (a int)");
      await refAdmin.execScript?.("ALTER TABLE public.nbsp_t RENAME COLUMN a TO total\u00a0;");
      await executeSqlMigrationStep(liveAdmin, {
        name: "r26_nbsp_split.sql",
        sql: "ALTER TABLE public.nbsp_t RENAME COLUMN a TO total\u00a0; VACUUM public.nbsp_t;",
      });
      const refCol = await refAdmin.query<{ readonly attname: string }>(
        "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid = 'public.nbsp_t'::regclass AND attnum > 0",
      );
      const liveCol = await liveAdmin.query<{ readonly attname: string }>(
        "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid = 'public.nbsp_t'::regclass AND attnum > 0",
      );
      expect(refCol.rows[0]?.attname).toBe("total\u00a0");
      expect(liveCol.rows[0]?.attname).toBe("total\u00a0");

      // 3. Astra L2 live PG 18.7 proof: 36-deep view chain -> materialized view resolves base table!
      const chainSql: string[] = [
        "CREATE TABLE public.deep_base (id int PRIMARY KEY);",
        "CREATE VIEW public.deep_v1 AS SELECT id FROM public.deep_base;",
      ];
      for (let i = 2; i <= 36; i += 1) {
        chainSql.push(`CREATE VIEW public.deep_v${i} AS SELECT id FROM public.deep_v${i - 1};`);
      }
      chainSql.push("CREATE MATERIALIZED VIEW public.deep_mv AS SELECT id FROM public.deep_v36;");
      await refAdmin.execScript?.(chainSql.join("\n"));
      await liveAdmin.execScript?.(chainSql.join("\n"));

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);

      // L2: 36-deep materialized view resolves `public.deep_base` with ZERO depth truncation!
      const deepMv = liveSnap.matviews.find((m) => m.name === "deep_mv");
      expect(deepMv?.referencedTables).toContain("public.deep_base");

      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });
      // H3 caught!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.three_plain",
        ),
      ).toBe(true);
      // Zero false positives on small_plain!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.small_plain",
        ),
      ).toBe(false);
      // L4 & Opus L2: dropped-slot diagnostic caught AND remediation explains logical rebuild (NOT recommending VACUUM FULL)!
      const dropErr = compat.errors.find(
        (e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.drop_only",
      );
      expect(dropErr).toBeDefined();
      expect(dropErr?.remediationSql).toContain("does NOT reclaim");
      expect(dropErr?.remediationSql).toContain("Recreate");
    } finally {
      await Promise.allSettled([refAdmin.close(), liveAdmin.close()]);
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);
});
