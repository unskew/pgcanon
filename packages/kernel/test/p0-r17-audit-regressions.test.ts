/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 17
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`, and
 * `@pgcanon/verify`:
 * - Astra H1: Trigger catalog introspection handles `WHEN` predicates referencing
 *   `OLD`, `NEW`, both `OLD` and `NEW`, constant `WHEN (false)`/`WHEN (NULL)`,
 *   and unconditional triggers with literal argument `'WHEN (false)'` without
 *   crashing on `pg_get_expr(..., tgrelid)` (`bogus varno: 2`).
 * - Astra H2: Shared queue lease-deadline contract rejects `date`,
 *   `timestamp without time zone`, and coarse `timestamptz(0..2)` across
 *   `verifyOverlay`, `defineQueue`/`queueFromOverlay`, AND live pre-`COMMIT`
 *   `pg_attribute` verification in `claimQueueBatch`/`completeQueueItem` even
 *   when `available_at` is omitted from descriptor `columns`.
 * - Astra H3 + Opus L1: `executeSqlMigrationStep` runs `"auto"` multi-statement
 *   scripts as one implicit transaction first (preserving 100% atomicity on
 *   window `OVER (PARTITION BY ...)`, `SET search_path`, and ordinary `REINDEX`
 *   even when unrelated partitioned tables exist), falling back to statement-by-
 *   statement ONLY on PG `25001` with no explicit transaction control and confirmed
 *   idle rollback (`SAVEPOINT` -> `25P01`).
 * - Astra M1 + Opus L2: Table-level aggregate inline heap tuple accounting rejects
 *   additive columns exceeding PostgreSQL's 8,160-byte heap tuple limit
 *   (`INCOMPATIBLE_TABLE_TUPLE_WIDTH`); `STORAGE PLAIN` remediation emits
 *   `SET STORAGE EXTENDED` (executable live!) instead of `DROP NOT NULL`; tiny
 *   `STORAGE PLAIN DEFAULT ''` passes compatible mode cleanly.
 * - Astra M2: `ScopedTxContext<TGuard>.reject` uses strict function-property
 *   variance (`@ts-expect-error` proves narrow guard context cannot pass to wider
 *   `ScopedTxContext`) while `ScopedTxQueryContext` accepts any narrow context.
 * - Astra M3: Owned identity-sequence qualified names (`schema.name`) are
 *   preserved and compared in `sameIdentitySequence` (`COLUMN_IDENTITY_DRIFT`).
 * - Astra M4: Scalar `codecs.uuid`, `codecs.bigint`, and `codecs.xid8` enforce
 *   PostgreSQL domain validity symmetrically across encode/decode/wire/outputShape
 *   while `codecs.sumNumeric` (`numeric`) preserves arbitrary precision.
 * - Astra L1: Table and partition `pg_class.reloptions` are introspected and
 *   compared (`TABLE_OPTIONS_DRIFT` / `PARTITION_OPTIONS_DRIFT`) with executable
 *   `SET`/`RESET` remediation SQL.
 */

import { asGuest, asWorker, codecs, createPgDriver, outputShape } from "@pgcanon/core";
import { executeSqlMigrationStep, isValidQueueLeaseTimestampPgType } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  defineQueue,
  type ScopedTxContext,
  type ScopedTxQueryContext,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogColumnInfo,
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000017";

describe("P0 Round 17 pre-publish audit regressions (live PG 18.7)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = emitBootstrapSql({
      createRoles: true,
      pinRoleSettings: false,
      includeSystemTables: false,
      passwords: {
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
        migrator: "pgcanon_migrator",
      },
    });
    const domainSql = `
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.tenants FROM PUBLIC;
      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');

      CREATE TABLE public.items (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        name text NOT NULL
      );
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.items FROM PUBLIC;

      CREATE OR REPLACE FUNCTION public.noop_r17_trig() RETURNS trigger
        LANGUAGE plpgsql AS $$
      BEGIN
        RETURN NEW;
      END;
      $$;

      -- Astra H1: Triggers referencing NEW, OLD, BOTH OLD & NEW, constant false, constant NULL, and literal arg
      CREATE TRIGGER trg_items_old_new
        BEFORE UPDATE ON public.items
        FOR EACH ROW
        WHEN (OLD.name IS DISTINCT FROM NEW.name)
        EXECUTE FUNCTION public.noop_r17_trig('WHEN (false)');

      CREATE TRIGGER trg_items_new_only
        BEFORE INSERT ON public.items
        FOR EACH ROW
        WHEN (NEW.id > 0)
        EXECUTE FUNCTION public.noop_r17_trig();

      CREATE TRIGGER trg_items_old_only
        BEFORE DELETE ON public.items
        FOR EACH ROW
        WHEN (OLD.id > 0)
        EXECUTE FUNCTION public.noop_r17_trig();

      CREATE CONSTRAINT TRIGGER trg_items_null_neutered
        AFTER INSERT ON public.items
        FOR EACH ROW
        WHEN (NULL)
        EXECUTE FUNCTION public.noop_r17_trig();

      CREATE CONSTRAINT TRIGGER trg_items_false_neutered
        AFTER INSERT ON public.items
        FOR EACH ROW
        WHEN (false)
        EXECUTE FUNCTION public.noop_r17_trig();

      CREATE CONSTRAINT TRIGGER trg_items_arg_only
        AFTER INSERT ON public.items
        FOR EACH ROW
        EXECUTE FUNCTION public.noop_r17_trig('WHEN (false)');

      -- Astra H2: One broken queue with available_at DATE, one valid queue with available_at TIMESTAMPTZ
      CREATE TABLE public.bad_date_queue (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at date NOT NULL DEFAULT CURRENT_DATE,
        attempts integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.bad_date_queue ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.bad_date_queue FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.bad_date_queue FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.bad_date_queue TO app_worker;
      CREATE POLICY bad_date_queue_worker_all ON public.bad_date_queue
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY bad_date_queue_ceiling ON public.bad_date_queue
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.bad_date_queue (id, status, available_at) VALUES (1, 'pending', CURRENT_DATE);

      CREATE TABLE public.good_ts_queue (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.good_ts_queue ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.good_ts_queue FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.good_ts_queue FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.good_ts_queue TO app_worker;
      CREATE POLICY good_ts_queue_worker_all ON public.good_ts_queue
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY good_ts_queue_ceiling ON public.good_ts_queue
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.good_ts_queue (id, status, available_at) VALUES (1, 'pending', pg_catalog.now() - interval '1 second');

      -- Astra H3 + L1: Partitioned table + ordinary plain table for migration atomicity and reloptions tests
      CREATE TABLE public.plain_t (
        id integer PRIMARY KEY
      );
      ALTER TABLE public.plain_t ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.plain_t FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.plain_t FROM PUBLIC;

      CREATE TABLE public.part_events (
        id integer NOT NULL,
        ts timestamptz NOT NULL,
        PRIMARY KEY (id, ts)
      ) PARTITION BY RANGE (ts);
      CREATE TABLE public.part_events_2026 PARTITION OF public.part_events
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      CREATE INDEX idx_part_events_ts ON public.part_events (ts);
      ALTER TABLE public.part_events ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.part_events, public.part_events_2026 FROM PUBLIC;

      RESET ROLE;
    `;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r17_audit_tpl",
      replaceExisting: true,
      connectRoles: ["app_web", "app_worker", "migrator"],
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await template?.drop();
  });

  it("Astra H1, M1, M3, L1 & Opus L2: NEW/OLD trigger introspection, aggregate heap tuple limit, STORAGE PLAIN remediation, identity sequence rename, and reloptions drift", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r17_ref_cat");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r17_live_cat");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // --- Astra H1: introspectCatalogRaw succeeds on NEW/OLD triggers without `bogus varno: 2` ---
      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnapInitial = await introspectCatalogRaw(liveAdmin);
      expect(diffCatalogSnapshots(liveSnapInitial, refSnap).ok).toBe(true);

      const oldNewTrig = refSnap.triggers.find((t) => t.name === "trg_items_old_new");
      expect(oldNewTrig?.whenClause).toContain("old.name IS DISTINCT FROM new.name");
      const newOnlyTrig = refSnap.triggers.find((t) => t.name === "trg_items_new_only");
      expect(newOnlyTrig?.whenClause).toContain("new.id > 0");
      const argOnlyTrig = refSnap.triggers.find((t) => t.name === "trg_items_arg_only");
      expect(argOnlyTrig?.whenClause).toBeNull();

      const h1Ov = defineOverlay({
        tables: {
          items: { scope: { kind: "global", public: false } },
          bad_date_queue: {
            scope: { kind: "global", public: false },
            lifecycle: { kind: "queue" },
          },
          good_ts_queue: { scope: { kind: "global", public: false }, lifecycle: { kind: "queue" } },
        },
        invariants: [
          {
            kind: "setInvariant",
            name: "arg_only_ok",
            table: "items",
            triggerName: "trg_items_arg_only",
            constraintNames: ["trg_items_arg_only"],
            deferred: false,
          },
          {
            kind: "setInvariant",
            name: "false_bad",
            table: "items",
            triggerName: "trg_items_false_neutered",
            constraintNames: ["trg_items_false_neutered"],
            deferred: false,
          },
          {
            kind: "setInvariant",
            name: "null_bad",
            table: "items",
            triggerName: "trg_items_null_neutered",
            constraintNames: ["trg_items_null_neutered"],
            deferred: false,
          },
        ],
      });
      const ovReport = verifyOverlay(refSnap, h1Ov);
      expect(
        ovReport.errors.some((e) => e.object === "trigger:public.items.trg_items_arg_only"),
      ).toBe(false);
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "NEUTERED_TRIGGER" &&
            e.object === "trigger:public.items.trg_items_false_neutered",
        ),
      ).toBe(true);
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "NEUTERED_TRIGGER" &&
            e.object === "trigger:public.items.trg_items_null_neutered",
        ),
      ).toBe(true);
      // Astra H2: verifyOverlay rejects date available_at, accepts timestamptz available_at
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "INVALID_QUEUE_COLUMN" &&
            e.object === "column:public.bad_date_queue.available_at",
        ),
      ).toBe(true);
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "INVALID_QUEUE_COLUMN" &&
            e.object === "column:public.good_ts_queue.available_at",
        ),
      ).toBe(false);

      // --- Opus L2: STORAGE PLAIN 10KB default emits SET STORAGE EXTENDED remediation (and executing it fixes live!) ---
      const bigLit = "x".repeat(10_000);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items ADD COLUMN plain_big text;
        ALTER TABLE public.items ALTER COLUMN plain_big SET STORAGE PLAIN;
        ALTER TABLE public.items ALTER COLUMN plain_big SET DEFAULT '${bigLit}';
        ALTER TABLE public.items ADD COLUMN plain_empty text;
        ALTER TABLE public.items ALTER COLUMN plain_empty SET STORAGE PLAIN;
        ALTER TABLE public.items ALTER COLUMN plain_empty SET DEFAULT '';
        RESET ROLE;
      `);
      const plainDiff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      const plainErr = plainDiff.errors.find(
        (e) =>
          e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.items.plain_big",
      );
      expect(plainErr?.remediationSql).toContain("SET STORAGE EXTENDED");
      expect(plainErr?.remediationSql).not.toContain("DROP NOT NULL");
      // Tiny STORAGE PLAIN DEFAULT '' does not false-positive
      expect(plainDiff.errors.some((e) => e.object === "column:public.items.plain_empty")).toBe(
        false,
      );
      // Applying the emitted remediation SQL makes BOTH compatible diff and omitted-column INSERT pass!
      if (plainErr?.remediationSql !== undefined) {
        await liveAdmin.query(plainErr.remediationSql);
      }
      expect(
        diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, { mode: "compatible" })
          .ok,
      ).toBe(true);
      await liveAdmin.query("INSERT INTO public.items (name) VALUES ('after-remediation')");
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items DROP COLUMN plain_big;
        ALTER TABLE public.items DROP COLUMN plain_empty;
        RESET ROLE;
      `);

      // --- Astra M3: Renaming owned identity sequence is caught in exact mode ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER SEQUENCE public.items_id_seq RENAME TO items_id_renamed_seq;
        RESET ROLE;
      `);
      const seqDiff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "exact",
      });
      expect(
        seqDiff.errors.some(
          (e) =>
            e.code === "COLUMN_IDENTITY_DRIFT" &&
            e.object === "column:public.items.id" &&
            e.message.includes("items_id_renamed_seq"),
        ),
      ).toBe(true);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER SEQUENCE public.items_id_renamed_seq RENAME TO items_id_seq;
        RESET ROLE;
      `);

      // --- Astra L1: Table and partition reloptions drift caught in exact mode & remediable live ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items SET (fillfactor = 70, autovacuum_enabled = false);
        ALTER TABLE public.part_events_2026 SET (fillfactor = 75);
        RESET ROLE;
      `);
      const optExact = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "exact",
      });
      const tblOptErr = optExact.errors.find(
        (e) => e.code === "TABLE_OPTIONS_DRIFT" && e.object === "table:public.items",
      );
      const partOptErr = optExact.errors.find(
        (e) =>
          e.code === "PARTITION_OPTIONS_DRIFT" && e.object === "partition:public.part_events_2026",
      );
      expect(tblOptErr?.remediationSql).toContain("RESET");
      expect(partOptErr?.remediationSql).toContain("RESET");
      // Compatible mode warns rather than blocking
      const optCompat = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(optCompat.ok).toBe(true);
      if (tblOptErr?.remediationSql !== undefined) await liveAdmin.query(tblOptErr.remediationSql);
      if (partOptErr?.remediationSql !== undefined) {
        await liveAdmin.query(partOptErr.remediationSql);
      }
      expect(diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap).ok).toBe(true);

      // --- Astra M1: 1,100 additive nullable bigint DEFAULT 1 columns exceed 8,160-byte heap page ---
      const baseRef: CatalogSnapshot = {
        serverVersionNum: 180_007,
        schemas: ["public"],
        runtimeRoles: [],
        tables: [
          {
            schema: "public",
            name: "wide_tbl",
            owner: "migrator",
            rlsEnabled: true,
            rlsForced: true,
            hasPublicGrants: false,
            comment: null,
            isPartitioned: false,
          },
        ],
        partitions: [],
        views: [],
        matviews: [],
        columns: [
          {
            schema: "public",
            table: "wide_tbl",
            name: "id",
            pgType: "bigint",
            notNull: true,
            hasDefault: false,
            generated: false,
            typeKind: "b",
            typeLen: 8,
            typeSchema: "pg_catalog",
            typeName: "int8",
          },
        ],
        policies: [],
        constraints: [],
        indexes: [],
        triggers: [],
        functions: [],
        roles: [],
        runtimeMemberships: [],
        defaultAcls: [],
        parameterAcls: [],
        privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
      };
      const wideColsWithDefault: CatalogColumnInfo[] = [
        ...baseRef.columns,
        ...Array.from({ length: 1_100 }, (_, i) => ({
          schema: "public",
          table: "wide_tbl",
          name: `c_${i}`,
          pgType: "bigint",
          notNull: false,
          hasDefault: true,
          defaultExpr: "1",
          generated: false,
          typeKind: "b",
          typeLen: 8,
          typeSchema: "pg_catalog",
          typeName: "int8",
        })),
      ];
      const m1Fail = diffCatalogSnapshots({ ...baseRef, columns: wideColsWithDefault }, baseRef, {
        mode: "compatible",
      });
      expect(m1Fail.ok).toBe(false);
      expect(
        m1Fail.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.wide_tbl",
        ),
      ).toBe(true);

      // Control: 1,100 nullable bigint columns with NO default take 0 data bytes -> compatible OK!
      const wideColsNullableOnly: CatalogColumnInfo[] = [
        ...baseRef.columns,
        ...Array.from({ length: 1_100 }, (_, i) => ({
          schema: "public",
          table: "wide_tbl",
          name: `c_${i}`,
          pgType: "bigint",
          notNull: false,
          hasDefault: false,
          defaultExpr: null,
          generated: false,
          typeKind: "b",
          typeLen: 8,
          typeSchema: "pg_catalog",
          typeName: "int8",
        })),
      ];
      const m1Pass = diffCatalogSnapshots({ ...baseRef, columns: wideColsNullableOnly }, baseRef, {
        mode: "compatible",
      });
      expect(m1Pass.ok).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra H2, H3 & Opus L1 (live PG 18.7): queue lease-type enforcement before COMMIT + atomic migration execution with PG-authoritative 25001 fallback", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r17_exec");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 3,
    });
    try {
      // --- Astra H2: defineQueue rejects codecs.date synchronously ---
      expect(isValidQueueLeaseTimestampPgType("timestamptz")).toBe(true);
      expect(isValidQueueLeaseTimestampPgType("timestamp(3) with time zone")).toBe(true);
      expect(isValidQueueLeaseTimestampPgType("timestamp(0) with time zone")).toBe(false);
      expect(isValidQueueLeaseTimestampPgType("timestamp without time zone")).toBe(false);
      expect(isValidQueueLeaseTimestampPgType("date")).toBe(false);

      expect(() =>
        defineQueue({
          table: "public.bad_date_queue",
          primaryKey: ["id"],
          columns: {
            id: codecs.integer,
            status: codecs.text,
            available_at: codecs.date,
            attempts: codecs.integer,
          },
        }),
      ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_COLUMN_TYPE" }));

      // Even when available_at is OMITTED from descriptor columns, live claimQueueBatch rejects
      // BEFORE COMMIT and rolls the row back to 'pending'!
      const omittedAvailBadQueue = defineQueue({
        table: "public.bad_date_queue",
        primaryKey: ["id"],
        columns: {
          id: codecs.integer,
          status: codecs.text,
          attempts: codecs.integer,
        },
      });
      await expect(
        claimQueueBatch(worker, omittedAvailBadQueue, {
          scope: asWorker("worker-1"),
          limit: 5,
          leaseSeconds: 30,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_INVALID_QUEUE_COLUMN_TYPE" });
      const badRow = await admin.query<{ readonly status: string; readonly attempts: string }>(
        "SELECT status, attempts::text FROM public.bad_date_queue WHERE id = 1",
      );
      expect(badRow.rows[0]).toEqual({ status: "pending", attempts: "0" });

      // Positive control: valid timestamptz queue claims cleanly and second worker CANNOT reclaim during 30s lease
      const goodQueue = defineQueue({
        table: "public.good_ts_queue",
        primaryKey: ["id"],
        columns: {
          id: codecs.integer,
          status: codecs.text,
          attempts: codecs.integer,
        },
      });
      const claim1 = await claimQueueBatch(worker, goodQueue, {
        scope: asWorker("worker-1"),
        limit: 5,
        leaseSeconds: 30,
      });
      expect(claim1.items).toHaveLength(1);
      const claim2 = await claimQueueBatch(worker, goodQueue, {
        scope: asWorker("worker-2"),
        limit: 5,
        leaseSeconds: 30,
      });
      expect(claim2.items).toHaveLength(0);

      // --- Astra H3 + Opus L1: window OVER (PARTITION BY ...) + ordinary REINDEX stays 100% ATOMIC ---
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r17_atomic_window_reindex.sql",
          sql: `
            INSERT INTO public.plain_t (id) VALUES (42);
            SELECT row_number() OVER (PARTITION BY id) FROM public.plain_t;
            REINDEX TABLE public.plain_t;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "22012" });
      const plainCount1 = await admin.query<{ readonly c: string }>(
        "SELECT count(*)::text AS c FROM public.plain_t",
      );
      expect(plainCount1.rows[0]?.c).toBe("0");

      // Unrelated partitioned table in DB + new ordinary table/index + REINDEX + 23505 rolls back 100%!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r17_atomic_new_table_reindex.sql",
          sql: `
            CREATE TABLE public.audit_new (id integer PRIMARY KEY);
            CREATE INDEX audit_new_idx ON public.audit_new (id);
            REINDEX INDEX public.audit_new_idx;
            INSERT INTO public.audit_new VALUES (1), (1);
          `,
        }),
      ).rejects.toMatchObject({ code: "23505" });
      const auditExists = await admin.query<{ readonly reg: string | null }>(
        "SELECT to_regclass('public.audit_new')::text AS reg",
      );
      expect(auditExists.rows[0]?.reg).toBeNull();

      // SECURITY DEFINER function with SET search_path + ordinary REINDEX + error rolls back 100%!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r17_atomic_definer_search_path_reindex.sql",
          sql: `
            CREATE FUNCTION public.fn_sp_r17() RETURNS integer
              LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$ SELECT 1 $$;
            REINDEX TABLE public.plain_t;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "22012" });
      const fnExists = await admin.query<{ readonly reg: string | null }>(
        "SELECT to_regprocedure('public.fn_sp_r17()')::text AS reg",
      );
      expect(fnExists.rows[0]?.reg).toBeNull();

      // Partitioned REINDEX + newly created partitioned index + REINDEX auto-falls back on PG 25001 and SUCCEEDS!
      await executeSqlMigrationStep(admin, {
        name: "r17_partitioned_reindex_ok.sql",
        sql: `
          CREATE INDEX idx_part_events_id_r17 ON public.part_events (id);
          REINDEX TABLE public.part_events;
          REINDEX INDEX public.idx_part_events_id_r17;
        `,
      });
      const partIdxExists = await admin.query<{ readonly reg: string | null }>(
        "SELECT to_regclass('public.idx_part_events_id_r17')::text AS reg",
      );
      expect(partIdxExists.rows[0]?.reg).toBe("idx_part_events_id_r17");

      // Explicit BEGIN; ...; COMMIT; + partitioned REINDEX fails closed with 25001 (never re-executes committed DDL!)
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r17_explicit_tx_plus_part_reindex.sql",
          sql: `
            BEGIN;
            INSERT INTO public.plain_t (id) VALUES (99);
            COMMIT;
            REINDEX TABLE public.part_events;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
    } finally {
      await worker.close();
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M2 & M4: strict ScopedTxContext<TGuard> variance and symmetric scalar uuid/bigint/xid8 domain validation", () => {
    // --- Astra M4: scalar uuid / bigint / xid8 reject out-of-domain values symmetrically ---
    const shape = outputShape({
      id: codecs.uuid,
      n: codecs.bigint,
      x: codecs.xid8,
      total: codecs.numeric,
    });
    expect(() => shape.toWire({ id: "not-a-uuid", n: 1n, x: "1", total: "1" })).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_UUID" }),
    );
    expect(() => shape.fromWire({ id: "not-a-uuid", n: "1", x: "1", total: "1" })).toThrowError(
      expect.objectContaining({ code: "PGCANON_WIRE_UUID" }),
    );
    expect(() =>
      shape.toWire({
        id: TENANT_ID,
        n: 9223372036854775808n,
        x: "1",
        total: "1",
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_BIGINT" }));
    expect(() =>
      shape.fromWire({
        id: TENANT_ID,
        n: "9223372036854775808",
        x: "1",
        total: "1",
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_WIRE_BIGINT" }));
    expect(() => codecs.bigint.encode(-9223372036854775809n)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_BIGINT" }),
    );
    expect(() => codecs.xid8.encode("18446744073709551616")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_XID8" }),
    );
    expect(() => codecs.xid8.encode("-1")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_XID8" }),
    );
    // Valid values round-trip cleanly (uppercase UUID normalized to lowercase, arbitrary-precision sumBigInt intact)
    const upperUuid = TENANT_ID.toUpperCase();
    const wire = shape.toWire({
      id: upperUuid,
      n: 9223372036854775807n,
      x: "18446744073709551615",
      total: "99999999999999999999999999999999999999",
    });
    expect(wire.id).toBe(TENANT_ID);
    expect(shape.fromWire(wire)).toEqual({
      id: TENANT_ID,
      n: 9223372036854775807n,
      x: "18446744073709551615",
      total: "99999999999999999999999999999999999999",
    });

    // --- Astra M2: Compile-time TypeScript soundness check on ScopedTxContext<TGuard>.reject ---
    const _typeCheck = async (driver: Parameters<typeof withScope>[0]): Promise<void> => {
      const rejectOther = (tx: ScopedTxContext): never => tx.reject("OverLimit");
      const queryOnlyHelper = async (tx: ScopedTxQueryContext): Promise<void> => {
        await acquireLocks(tx, [{ kind: "advisory", key: "demo" }], null);
      };
      await withScope<number, "NotFound">(
        driver,
        asGuest(),
        { operation: "variance_check" },
        async (tx) => {
          await queryOnlyHelper(tx);
          // @ts-expect-error narrow ScopedTxContext<"NotFound"> must NOT be assignable to wider ScopedTxContext<string>
          return rejectOther(tx);
        },
      );
    };
    expect(typeof _typeCheck).toBe("function");
  });
});
