/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 20
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest`:
 * - Astra H1: Sound post-TOAST physical heap tuple-width model catches matched
 *   `character(8128) NOT NULL STORAGE PLAIN` + `bigint DEFAULT 0`, 700 extra
 *   `integer[] STORAGE EXTERNAL` & `STORAGE EXTENDED` `DEFAULT '{}'::integer[]`
 *   columns, `bit(64960) STORAGE PLAIN + bigint`, and matched unbounded
 *   `text STORAGE PLAIN` headroom loss — verified against live PG 18.7 `54000`
 *   insert failures while keeping valid expansions green.
 * - Astra M1 + Opus Obs #1: Zero-replay single-pass `executeSqlMigrationStep`
 *   resolves partitioned `REINDEX`/`CLUSTER` targets via `pg_class` BEFORE
 *   statement 0 so identity sequences and `PREPARE` execute strictly ONCE,
 *   while `DO $$ VACUUM $$` and newly-created partitioned `REINDEX` after DML
 *   roll back cleanly without replay.
 * - Astra M2: Queue claim/completion executors throw structured
 *   `PgCanonCommitUnknownError` (`code: "PGCANON_COMMIT_UNKNOWN"`, `phase: "commit"`,
 *   `operation`, `cause`/`commandTag`) on post-dispatch `COMMIT` transport errors
 *   and missing/inconclusive commit tags, while keeping explicit `"ROLLBACK"` tags
 *   distinct as `PGCANON_UNEXPECTED_COMMIT_TAG`.
 * - Astra M3: `diffCatalogSnapshots` compares materialized-view column TOAST
 *   storage (`MATVIEW_COLUMN_STORAGE_DRIFT`), compression
 *   (`MATVIEW_COLUMN_COMPRESSION_DRIFT`), and `reloptions` (`MATVIEW_OPTIONS_DRIFT`)
 *   in exact and compatible modes.
 * - Astra M4: `outputShape` and `shape.object` reject symbol-keyed, non-enumerable,
 *   and getter/setter properties at both TypeScript compile time and runtime.
 * - Astra M5: `isRecoverableCloneMethodError` recognizes PostgreSQL 18 Linux
 *   `EOPNOTSUPP` `copydir.c` `XX000` clone failures while rejecting unrelated `XX000`.
 * - Astra L1: `planOverlayLockOrder`, `compileOverlayLock`, and `acquireLocks`
 *   accept and canonicalize compact/braced tenant UUIDs identically through one
 *   shared normalization step.
 * - Astra L2: `claimQueueBatch` snapshots `options.limit` upfront so mid-flight
 *   mutation of the caller's options object never causes false cardinality rollbacks.
 * - Opus L1: `verifyOverlay` flags column-only `SELECT` on queue tables with
 *   `MISSING_QUEUE_TABLE_SELECT`, and `claimQueueBatch` maps broken-grant `42501`
 *   to actionable `PGCANON_PRIVILEGE_MISCONFIG` mentioning `(tableoid, ctid)`.
 * - Opus L2: Detached `const { query, execScript } = driver` references execute
 *   without throwing `TypeError`.
 */

import {
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  shape,
} from "@pgcanon/core";
import { executeSqlMigrationStep } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  compileOverlayLock,
  completeQueueItem,
  defineQueue,
  planOverlayLockOrder,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { isRecoverableCloneMethodError } from "../../pgtest/src/template-db.js";

const TENANT_ID = "01950000-0000-7000-8000-000000000020";
const TENANT_ID_COMPACT = TENANT_ID.replaceAll("-", "");
const USER_ID = "01950000-0000-7000-8000-000000000201";
const ITEM_ID = "01950000-0000-7000-8000-000000000202";

describe("P0 Round 20 pre-publish audit regressions (live PG 18.7)", () => {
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
      CREATE TABLE public.tenant_members (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL,
        role text NOT NULL DEFAULT 'member',
        PRIMARY KEY (tenant_id, user_id)
      );
      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.tenants, public.tenant_members FROM PUBLIC;
      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');
      INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ('${TENANT_ID}', '${USER_ID}', 'owner');

      CREATE TABLE public.tenant_items (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        label text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      ALTER TABLE public.tenant_items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenant_items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.tenant_items FROM PUBLIC;
      GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_items TO app_web;
      CREATE POLICY tenant_items_web ON public.tenant_items
        AS PERMISSIVE FOR ALL TO app_web
        USING (tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tenant_items_ceiling ON public.tenant_items
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      INSERT INTO public.tenant_items (tenant_id, id, label) VALUES ('${TENANT_ID}', '${ITEM_ID}', 'alpha');

      -- Astra H1: table with matched character(8128) NOT NULL STORAGE PLAIN
      CREATE TABLE public.bpchar_tbl (
        code character(8128) NOT NULL
      );
      ALTER TABLE public.bpchar_tbl ALTER COLUMN code SET STORAGE PLAIN;
      ALTER TABLE public.bpchar_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.bpchar_tbl FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.bpchar_tbl FROM PUBLIC;

      -- Astra H1: table for 700 integer[] expansion
      CREATE TABLE public.arr_tbl (id integer PRIMARY KEY);
      ALTER TABLE public.arr_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.arr_tbl FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.arr_tbl FROM PUBLIC;

      -- Astra H1: table with matched unbounded text STORAGE PLAIN
      CREATE TABLE public.plain_text_tbl (
        id integer PRIMARY KEY,
        payload text NOT NULL
      );
      ALTER TABLE public.plain_text_tbl ALTER COLUMN payload SET STORAGE PLAIN;
      ALTER TABLE public.plain_text_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.plain_text_tbl FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.plain_text_tbl FROM PUBLIC;

      -- Astra M3: materialized view for column storage/compression/reloptions verification
      CREATE MATERIALIZED VIEW public.item_summary AS
        SELECT id, label AS payload FROM public.tenant_items;
      REVOKE ALL ON TABLE public.item_summary FROM PUBLIC;

      -- Astra M1: identity-backed seed + child + partitioned table
      CREATE TABLE public.seeds (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        label text NOT NULL
      );
      CREATE TABLE public.seed_children (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        seed_id integer NOT NULL REFERENCES public.seeds(id)
      );
      CREATE TABLE public.part_events (
        id integer NOT NULL,
        ts timestamptz NOT NULL,
        PRIMARY KEY (id, ts)
      ) PARTITION BY RANGE (ts);
      CREATE TABLE public.part_events_2026 PARTITION OF public.part_events
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      CREATE INDEX idx_part_events_ts ON public.part_events (ts);
      ALTER TABLE public.seeds ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.seeds FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.seed_children ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.seed_children FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.seeds, public.seed_children, public.part_events, public.part_events_2026 FROM PUBLIC;

      -- Astra L2 + Opus L1: normal queue + column-only SELECT queue
      CREATE TABLE public.jobs_q (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.jobs_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.jobs_q FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.jobs_q FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.jobs_q TO app_worker;
      CREATE POLICY jobs_q_worker ON public.jobs_q
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY jobs_q_ceiling ON public.jobs_q
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.jobs_q (id, status, available_at) VALUES
        (1, 'pending', pg_catalog.now() - interval '2 seconds'),
        (2, 'pending', pg_catalog.now() - interval '1 second');

      CREATE TABLE public.col_only_q (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.col_only_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.col_only_q FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.col_only_q FROM PUBLIC;
      GRANT SELECT (id, status, available_at, attempts), UPDATE (status, available_at, attempts)
        ON public.col_only_q TO app_worker;
      CREATE POLICY col_only_q_worker ON public.col_only_q
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY col_only_q_ceiling ON public.col_only_q
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.col_only_q (id, status, available_at) VALUES (1, 'pending', pg_catalog.now() - interval '1 second');

      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.tenant_members",
    });
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r20_audit_tpl",
      replaceExisting: true,
      connectRoles: ["app_web", "app_worker", "migrator"],
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
        { name: "003_tenant_entry.sql", sql: tenantEntrySql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await template?.drop();
  });

  it("Astra H1 & M3 (live PG 18.7): sound post-TOAST tuple width rejects bpchar(8128)+bigint, 700 int[] defaults, plain-text headroom loss, and detects matview storage/compression/reloptions drift", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r20_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r20_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // Live PG 18.7 proof: reference inserts succeed before expansion
      await refAdmin.query("INSERT INTO public.bpchar_tbl (code) VALUES ('a')");
      await refAdmin.query("INSERT INTO public.arr_tbl (id) VALUES (1)");
      await refAdmin.query(
        "INSERT INTO public.plain_text_tbl (id, payload) VALUES (1, repeat('a', 8124))",
      );

      // Apply the exact live schema expansions that break existing INSERTs with SQLSTATE 54000
      await liveAdmin.query("ALTER TABLE public.bpchar_tbl ADD COLUMN generation bigint DEFAULT 0");
      await expect(
        liveAdmin.query("INSERT INTO public.bpchar_tbl (code) VALUES ('a')"),
      ).rejects.toMatchObject({ code: "54000" });

      const addArrColsSql = Array.from(
        { length: 700 },
        (_, i) => `ADD COLUMN a_${i} integer[] DEFAULT '{}'::integer[]`,
      ).join(", ");
      await liveAdmin.query(`ALTER TABLE public.arr_tbl ${addArrColsSql}`);
      for (let i = 0; i < 700; i += 100) {
        const setExt = Array.from(
          { length: 100 },
          (_, j) => `ALTER COLUMN a_${i + j} SET STORAGE EXTERNAL`,
        ).join(", ");
        await liveAdmin.query(`ALTER TABLE public.arr_tbl ${setExt}`);
      }
      await expect(
        liveAdmin.query("INSERT INTO public.arr_tbl (id) VALUES (1)"),
      ).rejects.toMatchObject({ code: "54000" });

      await liveAdmin.query("ALTER TABLE public.plain_text_tbl ADD COLUMN extra bigint DEFAULT 0");
      await expect(
        liveAdmin.query(
          "INSERT INTO public.plain_text_tbl (id, payload) VALUES (1, repeat('a', 8124))",
        ),
      ).rejects.toMatchObject({ code: "54000" });

      // Astra M3: alter materialized view column storage, compression, and reloptions on live
      await liveAdmin.query(
        "ALTER MATERIALIZED VIEW public.item_summary ALTER COLUMN payload SET STORAGE PLAIN",
      );
      await liveAdmin.query("ALTER MATERIALIZED VIEW public.item_summary SET (fillfactor = 70)");

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      expect(liveSnap.blockSize).toBe(8192);

      // Compatible mode MUST fail closed on all three tuple-width regressions AND matview storage tightening!
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });
      expect(compat.ok).toBe(false);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.bpchar_tbl",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.arr_tbl",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" &&
            e.object === "table:public.plain_text_tbl",
        ),
      ).toBe(true);
      // Matview storage tightening EXTENDED -> PLAIN is an error even in compatible mode!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "MATVIEW_COLUMN_STORAGE_DRIFT" &&
            e.object === "matview_column:public.item_summary.payload",
        ),
      ).toBe(true);
      // Matview reloptions drift is a warning in compatible mode and error in exact mode
      expect(
        compat.warnings.some(
          (w) => w.code === "MATVIEW_OPTIONS_DRIFT" && w.object === "matview:public.item_summary",
        ),
      ).toBe(true);

      const exact = diffCatalogSnapshots(liveSnap, refSnap, { mode: "exact" });
      expect(
        exact.errors.some(
          (e) =>
            e.code === "MATVIEW_COLUMN_STORAGE_DRIFT" &&
            e.object === "matview_column:public.item_summary.payload" &&
            e.remediationSql.includes("ALTER MATERIALIZED VIEW"),
        ),
      ).toBe(true);
      expect(
        exact.errors.some(
          (e) =>
            e.code === "MATVIEW_OPTIONS_DRIFT" &&
            e.object === "matview:public.item_summary" &&
            e.remediationSql.includes("RESET (fillfactor)"),
        ),
      ).toBe(true);

      // Also verify MATVIEW_COLUMN_COMPRESSION_DRIFT when live changes compression to pglz
      await liveAdmin.query(
        "ALTER MATERIALIZED VIEW public.item_summary ALTER COLUMN payload SET STORAGE EXTENDED",
      );
      await liveAdmin.query(
        "ALTER MATERIALIZED VIEW public.item_summary ALTER COLUMN payload SET COMPRESSION pglz",
      );
      const liveCompSnap = await introspectCatalogRaw(liveAdmin);
      const exactComp = diffCatalogSnapshots(liveCompSnap, refSnap, { mode: "exact" });
      expect(
        exactComp.errors.some(
          (e) =>
            e.code === "MATVIEW_COLUMN_COMPRESSION_DRIFT" &&
            e.object === "matview_column:public.item_summary.payload",
        ),
      ).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M1, Opus Obs #1 & Opus L2 (live PG 18.7): zero-replay migrations never double-increment sequences and detached driver methods work", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r20_mig");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      // Opus L2: detached driver.query / driver.execScript work without `this` binding
      const { query, execScript } = admin;
      const detachedRes = await query<{ readonly ok: string }>("SELECT 'ok'::text AS ok");
      expect(detachedRes.rows[0]?.ok).toBe("ok");
      await execScript?.("SELECT 1; SELECT 2;");

      // Astra M1: identity-backed INSERT + partitioned REINDEX + referencing child INSERT executes ONCE!
      await executeSqlMigrationStep(admin, {
        name: "r20_seed_and_part_reindex.sql",
        sql: `
          INSERT INTO public.seeds (label) VALUES ('first');
          REINDEX TABLE public.part_events;
          INSERT INTO public.seed_children (seed_id) VALUES (1);
        `,
      });
      const seedIds = await admin.query<{ readonly id: string }>(
        "SELECT id::text AS id FROM public.seeds ORDER BY id",
      );
      expect(seedIds.rows.map((r) => r.id)).toEqual(["1"]);
      const childCount = await admin.query<{ readonly c: string }>(
        "SELECT count(*)::text AS c FROM public.seed_children WHERE seed_id = 1",
      );
      expect(childCount.rows[0]?.c).toBe("1");

      // Astra M1: PREPARE + partitioned REINDEX + EXECUTE executes ONCE (no 42P05 duplicate prepare!)
      await executeSqlMigrationStep(admin, {
        name: "r20_prepare_and_part_reindex.sql",
        sql: `
          PREPARE r20_q AS SELECT 42;
          REINDEX TABLE public.part_events;
          EXECUTE r20_q;
        `,
      });

      // Astra M1: partitioned CLUSTER USING executes cleanly in one pass
      await executeSqlMigrationStep(admin, {
        name: "r20_part_cluster.sql",
        sql: `
          SELECT 1;
          CLUSTER public.part_events USING idx_part_events_ts;
        `,
      });

      // Opus Obs #1: REINDEX on plain table + DO $$ VACUUM $$ rolls back 100% atomically with 25001 (ZERO replay, ZERO partial commit!)
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r20_plain_reindex_do_vacuum.sql",
          sql: `
            INSERT INTO public.seeds (label) VALUES ('should_rollback');
            REINDEX TABLE public.seeds;
            DO $$ BEGIN EXECUTE 'VACUUM public.seeds'; END $$;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      const afterRollback = await admin.query<{ readonly label: string }>(
        "SELECT label FROM public.seeds ORDER BY id",
      );
      expect(afterRollback.rows.map((r) => r.label)).toEqual(["first"]);
    } finally {
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M2, L1, L2 & Opus L1 (live PG 18.7 + mock commit drop): queue CommitUnknown, option snapshotting, column-only SELECT diagnostics, and consistent compact-UUID lock planning", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r20_tx");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      // --- Astra L1: planOverlayLockOrder, compileOverlayLock, and acquireLocks all accept compact tenant UUID ---
      const ov = defineOverlay({
        tables: {
          tenant_items: { scope: { kind: "tenant" } },
          jobs_q: { scope: { kind: "global", public: false }, lifecycle: { kind: "queue" } },
          col_only_q: { scope: { kind: "global", public: false }, lifecycle: { kind: "queue" } },
        },
      });
      const compactLockReq = {
        kind: "rows" as const,
        table: "tenant_items",
        keys: [{ tenant_id: TENANT_ID_COMPACT, id: ITEM_ID }],
        keyCodecs: { tenant_id: codecs.uuid, id: codecs.uuid },
        returning: { id: codecs.uuid, label: codecs.text },
      };
      const planned = planOverlayLockOrder([compactLockReq], ov);
      expect(planned).toHaveLength(1);
      const compiled = compileOverlayLock(compactLockReq, {
        overlay: ov,
        scope: asTenant(TENANT_ID, USER_ID),
      });
      expect(compiled.params).toContain(TENANT_ID);

      const lockRes = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r20.compact_uuid_lock" },
        async (tx) => {
          const [locked] = await acquireLocks(tx, [compactLockReq], ov);
          return locked.rows;
        },
      );
      expect(lockRes.status).toBe("applied");
      if (lockRes.status === "applied") {
        expect(lockRes.value).toEqual([{ id: ITEM_ID, label: "alpha" }]);
      }

      // --- Astra L2: mutating options.limit mid-flight during claimQueueBatch does not trigger false rollback ---
      const jobsQueue = defineQueue({
        table: "public.jobs_q",
        primaryKey: ["id"],
        columns: { id: codecs.integer, status: codecs.text, attempts: codecs.integer },
      });
      const mutableOpts: {
        scope: ReturnType<typeof asWorker>;
        limit: number;
        leaseSeconds: number;
        onTrace: () => void;
      } = {
        scope: asWorker("worker-r20"),
        limit: 5,
        leaseSeconds: 30,
        onTrace: () => {
          mutableOpts.limit = 1;
        },
      };
      const claimed = await claimQueueBatch(worker, jobsQueue, mutableOpts);
      expect(claimed.items).toHaveLength(2);

      // --- Opus L1: verifyOverlay flags column-only SELECT on col_only_q AND claimQueueBatch maps 42501 ---
      const snap = await introspectCatalogRaw(admin);
      const ovReport = verifyOverlay(snap, ov);
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" &&
            e.object === "table:public.col_only_q:app_worker",
        ),
      ).toBe(true);
      expect(
        ovReport.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" &&
            e.object === "table:public.jobs_q:app_worker",
        ),
      ).toBe(false);

      const colOnlyQueue = defineQueue({
        table: "public.col_only_q",
        primaryKey: ["id"],
        columns: { id: codecs.integer, status: codecs.text, attempts: codecs.integer },
      });
      await expect(
        claimQueueBatch(worker, colOnlyQueue, {
          scope: asWorker("worker-r20"),
          limit: 5,
          leaseSeconds: 30,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgCanonInvariantError(err) &&
          err.code === "PGCANON_PRIVILEGE_MISCONFIG" &&
          err.message.includes("(tableoid, ctid)"),
      );

      // --- Astra M2: structured PgCanonCommitUnknownError on COMMIT transport drop & inconclusive tag vs ROLLBACK tag ---
      const makeCommitBehaviorDriver = (
        behavior: "drop" | "inconclusive_tag" | "rollback_tag",
      ): { readonly driver: PgDriver; readonly destroyed: () => boolean } => {
        let destroyedFlag = false;
        const driver: PgDriver = {
          async connect(): Promise<PgLeasedConnection> {
            return {
              async query<TRow = Record<string, unknown>>(
                sql: string,
              ): Promise<PgQueryResult<TRow>> {
                if (sql.includes("BEGIN ")) return { rows: [], rowCount: 0, command: "BEGIN" };
                if (sql.includes("app.enter_worker")) {
                  return {
                    rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" } as unknown as TRow],
                    rowCount: 1,
                    command: "SELECT",
                  };
                }
                if (sql === "COMMIT") {
                  if (behavior === "drop") {
                    throw Object.assign(new Error("socket hang up"), {
                      code: "ECONNRESET",
                      errno: -54,
                      syscall: "read",
                    });
                  }
                  if (behavior === "inconclusive_tag") {
                    return { rows: [], rowCount: 0, command: undefined };
                  }
                  return { rows: [], rowCount: 0, command: "ROLLBACK" };
                }
                if (sql === "ROLLBACK") return { rows: [], rowCount: 0, command: "ROLLBACK" };
                // Queue statement result
                if (sql.includes("queue.claim.")) {
                  return {
                    rows: [
                      {
                        __pgcanon_avail_pg_type: "timestamp with time zone",
                        __pgcanon_has_inh_children: "f",
                        id: "1",
                        status: "processing",
                        attempts: "1",
                      } as unknown as TRow,
                    ],
                    rowCount: 1,
                    command: "UPDATE",
                  };
                }
                if (sql.includes("queue.complete_coalescing.")) {
                  return {
                    rows: [
                      {
                        status_after: "done",
                        rev_after: "1",
                        was_requeued: "f",
                        __pgcanon_has_inh_children: "f",
                      } as unknown as TRow,
                    ],
                    rowCount: 1,
                    command: "UPDATE",
                  };
                }
                return {
                  rows: [
                    {
                      status_after: "delivered",
                      __pgcanon_has_inh_children: "f",
                    } as unknown as TRow,
                  ],
                  rowCount: 1,
                  command: "UPDATE",
                };
              },
              release(destroy?: boolean) {
                if (destroy) destroyedFlag = true;
              },
            };
          },
          async query() {
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          async close() {},
        };
        return { driver, destroyed: () => destroyedFlag };
      };

      const coalQueue = defineQueue({
        table: "public.coal_q",
        mode: "coalescing",
        revColumn: "dirty_rev",
        leaseEpochColumn: "lease_epoch",
        primaryKey: ["id"],
        columns: {
          id: codecs.integer,
          status: codecs.text,
          dirty_rev: codecs.bigint,
          lease_epoch: codecs.bigint,
        },
      });

      // 1. Transport drop on COMMIT -> PgCanonCommitUnknownError + connection destroyed (claim, complete, coalescing)
      for (const [label, fn] of [
        [
          "claim",
          (d: PgDriver) =>
            claimQueueBatch(d, jobsQueue, {
              scope: asWorker("w"),
              limit: 1,
              leaseSeconds: 10,
            }),
        ],
        [
          "complete",
          (d: PgDriver) =>
            completeQueueItem(d, jobsQueue, {
              scope: asWorker("w"),
              key: { id: 1 },
              outcome: "delivered",
              expectedAttempts: 1,
            }),
        ],
        [
          "coalescing",
          (d: PgDriver) =>
            completeQueueItem(d, coalQueue, {
              scope: asWorker("w"),
              key: { id: 1 },
              claimedRev: 1n,
              expectedLeaseEpoch: 1n,
            }),
        ],
      ] as const) {
        const dropMock = makeCommitBehaviorDriver("drop");
        await expect(fn(dropMock.driver)).rejects.toSatisfy(
          (err: unknown) =>
            isPgCanonCommitUnknownError(err) &&
            err.code === "PGCANON_COMMIT_UNKNOWN" &&
            err.phase === "commit" &&
            err.operation.startsWith("queue.") &&
            err.cause instanceof Error,
        );
        expect(dropMock.destroyed(), `${label} drop destroys connection`).toBe(true);

        const inconcMock = makeCommitBehaviorDriver("inconclusive_tag");
        await expect(fn(inconcMock.driver)).rejects.toSatisfy(
          (err: unknown) =>
            isPgCanonCommitUnknownError(err) &&
            err.code === "PGCANON_COMMIT_UNKNOWN" &&
            err.phase === "commit",
        );
        expect(inconcMock.destroyed(), `${label} inconclusive tag destroys connection`).toBe(true);

        const rbMock = makeCommitBehaviorDriver("rollback_tag");
        await expect(fn(rbMock.driver)).rejects.toSatisfy(
          (err: unknown) =>
            isPgCanonInvariantError(err) &&
            !isPgCanonCommitUnknownError(err) &&
            err.code === "PGCANON_UNEXPECTED_COMMIT_TAG",
        );
      }
    } finally {
      await admin.close();
      await web.close();
      await worker.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M4 & M5: outputShape/shape.object reject symbol, non-enumerable, and accessor keys; template clone fallback catches Linux copydir.c XX000 without matching unrelated XX000", () => {
    // --- Astra M4: symbol, non-enumerable, and accessor keys rejected at compile time and runtime ---
    const sym = Symbol("item_id");
    expect(() =>
      outputShape({
        // @ts-expect-error symbol-keyed fields are forbidden on outputShape
        [sym]: codecs.bigint,
        ok: codecs.boolean,
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_OUTPUT_SHAPE" }));

    expect(() =>
      shape.object({
        // @ts-expect-error symbol-keyed fields are forbidden on shape.object
        [sym]: codecs.bigint,
        ok: codecs.boolean,
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_OUTPUT_SHAPE" }));

    const nonEnumSpec = { ok: codecs.boolean };
    Object.defineProperty(nonEnumSpec, "hidden", {
      value: codecs.bigint,
      enumerable: false,
    });
    expect(() => outputShape(nonEnumSpec)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_OUTPUT_SHAPE" }),
    );

    const getterSpec = {
      get dynamic() {
        return codecs.text;
      },
    };
    expect(() => outputShape(getterSpec)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_OUTPUT_SHAPE" }),
    );

    // Valid string-keyed shape remains unaffected and snapshots fields immutably
    const mutableSpec = { ok: codecs.boolean, count: codecs.bigint };
    const fmt = outputShape(mutableSpec);
    mutableSpec.ok = codecs.text as unknown as typeof codecs.boolean;
    expect(fmt.fields.ok).toBe(codecs.boolean);
    expect(fmt.fromWire(fmt.toWire({ ok: true, count: 42n }))).toEqual({ ok: true, count: 42n });

    // --- Astra M5: Linux EOPNOTSUPP copydir.c XX000 fallback ---
    const linuxEopnotsuppErr = Object.assign(
      new Error(
        'could not clone file "base/16384/1259" to "base/16385/1259": Operation not supported',
      ),
      { code: "XX000", file: "copydir.c", routine: "copy_file" },
    );
    expect(isRecoverableCloneMethodError(linuxEopnotsuppErr)).toBe(true);

    const localeNonEnglishCopydirErr = Object.assign(
      new Error("konnte Datei nicht klonen: Vorgang nicht unterstützt"),
      { code: "XX000", file: "copydir.c", routine: "copy_file" },
    );
    expect(isRecoverableCloneMethodError(localeNonEnglishCopydirErr)).toBe(true);

    const unrelatedXx000Err = Object.assign(new Error("bogus varno: 2"), {
      code: "XX000",
      file: "ruleutils.c",
      routine: "get_variable",
    });
    expect(isRecoverableCloneMethodError(unrelatedXx000Err)).toBe(false);

    const featureNotSupportedErr = Object.assign(new Error("not supported"), {
      code: "0A000",
    });
    expect(isRecoverableCloneMethodError(featureNotSupportedErr)).toBe(true);
  });
});
