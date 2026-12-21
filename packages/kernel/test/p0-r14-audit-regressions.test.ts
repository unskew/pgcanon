/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 14
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest`:
 * - Astra H1: Column `attstorage` (TOAST storage) and `attcompression` drift on matched tables & extra partitions.
 * - Astra H2: Catalog-authoritative `pg_type` boundedness prevents user enum `public."Text"` from classifying `text` indexes as bounded.
 * - Astra M1: Invalid matched non-unique indexes still enforce boundedness in `compatible` mode.
 * - Opus M1: Extra leaf partition `REPLICA IDENTITY` compares against reference sibling leaves (skipping partitioned roots / intermediate nodes).
 * - Opus L1: Extra `IDENTITY` remaining capacity reads live `(last_value, is_called)` (catching `RESTART WITH` and rejecting `smallint`).
 * - Opus L2: Extra bounded indexes on matched materialized views pass `compatible` mode; unbounded fail closed.
 * - Astra M2: Coalescing `attemptedRevColumn` integer bit-width compatibility in `defineQueue`, `claimQueueBatch`, `completeCoalescingItem`, and `verifyOverlay`.
 * - Astra M3: Upfront snapshotting of `selectColumns` in `claimQueueBatch`.
 * - Astra M4: Array-element accessor rejection and detached single-pass materialization in `codecs.jsonb` and `canonicalJsonStringify`.
 * - Astra M5: Collation-safe semijoin/LATERAL row-lock deduplication under nondeterministic ICU collations (single + merged).
 * - Astra M6 & L1: Wrapped connection loss during initial `COMMIT` returns `CommitUnknown` preserving `cause`, and `withScope` snapshots `onConstraint`.
 * - Astra L2: `startPgBouncer().stop()` shares one in-flight teardown promise and awaits definitive process termination.
 * - Astra L3: Guarded `withScope` / `singleStatement: true` queries strip `QueryConfig.name` so zero named prepared statements leak onto pooled sessions.
 */

import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  asSystem,
  asTenant,
  canonicalJsonStringify,
  codecs,
  createPgDriver,
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  type PgRawQueryConfig,
  type PgRawQueryResult,
  type PgStatement,
  safeReleaseConnection,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  startPgBouncer,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeCoalescingItem,
  defineQueue,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000014";
const USER_ID = "01950000-0000-7000-8000-000000000099";

describe("P0 Round 14 pre-publish audit regressions (live PG 18.7)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    const bootstrapSql = emitKernelBootstrapSql({
      createRoles: true,
      pinRoleSettings: false,
      includeSystemTables: false,
      passwords: {
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
        migrator: "pgcanon_migrator",
      },
    });
    const sysTablesSql = emitKernelBootstrapSql({
      createRoles: false,
      pinRoleSettings: false,
      managePublicSchema: false,
      includeSystemTables: true,
    });
    const domainSql = `
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.tenants FROM PUBLIC;
      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');
      CREATE TABLE public.docs (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        seq integer NOT NULL,
        body text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.docs FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.docs FROM PUBLIC;

      CREATE TABLE public.events_full (
        ts timestamptz NOT NULL,
        payload text NOT NULL
      ) PARTITION BY RANGE (ts);
      ALTER TABLE public.events_full ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.events_full FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.events_full FROM PUBLIC;

      CREATE TABLE public.events_full_2026 PARTITION OF public.events_full
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      ALTER TABLE public.events_full_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.events_full_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.events_full_2026 FROM PUBLIC;
      ALTER TABLE public.events_full_2026 REPLICA IDENTITY FULL;

      CREATE TABLE public.events_root_full (
        id integer NOT NULL,
        ts timestamptz NOT NULL,
        PRIMARY KEY (id, ts)
      ) PARTITION BY RANGE (ts);
      ALTER TABLE public.events_root_full ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.events_root_full FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.events_root_full FROM PUBLIC;
      ALTER TABLE public.events_root_full REPLICA IDENTITY FULL;

      CREATE TABLE public.events_root_full_2026 PARTITION OF public.events_root_full
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      ALTER TABLE public.events_root_full_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.events_root_full_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.events_root_full_2026 FROM PUBLIC;

      CREATE MATERIALIZED VIEW public.docs_summary AS
        SELECT tenant_id, seq, body FROM public.docs;
      REVOKE ALL ON TABLE public.docs_summary FROM PUBLIC;

      CREATE INDEX idx_docs_body_matched ON public.docs (body);
      CREATE INDEX idx_docs_seq_matched ON public.docs (seq);

      CREATE TABLE public.coalescing_jobs (
        tenant_id uuid NOT NULL,
        job_key text NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT now(),
        attempts integer NOT NULL DEFAULT 0,
        lease_epoch bigint NOT NULL DEFAULT 0,
        dirty_rev bigint NOT NULL DEFAULT 1,
        attempted_rev bigint,
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, job_key)
      );
      ALTER TABLE public.coalescing_jobs ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.coalescing_jobs FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.coalescing_jobs FROM PUBLIC;
      GRANT SELECT, INSERT ON TABLE public.coalescing_jobs TO app_worker;
      GRANT UPDATE (status, available_at, attempts, lease_epoch, attempted_rev, updated_at)
        ON TABLE public.coalescing_jobs TO app_worker;
      CREATE POLICY coalescing_jobs_worker_sel ON public.coalescing_jobs
        FOR SELECT TO app_worker USING (true);
      CREATE POLICY coalescing_jobs_worker_upd ON public.coalescing_jobs
        FOR UPDATE TO app_worker USING (true) WITH CHECK (true);

      CREATE COLLATION public.ci_test (
        provider = icu,
        locale = 'und-u-ks-level2',
        deterministic = false
      );
      CREATE TABLE public.ci_items (
        id text COLLATE public.ci_test PRIMARY KEY,
        amount integer NOT NULL
      );
      ALTER TABLE public.ci_items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.ci_items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.ci_items FROM PUBLIC;
      GRANT SELECT, UPDATE ON TABLE public.ci_items TO app_worker;
      CREATE POLICY ci_items_worker_sel ON public.ci_items
        FOR SELECT TO app_worker USING (true);
      CREATE POLICY ci_items_worker_upd ON public.ci_items
        FOR UPDATE TO app_worker USING (true) WITH CHECK (true);
      INSERT INTO public.ci_items (id, amount) VALUES ('A', 100);

      CREATE TABLE public.unique_items (
        id uuid PRIMARY KEY,
        code text NOT NULL,
        CONSTRAINT unique_items_code_key UNIQUE (code)
      );
      ALTER TABLE public.unique_items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.unique_items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.unique_items FROM PUBLIC;
      GRANT SELECT, INSERT ON TABLE public.unique_items TO app_worker;
      CREATE POLICY unique_items_worker_all ON public.unique_items
        FOR ALL TO app_worker USING (true) WITH CHECK (true);

      RESET ROLE;
    `;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r14_audit_tpl",
      replaceExisting: true,
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
        { name: "003_system_tables.sql", sql: sysTablesSql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await template?.drop();
  });

  it("Astra H1/H2/M1 & Opus M1/L1/L2: catalog verification catches storage drift, enum collision, invalid unbounded matched index, extra-partition replica identity, live identity exhaustion, and matview extra indexes", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r14_ref_cat");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r14_live_cat");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      const refSnap = await introspectCatalogRaw(refAdmin);
      const cleanDiff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "exact",
      });
      expect(cleanDiff.ok).toBe(true);

      // --- Astra H1: STORAGE PLAIN breaks large writes on PG 18 and fails compatible + exact ---
      const largePayload = "x".repeat(16_384);
      await refAdmin.query(
        "INSERT INTO public.docs (tenant_id, id, seq, body) VALUES ($1::uuid, $2::uuid, 1, $3::text)",
        [TENANT_ID, USER_ID, largePayload],
      );
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.docs ALTER COLUMN body SET STORAGE PLAIN;
        RESET ROLE;
      `);
      await expect(
        liveAdmin.query(
          "INSERT INTO public.docs (tenant_id, id, seq, body) VALUES ($1::uuid, $2::uuid, 1, $3::text)",
          [TENANT_ID, USER_ID, largePayload],
        ),
      ).rejects.toMatchObject({ code: "54000" });

      const h1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(h1Diff.ok).toBe(false);
      expect(
        h1Diff.errors.some(
          (e) => e.code === "COLUMN_STORAGE_DRIFT" && e.object === "column:public.docs.body",
        ),
      ).toBe(true);

      // Extra partition tightening storage to PLAIN also fails closed
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.docs ALTER COLUMN body SET STORAGE EXTENDED;
        CREATE TABLE public.events_full_2027 PARTITION OF public.events_full
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.events_full_2027 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_full_2027 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.events_full_2027 FROM PUBLIC;
        ALTER TABLE public.events_full_2027 REPLICA IDENTITY FULL;
        ALTER TABLE public.events_full_2027 ALTER COLUMN payload SET STORAGE PLAIN;
        RESET ROLE;
      `);
      const h1PartDiff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(h1PartDiff.ok).toBe(false);
      expect(
        h1PartDiff.errors.some(
          (e) =>
            e.code === "COLUMN_STORAGE_DRIFT" &&
            e.object === "column:public.events_full_2027.payload",
        ),
      ).toBe(true);

      // Compression drift fails exact mode, warns compatible mode
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.events_full_2027;
        ALTER TABLE public.docs ALTER COLUMN body SET COMPRESSION pglz;
        RESET ROLE;
      `);
      const compSnap = await introspectCatalogRaw(liveAdmin);
      const compExact = diffCatalogSnapshots(compSnap, refSnap, { mode: "exact" });
      const compCompat = diffCatalogSnapshots(compSnap, refSnap, { mode: "compatible" });
      expect(
        compExact.errors.some(
          (e) => e.code === "COLUMN_COMPRESSION_DRIFT" && e.object === "column:public.docs.body",
        ),
      ).toBe(true);
      expect(
        compCompat.warnings.some(
          (w) => w.code === "COLUMN_COMPRESSION_DRIFT" && w.object === "column:public.docs.body",
        ),
      ).toBe(true);
      expect(compCompat.ok).toBe(true);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.docs ALTER COLUMN body SET COMPRESSION DEFAULT;
        RESET ROLE;
      `);

      // --- Astra H2: User enum `public."Text"` never classifies `text` index as bounded ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TYPE public."Text" AS ENUM ('a', 'b');
        CREATE INDEX idx_docs_body_extra ON public.docs (body);
        RESET ROLE;
      `);
      const h2LiveSnap = await introspectCatalogRaw(liveAdmin);
      const h2Diff = diffCatalogSnapshots(h2LiveSnap, refSnap, { mode: "compatible" });
      expect(h2Diff.ok).toBe(false);
      expect(
        h2Diff.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
            e.object === "index:public.docs.idx_docs_body_extra",
        ),
      ).toBe(true);

      // Also verify synthetic snapshots without `typeKind` fail closed against `public."Text"`
      const syntheticLive: CatalogSnapshot = {
        ...h2LiveSnap,
        columns: h2LiveSnap.columns.map((c) => ({
          schema: c.schema,
          table: c.table,
          name: c.name,
          pgType: c.pgType,
          notNull: c.notNull,
          hasDefault: c.hasDefault,
          generated: c.generated,
        })),
      };
      const h2Synth = diffCatalogSnapshots(syntheticLive, refSnap, { mode: "compatible" });
      expect(
        h2Synth.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
            e.object === "index:public.docs.idx_docs_body_extra",
        ),
      ).toBe(true);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        DROP INDEX public.idx_docs_body_extra;
        DROP TYPE public."Text";
        RESET ROLE;
      `);

      // --- Astra M1: Matched INVALID index on unbounded `text` fails compatible; bounded `int` warns ---
      const baseSnap = await introspectCatalogRaw(liveAdmin);
      const invalidUnboundedSnap: CatalogSnapshot = {
        ...baseSnap,
        indexes: baseSnap.indexes.map((i) =>
          i.name === "idx_docs_body_matched" ? { ...i, valid: false } : i,
        ),
      };
      const m1Unbounded = diffCatalogSnapshots(invalidUnboundedSnap, refSnap, {
        mode: "compatible",
      });
      expect(m1Unbounded.ok).toBe(false);
      expect(
        m1Unbounded.errors.some(
          (e) =>
            e.code === "INVALID_INDEX" && e.object === "index:public.docs.idx_docs_body_matched",
        ),
      ).toBe(true);

      const invalidBoundedSnap: CatalogSnapshot = {
        ...baseSnap,
        indexes: baseSnap.indexes.map((i) =>
          i.name === "idx_docs_seq_matched" ? { ...i, valid: false } : i,
        ),
      };
      const m1Bounded = diffCatalogSnapshots(invalidBoundedSnap, refSnap, { mode: "compatible" });
      expect(m1Bounded.ok).toBe(true);
      expect(
        m1Bounded.warnings.some(
          (w) =>
            w.code === "INVALID_INDEX" && w.object === "index:public.docs.idx_docs_seq_matched",
        ),
      ).toBe(true);

      // --- Opus M1: Extra leaf partition REPLICA IDENTITY compares against ref sibling leaves ---
      // 1) Root DEFAULT, ref sibling leaf FULL, extra leaf DEFAULT -> ERROR (and prove 55000 under publication!)
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.events_full_2027 PARTITION OF public.events_full
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.events_full_2027 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_full_2027 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.events_full_2027 FROM PUBLIC;
        RESET ROLE;
      `);
      const opusM1Miss = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(opusM1Miss.ok).toBe(false);
      expect(
        opusM1Miss.errors.some(
          (e) =>
            e.code === "PARTITION_REPLICA_IDENTITY_DRIFT" &&
            e.object === "partition:public.events_full_2027",
        ),
      ).toBe(true);

      // Prove live UPDATE actually fails with 55000 under logical publication
      await liveAdmin.execScript?.(`
        CREATE PUBLICATION pub_r14_test FOR ALL TABLES;
        INSERT INTO public.events_full (ts, payload) VALUES ('2026-06-01 00:00:00+00', 'ok');
      `);
      await expect(
        liveAdmin.query("UPDATE public.events_full SET payload = 'changed'"),
      ).rejects.toMatchObject({ code: "55000" });
      await liveAdmin.execScript?.(`
        DROP PUBLICATION pub_r14_test;
        DELETE FROM public.events_full;
        SET ROLE migrator;
        DROP TABLE public.events_full_2027;
        RESET ROLE;
      `);

      // 2) Root FULL, ref sibling leaf DEFAULT, extra leaf DEFAULT -> PASS (no false alarm!)
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.events_root_full_2027 PARTITION OF public.events_root_full
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.events_root_full_2027 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_root_full_2027 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.events_root_full_2027 FROM PUBLIC;
        RESET ROLE;
      `);
      const opusM1NoFalseAlarm = diffCatalogSnapshots(
        await introspectCatalogRaw(liveAdmin),
        refSnap,
        { mode: "compatible" },
      );
      expect(opusM1NoFalseAlarm.ok).toBe(true);
      expect(
        opusM1NoFalseAlarm.warnings.some(
          (w) =>
            w.code === "EXTRA_PARTITION" && w.object === "partition:public.events_root_full_2027",
        ),
      ).toBe(true);
      await liveAdmin.execScript?.(
        "SET ROLE migrator; DROP TABLE public.events_root_full_2027; RESET ROLE;",
      );

      // --- Opus L1: Live identity capacity catches RESTART WITH (is_called=false) and rejects smallint ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.docs ADD COLUMN restarted_id integer GENERATED BY DEFAULT AS IDENTITY;
        ALTER TABLE public.docs ALTER COLUMN restarted_id RESTART WITH 2147483646;
        ALTER TABLE public.docs ADD COLUMN small_id smallint GENERATED BY DEFAULT AS IDENTITY;
        ALTER TABLE public.docs ADD COLUMN big_id bigint GENERATED BY DEFAULT AS IDENTITY;
        RESET ROLE;
      `);
      const opusL1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(opusL1Diff.ok).toBe(false);
      expect(
        opusL1Diff.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
            e.object === "column:public.docs.restarted_id",
        ),
      ).toBe(true);
      expect(
        opusL1Diff.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.docs.small_id",
        ),
      ).toBe(true);
      expect(opusL1Diff.errors.some((e) => e.object === "column:public.docs.big_id")).toBe(false);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.docs DROP COLUMN restarted_id;
        ALTER TABLE public.docs DROP COLUMN small_id;
        ALTER TABLE public.docs DROP COLUMN big_id;
        RESET ROLE;
      `);

      // --- Opus L2: Extra bounded index on matched materialized view passes; unbounded fails ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE INDEX idx_docs_summary_seq ON public.docs_summary (seq);
        RESET ROLE;
      `);
      const opusL2Bounded = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(opusL2Bounded.ok).toBe(true);
      expect(
        opusL2Bounded.warnings.some(
          (w) =>
            w.code === "EXTRA_INDEX" &&
            w.object === "index:public.docs_summary.idx_docs_summary_seq",
        ),
      ).toBe(true);

      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE INDEX idx_docs_summary_body ON public.docs_summary (body);
        RESET ROLE;
      `);
      const opusL2Unbounded = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(opusL2Unbounded.ok).toBe(false);
      expect(
        opusL2Unbounded.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
            e.object === "index:public.docs_summary.idx_docs_summary_body",
        ),
      ).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M2 & M3: coalescing queues reject narrower attemptedRevColumn across defineQueue/claim/complete/verifyOverlay and snapshot selectColumns before I/O", async () => {
    // 1. defineQueue rejects revColumn=bigint with attemptedRevColumn=smallint or integer
    expect(() =>
      defineQueue({
        table: "coalescing_jobs",
        primaryKey: ["tenant_id", "job_key"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          tenant_id: codecs.uuid,
          job_key: codecs.text,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          dirty_rev: codecs.bigint,
          attempted_rev: codecs.smallint,
        },
      }),
    ).toThrow(/cannot represent the full domain of revColumn/);

    const clone = await cloneTemplateDatabase(template, "pgcanon_r14_queues");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      // 2. verifyOverlay catches narrower live catalog attempted_rev column
      await admin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.coalescing_jobs ALTER COLUMN attempted_rev TYPE smallint;
        RESET ROLE;
      `);
      const badSnap = await introspectCatalogRaw(admin);
      const overlay = defineOverlay({
        tables: {
          coalescing_jobs: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              attemptedRevColumn: "attempted_rev",
              leaseEpochColumn: "lease_epoch",
            },
          },
        },
      });
      const overlayReport = verifyOverlay(badSnap, overlay);
      expect(
        overlayReport.errors.some(
          (e) =>
            e.code === "INVALID_QUEUE_COLUMN" &&
            e.object === "column:public.coalescing_jobs.attempted_rev",
        ),
      ).toBe(true);

      // Restore bigint and seed one job
      await admin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.coalescing_jobs ALTER COLUMN attempted_rev TYPE bigint;
        RESET ROLE;
      `);
      await admin.query(
        `INSERT INTO public.coalescing_jobs (tenant_id, job_key, status, available_at, dirty_rev)
         VALUES ($1::uuid, 'k1', 'pending', now() - interval '1 second', 1)`,
        [TENANT_ID],
      );

      // 3. Per-operation override with narrower column on claimQueueBatch fails closed
      const queueWithNarrowExtra = defineQueue({
        table: "coalescing_jobs",
        primaryKey: ["tenant_id", "job_key"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          tenant_id: codecs.uuid,
          job_key: codecs.text,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          dirty_rev: codecs.bigint,
          attempted_rev: codecs.bigint,
          narrow_rev: codecs.smallint,
        },
      });
      await expect(
        claimQueueBatch(worker, queueWithNarrowExtra, {
          scope: asSystem("test-worker").forTenant(TENANT_ID, "r14-m2"),
          limit: 1,
          leaseSeconds: 30,
          attemptedRevColumn: "narrow_rev",
        }),
      ).rejects.toThrow(/cannot represent the full domain of revColumn/);

      // 4. completeCoalescingItem with Graph-like narrow attempted_rev also fails closed
      const badGraphLike = {
        tables: {
          coalescing_jobs: {
            schema: "public",
            name: "coalescing_jobs",
            primaryKey: ["tenant_id", "job_key"],
            lifecycle: {
              kind: "queue" as const,
              mode: "coalescing" as const,
              revColumn: "dirty_rev",
            },
            leaseEpochColumn: "lease_epoch",
            attemptedRevColumn: "attempted_rev",
            columns: {
              tenant_id: { codec: codecs.uuid, isSensitive: false },
              job_key: { codec: codecs.text, isSensitive: false },
              status: { codec: codecs.text, isSensitive: false },
              available_at: { codec: codecs.timestamptz, isSensitive: false },
              attempts: { codec: codecs.integer, isSensitive: false },
              lease_epoch: { codec: codecs.bigint, isSensitive: false },
              dirty_rev: { codec: codecs.bigint, isSensitive: false },
              attempted_rev: { codec: codecs.smallint, isSensitive: false },
            },
          },
        },
      };
      await expect(
        completeCoalescingItem(worker, badGraphLike, {
          table: "coalescing_jobs",
          scope: asSystem("test-worker").forTenant(TENANT_ID, "r14-m2-complete"),
          key: { tenant_id: TENANT_ID, job_key: "k1" },
          claimedRev: 1n,
          expectedLeaseEpoch: 1n,
        }),
      ).rejects.toThrow(/cannot represent the full domain of revColumn/);

      // 5. Astra M3: mutating selectColumns mid-flight never drops decoded fields
      const goodQueue = defineQueue({
        table: "coalescing_jobs",
        primaryKey: ["tenant_id", "job_key"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          tenant_id: codecs.uuid,
          job_key: codecs.text,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          dirty_rev: codecs.bigint,
          attempted_rev: codecs.bigint,
        },
      });
      const mutableSelect: ("job_key" | "lease_epoch" | "dirty_rev")[] = [
        "job_key",
        "lease_epoch",
        "dirty_rev",
      ];
      const claimed = await claimQueueBatch(worker, goodQueue, {
        scope: asSystem("test-worker").forTenant(TENANT_ID, "r14-m3"),
        limit: 1,
        leaseSeconds: 30,
        selectColumns: mutableSelect,
        onTrace: (ev) => {
          if (ev.phase === "body") {
            mutableSelect.pop();
            mutableSelect.pop();
          }
        },
      });
      expect(mutableSelect).toEqual(["job_key"]);
      expect(claimed.items).toHaveLength(1);
      expect(claimed.items[0]).toEqual({
        job_key: "k1",
        lease_epoch: 1n,
        dirty_rev: 1n,
      });
    } finally {
      await worker.close();
      await admin.close();
      await clone.drop();
    }
  }, 45_000);

  it("Astra M4: codecs.jsonb and canonicalJsonStringify reject array accessors and detach non-enumerable toJSON hooks", () => {
    let flip = 0;
    const hostileArr: unknown[] = [];
    Object.defineProperty(hostileArr, 0, {
      enumerable: true,
      configurable: true,
      get() {
        flip += 1;
        return flip === 1 ? 1 : Number.NaN;
      },
    });
    expect(() => codecs.jsonb.encode(hostileArr)).toThrow(/Accessor property/);
    expect(() => codecs.jsonb.toWire(hostileArr)).toThrow(/Accessor property/);
    expect(() => canonicalJsonStringify(hostileArr)).toThrow(/Accessor property/);

    // Detached materialization prevents non-enumerable toJSON() from substituting values
    const withToJson: Record<string, unknown> = { ok: 1 };
    Object.defineProperty(withToJson, "toJSON", {
      enumerable: false,
      value: () => ({ hacked: true }),
    });
    expect(codecs.jsonb.encode(withToJson)).toBe('{"ok":1}');
  });

  it("Astra M5: acquireLocks deduplicates physical rows under nondeterministic ICU collations (single and merged)", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r14_ci_locks");
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      const res = await withScope(
        worker,
        asSystem("test-worker").forTenant(TENANT_ID, "r14-m5-locks"),
        { operation: "r14_m5_locks" },
        async (tx) => {
          const single = await acquireLocks(tx, [
            {
              kind: "rows",
              table: "ci_items",
              keys: [{ id: "A" }, { id: "a" }],
              keyCodecs: { id: codecs.text },
              returning: { id: codecs.text, amount: codecs.integer },
            },
          ]);
          const merged = await acquireLocks(tx, [
            {
              kind: "rows",
              table: "ci_items",
              keys: [{ id: "A" }, { id: "a" }],
              keyCodecs: { id: codecs.text },
              returning: { id: codecs.text },
            },
            {
              kind: "rows",
              table: "ci_items",
              keys: [{ id: "a" }],
              keyCodecs: { id: codecs.text },
              returning: { id: codecs.text, amount: codecs.integer },
            },
          ]);
          return { single, merged };
        },
      );
      expect(res.status).toBe("applied");
      if (res.status !== "applied") return;
      expect(res.value.single[0]).toEqual({
        kind: "rows",
        table: "ci_items",
        rows: [{ id: "A", amount: 100 }],
      });
      expect(res.value.merged[0]).toEqual({
        kind: "rows",
        table: "ci_items",
        rows: [{ id: "A" }],
      });
      expect(res.value.merged[1]).toEqual({
        kind: "rows",
        table: "ci_items",
        rows: [{ id: "A", amount: 100 }],
      });
    } finally {
      await worker.close();
      await clone.drop();
    }
  }, 45_000);

  it("Astra M6, L1 & L3: wrapped first-COMMIT transport error returns CommitUnknown, onConstraint is snapshotted, and guarded queries stay unnamed", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r14_tx_custody");
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      // --- Astra M6: Wrapped ECONNRESET during first COMMIT returns CommitUnknown with cause ---
      const wrappedDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const inner = await worker.connect();
          const wrappedConn: PgLeasedConnection = {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.trim() === "COMMIT") {
                const netErr = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
                throw new PgCanonInvariantError("DRIVER_WRAPPED_NET", "Commit response lost", {
                  cause: netErr,
                });
              }
              return inner.query<TRow>(sql, params);
            },
            ...(inner.querySingleStatement !== undefined
              ? {
                  querySingleStatement: inner.querySingleStatement.bind(inner),
                }
              : {}),
            ...(inner.queryRaw !== undefined ? { queryRaw: inner.queryRaw.bind(inner) } : {}),
            ...(inner.pipeline !== undefined ? { pipeline: inner.pipeline.bind(inner) } : {}),
            ...(inner.execScript !== undefined ? { execScript: inner.execScript.bind(inner) } : {}),
            release(destroy?: boolean): void {
              inner.release(destroy);
            },
          };
          return wrappedConn;
        },
        query: worker.query.bind(worker),
        close: () => Promise.resolve(),
      };

      const m6Res = await withScope(
        wrappedDriver,
        asSystem("test-worker").forTenant(TENANT_ID, "r14-m6"),
        { operation: "r14_m6_wrapped_commit", maxRetries: 0 },
        async (tx) => {
          await tx.conn.query("SELECT 1");
          return { ok: true };
        },
      );
      expect(m6Res.status).toBe("rejected");
      if (m6Res.status === "rejected") {
        expect(m6Res.reason.kind).toBe("CommitUnknown");
        if (m6Res.reason.kind === "CommitUnknown") {
          expect(m6Res.reason.cause).toBeInstanceOf(PgCanonInvariantError);
          expect((m6Res.reason.cause as PgCanonInvariantError).code).toBe("DRIVER_WRAPPED_NET");
        }
      }

      // --- Astra L1: Mutating options.onConstraint mid-flight does not break ConstraintViolation mapping ---
      await withScope(
        worker,
        asSystem("test-worker").forTenant(TENANT_ID, "r14-l1-seed"),
        { operation: "r14_l1_seed" },
        async (tx) => {
          await tx.conn.query(
            "INSERT INTO public.unique_items (id, code) VALUES ($1::uuid, 'DUP')",
            [USER_ID],
          );
        },
      );
      const mutableOnConstraint: Record<string, "DUPLICATE_CODE"> = {
        unique_items_code_key: "DUPLICATE_CODE",
      };
      const l1Res = await withScope(
        worker,
        asSystem("test-worker").forTenant(TENANT_ID, "r14-l1-dup"),
        {
          operation: "r14_l1_dup",
          onConstraint: mutableOnConstraint,
        },
        async (tx) => {
          delete mutableOnConstraint["unique_items_code_key"];
          await tx.conn.query(
            "INSERT INTO public.unique_items (id, code) VALUES ($1::uuid, 'DUP')",
            [TENANT_ID],
          );
        },
      );
      expect(l1Res.status).toBe("rejected");
      if (l1Res.status === "rejected") {
        expect(l1Res.reason).toEqual({
          kind: "ConstraintViolation",
          code: "DUPLICATE_CODE",
          constraint: "unique_items_code_key",
        });
      }

      // --- Astra L3: Guarded tx.pgClient.query with `name` executes unnamed (zero pg_prepared_statements) ---
      let forwardedConfig: PgRawQueryConfig | undefined;
      const spyDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const inner = await worker.connect();
          const origRaw = inner.queryRaw?.bind(inner);
          const origPipeline = inner.pipeline?.bind(inner);
          const conn: PgLeasedConnection = {
            query: inner.query.bind(inner),
            ...(inner.querySingleStatement !== undefined
              ? { querySingleStatement: inner.querySingleStatement.bind(inner) }
              : {}),
            ...(origRaw !== undefined
              ? {
                  queryRaw<TRow = unknown>(
                    config: PgRawQueryConfig,
                    params?: readonly unknown[],
                  ): Promise<PgRawQueryResult<TRow>> {
                    forwardedConfig = config;
                    return origRaw<TRow>(config, params);
                  },
                }
              : {}),
            ...(origPipeline !== undefined
              ? {
                  pipeline: (stmts: readonly PgStatement[]) => origPipeline(stmts),
                }
              : {}),
            release(destroy?: boolean): void {
              inner.release(destroy);
            },
          };
          return conn;
        },
        query: worker.query.bind(worker),
        close: () => Promise.resolve(),
      };

      const l3Res = await withScope(
        spyDriver,
        asSystem("test-worker").forTenant(TENANT_ID, "r14-l3-unnamed"),
        { operation: "r14_l3_unnamed" },
        async (tx) => {
          const r = await tx.pgClient.query({
            name: "should_never_prepare",
            text: "SELECT $1::int AS n",
            values: [7],
          });
          const prep = await tx.conn.query<{ readonly cnt: string }>(
            "SELECT count(*)::text AS cnt FROM pg_catalog.pg_prepared_statements",
          );
          return { n: r.rows[0]?.n, preparedCount: Number(prep.rows[0]?.cnt ?? "-1") };
        },
      );
      expect(l3Res.status).toBe("applied");
      if (l3Res.status === "applied") {
        expect(l3Res.value).toEqual({ n: 7, preparedCount: 0 });
      }
      expect(forwardedConfig?.name).toBeUndefined();
      expect(forwardedConfig?.singleStatement).toBe(true);

      // Direct queryRaw with singleStatement: true also strips name at the driver layer
      const rawConn = await worker.connect();
      try {
        await rawConn.queryRaw?.({
          name: "direct_single_stmt_name",
          text: "SELECT 1 AS ok",
          singleStatement: true,
        });
        const prepRes = await rawConn.query<{ readonly cnt: string }>(
          "SELECT count(*)::text AS cnt FROM pg_catalog.pg_prepared_statements",
        );
        expect(Number(prepRes.rows[0]?.cnt ?? "-1")).toBe(0);
      } finally {
        safeReleaseConnection(rawConn, false);
      }

      // Silence unused import lint for PgConnection if needed
      const _typeCheck: PgConnection | undefined = undefined;
      expect(_typeCheck).toBeUndefined();
      expect(asTenant(TENANT_ID, USER_ID).kind).toBe("tenant");
    } finally {
      await worker.close();
      await clone.drop();
    }
  }, 45_000);

  it("Astra L2: startPgBouncer().stop() shares one in-flight teardown promise and awaits process exit", async () => {
    // Use a lightweight Node script impersonating a slow-to-exit PgBouncer that
    // proxies TCP to PG and delays 250ms on SIGTERM before exiting.
    const fakeDir = await mkdtemp(join(tmpdir(), "pgcanon-fake-pgb-"));
    const fakeBin = join(fakeDir, "fake-pgbouncer.mjs");
    const pidFile = join(fakeDir, "fake.pid");
    const prevBin = process.env["PGCANON_PGBOUNCER_BIN"];
    try {
      const pgUrl = new URL(adminUrl);
      const targetPort = Number(pgUrl.port || "5432");
      const targetUser = decodeURIComponent(pgUrl.username);
      const targetPass = decodeURIComponent(pgUrl.password);
      await writeFile(
        fakeBin,
        `#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
const ini = readFileSync(process.argv[2], "utf8");
const listenPort = Number(/listen_port\\s*=\\s*(\\d+)/.exec(ini)[1]);
const targetPort = Number(/port=(\\d+)/.exec(ini)[1]);
writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
const server = net.createServer((sock) => {
  const up = net.connect(targetPort, "127.0.0.1");
  sock.pipe(up);
  up.pipe(sock);
  sock.on("error", () => up.destroy());
  up.on("error", () => sock.destroy());
});
server.listen(listenPort, "127.0.0.1");
process.on("SIGTERM", () => {
  server.close();
  setTimeout(() => process.exit(0), 250);
});
`,
        "utf8",
      );
      await chmod(fakeBin, 0o755);
      process.env["PGCANON_PGBOUNCER_BIN"] = fakeBin;

      const pgb = await startPgBouncer({
        targetHost: "127.0.0.1",
        targetPort,
        database: "postgres",
        users: [{ username: targetUser, password: targetPass }],
      });
      const { readFileSync } = await import("node:fs");
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      expect(Number.isInteger(pid) && pid > 0).toBe(true);

      // Two concurrent stop() calls MUST both wait for actual process exit (~250ms),
      // never returning immediately while the child is still alive.
      const t0 = Date.now();
      const [r1, r2] = await Promise.all([
        pgb.stop().then(() => Date.now() - t0),
        pgb.stop().then(() => Date.now() - t0),
      ]);
      expect(r1).toBeGreaterThanOrEqual(200);
      expect(r2).toBeGreaterThanOrEqual(200);
      // Confirm OS process is actually gone
      expect(() => process.kill(pid, 0)).toThrow();
    } finally {
      if (prevBin === undefined) {
        delete process.env["PGCANON_PGBOUNCER_BIN"];
      } else {
        process.env["PGCANON_PGBOUNCER_BIN"] = prevBin;
      }
      await rm(fakeDir, { recursive: true, force: true });
    }
  }, 30_000);
});
