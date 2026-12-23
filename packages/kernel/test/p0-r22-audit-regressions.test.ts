/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 22
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`, and `@pgcanon/verify`:
 * - Astra H1: One-shot `driver.query()` and `driver.execScript()` inspect PostgreSQL's
 *   wire `ReadyForQuery` status (`'I'`/`'T'`/`'E'`) and destroy connections left in an
 *   open or aborted transaction rather than returning them to the pool.
 * - Astra H2: `planMigrationStatements` tracks schema-qualified vs unqualified
 *   `CREATE TABLE ... PARTITION BY` identities separately so `a.items` never conflates
 *   with `REINDEX TABLE b.items`.
 * - Astra H3: `inspectSetConfigCallsInStatement` token-parses `set_config(...)` calls
 *   (catching `'search_path'` and treating local/dynamic `set_config` as transaction-scoped,
 *   without falsely flagging unrelated session-wide `set_config('statement_timeout', ..., false)`).
 * - Astra M1 + Opus L3: Exact position- and alignment-preserving `STORAGE PLAIN` headroom
 *   checks catch even a 1-byte `boolean DEFAULT false` addition on `text STORAGE PLAIN`,
 *   while `typalign`-aligned 24-byte post-TOAST inline bounds catch 290 `(bool, text)` pairs
 *   + 3 `bigint DEFAULT 0` failing live on PG 18.7 with `54000`.
 * - Astra M2 + Opus Obs #1: `defineOverlay` rejects duplicate `primaryKey` columns and
 *   `verifyOverlay` enforces that `primaryKey` matches the table's `PRIMARY KEY` or a valid,
 *   ready, non-partial, non-expression `UNIQUE` index (`INVALID_OVERLAY_PRIMARY_KEY`).
 * - Astra M3 + M4 + Opus Obs #2: `compileOverlayLock` / `acquireLocks` ordering is strictly
 *   projection-independent (never consulting `returning` for `ORDER BY` or `COLLATE "C"`),
 *   excludes non-orderable PG types (`box`, etc.) independent of alphabetical column order,
 *   and fails closed with `PGCANON_UNORDERABLE_LOCK_KEY` when zero orderable columns exist.
 * - Astra M5 + Opus L1: `executeSqlMigrationStep` honors `-- pgcanon: non-transactional` in
 *   `"auto"` mode and skips SQL pre-parsing in explicit `"transactional"` mode.
 * - Astra M6: Wide (200-column) `CREATE TABLE ... PARTITION BY` scripts are scanned without
 *   a 512-token truncation cap.
 * - Astra L1 + Opus L2: Forced `statement-by-statement` mode tracks `ROLLBACK TO SAVEPOINT`,
 *   `COMMIT AND CHAIN`, and `ReadyForQuery` status accurately.
 * - Astra L2: Numeric literal keys on `outputShape` (`{ 0: codecs.bigint }`) are preserved
 *   as string keys (`"0"`) in `OutputValueOf` / `OutputWireOf`.
 */

import {
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  outputShape,
  type PgDatabaseError,
  type PgDriver,
  type PgLeasedConnection,
} from "@pgcanon/core";
import { executeSqlMigrationStep, planMigrationStatements } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { acquireLocks, compileOverlayLock, withScope } from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { rolesBootstrapSql } from "./test-bootstrap.js";

const TENANT_ID = "01950000-0000-7000-8000-000000000022";
const USER_ID = "01950000-0000-7000-8000-000000000222";

describe("P0 Round 22 pre-publish audit regressions (live PG 18.7)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = rolesBootstrapSql();
    const domainSql = `
      CREATE SCHEMA IF NOT EXISTS a;
      CREATE SCHEMA IF NOT EXISTS b;
      CREATE SCHEMA IF NOT EXISTS alt;
      GRANT ALL ON SCHEMA a, b, alt TO migrator;

      SET ROLE migrator;

      CREATE TYPE public.mood AS ENUM ('calm');

      CREATE TABLE b.items (
        id integer PRIMARY KEY
      );

      CREATE TABLE public.items (
        id integer PRIMARY KEY
      );

      CREATE TABLE public.shadow_t (
        id integer NOT NULL
      ) PARTITION BY LIST (id);
      CREATE TABLE public.shadow_t_1 PARTITION OF public.shadow_t FOR VALUES IN (1);

      CREATE TABLE alt.shadow_t (
        id integer PRIMARY KEY
      );

      CREATE TABLE public.tenants (
        id uuid PRIMARY KEY
      );
      CREATE TABLE public.memberships (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL,
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );

      CREATE TABLE public.pk_check_tbl (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id integer NOT NULL,
        payload text NOT NULL,
        unique_code text NOT NULL,
        partial_code text NOT NULL,
        nullable_code text,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE UNIQUE INDEX pk_check_tbl_unique_code_idx
        ON public.pk_check_tbl (tenant_id, unique_code);
      CREATE UNIQUE INDEX pk_check_tbl_partial_code_idx
        ON public.pk_check_tbl (tenant_id, partial_code)
        WHERE partial_code <> '';

      CREATE TABLE public.global_box_tbl (
        id integer PRIMARY KEY,
        bounds box NOT NULL,
        label text NOT NULL
      );

      CREATE TABLE public.tenant_batch_tbl (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id integer NOT NULL,
        batch_id integer NOT NULL,
        slug text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );

      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.pk_check_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.pk_check_tbl FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.global_box_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.global_box_tbl FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tenant_batch_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenant_batch_tbl FORCE ROW LEVEL SECURITY;

      REVOKE ALL ON TABLE
        public.tenants,
        public.memberships,
        public.pk_check_tbl,
        public.global_box_tbl,
        public.tenant_batch_tbl
      FROM PUBLIC;

      GRANT SELECT, INSERT, UPDATE ON TABLE
        public.pk_check_tbl,
        public.global_box_tbl,
        public.tenant_batch_tbl
      TO app_web;

      CREATE POLICY pk_check_ceiling ON public.pk_check_tbl
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY pk_check_allow ON public.pk_check_tbl
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      CREATE POLICY global_box_ceiling ON public.global_box_tbl
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()))
        WITH CHECK ((SELECT app.web_scope_proven()));
      CREATE POLICY global_box_allow ON public.global_box_tbl
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      CREATE POLICY tenant_batch_ceiling ON public.tenant_batch_tbl
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tenant_batch_allow ON public.tenant_batch_tbl
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');
      INSERT INTO public.memberships (tenant_id, user_id, role)
      VALUES ('${TENANT_ID}', '${USER_ID}', 'member');
      INSERT INTO public.global_box_tbl (id, bounds, label) VALUES
        (2, '(4,4),(3,3)', 'west'),
        (1, '(2,2),(1,1)', 'east');
      INSERT INTO public.tenant_batch_tbl (tenant_id, id, batch_id, slug) VALUES
        ('${TENANT_ID}', 10, 7, 'b'),
        ('${TENANT_ID}', 20, 7, 'a');

      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      membersTable: "public.memberships",
      tenantsTable: "public.tenants",
    });

    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r22_template",
      replaceExisting: true,
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
        { name: "003_tenant_entry.sql", sql: tenantEntrySql },
      ],
      connectRoles: ["app_web", "app_worker", "migrator"],
    });
  }, 120_000);

  afterAll(async () => {
    if (template !== undefined) {
      await template.drop();
    }
  });

  it("Astra H1, H2, H3, M5, M6, L1 & Opus L1, L2 (live PG 18.7): ReadyForQuery pool hygiene, schema-accurate partition targets, token-parsed set_config, -- pgcanon: non-transactional directive, 200-col partitioned DDL, and savepoint/chain tracking", async () => {
    // Pure planner checks first (Astra H2, H3, M5, M6)
    const crossSchemaPlan = planMigrationStatements(`
      CREATE TABLE a.items (id int NOT NULL) PARTITION BY LIST (id);
      REINDEX TABLE b.items;
    `);
    expect(crossSchemaPlan.hasSameScriptPartitionedUtility).toBe(false);

    const sameSchemaPlan = planMigrationStatements(`
      CREATE TABLE a.items (id int NOT NULL) PARTITION BY LIST (id);
      REINDEX TABLE a.items;
    `);
    expect(sameSchemaPlan.hasSameScriptPartitionedUtility).toBe(true);

    const localSetCfgPlan = planMigrationStatements(`
      SELECT set_config('search_path', 'alt', true);
      REINDEX TABLE shadow_t;
    `);
    expect(localSetCfgPlan.setsSearchPath).toBe(true);
    expect(localSetCfgPlan.hasTransactionScopedOrAdvisorySql).toBe(true);

    const sessionOtherSetCfgPlan = planMigrationStatements(`
      SELECT set_config('statement_timeout', '5s', false);
      REINDEX TABLE shadow_t;
    `);
    expect(sessionOtherSetCfgPlan.setsSearchPath).toBe(false);
    expect(sessionOtherSetCfgPlan.hasTransactionScopedOrAdvisorySql).toBe(false);

    const directivePlan = planMigrationStatements(`
      -- pgcanon: non-transactional
      ALTER TYPE public.mood ADD VALUE 'ok';
      SELECT 'ok'::public.mood;
    `);
    expect(directivePlan.hasNonTxDirective).toBe(true);

    const clone = await cloneTemplateDatabase(template, "pgcanon_r22_mig");
    // max: 1 pool proves ReadyForQuery hygiene immediately on the next query!
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 1 });
    try {
      // 1. Astra H1: one-shot execScript & query destroy connections left in open BEGIN ('T'),
      //    rolling back uncommitted work and issuing a fresh idle backend on the next query,
      //    while normal idle queries reuse the same backend cleanly.
      const pidBefore = (
        await admin.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid")
      ).rows[0]?.pid;
      const pidReuse = (
        await admin.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid")
      ).rows[0]?.pid;
      expect(pidReuse).toBe(pidBefore);

      await admin.execScript?.("BEGIN; INSERT INTO public.items (id) VALUES (401);");
      const afterExecScript = await admin.query<{ readonly pid: string; readonly c: string }>(
        "SELECT pg_backend_pid()::text AS pid, (SELECT count(*)::text FROM public.items) AS c",
      );
      expect(afterExecScript.rows[0]?.pid).not.toBe(pidBefore);
      expect(afterExecScript.rows[0]?.c).toBe("0");

      const pidBeforeQueryLeak = afterExecScript.rows[0]?.pid;
      await admin.query("BEGIN; INSERT INTO public.items (id) VALUES (402);");
      const afterQueryLeak = await admin.query<{ readonly pid: string; readonly c: string }>(
        "SELECT pg_backend_pid()::text AS pid, (SELECT count(*)::text FROM public.items) AS c",
      );
      expect(afterQueryLeak.rows[0]?.pid).not.toBe(pidBeforeQueryLeak);
      expect(afterQueryLeak.rows[0]?.c).toBe("0");

      // 2. Astra H2: CREATE TABLE a.items ... PARTITION BY + REINDEX TABLE b.items + SELECT 1/0
      //    MUST stay 100% atomic (a.items rolled back completely!).
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r22_cross_schema_atomic.sql",
          sql: `
            CREATE TABLE a.items (id integer NOT NULL) PARTITION BY LIST (id);
            REINDEX TABLE b.items;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          !isPgCanonInvariantError(err) &&
          typeof err === "object" &&
          err !== null &&
          (err as PgDatabaseError).code === "22012",
      );
      expect(
        (await admin.query<{ readonly oid: string | null }>("SELECT to_regclass('a.items') AS oid"))
          .rows[0]?.oid,
      ).toBeNull();

      // 3. Astra H3: SELECT set_config('search_path', 'alt', true) keeps script 100% atomic
      //    even though public.shadow_t is partitioned and alt.shadow_t is ordinary.
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r22_set_config_atomic.sql",
          sql: `
            SELECT set_config('search_path', 'alt', true);
            INSERT INTO shadow_t (id) VALUES (77);
            REINDEX TABLE shadow_t;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          !isPgCanonInvariantError(err) &&
          typeof err === "object" &&
          err !== null &&
          (err as PgDatabaseError).code === "22012",
      );
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM alt.shadow_t"))
          .rows[0]?.c,
      ).toBe("0");

      // 4. Astra M5 + Opus L1: `-- pgcanon: non-transactional` directive works in "auto" mode,
      //    while explicit executionMode: "transactional" runs verbatim without splitting.
      await executeSqlMigrationStep(admin, {
        name: "r22_directive_non_tx.sql",
        sql: `
          -- pgcanon: non-transactional
          ALTER TYPE public.mood ADD VALUE 'ok';
          SELECT 'ok'::public.mood;
        `,
      });
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r22_explicit_transactional_verbatim.sql",
          executionMode: "transactional",
          sql: `
            -- pgcanon: non-transactional
            INSERT INTO public.items (id) VALUES (801);
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          !isPgCanonInvariantError(err) &&
          typeof err === "object" &&
          err !== null &&
          (err as PgDatabaseError).code === "22012",
      );
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM public.items"))
          .rows[0]?.c,
      ).toBe("0");

      // 5. Astra M6: 200-column CREATE TABLE ... PARTITION BY + REINDEX TABLE succeeds single-pass.
      const wideCols = Array.from({ length: 200 }, (_, i) => `c${i} integer NOT NULL`).join(", ");
      await executeSqlMigrationStep(admin, {
        name: "r22_wide_partitioned.sql",
        sql: `
          CREATE TABLE public.wide_part (${wideCols}) PARTITION BY LIST (c0);
          CREATE TABLE public.wide_part_1 PARTITION OF public.wide_part FOR VALUES IN (1);
          REINDEX TABLE public.wide_part;
        `,
      });
      expect(
        (
          await admin.query<{ readonly oid: string | null }>(
            "SELECT to_regclass('public.wide_part') AS oid",
          )
        ).rows[0]?.oid,
      ).not.toBeNull();

      // 6. Astra L1 + Opus L2: forced statement-by-statement tracks ROLLBACK TO SAVEPOINT
      //    (0 committed statements -> raw 22012) AND COMMIT AND CHAIN (exact 1 committed!).
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r22_stmt_savepoint_rollback.sql",
          executionMode: "statement-by-statement",
          sql: `
            BEGIN;
            INSERT INTO public.items (id) VALUES (501);
            SAVEPOINT s1;
            INSERT INTO public.items (id) VALUES (502);
            ROLLBACK TO SAVEPOINT s1;
            INSERT INTO public.items (id) VALUES (503);
            SELECT 1 / 0;
            COMMIT;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          !isPgCanonInvariantError(err) &&
          typeof err === "object" &&
          err !== null &&
          (err as PgDatabaseError).code === "22012",
      );
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM public.items"))
          .rows[0]?.c,
      ).toBe("0");

      await expect(
        executeSqlMigrationStep(admin, {
          name: "r22_stmt_commit_and_chain.sql",
          executionMode: "statement-by-statement",
          sql: `
            BEGIN;
            INSERT INTO public.items (id) VALUES (600);
            INSERT INTO public.items (id) VALUES (601);
            COMMIT AND CHAIN;
            INSERT INTO public.items (id) VALUES (602);
            SELECT 1 / 0;
            COMMIT;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgCanonInvariantError(err) &&
          err.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED" &&
          err.message.includes("after 2 prior statement(s) already committed") &&
          err.message.includes("the active explicit transaction was rolled back"),
      );
      const remainingRows = await admin.query<{ readonly id: string }>(
        "SELECT id::text AS id FROM public.items ORDER BY id",
      );
      expect(remainingRows.rows.map((r) => r.id)).toEqual(["600", "601"]);
    } finally {
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1, M2 & Opus L3, Obs #1 (live PG 18.7): exact 1-byte PLAIN headroom, 290-(bool,text) typalign post-TOAST bound, and SemanticOverlay.primaryKey uniqueness verification", async () => {
    // Astra M2: defineOverlay rejects duplicate columns in primaryKey immediately.
    expect(() =>
      defineOverlay({
        tables: {
          pk_check_tbl: {
            scope: { kind: "tenant" },
            primaryKey: ["id", "id"],
          },
        },
      }),
    ).toThrow(/duplicate column/i);

    const refClone = await cloneTemplateDatabase(template, "pgcanon_r22_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r22_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // 1. Astra M1 live PG 18.7 proof: 1-byte `flag boolean DEFAULT false` shrinks
      //    `payload text STORAGE PLAIN` max payload from 8,128 bytes to 8,120 bytes!
      const createPlain1bSql = `
        CREATE TABLE public.plain_1b (
          id integer NOT NULL,
          payload text NOT NULL
        );
        ALTER TABLE public.plain_1b ALTER COLUMN payload SET STORAGE PLAIN;
        ALTER TABLE public.plain_1b ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.plain_1b FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.plain_1b FROM PUBLIC;

        CREATE TABLE public.plain_nullable_ok (
          id integer NOT NULL,
          payload text NOT NULL
        );
        ALTER TABLE public.plain_nullable_ok ALTER COLUMN payload SET STORAGE PLAIN;
        ALTER TABLE public.plain_nullable_ok ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.plain_nullable_ok FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.plain_nullable_ok FROM PUBLIC;
      `;
      await refAdmin.execScript?.(createPlain1bSql);
      await liveAdmin.execScript?.(createPlain1bSql);

      const payload8128 = "a".repeat(8128);
      await refAdmin.query("INSERT INTO public.plain_1b (id, payload) VALUES (1, $1::text)", [
        payload8128,
      ]);
      await liveAdmin.query("ALTER TABLE public.plain_1b ADD COLUMN flag boolean DEFAULT false");
      await expect(
        liveAdmin.query("INSERT INTO public.plain_1b (id, payload) VALUES (1, $1::text)", [
          payload8128,
        ]),
      ).rejects.toMatchObject({ code: "54000" });

      // Control: adding a 3rd nullable column WITHOUT default keeps t_hoff = 24 bytes
      // so the exact same 8,128-byte INSERT succeeds in live PG 18.7 (no false positive!).
      await liveAdmin.query("ALTER TABLE public.plain_nullable_ok ADD COLUMN opt_note text");
      await liveAdmin.query(
        "INSERT INTO public.plain_nullable_ok (id, payload) VALUES (1, $1::text)",
        [payload8128],
      );

      // 2. Opus L3 live PG 18.7 proof: 290 (bool, text) pairs + 3 bigint DEFAULT 0
      //    fails live with 54000 due to 4-byte typalign padding before compressed inline text!
      const pairCols = Array.from(
        { length: 290 },
        (_, i) => `b${i} boolean NOT NULL, t${i} text COMPRESSION pglz NOT NULL`,
      ).join(", ");
      const createAlign290Sql = `
        CREATE TABLE public.align290 (${pairCols});
        ALTER TABLE public.align290 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.align290 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.align290 FROM PUBLIC;
      `;
      await refAdmin.execScript?.(createAlign290Sql);
      await liveAdmin.execScript?.(createAlign290Sql);

      const pairColNames = Array.from({ length: 290 }, (_, i) => `b${i}, t${i}`).join(", ");
      // `repeat('a', 1095)` compresses with pglz to an exact 24-byte 4-byte-header inline datum,
      // requiring 4-byte `typalign` padding after each preceding `boolean` (28B per pair!).
      const comp1095 = "a".repeat(1095);
      const pairValues = Array.from({ length: 290 }, () => `true, '${comp1095}'`).join(", ");
      const insert290Sql = `INSERT INTO public.align290 (${pairColNames}) VALUES (${pairValues})`;
      await refAdmin.query(insert290Sql);
      await liveAdmin.query(
        "ALTER TABLE public.align290 ADD COLUMN e0 bigint DEFAULT 0, ADD COLUMN e1 bigint DEFAULT 0, ADD COLUMN e2 bigint DEFAULT 0",
      );
      await expect(liveAdmin.query(insert290Sql)).rejects.toMatchObject({ code: "54000" });

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });

      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.plain_1b",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" &&
            e.object === "table:public.plain_nullable_ok",
        ),
      ).toBe(false);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.align290",
        ),
      ).toBe(true);

      // 3. Astra M2 + Opus Obs #1: verifyOverlay validates primaryKey against PK / valid non-partial UNIQUE index!
      const nonUniqueOv = defineOverlay({
        tables: {
          pk_check_tbl: { scope: { kind: "tenant" }, primaryKey: ["payload"] },
        },
      });
      const nonUniqueReport = verifyOverlay(refSnap, nonUniqueOv, { mode: "exact" });
      expect(
        nonUniqueReport.errors.some(
          (e) =>
            e.code === "INVALID_OVERLAY_PRIMARY_KEY" && e.object === "table:public.pk_check_tbl",
        ),
      ).toBe(true);

      const nullablePkOv = defineOverlay({
        tables: {
          pk_check_tbl: { scope: { kind: "tenant" }, primaryKey: ["nullable_code"] },
        },
      });
      const nullablePkReport = verifyOverlay(refSnap, nullablePkOv, { mode: "exact" });
      expect(
        nullablePkReport.errors.some(
          (e) =>
            e.code === "INVALID_OVERLAY_PRIMARY_KEY" &&
            e.object === "column:public.pk_check_tbl.nullable_code",
        ),
      ).toBe(true);
      expect(nullablePkReport.errors.some((e) => e.code === "INVALID_QUEUE_COLUMN")).toBe(false);

      const partialUniqueOv = defineOverlay({
        tables: {
          pk_check_tbl: {
            scope: { kind: "tenant" },
            primaryKey: ["tenant_id", "partial_code"],
          },
        },
      });
      const partialUniqueReport = verifyOverlay(refSnap, partialUniqueOv, { mode: "exact" });
      expect(
        partialUniqueReport.errors.some(
          (e) =>
            e.code === "INVALID_OVERLAY_PRIMARY_KEY" && e.object === "table:public.pk_check_tbl",
        ),
      ).toBe(true);

      const physicalPkOv = defineOverlay({
        tables: {
          pk_check_tbl: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
        },
      });
      const physicalPkReport = verifyOverlay(refSnap, physicalPkOv, { mode: "exact" });
      expect(physicalPkReport.errors.some((e) => e.code === "INVALID_OVERLAY_PRIMARY_KEY")).toBe(
        false,
      );

      const uniqueIdxOv = defineOverlay({
        tables: {
          pk_check_tbl: {
            scope: { kind: "tenant" },
            primaryKey: ["tenant_id", "unique_code"],
            primaryKeyCodecs: { unique_code: codecs.text },
          },
        },
      });
      const uniqueIdxReport = verifyOverlay(refSnap, uniqueIdxOv, { mode: "exact" });
      expect(uniqueIdxReport.errors.some((e) => e.code === "INVALID_OVERLAY_PRIMARY_KEY")).toBe(
        false,
      );
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M3, M4, L2 & Opus Obs #2 (live PG 18.7): projection-independent ORDER BY, alphabetical-order-independent box exclusion, fail-closed unorderable lock keys, and numeric-key outputShape", async () => {
    // 1. Astra L2: numeric literal keys preserved as string keys in OutputValueOf / OutputWireOf!
    const numShape = outputShape({ 0: codecs.bigint, name: codecs.text });
    expect(numShape.toWire({ "0": 7n, name: "ok" })).toEqual({ "0": "7", name: "ok" });
    const decodedNum = numShape.fromWire({ "0": "7", name: "ok" });
    const typedZero: bigint = decodedNum["0"];
    expect(typedZero).toBe(7n);
    expect(decodedNum.name).toBe("ok");
    // @ts-expect-error numeric key "0" is required and must NOT disappear from OutputValueOf
    expect(() => numShape.toWire({ name: "ok" })).toThrow();

    const boxCodec = defineCodec<string, string>({
      name: "box",
      pgType: "box",
      sqlExpr: (c) => `${c}::text`,
      sqlJsonExpr: (c) => `${c}::text`,
      decode: (raw) => raw,
      decodeJson: (raw) => String(raw),
      encode: (v) => v,
      toWire: (v) => v,
      fromWire: (w) => String(w),
    });

    const ov = defineOverlay({
      tables: {
        global_box_tbl: { scope: { kind: "global", public: false }, primaryKey: ["id"] },
        tenant_batch_tbl: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
      },
    });

    // 2. Astra M3: changing `returning` NEVER alters ORDER BY or COLLATE "C", and
    //    `orderBy` cannot secretly depend on `returning` without `orderByCodecs`.
    const withReturning = compileOverlayLock(
      {
        kind: "rows",
        table: "tenant_batch_tbl",
        keys: [{ batch_id: 7 }],
        keyCodecs: { batch_id: codecs.integer },
        returning: { id: codecs.integer, slug: codecs.text },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    const withoutReturning = compileOverlayLock(
      {
        kind: "rows",
        table: "tenant_batch_tbl",
        keys: [{ batch_id: 7 }],
        keyCodecs: { batch_id: codecs.integer },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    const extractOrderBy = (sql: string): string => {
      const m = /ORDER BY [^\n]+/.exec(sql);
      return m?.[0] ?? "";
    };
    expect(extractOrderBy(withReturning.sql)).toBe(extractOrderBy(withoutReturning.sql));

    expect(() =>
      compileOverlayLock(
        {
          kind: "rows",
          table: "tenant_batch_tbl",
          keys: [{ batch_id: 7 }],
          keyCodecs: { batch_id: codecs.integer },
          orderBy: ["slug"],
          returning: { slug: codecs.text },
        },
        { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
      ),
    ).toThrow(
      /PGCANON_INVALID_LOCK_KEY|must be declared in keys, orderByCodecs, or overlay\.primaryKey/,
    );

    // 3. Astra M4 + Opus Obs #2: non-orderable `box` keys excluded regardless of alphabetical
    //    position AND bare unorderable lock keys fail closed with PGCANON_UNORDERABLE_LOCK_KEY.
    const boxWithOverlayPk = compileOverlayLock(
      {
        kind: "rows",
        table: "global_box_tbl",
        keys: [{ bounds: "(2,2),(1,1)" }, { bounds: "(4,4),(3,3)" }],
        keyCodecs: { bounds: boxCodec },
        returning: { id: codecs.integer, label: codecs.text },
      },
      { overlay: ov },
    );
    expect(extractOrderBy(boxWithOverlayPk.sql)).toBe('ORDER BY t."id" ASC');

    const boxAlphabeticallyFirst = compileOverlayLock({
      kind: "rows",
      table: "global_box_tbl",
      keys: [{ area: "(2,2),(1,1)", id: 1 }],
      keyCodecs: { area: boxCodec, id: codecs.integer },
    });
    const boxAlphabeticallyLast = compileOverlayLock({
      kind: "rows",
      table: "global_box_tbl",
      keys: [{ id: 1, zone: "(2,2),(1,1)" }],
      keyCodecs: { id: codecs.integer, zone: boxCodec },
    });
    expect(extractOrderBy(boxAlphabeticallyFirst.sql)).toBe('ORDER BY t."id" ASC');
    expect(extractOrderBy(boxAlphabeticallyLast.sql)).toBe('ORDER BY t."id" ASC');

    expect(() =>
      compileOverlayLock({
        kind: "rows",
        table: "global_box_tbl",
        keys: [{ bounds: "(2,2),(1,1)" }],
        keyCodecs: { bounds: boxCodec },
      }),
    ).toThrow(/no orderable column/i);

    expect(() =>
      compileOverlayLock(
        {
          kind: "rows",
          table: "global_box_tbl",
          keys: [{ bounds: "(2,2),(1,1)" }],
          keyCodecs: { bounds: boxCodec },
          orderBy: ["bounds"],
        },
        { overlay: ov },
      ),
    ).toThrow(/non-orderable PostgreSQL type/i);

    // 4. Live PG 18.7 proof: locking global_box_tbl by `box` with ONLY overlay.primaryKey: ["id"]
    //    (no explicit orderBy!) executes cleanly and returns rows ordered by id ASC; and
    //    conflicting COLLATE "C" vs non-COLLATE orderByCodecs on same-table merge rejects!
    const clone = await cloneTemplateDatabase(template, "pgcanon_r22_locks");
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    try {
      const boxRes = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r22.box_overlay_pk" },
        async (tx) => {
          const [locked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "global_box_tbl",
                keys: [{ bounds: "(4,4),(3,3)" }, { bounds: "(2,2),(1,1)" }],
                keyCodecs: { bounds: boxCodec },
                returning: { id: codecs.integer, label: codecs.text },
              },
            ],
            ov,
          );
          return locked.rows;
        },
      );
      expect(boxRes.status).toBe("applied");
      if (boxRes.status === "applied") {
        expect(boxRes.value).toEqual([
          { id: 1, label: "east" },
          { id: 2, label: "west" },
        ]);
      }

      // Same-table merge rejects mismatched COLLATE "C" (orderByCodecs present on one, absent on other)
      const ovNoPk = defineOverlay({
        tables: {
          tenant_batch_tbl: { scope: { kind: "tenant" } },
        },
      });
      const conflictRes = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r22.merge_collate_mismatch", maxRetries: 0 },
        async (tx) => {
          await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "tenant_batch_tbl",
                keys: [{ batch_id: 7 }],
                keyCodecs: { batch_id: codecs.integer },
                orderBy: ["batch_id", "slug"],
                orderByCodecs: { slug: codecs.text },
              },
              {
                kind: "rows",
                table: "tenant_batch_tbl",
                keys: [{ batch_id: 7 }],
                keyCodecs: { batch_id: codecs.integer },
                orderBy: ["batch_id", "slug"],
                orderByCodecs: { slug: codecs.integer },
              },
            ],
            ovNoPk,
          );
        },
      ).catch((err: unknown) => err);
      expect(isPgCanonInvariantError(conflictRes)).toBe(true);
      if (isPgCanonInvariantError(conflictRes)) {
        expect(conflictRes.code).toBe("PGCANON_SPLIT_TABLE_LOCK");
      }
    } finally {
      await web.close();
      await clone.drop();
    }
  }, 60_000);

  it("migration executor: a COMMIT with no conclusive answer is unknown, the idle check reads ReadyForQuery, and no ROLLBACK is awaited", async () => {
    // A fake connection that answers like PostgreSQL by ReadyForQuery status, records what
    // it was sent, and fails the statements named in `fail`.
    const run = async (
      sql: string,
      fail: ReadonlyMap<string, () => Error>,
      reportsStatus = true,
    ): Promise<{
      readonly error: unknown;
      readonly sent: string[];
      readonly destroyed: boolean;
    }> => {
      const sent: string[] = [];
      let status: "I" | "T" = "I";
      let destroyed = false;
      const conn: PgLeasedConnection = {
        async query(text: string) {
          sent.push(text);
          const failure = [...fail].find(([needle]) => text.includes(needle))?.[1];
          if (failure !== undefined) throw failure();
          if (text.startsWith("SAVEPOINT ")) {
            if (status === "I") throw Object.assign(new Error("no tx"), { code: "25P01" });
            return { rows: [], rowCount: null, command: "SAVEPOINT" } as never;
          }
          const head = text.replace(/^(\s*--[^\n]*\n)*\s*/, "").toUpperCase();
          if (head.startsWith("BEGIN")) status = "T";
          if (head.startsWith("COMMIT") || (head.startsWith("ROLLBACK") && !/\bTO\b/.test(head))) {
            status = "I";
          }
          return { rows: [], rowCount: 0, command: "OK" } as never;
        },
        ...(reportsStatus ? { txStatus: () => status } : {}),
        release(destroy?: boolean) {
          destroyed = destroy === true;
        },
      };
      const driver: PgDriver = {
        connect: async () => conn,
        query: async () => ({ rows: [], rowCount: 0, command: "OK" }) as never,
        close: async () => {},
      };
      const error = await executeSqlMigrationStep(driver, { name: "r22_exec.sql", sql }).then(
        () => undefined,
        (e: unknown) => e,
      );
      return { error, sent, destroyed };
    };
    const split = `-- pgcanon: non-transactional
      CREATE INDEX CONCURRENTLY r22_i ON public.t (x);
      BEGIN;
      INSERT INTO public.t VALUES (1);
      COMMIT;`;

    // The reply to COMMIT is lost: PostgreSQL may have committed, so it is unknown, never
    // "the active explicit transaction was rolled back".
    const lost = await run(
      split,
      new Map([["COMMIT", () => new Error("Connection terminated unexpectedly")]]),
    );
    expect(isPgCanonCommitUnknownError(lost.error)).toBe(true);
    expect(String((lost.error as Error).message)).toContain(
      "1 earlier statement(s) are known committed",
    );
    expect(lost.sent.some((t) => t.startsWith("ROLLBACK"))).toBe(false);
    expect(lost.destroyed).toBe(true);

    // PostgreSQL refused the COMMIT (a deferred constraint at ERROR): it rolled back.
    const refused = await run(
      split,
      new Map([
        [
          "COMMIT",
          () =>
            Object.assign(new Error("insert or update violates foreign key constraint"), {
              code: "23503",
              severity: "ERROR",
            }),
        ],
      ]),
    );
    expect(isPgCanonCommitUnknownError(refused.error)).toBe(false);
    expect(refused.error).toMatchObject({ code: "PGCANON_MIGRATION_PARTIALLY_APPLIED" });
    expect(String((refused.error as Error).message)).toContain("was rolled back");

    // A driver that drops the severity cannot rule out a PANIC after the commit record.
    const unlabelled = await run(
      split,
      new Map([["COMMIT", () => Object.assign(new Error("could not flush"), { code: "58030" })]]),
    );
    expect(isPgCanonCommitUnknownError(unlabelled.error)).toBe(true);

    // The idle check reads the driver's ReadyForQuery status: no SAVEPOINT when it is known.
    const idle = await run("CREATE TABLE public.t2 (x int);", new Map());
    expect(idle.error).toBeUndefined();
    expect(idle.sent).toEqual(["CREATE TABLE public.t2 (x int);"]);
    const open = await run("BEGIN; CREATE TABLE public.t3 (x int);", new Map());
    expect(open.error).toMatchObject({ code: "PGCANON_MIGRATION_UNCOMMITTED_TX" });
    expect(open.sent).toEqual(["BEGIN; CREATE TABLE public.t3 (x int);"]);
    expect(open.destroyed).toBe(true);
    // A driver that does not report the status still gets the SAVEPOINT probe.
    const probed = await run("CREATE TABLE public.t4 (x int);", new Map(), false);
    expect(probed.error).toBeUndefined();
    expect(probed.sent).toEqual([
      "CREATE TABLE public.t4 (x int);",
      "SAVEPOINT _pgcanon_migration_idle_check",
    ]);

    // A lost reply to a statement running in autocommit, or to a whole one-shot script, is
    // unknown too; inside an open block it cannot have committed.
    const autocommitLost = await run(
      split,
      new Map([["INDEX CONCURRENTLY", () => new Error("Query read timeout")]]),
    );
    expect(isPgCanonCommitUnknownError(autocommitLost.error)).toBe(true);
    const inBlockLost = await run(
      split,
      new Map([["INSERT", () => new Error("Connection terminated unexpectedly")]]),
    );
    expect(isPgCanonCommitUnknownError(inBlockLost.error)).toBe(false);
    expect(inBlockLost.error).toMatchObject({ code: "PGCANON_MIGRATION_PARTIALLY_APPLIED" });
    const scriptLost = await run(
      "CREATE TABLE public.t6 (x int); CREATE TABLE public.t7 (x int);",
      new Map([["CREATE TABLE", () => new Error("Connection terminated unexpectedly")]]),
    );
    expect(isPgCanonCommitUnknownError(scriptLost.error)).toBe(true);
    // A SQL error with a translated severity is still the SQL error, not an unknown outcome.
    const translated = await run(
      "CREATE TABLE public.t8 (x int); CREATE TABLE public.t9 (x int);",
      new Map([
        [
          "CREATE TABLE",
          () =>
            Object.assign(new Error("Relation existiert bereits"), {
              code: "42P07",
              severity: "FEHLER",
            }),
        ],
      ]),
    );
    expect(translated.error).toMatchObject({ code: "42P07" });
    // An 08xxx that PostgreSQL raised at ERROR in a statement (an unreachable foreign
    // server, a RAISE) rolled back; at COMMIT any 08xxx stays unknown, as in @pgcanon/tx.
    const serverError = (code: string, message: string) => () =>
      Object.assign(new Error(message), { code, severity: "ERROR", routine: "ereport_test" });
    const unreachable = await run(
      split,
      new Map([["INDEX CONCURRENTLY", serverError("08001", "could not connect to server")]]),
    );
    expect(isPgCanonCommitUnknownError(unreachable.error)).toBe(false);
    expect(unreachable.error).toMatchObject({ code: "08001" });
    const commit08 = await run(split, new Map([["COMMIT", serverError("08006", "lost")]]));
    expect(isPgCanonCommitUnknownError(commit08.error)).toBe(true);
    // PgBouncer before 1.16 labels the disconnects it causes ERROR without a routine.
    const bouncerLost = await run(
      split,
      new Map([
        [
          "INDEX CONCURRENTLY",
          () =>
            Object.assign(new Error("server conn crashed?"), { code: "08P01", severity: "ERROR" }),
        ],
      ]),
    );
    expect(isPgCanonCommitUnknownError(bouncerLost.error)).toBe(true);

    // The committed count: a BEGIN inside an open block (only a warning) keeps the block's
    // statements; with or without the driver's ReadyForQuery status, a rolled-back block
    // counts nothing and an autocommit statement counts at once.
    const exists = serverError("42P07", "relation already exists");
    const nestedBegin = await run(
      `-- pgcanon: non-transactional
      BEGIN; INSERT INTO public.t VALUES (1); BEGIN; COMMIT; CREATE TABLE r22_fail (x int);`,
      new Map([["r22_fail", exists]]),
    );
    expect(nestedBegin.error).toMatchObject({ code: "PGCANON_MIGRATION_PARTIALLY_APPLIED" });
    expect(String((nestedBegin.error as Error).message)).toContain("after 1 prior statement(s)");
    for (const reportsStatus of [true, false]) {
      const counted = await run(
        `-- pgcanon: non-transactional
        BEGIN; INSERT INTO public.t VALUES (1); ROLLBACK;
        CREATE TABLE r22_x (x int); CREATE TABLE r22_fail (x int);`,
        new Map([["r22_fail", exists]]),
        reportsStatus,
      );
      expect(counted.error, `reportsStatus ${reportsStatus}`).toMatchObject({
        code: "PGCANON_MIGRATION_PARTIALLY_APPLIED",
      });
      expect(String((counted.error as Error).message)).toContain("after 1 prior statement(s)");
    }

    // A statement that fails is not followed by a ROLLBACK the session may never answer.
    const failed = await run(
      "CREATE TABLE public.t5 (x int);",
      new Map([
        [
          "CREATE TABLE",
          () => Object.assign(new Error("boom"), { code: "42P07", severity: "ERROR" }),
        ],
      ]),
    );
    expect(failed.error).toMatchObject({ code: "42P07" });
    expect(failed.sent).toEqual(["CREATE TABLE public.t5 (x int);"]);
    expect(failed.destroyed).toBe(true);
  });
});
