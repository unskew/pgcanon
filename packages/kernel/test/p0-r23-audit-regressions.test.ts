/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 23
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`, `@pgcanon/verify`,
 * and `@pgcanon/pgtest`:
 * - Astra H1 + Opus Obs #2 + Astra Design Obs #1:
 *   - Table-wide canonical lock ordering led by `overlay.tables[t].primaryKey`
 *     across ALL selectors (`id` vs `batch`) verified with deterministic 2-connection
 *     `pg_blocking_pids()` concurrency (`maxRetries: 0`, zero `40P01`) AND a live
 *     opposing-order `40P01` deadlock negative control!
 *   - Rejects conflicting `orderBy` overrides (`PGCANON_CONFLICTING_LOCK_ORDER`)
 *     and unconfigured `text`/`varchar` PK columns (`PGCANON_MISSING_PRIMARY_KEY_CODEC`
 *     in `compileOverlayLock`, `INVALID_OVERLAY_PRIMARY_KEY` in `verifyOverlay`),
 *     while `primaryKeyCodecs` produces byte-identical `COLLATE "C"` across all selectors.
 *   - `queueFromOverlay` rejects mismatched `primaryKey` vs `overlay.tables[t].primaryKey`
 *     (`PGCANON_QUEUE_PRIMARY_KEY_MISMATCH`).
 * - Astra M1: Exact position- and alignment-preserving `STORAGE PLAIN` headroom checks
 *   cover ALL bounded and unbounded matched `STORAGE PLAIN` columns, catching BOTH
 *   `varchar(2033)` and `varchar(2034)` + `bigint DEFAULT 1` live `54000` regressions
 *   with zero false positives on small bounded `varchar(100) STORAGE PLAIN`.
 * - Astra M2: `verifyOverlay` requires table-level `SELECT` unconditionally for queue
 *   claiming roles (`app_worker` or any role holding `UPDATE`), catching BOTH zero-`SELECT`
 *   and column-only-`SELECT` claiming roles while preserving read-only web viewers.
 * - Astra M3: `codecs.interval` enforces PostgreSQL microsecond precision (rejecting
 *   non-zero sub-microsecond digits symmetrically across encode/toWire/decode/fromWire
 *   and losslessly canonicalizing excess trailing zeroes).
 * - Astra M4: Two-phase `PREPARE TRANSACTION` / `COMMIT PREPARED` / `ROLLBACK PREPARED`
 *   rejected upfront (`PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED`), plus post-execution
 *   `pg_prepared_xacts` detection in verbatim `"transactional"` mode rolling back ONLY
 *   newly created transactions owned by `current_user`.
 * - Astra L1: `PgCodec` `readonly` function properties prevent unsound contravariant
 *   widening (`PgCodec<string | number, string> = codecs.text` rejected at compile time).
 * - Opus L1: Mixed schema-qualified vs unqualified same-script partitioned tables
 *   (`CREATE TABLE items ... PARTITION BY; REINDEX TABLE public.items;`, Drizzle Kit's
 *   `"public"."ev"` + `"ev"`, and `CLUSTER ... USING`) resolve via PostgreSQL's real
 *   `current_schema()` without conflating distinct schemas (`a.items` vs `b.items`).
 * - Astra Design Obs #3: `withScope` snapshots non-frozen custom `output` codec hooks
 *   upfront so mid-callback mutation cannot break receipt persistence.
 */

import {
  asTenant,
  codecs,
  createPgDriver,
  executeSqlMigrationStep,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgCodec,
  type PgDatabaseError,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  planMigrationStatements,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  createBarrier,
  getBackendPid,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  compileOverlayLock,
  queueFromOverlay,
  type ScopeOutputCodec,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000023";
const USER_ID = "01950000-0000-7000-8000-000000000233";

describe("P0 Round 23 pre-publish audit regressions (live PG 18.7)", () => {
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
    const domainSql = `
      CREATE SCHEMA IF NOT EXISTS b;
      GRANT ALL ON SCHEMA b TO migrator;

      SET ROLE migrator;

      CREATE TABLE b.items (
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

      CREATE TABLE public.items_lock (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id integer NOT NULL,
        batch integer NOT NULL,
        val integer NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, id)
      );

      CREATE TABLE public.text_pk_items (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        code text NOT NULL,
        batch integer NOT NULL,
        PRIMARY KEY (tenant_id, code)
      );

      -- Three queue tables for Astra M2 privilege matrix:
      -- 1) q_no_select: app_worker has UPDATE only (ZERO SELECT)
      -- 2) q_col_select: app_worker has UPDATE + column-only SELECT(id)
      -- 3) q_ok_select: app_worker has table-level SELECT + column UPDATE; app_web has read-only column SELECT
      CREATE TABLE public.q_no_select (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.q_col_select (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.q_ok_select (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        secret_payload text NOT NULL DEFAULT '',
        PRIMARY KEY (tenant_id, id)
      );

      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.items_lock ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items_lock FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.text_pk_items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.text_pk_items FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.q_no_select ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.q_no_select FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.q_col_select ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.q_col_select FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.q_ok_select ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.q_ok_select FORCE ROW LEVEL SECURITY;

      REVOKE ALL ON TABLE
        public.tenants,
        public.memberships,
        public.items_lock,
        public.text_pk_items,
        public.q_no_select,
        public.q_col_select,
        public.q_ok_select
      FROM PUBLIC;

      GRANT SELECT, INSERT, UPDATE ON TABLE public.items_lock, public.text_pk_items TO app_web;
      GRANT UPDATE (status, available_at, attempts) ON public.q_no_select TO app_worker;
      GRANT SELECT (id), UPDATE (status, available_at, attempts) ON public.q_col_select TO app_worker;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.q_ok_select TO app_worker;
      GRANT SELECT (id, status) ON public.q_ok_select TO app_web;

      CREATE POLICY items_lock_ceiling ON public.items_lock
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY items_lock_allow ON public.items_lock
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      CREATE POLICY text_pk_ceiling ON public.text_pk_items
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY text_pk_allow ON public.text_pk_items
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      CREATE POLICY q_no_select_worker_c ON public.q_no_select
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY q_no_select_worker_p ON public.q_no_select
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY q_col_select_worker_c ON public.q_col_select
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY q_col_select_worker_p ON public.q_col_select
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY q_ok_select_worker_c ON public.q_ok_select
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY q_ok_select_worker_p ON public.q_ok_select
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
      CREATE POLICY q_ok_select_web_c ON public.q_ok_select
        AS RESTRICTIVE FOR SELECT TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY q_ok_select_web_p ON public.q_ok_select
        AS PERMISSIVE FOR SELECT TO app_web USING (true);

      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');
      INSERT INTO public.memberships (tenant_id, user_id, role)
      VALUES ('${TENANT_ID}', '${USER_ID}', 'member');
      INSERT INTO public.items_lock (tenant_id, id, batch, val) VALUES
        ('${TENANT_ID}', 1, 2, 10),
        ('${TENANT_ID}', 2, 1, 20);
      INSERT INTO public.text_pk_items (tenant_id, code, batch) VALUES
        ('${TENANT_ID}', 'b', 1),
        ('${TENANT_ID}', 'a', 2);

      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.memberships",
    });

    const systemTablesSql = emitKernelBootstrapSql({
      createRoles: false,
      pinRoleSettings: false,
      managePublicSchema: false,
      includeSystemTables: true,
      tenantsTable: "public.tenants",
    });

    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r23_template",
      replaceExisting: true,
      connectRoles: ["app_web", "app_worker", "migrator"],
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
        { name: "003_tenant_entry.sql", sql: tenantEntrySql },
        { name: "004_system_tables.sql", sql: systemTablesSql },
      ],
    });
  }, 120_000);

  afterAll(async () => {
    if (template !== undefined) {
      await template.drop();
    }
  });

  it("Astra H1, Opus Obs #2 & Astra Design Obs #1 (live PG 18.7): canonical overlay.primaryKey lock order prevents cross-selector deadlocks (deterministic 2-conn proof + 40P01 negative control), enforces text primaryKeyCodecs, and aligns queueFromOverlay primaryKey", async () => {
    const ov = defineOverlay({
      tables: {
        items_lock: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
        text_pk_items: {
          scope: { kind: "tenant" },
          primaryKey: ["tenant_id", "code"],
          primaryKeyCodecs: { code: codecs.text },
        },
        q_ok_select: {
          scope: { kind: "tenant" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: { kind: "queue", mode: "standard" },
        },
      },
    });

    const extractOrderBy = (sql: string): string => /ORDER BY [^\n]+/.exec(sql)?.[0] ?? "";

    // 1. Astra H1: Select by `id` vs select by `batch` produce BYTE-IDENTICAL ORDER BY!
    const byId = compileOverlayLock(
      {
        kind: "rows",
        table: "items_lock",
        keys: [{ id: 1 }, { id: 2 }],
        keyCodecs: { id: codecs.integer },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    const byBatch = compileOverlayLock(
      {
        kind: "rows",
        table: "items_lock",
        keys: [{ batch: 1 }, { batch: 2 }],
        keyCodecs: { batch: codecs.integer },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    expect(extractOrderBy(byId.sql)).toBe('ORDER BY t."tenant_id" ASC, t."id" ASC');
    expect(extractOrderBy(byBatch.sql)).toBe('ORDER BY t."tenant_id" ASC, t."id" ASC');

    // Conflicting explicit `orderBy` override on a table with `overlay.primaryKey` fails closed!
    expect(() =>
      compileOverlayLock(
        {
          kind: "rows",
          table: "items_lock",
          keys: [{ batch: 1 }, { batch: 2 }],
          keyCodecs: { batch: codecs.integer },
          orderBy: ["batch", "id"],
        },
        { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
      ),
    ).toThrow(/conflicts with canonical overlay\.primaryKey/i);

    // 2. Opus Obs #2: text PK with `primaryKeyCodecs` emits identical COLLATE "C" across selectors,
    //    and missing `primaryKeyCodecs` for a text PK fails closed with PGCANON_MISSING_PRIMARY_KEY_CODEC!
    const textByCode = compileOverlayLock(
      {
        kind: "rows",
        table: "text_pk_items",
        keys: [{ code: "a" }, { code: "b" }],
        keyCodecs: { code: codecs.text },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    const textByBatch = compileOverlayLock(
      {
        kind: "rows",
        table: "text_pk_items",
        keys: [{ batch: 1 }, { batch: 2 }],
        keyCodecs: { batch: codecs.integer },
      },
      { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
    );
    expect(extractOrderBy(textByCode.sql)).toBe(
      'ORDER BY t."tenant_id" ASC, t."code" COLLATE "C" ASC',
    );
    expect(extractOrderBy(textByBatch.sql)).toBe(
      'ORDER BY t."tenant_id" ASC, t."code" COLLATE "C" ASC',
    );

    const ovMissingTextCodec = defineOverlay({
      tables: {
        text_pk_items: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "code"] },
      },
    });
    expect(() =>
      compileOverlayLock(
        {
          kind: "rows",
          table: "text_pk_items",
          keys: [{ code: "a" }],
          keyCodecs: { code: codecs.text },
        },
        { overlay: ovMissingTextCodec, scope: asTenant(TENANT_ID, USER_ID) },
      ),
    ).toThrow(/primaryKeyCodecs/i);

    // 3. Astra Design Obs #1: queueFromOverlay rejects mismatched primaryKey vs overlay.primaryKey!
    expect(() =>
      queueFromOverlay(ov, "q_ok_select", {
        primaryKey: ["id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.bigint,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
        },
      }),
    ).toThrow(/does not match overlay\.tables/i);

    // 4. Live PG 18.7 deterministic 2-connection concurrency proof (maxRetries: 0, zero 40P01!)
    //    + negative control proving opposing raw order triggers 40P01 deadlock!
    const clone = await cloneTemplateDatabase(template, "pgcanon_r23_locks");
    const webA = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    const webB = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    const observer = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      // Positive control: Tx A locks by `id`, Tx B locks by `batch` concurrently with maxRetries: 0.
      const txALocked = createBarrier(2);
      const txARelease = createBarrier(2);
      let pidA = 0;
      let pidB = 0;

      const pA = withScope(
        webA,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r23.lock_by_id", maxRetries: 0 },
        async (tx) => {
          pidA = await getBackendPid(tx.conn);
          const [locked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "items_lock",
                keys: [{ id: 1 }, { id: 2 }],
                keyCodecs: { id: codecs.integer },
                returning: { id: codecs.integer, val: codecs.integer },
              },
            ],
            ov,
          );
          await txALocked.arrive();
          await txARelease.arrive();
          return locked.rows;
        },
      );

      await txALocked.arrive();

      const pB = withScope(
        webB,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r23.lock_by_batch", maxRetries: 0 },
        async (tx) => {
          pidB = await getBackendPid(tx.conn);
          const [locked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "items_lock",
                keys: [{ batch: 1 }, { batch: 2 }],
                keyCodecs: { batch: codecs.integer },
                returning: { id: codecs.integer, val: codecs.integer },
              },
            ],
            ov,
          );
          return locked.rows;
        },
      );

      // Deterministic wait until Tx B is visibly blocked by Tx A in pg_blocking_pids()!
      const waitDeadline = Date.now() + 5000;
      while (pidB === 0 && Date.now() < waitDeadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
      await waitUntilBlockedBy({
        observer,
        blockedPid: pidB,
        expectedBlockerPid: pidA,
        racingPromise: pB,
        timeoutMs: 5000,
      });
      await txARelease.arrive();

      const [resA, resB] = await Promise.all([pA, pB]);
      expect(resA.status).toBe("applied");
      expect(resB.status).toBe("applied");
      if (resB.status === "applied") {
        // Both selectors returned rows in canonical PK order: id=1 then id=2!
        expect(resB.value.map((r) => r.id)).toEqual([1, 2]);
      }

      // Negative control: opposing raw lock order (id=1->id=2 vs batch=1(id=2)->batch=2(id=1))
      // deterministically triggers PostgreSQL 40P01 deadlock!
      const rawA = await webA.connect();
      const rawB = await webB.connect();
      try {
        await rawA.query("BEGIN");
        await rawA.query("SELECT app.enter_tenant_user($1::uuid, $2::uuid, NULL)", [
          TENANT_ID,
          USER_ID,
        ]);
        await rawB.query("BEGIN");
        await rawB.query("SELECT app.enter_tenant_user($1::uuid, $2::uuid, NULL)", [
          TENANT_ID,
          USER_ID,
        ]);
        const rawPidA = await getBackendPid(rawA);
        const rawPidB = await getBackendPid(rawB);

        // Tx A locks id=1; Tx B locks batch=1 (which is id=2!)
        await rawA.query(
          "SELECT id FROM public.items_lock WHERE tenant_id = $1::uuid AND id = 1 FOR NO KEY UPDATE",
          [TENANT_ID],
        );
        await rawB.query(
          "SELECT id FROM public.items_lock WHERE tenant_id = $1::uuid AND batch = 1 FOR NO KEY UPDATE",
          [TENANT_ID],
        );

        // Now Tx A requests id=2 (blocks on Tx B), then Tx B requests batch=2 (id=1 -> 40P01!)
        const rawASecond = rawA
          .query(
            "SELECT id FROM public.items_lock WHERE tenant_id = $1::uuid AND id = 2 FOR NO KEY UPDATE",
            [TENANT_ID],
          )
          .catch((e: unknown) => e);
        await waitUntilBlockedBy({
          observer,
          blockedPid: rawPidA,
          expectedBlockerPid: rawPidB,
          racingPromise: rawASecond,
          timeoutMs: 5000,
        });
        const rawBSecond = rawB
          .query(
            "SELECT id FROM public.items_lock WHERE tenant_id = $1::uuid AND batch = 2 FOR NO KEY UPDATE",
            [TENANT_ID],
          )
          .catch((e: unknown) => e);

        const [errOrResA, errOrResB] = await Promise.all([rawASecond, rawBSecond]);
        const codes = [errOrResA, errOrResB]
          .filter(
            (x): x is PgDatabaseError =>
              typeof x === "object" && x !== null && "code" in x && typeof x.code === "string",
          )
          .map((e) => e.code);
        expect(codes).toContain("40P01");
      } finally {
        await rawA.query("ROLLBACK").catch(() => {});
        await rawB.query("ROLLBACK").catch(() => {});
        rawA.release(true);
        rawB.release(true);
      }
    } finally {
      await webA.close();
      await webB.close();
      await observer.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1 & M2 + Opus Obs #2 (live PG 18.7): varchar(2033)/varchar(2034) STORAGE PLAIN boundary pair, queue SELECT privilege matrix, and text PK verifyOverlay check", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r23_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r23_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // 1. Astra M1 live PG 18.7 proof: BOTH varchar(2033) and varchar(2034) STORAGE PLAIN
      //    accept 2,033 4-byte UTF-8 chars (8,132B -> 8,160B tuple) in ref, fail live 54000
      //    after `ADD COLUMN generation bigint DEFAULT 1`, while varchar(100) stays compatible!
      const createVarcharSql = `
        CREATE TABLE public.vc2033 (code varchar(2033) NOT NULL);
        ALTER TABLE public.vc2033 ALTER COLUMN code SET STORAGE PLAIN;
        ALTER TABLE public.vc2033 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.vc2033 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.vc2033 FROM PUBLIC;

        CREATE TABLE public.vc2034 (code varchar(2034) NOT NULL);
        ALTER TABLE public.vc2034 ALTER COLUMN code SET STORAGE PLAIN;
        ALTER TABLE public.vc2034 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.vc2034 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.vc2034 FROM PUBLIC;

        CREATE TABLE public.vc100_ok (code varchar(100) NOT NULL);
        ALTER TABLE public.vc100_ok ALTER COLUMN code SET STORAGE PLAIN;
        ALTER TABLE public.vc100_ok ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.vc100_ok FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.vc100_ok FROM PUBLIC;
      `;
      await refAdmin.execScript?.(createVarcharSql);
      await liveAdmin.execScript?.(createVarcharSql);

      const emoji2033 = "😀".repeat(2033);
      await refAdmin.query("INSERT INTO public.vc2033 (code) VALUES ($1::text)", [emoji2033]);
      await refAdmin.query("INSERT INTO public.vc2034 (code) VALUES ($1::text)", [emoji2033]);

      await liveAdmin.query("ALTER TABLE public.vc2033 ADD COLUMN generation bigint DEFAULT 1");
      await liveAdmin.query("ALTER TABLE public.vc2034 ADD COLUMN generation bigint DEFAULT 1");
      await liveAdmin.query("ALTER TABLE public.vc100_ok ADD COLUMN generation bigint DEFAULT 1");

      await expect(
        liveAdmin.query("INSERT INTO public.vc2033 (code) VALUES ($1::text)", [emoji2033]),
      ).rejects.toMatchObject({ code: "54000" });
      await expect(
        liveAdmin.query("INSERT INTO public.vc2034 (code) VALUES ($1::text)", [emoji2033]),
      ).rejects.toMatchObject({ code: "54000" });

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });

      expect(
        compat.errors.some(
          (e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.vc2033",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.vc2034",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.vc100_ok",
        ),
      ).toBe(false);

      // 2. Astra M2: Queue SELECT privilege matrix (absent vs column-only vs table-level SELECT)
      const qOverlay = defineOverlay({
        tables: {
          q_no_select: {
            scope: { kind: "tenant" },
            lifecycle: { kind: "queue", mode: "standard" },
          },
          q_col_select: {
            scope: { kind: "tenant" },
            lifecycle: { kind: "queue", mode: "standard" },
          },
          q_ok_select: {
            scope: { kind: "tenant" },
            lifecycle: { kind: "queue", mode: "standard" },
          },
        },
      });
      const qReport = verifyOverlay(refSnap, qOverlay, { mode: "exact" });
      expect(
        qReport.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" &&
            e.object === "table:public.q_no_select:app_worker",
        ),
      ).toBe(true);
      expect(
        qReport.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" &&
            e.object === "table:public.q_col_select:app_worker",
        ),
      ).toBe(true);
      expect(
        qReport.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" &&
            e.object.startsWith("table:public.q_ok_select:"),
        ),
      ).toBe(false);

      // 3. Opus Obs #2 in verifyOverlay: text PK requires primaryKeyCodecs, rejects mismatched type
      const missingTextCodecReport = verifyOverlay(
        refSnap,
        defineOverlay({
          tables: {
            text_pk_items: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "code"] },
          },
        }),
        { mode: "exact" },
      );
      expect(
        missingTextCodecReport.errors.some(
          (e) =>
            e.code === "INVALID_OVERLAY_PRIMARY_KEY" &&
            e.object === "column:public.text_pk_items.code",
        ),
      ).toBe(true);

      const validTextCodecReport = verifyOverlay(
        refSnap,
        defineOverlay({
          tables: {
            text_pk_items: {
              scope: { kind: "tenant" },
              primaryKey: ["tenant_id", "code"],
              primaryKeyCodecs: { code: codecs.text },
            },
          },
        }),
        { mode: "exact" },
      );
      expect(
        validTextCodecReport.errors.some((e) => e.code === "INVALID_OVERLAY_PRIMARY_KEY"),
      ).toBe(false);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M3, M4, L1, Opus L1 & Astra Design Obs #3 (live PG 18.7): microsecond interval codec, prepared-tx rejection, PgCodec variance soundness, mixed qualified/unqualified partitioned migrations, and custom output codec snapshotting", async () => {
    // 1. Astra L1: strict PgCodec variance rejects unsound widening at compile time!
    // @ts-expect-error PgCodec.encode/toWire function properties MUST forbid widening string -> string | number
    const _mustFailWidening: PgCodec<string | number, string> = codecs.text;
    expect(_mustFailWidening.name).toBe("text");
    const shapeOk = outputShape({ a: codecs.text, b: nullableField(codecs.bigint) });
    expect(shapeOk.toWire({ a: "hi", b: 42n })).toEqual({ a: "hi", b: "42" });

    // 2. Astra M3: interval codec enforces PostgreSQL ISO-8601 grammar & microsecond precision symmetrically!
    for (const bad of ["PT0.0000001S", "PT-0.0000001S", "PT1.1234567S"]) {
      expect(() => codecs.interval.encode(bad)).toThrow(/microsecond precision/i);
      expect(() => codecs.interval.toWire(bad)).toThrow(/microsecond precision/i);
      expect(() => codecs.interval.decode(bad)).toThrow(/microsecond precision/i);
      expect(() => codecs.interval.fromWire(bad)).toThrow(/microsecond precision/i);
    }
    // PostgreSQL rejects leading sign before `P` (`-PT1S` -> 22P02); component signs (`PT-1S`) are valid.
    expect(() => codecs.interval.encode("-PT1S")).toThrow(/Expected ISO-8601 interval/i);
    expect(codecs.interval.encode("PT0.123456000S")).toBe("PT0.123456S");
    expect(codecs.interval.encode("PT0.0000000S")).toBe("PT0.000000S");
    expect(codecs.interval.encode("PT-1.123456000S")).toBe("PT-1.123456S");

    // 3. Astra M4: planMigrationStatements flags PREPARE TRANSACTION / COMMIT|ROLLBACK PREPARED,
    //    and verbatim "transactional" mode detects newly created pg_prepared_xacts, rolling back
    //    ONLY our own role's prepared transaction without touching another owner's prepared tx!
    expect(
      planMigrationStatements("BEGIN; SELECT 1; PREPARE TRANSACTION 'g1';").hasPreparedTxControl,
    ).toBe(true);
    expect(planMigrationStatements("COMMIT PREPARED 'g1';").hasPreparedTxControl).toBe(true);
    expect(planMigrationStatements("ROLLBACK PREPARED 'g1';").hasPreparedTxControl).toBe(true);

    const issuedSqls: string[] = [];
    let afterStep = false;
    const mockPrepDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            issuedSqls.push(sql);
            if (sql.includes("pg_prepared_xacts")) {
              if (!afterStep) {
                return {
                  rows: [
                    { gid: "other_owner_tx", owner: "other_role", cur_user: "migrator" },
                  ] as TRow[],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              return {
                rows: [
                  { gid: "other_owner_tx", owner: "other_role", cur_user: "migrator" },
                  { gid: "my_leaked_tx", owner: "migrator", cur_user: "migrator" },
                ] as TRow[],
                rowCount: 2,
                command: "SELECT",
              };
            }
            if (sql.startsWith("SAVEPOINT ")) {
              const err = Object.assign(new Error("no active tx"), { code: "25P01" });
              throw err;
            }
            if (sql.includes("PREPARE TRANSACTION")) {
              afterStep = true;
            }
            return { rows: [], rowCount: 0, command: "OK" };
          },
          release() {},
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };
    await expect(
      executeSqlMigrationStep(mockPrepDriver, {
        name: "r23_verbatim_prepare_tx.sql",
        executionMode: "transactional",
        sql: "BEGIN; SELECT 1; PREPARE TRANSACTION 'my_leaked_tx';",
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
    );
    // Rolled back ONLY our own leaked tx, NEVER touching `other_owner_tx`!
    expect(issuedSqls.some((s) => s.includes("ROLLBACK PREPARED 'my_leaked_tx'"))).toBe(true);
    expect(issuedSqls.some((s) => s.includes("other_owner_tx"))).toBe(false);

    // 4. Live PG 18.7 checks: interval round-trip, PREPARE TRANSACTION rejection upfront,
    //    Opus L1 mixed qualified/unqualified partitioned scripts, and custom output codec snapshot!
    const clone = await cloneTemplateDatabase(template, "pgcanon_r23_misc");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    try {
      // Live PG 18.7 interval microsecond round-trip
      const ivConn = await admin.connect();
      try {
        await ivConn.query("SET intervalstyle = 'iso_8601'");
        const ivRes = await ivConn.query<{ readonly iv: string }>(
          "SELECT ($1::interval)::text AS iv",
          [codecs.interval.encode("PT0.123456000S")],
        );
        expect(codecs.interval.decode(ivRes.rows[0]?.iv ?? "")).toBe("PT0.123456S");
        const negIvRes = await ivConn.query<{ readonly iv: string }>(
          "SELECT ($1::interval)::text AS iv",
          [codecs.interval.encode("PT-1.123456000S")],
        );
        expect(codecs.interval.decode(negIvRes.rows[0]?.iv ?? "")).toBe("PT-1.123456S");
      } finally {
        ivConn.release(true);
      }

      // Astra M4 live PG 18.7 upfront rejection before touching DB
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r23_prepare_tx_auto.sql",
          sql: "BEGIN; INSERT INTO b.items (id) VALUES (999); PREPARE TRANSACTION 'g_auto';",
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgCanonInvariantError(err) && err.code === "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
      );
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM b.items"))
          .rows[0]?.c,
      ).toBe("0");

      // Opus L1 live PG 18.7: mixed qualified/unqualified same-script partitioned migrations succeed!
      await executeSqlMigrationStep(admin, {
        name: "r23_unqual_create_qual_reindex.sql",
        sql: `
          CREATE TABLE items_a (id integer NOT NULL) PARTITION BY LIST (id);
          CREATE TABLE items_a_1 PARTITION OF items_a FOR VALUES IN (1);
          REINDEX TABLE public.items_a;
        `,
      });
      await executeSqlMigrationStep(admin, {
        name: "r23_drizzle_qual_create_unqual_reindex.sql",
        sql: `
          CREATE TABLE "public"."ev_drizzle" (id integer NOT NULL) PARTITION BY LIST (id);
          CREATE TABLE "public"."ev_drizzle_1" PARTITION OF "public"."ev_drizzle" FOR VALUES IN (1);
          REINDEX TABLE "ev_drizzle";
        `,
      });
      await executeSqlMigrationStep(admin, {
        name: "r23_qual_create_unqual_cluster.sql",
        sql: `
          CREATE TABLE public.items_b (id integer NOT NULL) PARTITION BY LIST (id);
          CREATE TABLE public.items_b_1 PARTITION OF public.items_b FOR VALUES IN (1);
          CREATE INDEX items_b_idx ON public.items_b (id);
          CLUSTER items_b USING items_b_idx;
        `,
      });

      // Negative control preserving Astra R22 H2: distinct schemas (`public.items_c` vs `b.items`)
      // STILL stay 100% atomic!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r23_distinct_schema_still_atomic.sql",
          sql: `
            CREATE TABLE items_c (id integer NOT NULL) PARTITION BY LIST (id);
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
        (
          await admin.query<{ readonly oid: string | null }>(
            "SELECT to_regclass('public.items_c') AS oid",
          )
        ).rows[0]?.oid,
      ).toBeNull();

      // Astra Design Obs #3: mutating a non-frozen custom output codec mid-callback does NOT affect receipts!
      const mutableOutput: {
        toWire: (v: { readonly n: number }) => { readonly n: number };
        fromWire: (w: unknown) => { readonly n: number };
      } = {
        toWire: (v) => ({ n: v.n }),
        fromWire: (w) => ({ n: Number((w as { readonly n: number }).n) }),
      };
      const r1 = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        {
          operation: "r23.mutable_output_codec",
          output: mutableOutput as ScopeOutputCodec<{ readonly n: number }>,
          idempotency: () => ({ key: "k-mut-1", canonicalInput: { n: 42 } }),
        },
        async () => {
          mutableOutput.toWire = () => {
            throw new Error("mutated toWire must not be invoked");
          };
          mutableOutput.fromWire = () => {
            throw new Error("mutated fromWire must not be invoked");
          };
          return { n: 42 };
        },
      );
      expect(r1.status).toBe("applied");
      if (r1.status === "applied") {
        expect(r1.value).toEqual({ n: 42 });
      }
    } finally {
      await admin.close();
      await web.close();
      await clone.drop();
    }
  }, 60_000);
});
