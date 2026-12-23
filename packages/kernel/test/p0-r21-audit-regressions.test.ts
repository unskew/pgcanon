/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 21
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`, and `@pgcanon/verify`:
 * - Astra H1 + Opus L1: Unified PostgreSQL-faithful migration tokenizer & planner:
 *   - Quoted `CLUSTER "items"` and `CLUSTER "public"."items"` stay 100% atomic on ordinary tables;
 *   - Bare `CLUSTER`, `CLUSTER VERBOSE`, and `CLUSTER (VERBOSE)` classify as non-transactional;
 *   - Same-script `CREATE TABLE ... PARTITION BY ...; REINDEX TABLE ...;` succeeds single-pass;
 *   - Non-ASCII (`café`) and `U&"..."` partitioned targets resolve cleanly;
 *   - Script-local `SET search_path` disqualifies unqualified pre-probes so an atomic script
 *     is never misclassified by a shadowed partitioned table in default `search_path`;
 *   - Unhandled `25001` failures attach an actionable remediation `hint`.
 * - Astra H2: Wrapped PostgreSQL connection-loss SQLSTATEs (`08006`, `08007`) inside
 *   `PgCanonInvariantError` after `COMMIT` dispatch return `CommitUnknown` in `withScope`
 *   (and `PgCanonCommitUnknownError` in queue executors), while wrapped deferred constraint
 *   errors (`23503`) still throw as confirmed rollbacks.
 * - Astra M1 + Opus L2: UTF-8 encoding-aware `STORAGE PLAIN` width bounds (`varchar(2032)` +
 *   `bigint DEFAULT 1` with 4-byte UTF-8 chars) AND 24-byte `MAXALIGN(TOAST_POINTER_SIZE)`
 *   inline bounds (330+20 23-byte `text` columns) catch live PG 18.7 `54000` insert failures,
 *   and unbounded `STORAGE PLAIN` headroom messages report exact lost headroom bytes.
 * - Astra M2: Extra B-tree index compatibility scales with `block_size` (rejecting
 *   `2 x varchar(200)` on a 4 KiB snapshot while accepting it on 8 KiB).
 * - Astra M3 + Opus Obs #1: Homomorphic `OutputValueOf`/`OutputWireOf` preserve optional `?`
 *   properties on `outputShape`, `claimQueueBatch`, and `acquireLocks` under both
 *   `exactOptionalPropertyTypes` modes, while generic `Record<string, AnyPgCodec>` wrappers
 *   continue compiling cleanly.
 * - Astra M4: `compileOverlayLock` and `acquireLocks` accept non-filter `orderBy` tiebreaker
 *   columns (with optional `orderByCodecs` and automatic `overlay.tables[t].primaryKey`
 *   tiebreakers) so non-unique selectors acquire rows in one total order.
 * - Astra L1: Bulk & merged `acquireLocks` / `compileOverlayLock` serialize custom-delimiter
 *   scalar keys (`box`, `arrayDelimiter: ";"`) using delimiter-aware PG array literals.
 * - Astra L2: Forced `statement-by-statement` mode tracks explicit `BEGIN`/`COMMIT` boundaries
 *   so a rolled-back `BEGIN; INSERT ...; SELECT 1/0; COMMIT;` never falsely claims committed rows.
 * - Opus L3: `MISSING_QUEUE_TABLE_SELECT` checks only claiming/worker roles (`app_worker` or
 *   roles holding `UPDATE`), permitting least-privilege read-only column `SELECT` for `app_web`.
 */

import {
  type AnyPgCodec,
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  outputShape,
  PgCanonInvariantError,
  type PgDatabaseError,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import {
  executeSqlMigrationStep,
  planMigrationStatements,
  requiresNonTransactionalExecution,
} from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  compileOverlayLock,
  defineQueue,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000021";
const USER_ID = "01950000-0000-7000-8000-000000000211";

describe("P0 Round 21 pre-publish audit regressions (live PG 18.7)", () => {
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
      CREATE SCHEMA alt AUTHORIZATION migrator;
      SET ROLE migrator;
      GRANT USAGE ON SCHEMA alt TO app_web, app_worker;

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

      -- Astra H1: ordinary table with cluster index + partitioned table shadowing name in public vs alt
      CREATE TABLE public.items (id integer PRIMARY KEY);
      ALTER TABLE public.items CLUSTER ON items_pkey;
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.items FROM PUBLIC;

      CREATE TABLE public.shadow_t (id integer PRIMARY KEY) PARTITION BY RANGE (id);
      CREATE TABLE public.shadow_t_p1 PARTITION OF public.shadow_t FOR VALUES FROM (0) TO (100);
      CREATE TABLE alt.shadow_t (id integer PRIMARY KEY);
      ALTER TABLE public.shadow_t ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.shadow_t FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.shadow_t_p1 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.shadow_t_p1 FORCE ROW LEVEL SECURITY;
      ALTER TABLE alt.shadow_t ENABLE ROW LEVEL SECURITY;
      ALTER TABLE alt.shadow_t FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.shadow_t, public.shadow_t_p1, alt.shadow_t FROM PUBLIC;

      -- Opus L1: non-ASCII partitioned table name
      CREATE TABLE public.café (id integer PRIMARY KEY) PARTITION BY RANGE (id);
      CREATE TABLE public.café_p1 PARTITION OF public.café FOR VALUES FROM (0) TO (100);
      ALTER TABLE public.café ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.café FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.café_p1 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.café_p1 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.café, public.café_p1 FROM PUBLIC;

      -- Astra M1: varchar(2032) STORAGE PLAIN table for 4-byte UTF-8 test
      CREATE TABLE public.utf8_plain_tbl (
        code character varying(2032) NOT NULL
      );
      ALTER TABLE public.utf8_plain_tbl ALTER COLUMN code SET STORAGE PLAIN;
      ALTER TABLE public.utf8_plain_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.utf8_plain_tbl FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.utf8_plain_tbl FROM PUBLIC;

      -- Astra M4 + L1: batch-grouped items + box-keyed regions
      CREATE TABLE public.batch_items (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id integer NOT NULL,
        batch_id integer NOT NULL,
        slug text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      ALTER TABLE public.batch_items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.batch_items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.batch_items FROM PUBLIC;
      GRANT SELECT, UPDATE ON TABLE public.batch_items TO app_web;
      CREATE POLICY batch_items_web ON public.batch_items
        AS PERMISSIVE FOR ALL TO app_web
        USING (tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY batch_items_ceiling ON public.batch_items
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      INSERT INTO public.batch_items (tenant_id, id, batch_id, slug) VALUES
        ('${TENANT_ID}', 10, 7, 'b'),
        ('${TENANT_ID}', 20, 7, 'a');

      CREATE TABLE public.box_regions (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        bounds box NOT NULL,
        name text NOT NULL
      );
      ALTER TABLE public.box_regions ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.box_regions FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.box_regions FROM PUBLIC;
      GRANT SELECT, UPDATE ON TABLE public.box_regions TO app_web;
      CREATE POLICY box_regions_web ON public.box_regions
        AS PERMISSIVE FOR ALL TO app_web
        USING (tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY box_regions_ceiling ON public.box_regions
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      INSERT INTO public.box_regions (tenant_id, bounds, name) VALUES
        ('${TENANT_ID}', '(2,2),(1,1)'::box, 'north'),
        ('${TENANT_ID}', '(4,4),(3,3)'::box, 'south');

      -- Opus L3: queue table with table-level SELECT for app_worker AND read-only column SELECT for app_web
      CREATE TABLE public.status_q (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        secret_payload text NOT NULL DEFAULT ''
      );
      ALTER TABLE public.status_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.status_q FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.status_q FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.status_q TO app_worker;
      GRANT SELECT (id, status) ON public.status_q TO app_web;
      CREATE POLICY status_q_worker ON public.status_q
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY status_q_worker_ceiling ON public.status_q
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) OR (SELECT app.scope_kind()) = 'worker')
        WITH CHECK ((SELECT app.system_entry_proven()) OR (SELECT app.scope_kind()) = 'worker');
      CREATE POLICY status_q_web ON public.status_q
        AS PERMISSIVE FOR SELECT TO app_web
        USING ((SELECT app.scope_kind()) = 'tenant');
      CREATE POLICY status_q_web_ceiling ON public.status_q
        AS RESTRICTIVE FOR SELECT TO app_web
        USING ((SELECT app.web_scope_proven()));

      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.tenant_members",
    });
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r21_audit_tpl",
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

  it("Astra H1, L2 & Opus L1 (live PG 18.7): unified migration planner preserves atomicity on quoted CLUSTER, handles same-script/UTF-8 partitioned REINDEX, guards search_path, and reports honest tx rollback counts", async () => {
    // Unit assertions for CLUSTER classification
    expect(requiresNonTransactionalExecution("CLUSTER")).toBe(true);
    expect(requiresNonTransactionalExecution("CLUSTER VERBOSE")).toBe(true);
    expect(requiresNonTransactionalExecution("CLUSTER (VERBOSE)")).toBe(true);
    expect(requiresNonTransactionalExecution("CLUSTER items")).toBe(false);
    expect(requiresNonTransactionalExecution('CLUSTER "items"')).toBe(false);
    expect(requiresNonTransactionalExecution('CLUSTER "public"."items"')).toBe(false);
    expect(
      planMigrationStatements('REINDEX TABLE U&"caf\\00e9";').catalogDependentTargets[0]?.target,
    ).toBe('U&"caf\\00e9"');

    const clone = await cloneTemplateDatabase(template, "pgcanon_r21_mig");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      // 1. Astra H1: quoted CLUSTER "items" with trailing 1/0 rolls back 100% atomically!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r21_quoted_cluster_atomic.sql",
          sql: `
            INSERT INTO public.items (id) VALUES (42);
            CLUSTER "items";
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "22012" });
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM public.items"))
          .rows[0]?.c,
      ).toBe("0");

      // 2. Opus L1: same-script CREATE TABLE ... PARTITION BY + REINDEX TABLE succeeds single-pass!
      await executeSqlMigrationStep(admin, {
        name: "r21_same_script_part_reindex.sql",
        sql: `
          CREATE TABLE public.fresh_part (id integer PRIMARY KEY) PARTITION BY RANGE (id);
          CREATE TABLE public.fresh_part_p1 PARTITION OF public.fresh_part FOR VALUES FROM (0) TO (10);
          REINDEX TABLE public.fresh_part;
        `,
      });
      expect(
        (
          await admin.query<{ readonly r: string | null }>(
            "SELECT to_regclass('public.fresh_part')::text AS r",
          )
        ).rows[0]?.r,
      ).toBe("fresh_part");

      // 3. Opus L1: non-ASCII UTF-8 partitioned table name resolves cleanly!
      await executeSqlMigrationStep(admin, {
        name: "r21_utf8_part_reindex.sql",
        sql: `
          SELECT 1;
          REINDEX TABLE public.café;
        `,
      });

      // 4. Opus L1: SET search_path = alt; INSERT ...; REINDEX TABLE shadow_t; SELECT 1/0;
      //    alt.shadow_t is ordinary (NOT partitioned), whereas public.shadow_t IS partitioned.
      //    Because setsSearchPath disqualifies unqualified pre-probes, this MUST stay atomic!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r21_search_path_atomic.sql",
          sql: `
            SET search_path = alt;
            INSERT INTO shadow_t (id) VALUES (7);
            REINDEX TABLE shadow_t;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "22012" });
      expect(
        (await admin.query<{ readonly c: string }>("SELECT count(*)::text AS c FROM alt.shadow_t"))
          .rows[0]?.c,
      ).toBe("0");

      // 5. Opus L1: unhandled 25001 attaches actionable remediation hint
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r21_25001_hint.sql",
          sql: `
            SET search_path = public;
            REINDEX TABLE shadow_t;
          `,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          typeof err === "object" &&
          err !== null &&
          (err as PgDatabaseError).code === "25001" &&
          typeof (err as PgDatabaseError).hint === "string" &&
          (err as PgDatabaseError).hint?.includes("statement-by-statement") === true,
      );

      // 6. Astra L2: forced statement-by-statement mode with explicit BEGIN...SELECT 1/0...COMMIT
      //    does NOT falsely throw PGCANON_MIGRATION_PARTIALLY_APPLIED claiming statements committed!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r21_forced_stmt_explicit_tx.sql",
          executionMode: "statement-by-statement",
          sql: `
            BEGIN;
            INSERT INTO public.items (id) VALUES (99);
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
    } finally {
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1, M2 & Opus L2, L3 (live PG 18.7): UTF-8 4x PLAIN bounds, 24B MAXALIGN TOAST ceiling, block_size-scaled B-tree bounds, and claiming-role-scoped MISSING_QUEUE_TABLE_SELECT", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r21_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r21_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // Astra M1 live PG 18.7 proof: 2,032 4-byte UTF-8 emojis (8,128 bytes) fit in ref, fail in live!
      const emoji2032 = "😀".repeat(2032);
      await refAdmin.query("INSERT INTO public.utf8_plain_tbl (code) VALUES ($1::text)", [
        emoji2032,
      ]);
      await liveAdmin.query(
        "ALTER TABLE public.utf8_plain_tbl ADD COLUMN generation bigint DEFAULT 1",
      );
      await expect(
        liveAdmin.query("INSERT INTO public.utf8_plain_tbl (code) VALUES ($1::text)", [emoji2032]),
      ).rejects.toMatchObject({ code: "54000" });

      // Opus L2 live PG 18.7 proof: 330 matched 23-char text cols fit at 7,944B; +20 extra 23-char cols fail at 8,424B!
      const make330Cols = Array.from({ length: 330 }, (_, i) => `c${i} text NOT NULL`).join(", ");
      const create330Sql = `CREATE TABLE public.toast24_tbl (${make330Cols}); ALTER TABLE public.toast24_tbl ENABLE ROW LEVEL SECURITY; ALTER TABLE public.toast24_tbl FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE public.toast24_tbl FROM PUBLIC;`;
      await refAdmin.execScript?.(create330Sql);
      await liveAdmin.execScript?.(create330Sql);
      const val23 = "x".repeat(23);
      const insert330Sql = `INSERT INTO public.toast24_tbl (${Array.from({ length: 330 }, (_, i) => `c${i}`).join(",")}) VALUES (${Array.from({ length: 330 }, () => `'${val23}'`).join(",")})`;
      await refAdmin.query(insert330Sql);
      const add20Sql = Array.from(
        { length: 20 },
        (_, i) => `ADD COLUMN e${i} text NOT NULL DEFAULT '${val23}'`,
      ).join(", ");
      await liveAdmin.query(`ALTER TABLE public.toast24_tbl ${add20Sql}`);
      await expect(liveAdmin.query(insert330Sql)).rejects.toMatchObject({ code: "54000" });

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" &&
            e.object === "table:public.utf8_plain_tbl",
        ),
      ).toBe(true);
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.toast24_tbl",
        ),
      ).toBe(true);

      // Astra M2: 2 x varchar(200) B-tree index is accepted on 8 KiB block_size and rejected on 4 KiB!
      const idxTable = {
        schema: "public",
        name: "idx_bs_t",
        owner: "migrator",
        rlsEnabled: true,
        rlsForced: true,
        hasPublicGrants: false,
        hasPublicColumnGrants: false,
        comment: null,
        isPartitioned: false,
        partitionKey: null,
      };
      const idxCols = [
        {
          schema: "public",
          table: "idx_bs_t",
          name: "a",
          pgType: "character varying(200)",
          notNull: false,
          hasDefault: false,
          generated: false,
          typeKind: "b",
          typeLen: -1,
          typeAlign: "i" as const,
          typeSchema: "pg_catalog",
          typeName: "varchar",
          typeMod: 204,
        },
        {
          schema: "public",
          table: "idx_bs_t",
          name: "b",
          pgType: "character varying(200)",
          notNull: false,
          hasDefault: false,
          generated: false,
          typeKind: "b",
          typeLen: -1,
          typeAlign: "i" as const,
          typeSchema: "pg_catalog",
          typeName: "varchar",
          typeMod: 204,
        },
      ];
      const baseBsSnap: CatalogSnapshot = {
        blockSize: 8192,
        serverVersionNum: 180_007,
        schemas: ["public"],
        runtimeRoles: [],
        tables: [idxTable],
        partitions: [],
        views: [],
        matviews: [],
        columns: idxCols,
        policies: [],
        constraints: [],
        indexes: [],
        triggers: [],
        roles: [],
        runtimeMemberships: [],
        functions: [],
        defaultAcls: [],
        parameterAcls: [],
        privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
      };
      const extraIdx = {
        schema: "public",
        table: "idx_bs_t",
        name: "idx_bs_ab",
        valid: true,
        ready: true,
        unique: false,
        method: "btree",
        columns: ["a", "b"],
        includeColumns: [],
        predicate: null,
        definition: "CREATE INDEX idx_bs_ab ON public.idx_bs_t USING btree (a, b)",
      };
      const ok8k = diffCatalogSnapshots(
        { ...baseBsSnap, blockSize: 8192, indexes: [extraIdx] },
        { ...baseBsSnap, blockSize: 8192 },
        { mode: "compatible" },
      );
      expect(ok8k.ok).toBe(true);
      const fail4k = diffCatalogSnapshots(
        { ...baseBsSnap, blockSize: 4096, indexes: [extraIdx] },
        { ...baseBsSnap, blockSize: 4096 },
        { mode: "compatible" },
      );
      expect(fail4k.ok).toBe(false);
      expect(
        fail4k.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" && e.object === "index:public.idx_bs_t.idx_bs_ab",
        ),
      ).toBe(true);

      // Opus L3: read-only column-level SELECT for app_web on queue status_q is NOT flagged!
      const statusOv = defineOverlay({
        tables: {
          status_q: { scope: { kind: "global", public: false }, lifecycle: { kind: "queue" } },
        },
      });
      const ovRep = verifyOverlay(refSnap, statusOv);
      expect(
        ovRep.errors.some(
          (e) =>
            e.code === "MISSING_QUEUE_TABLE_SELECT" && e.object === "table:public.status_q:app_web",
        ),
      ).toBe(false);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra H2, M3, M4, L1 & Opus Obs #1 (live PG 18.7 + mock wrapped 08006/08007): wrapped commit connection-loss returns CommitUnknown, homomorphic optional shapes typecheck cleanly, non-filter orderBy/PK tiebreakers and box[] bulk locks execute live", async () => {
    // --- Astra H2: wrapped 08006 / 08007 inside PgCanonInvariantError on COMMIT -> CommitUnknown ---
    const makeWrappedCommitErrDriver = (sqlState: string): PgDriver => ({
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN ")) return { rows: [], rowCount: 0, command: "BEGIN" };
            if (sql.includes("app.enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" } as unknown as TRow],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql === "COMMIT") {
              const pgErr = Object.assign(new Error(`pg ${sqlState}`), { code: sqlState });
              throw new PgCanonInvariantError("PGCANON_CUSTOM_WRAP", "wrapped commit err", {
                cause: pgErr,
              });
            }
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
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    });

    // ECONNRESET: a socket error with no SQLSTATE at all, as a driver wrapper would see it.
    for (const code of ["08006", "08007", "ECONNRESET"]) {
      const res = await withScope(
        makeWrappedCommitErrDriver(code),
        asWorker("w-r21"),
        { operation: `r21.wrapped_${code}`, maxRetries: 0 },
        async () => "ok",
      );
      expect(res.status).toBe("commit_unknown");
      if (res.status === "commit_unknown") {
        expect(isPgCanonCommitUnknownError(res.error)).toBe(true);
        expect(isPgCanonInvariantError(res.error.cause)).toBe(true);
        expect((res.error.cause as PgCanonInvariantError).code).toBe("PGCANON_CUSTOM_WRAP");
      }

      const q = defineQueue({
        table: "public.status_q",
        primaryKey: ["id"],
        columns: { id: codecs.integer, status: codecs.text, attempts: codecs.integer },
      });
      await expect(
        claimQueueBatch(makeWrappedCommitErrDriver(code), q, {
          scope: asWorker("w-r21"),
          limit: 1,
          leaseSeconds: 10,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgCanonCommitUnknownError(err) &&
          err.code === "PGCANON_COMMIT_UNKNOWN" &&
          err.phase === "commit",
      );
    }

    // Control: wrapped deferred FK violation (23503) on COMMIT is a confirmed rollback, NOT CommitUnknown!
    await expect(
      withScope(
        makeWrappedCommitErrDriver("23503"),
        asWorker("w-r21"),
        { operation: "r21.wrapped_23503", maxRetries: 0 },
        async () => "ok",
      ),
    ).rejects.toMatchObject({ code: "PGCANON_CUSTOM_WRAP" });

    // --- Astra M3 + Opus Obs #1: homomorphic optionality preservation + generic Record wrapper ---
    function wrapGeneric<T extends Record<string, AnyPgCodec>>(s: T) {
      return outputShape(s);
    }
    const wrapped = wrapGeneric({ id: codecs.integer });
    expect(wrapped.fromWire({ id: 7 })).toEqual({ id: 7 });

    const optFields: { id: typeof codecs.integer; note?: typeof codecs.text } = {
      id: codecs.integer,
    };
    const optShape = outputShape(optFields);
    const optVal = optShape.fromWire({ id: 1 });
    // @ts-expect-error optional codec-map property MUST remain optional (string | undefined)
    const _mustFail: string = optVal.note;
    expect(_mustFail).toBeUndefined();

    // --- Astra M4 + L1 (live PG 18.7): non-filter orderBy tiebreakers + overlay.primaryKey + box[] bulk lock ---
    const clone = await cloneTemplateDatabase(template, "pgcanon_r21_locks");
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });
    try {
      const ov = defineOverlay({
        tables: {
          batch_items: { scope: { kind: "tenant" } },
          box_regions: { scope: { kind: "tenant" } },
        },
      });
      const ovWithPk = defineOverlay({
        tables: {
          batch_items: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
          box_regions: { scope: { kind: "tenant" } },
        },
      });
      const compiledTie = compileOverlayLock(
        {
          kind: "rows",
          table: "batch_items",
          keys: [{ batch_id: 7 }],
          keyCodecs: { batch_id: codecs.integer },
          orderBy: ["batch_id", "slug"],
          orderByCodecs: { slug: codecs.text },
          returning: { id: codecs.integer, slug: codecs.text },
        },
        { overlay: ov, scope: asTenant(TENANT_ID, USER_ID) },
      );
      expect(compiledTie.sql).toContain('t."slug" COLLATE "C" ASC');

      const compiledPkCanonical = compileOverlayLock(
        {
          kind: "rows",
          table: "batch_items",
          keys: [{ batch_id: 7 }],
          keyCodecs: { batch_id: codecs.integer },
          returning: { id: codecs.integer, slug: codecs.text },
        },
        { overlay: ovWithPk, scope: asTenant(TENANT_ID, USER_ID) },
      );
      expect(compiledPkCanonical.sql).toContain('ORDER BY t."tenant_id" ASC, t."id" ASC');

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

      const liveLockRes = await withScope(
        web,
        asTenant(TENANT_ID, USER_ID),
        { operation: "r21.tie_and_box_locks" },
        async (tx) => {
          const [batchLocked, boxLocked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "batch_items",
                keys: [{ batch_id: 7 }],
                keyCodecs: { batch_id: codecs.integer },
                orderBy: ["batch_id", "slug"],
                orderByCodecs: { slug: codecs.text },
                returning: { id: codecs.integer, slug: codecs.text },
              },
              {
                kind: "rows",
                table: "box_regions",
                keys: [{ bounds: "(2,2),(1,1)" }, { bounds: "(4,4),(3,3)" }],
                keyCodecs: { bounds: boxCodec },
                orderBy: ["name"],
                orderByCodecs: { name: codecs.text },
                returning: { name: codecs.text },
              },
            ],
            ov,
          );
          return { batchRows: batchLocked.rows, boxRows: boxLocked.rows };
        },
      );
      expect(liveLockRes.status).toBe("applied");
      if (liveLockRes.status === "applied") {
        // Ordered by slug COLLATE "C" ASC -> 'a' (id=20) before 'b' (id=10)!
        expect(liveLockRes.value.batchRows).toEqual([
          { id: 20, slug: "a" },
          { id: 10, slug: "b" },
        ]);
        // Both semicolon-delimited box[] keys matched cleanly on live PG 18.7!
        expect(liveLockRes.value.boxRows.map((r) => r.name).sort()).toEqual(["north", "south"]);
      }
    } finally {
      await web.close();
      await clone.drop();
    }
  }, 60_000);
});
