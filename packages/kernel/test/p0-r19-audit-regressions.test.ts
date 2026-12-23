/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 19
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest`:
 * - Astra H1: `claimQueueBatch` preserves physical row identity via `(tableoid, ctid)`
 *   so updates never touch rows outside the `LIMIT`ed `SKIP LOCKED` batch; rejects
 *   non-partition `INHERITS` queues (`PGCANON_QUEUE_INHERITANCE_UNSUPPORTED`) and
 *   enforces pre-`COMMIT` row cardinality (`PGCANON_QUEUE_CARDINALITY_VIOLATION`)
 *   across `claimQueueBatch`, `completeQueueItem`, and `completeCoalescingItem`.
 * - Astra M1: Compatible-mode tuple width accounts for populated nullable matched
 *   columns (rejecting 512 existing nullable `bigint` + 512 extra `bigint DEFAULT 1`).
 * - Astra M2: `cloneTemplateDatabase` replays and verifies complete `pg_database.datacl`
 *   including explicit owner-privilege revocations (e.g. non-superuser owner revoking
 *   `CREATE` on template).
 * - Astra M3: `asPgClient` fails closed with `PGCANON_RAW_QUERY_UNSUPPORTED` when a
 *   custom driver omits `PgConnection.queryRaw` rather than silently returning raw text.
 * - Astra M4: One-shot `driver.query()` and `driver.execScript()` route through the
 *   managed lease and reclaim pool slots when a `'release'` listener throws.
 * - Opus L1 + L2: `executeSqlMigrationStep` matches locale-independent
 *   `PreventInTransactionBlock` and always destroys its migration connection so
 *   session settings and `DO`-block advisory locks never leak back into a shared pool.
 * - Astra L1: `compileOverlayLock` canonicalizes uppercase/braced tenant UUID spellings.
 * - Astra L2–L5: Exact-byte function `prosrc` fallback, user-defined window functions
 *   (`prokind = 'w'`), relation-kind-aware partitioned `DROP INDEX` remediation (no
 *   `CONCURRENTLY`), and `pg_index.indisclustered` (`INDEX_CLUSTERED_DRIFT`).
 * - Astra L6–L7: Custom `typdelim` (`box[]` semicolon delimiter) and strict canonical
 *   `tstzrange` bound & ordering validation.
 */

import {
  asPgClient,
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  fromPgPool,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { executeSqlMigrationStep, rewritePgConnectionString } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { claimQueueBatch, compileOverlayLock, completeQueueItem, defineQueue } from "@pgcanon/tx";
import {
  type CatalogColumnInfo,
  type CatalogFunctionInfo,
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  introspectCatalogRaw,
} from "@pgcanon/verify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000019";

describe("P0 Round 19 pre-publish audit regressions (live PG 18.7)", () => {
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
        id integer PRIMARY KEY,
        name text NOT NULL
      );
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.items FROM PUBLIC;

      -- Astra H1: Inherited queue with duplicate parent/child PK and different available_at
      CREATE TABLE public.inh_parent_q (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0
      );
      CREATE TABLE public.inh_child_q () INHERITS (public.inh_parent_q);
      ALTER TABLE public.inh_parent_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.inh_parent_q FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.inh_child_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.inh_child_q FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.inh_parent_q, public.inh_child_q FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.inh_parent_q TO app_worker;
      CREATE POLICY inh_parent_q_w ON public.inh_parent_q AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY inh_parent_q_c ON public.inh_parent_q AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.inh_parent_q (id, status, available_at)
        VALUES (1, 'pending', pg_catalog.now() - interval '1 minute');
      INSERT INTO public.inh_child_q (id, status, available_at)
        VALUES (1, 'pending', pg_catalog.now() + interval '1 day');

      -- Astra H1: Plain queue table lacking a UNIQUE constraint (duplicate logical id = 7)
      CREATE TABLE public.dup_key_q (
        id integer NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.dup_key_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.dup_key_q FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.dup_key_q FROM PUBLIC;
      GRANT SELECT, UPDATE (status, available_at, attempts) ON public.dup_key_q TO app_worker;
      CREATE POLICY dup_key_q_w ON public.dup_key_q AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      CREATE POLICY dup_key_q_c ON public.dup_key_q AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');
      INSERT INTO public.dup_key_q (id, status, available_at) VALUES
        (7, 'pending', pg_catalog.now() - interval '2 minutes'),
        (7, 'pending', pg_catalog.now() - interval '1 minute');

      -- Partitioned table for Astra L4 & Opus L2
      CREATE TABLE public.part_events (
        id integer NOT NULL,
        ts timestamptz NOT NULL,
        PRIMARY KEY (id, ts)
      ) PARTITION BY RANGE (ts);
      CREATE TABLE public.part_events_2026 PARTITION OF public.part_events
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      ALTER TABLE public.part_events ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.part_events, public.part_events_2026 FROM PUBLIC;

      RESET ROLE;
    `;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r19_audit_tpl",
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

  it("Astra H1 (live PG 18.7): queue (tableoid, ctid) physical identity, INHERITS rejection, and pre-COMMIT cardinality rollback", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r19_h1");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      // 1. Inherited queue with duplicate parent/child id=1 -> rejected BEFORE COMMIT; future child & parent both untouched!
      const inhQueue = defineQueue({
        table: "public.inh_parent_q",
        primaryKey: ["id"],
        columns: {
          id: codecs.integer,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
        },
      });
      await expect(
        claimQueueBatch(worker, inhQueue, {
          scope: asWorker("worker-1"),
          limit: 1,
          leaseSeconds: 30,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED" });
      const parentAfter = await admin.query<{ readonly status: string }>(
        "SELECT status FROM ONLY public.inh_parent_q WHERE id = 1",
      );
      const childAfter = await admin.query<{ readonly status: string }>(
        "SELECT status FROM public.inh_child_q WHERE id = 1",
      );
      expect(parentAfter.rows[0]?.status).toBe("pending");
      expect(childAfter.rows[0]?.status).toBe("pending");

      // 2. Duplicate logical PK rows on a plain table: (tableoid, ctid) claims EXACTLY 1 physical row for limit=1!
      const dupQueue = defineQueue({
        table: "public.dup_key_q",
        primaryKey: ["id"],
        columns: {
          id: codecs.integer,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
        },
      });
      const claim1 = await claimQueueBatch(worker, dupQueue, {
        scope: asWorker("worker-1"),
        limit: 1,
        leaseSeconds: 30,
      });
      expect(claim1.items).toHaveLength(1);
      const countsAfter1 = await admin.query<{ readonly status: string; readonly cnt: string }>(
        "SELECT status, count(*)::text AS cnt FROM public.dup_key_q GROUP BY status ORDER BY status",
      );
      expect(countsAfter1.rows).toEqual([
        { status: "pending", cnt: "1" },
        { status: "processing", cnt: "1" },
      ]);

      // Claim the 2nd physical row too, so both id=7 rows are in 'processing' with attempts=1
      const claim2 = await claimQueueBatch(worker, dupQueue, {
        scope: asWorker("worker-2"),
        limit: 1,
        leaseSeconds: 30,
      });
      expect(claim2.items).toHaveLength(1);

      // Completing logical key { id: 7 } now matches 2 rows -> MUST reject with PGCANON_QUEUE_CARDINALITY_VIOLATION and roll back!
      await expect(
        completeQueueItem(worker, dupQueue, {
          scope: asWorker("worker-1"),
          key: { id: 7 },
          outcome: "delivered",
          expectedAttempts: 1,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_QUEUE_CARDINALITY_VIOLATION" });
      const stillProcessing = await admin.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM public.dup_key_q WHERE status = 'processing'",
      );
      expect(stillProcessing.rows[0]?.cnt).toBe("2");
    } finally {
      await worker.close();
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M2, M4 & Opus L1/L2 (live PG 18.7): template owner ACL revocation parity, one-shot pool release recovery, and migration connection disposal", async () => {
    // --- Astra M2: Non-superuser CREATEDB owner revoking CREATE on template preserves revocation on clone ---
    const superAdmin = createPgDriver({ connectionString: adminUrl, max: 2 });
    let ownerTemplate: TemplateDatabaseHandle | undefined;
    let ownerClone: Awaited<ReturnType<typeof cloneTemplateDatabase>> | undefined;
    try {
      await superAdmin.execScript?.(`
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'r19_tpl_owner') THEN
            CREATE ROLE r19_tpl_owner LOGIN CREATEDB PASSWORD 'r19_owner_pw';
          END IF;
        END $$;
      `);
      const ownerAdminUrl = rewritePgConnectionString(adminUrl, {
        user: "r19_tpl_owner",
        password: "r19_owner_pw",
      });
      ownerTemplate = await prepareTemplateDatabase({
        adminUrl: ownerAdminUrl,
        templateName: "pgcanon_r19_owner_acl_tpl",
        replaceExisting: true,
        migrations: [
          {
            name: "001_revoke_owner_create.sql",
            sql: `
              DO $$
              BEGIN
                EXECUTE pg_catalog.format('REVOKE CREATE ON DATABASE %I FROM r19_tpl_owner', pg_catalog.current_database());
              END $$;
            `,
          },
        ],
      });
      ownerClone = await cloneTemplateDatabase(ownerTemplate, "pgcanon_r19_owner_acl_clone");
      const cloneAdmin = createPgDriver({
        connectionString: ownerClone.urlFor("r19_tpl_owner", "r19_owner_pw"),
        max: 1,
      });
      try {
        const hasCreate = await cloneAdmin.query<{ readonly ok: string }>(
          "SELECT pg_catalog.has_database_privilege('r19_tpl_owner', pg_catalog.current_database(), 'CREATE')::text AS ok",
        );
        expect(hasCreate.rows[0]?.ok).toBe("false");
      } finally {
        await cloneAdmin.close();
      }
    } finally {
      await ownerClone?.drop();
      await ownerTemplate?.drop();
      await superAdmin.query("DROP ROLE IF EXISTS r19_tpl_owner").catch(() => {});
      await superAdmin.close();
    }

    // --- Astra M4 & Opus L2: throwing 'release' listener on single-slot pool + migration session isolation ---
    const clone = await cloneTemplateDatabase(template, "pgcanon_r19_pool");
    const rawPool = new pg.Pool({ connectionString: clone.urlFor("postgres"), max: 1 });
    rawPool.on("release", () => {
      throw new Error("simulated release listener failure");
    });
    const managedDriver = fromPgPool(rawPool);
    const quietPool = new pg.Pool({ connectionString: clone.urlFor("postgres"), max: 1 });
    const quietDriver = fromPgPool(quietPool);
    try {
      // One-shot query() and execScript() recover cleanly and reclaim the single slot!
      const r1 = await managedDriver.query<{ readonly v: string }>("SELECT 1::text AS v");
      expect(r1.rows[0]?.v).toBe("1");
      await managedDriver.execScript?.("SELECT 2");
      const r3 = await managedDriver.query<{ readonly v: string }>("SELECT 3::text AS v");
      expect(r3.rows[0]?.v).toBe("3");

      // Opus L2: executeSqlMigrationStep disposes its connection so SET search_path & DO advisory lock never leak!
      await executeSqlMigrationStep(quietDriver, {
        name: "r19_session_isolation.sql",
        sql: `
          SET search_path = app;
          DO $$ BEGIN PERFORM pg_advisory_lock(424319); END $$;
          REINDEX TABLE public.part_events;
        `,
      });
      const afterMig = await quietDriver.query<{ readonly sp: string; readonly locks: string }>(
        `SELECT current_setting('search_path') AS sp,
                (SELECT count(*)::text FROM pg_locks WHERE locktype = 'advisory' AND objid = 424319) AS locks`,
      );
      expect(afterMig.rows[0]?.sp).not.toBe("app");
      expect(afterMig.rows[0]?.locks).toBe("0");

      // Zero-replay pre-execution check: partitioned REINDEX target is detected via pg_class
      // BEFORE statement 0 regardless of server lc_messages locale (single-pass execution, never
      // replayed). The driver records every statement, on the lease and on the pool, so a
      // statement the executor adds of its own (such as a pg_prepared_xacts sweep) shows here.
      const sent: string[] = [];
      const recordingDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          return {
            async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
              const isProbe = sql.includes("pg_catalog.to_regclass");
              sent.push(isProbe ? "<catalog probe>" : sql);
              if (sql.startsWith("SAVEPOINT ")) {
                throw Object.assign(new Error("no tx"), { code: "25P01" });
              }
              if (isProbe) {
                return {
                  rows: [{ has_part: "t" } as unknown as TRow],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              return { rows: [], rowCount: 0, command: "OK" };
            },
            release() {},
          };
        },
        async query(sql: string) {
          sent.push(`pool: ${sql}`);
          return { rows: [], rowCount: 0, command: "OK" };
        },
        async close() {},
      };
      const sentFor = async (
        sql: string,
        executionMode?: "transactional",
      ): Promise<readonly string[]> => {
        sent.length = 0;
        await executeSqlMigrationStep(recordingDriver, {
          name: "r19_sent.sql",
          sql,
          ...(executionMode !== undefined ? { executionMode } : {}),
        });
        return [...sent];
      };
      const idleCheck = "SAVEPOINT _pgcanon_migration_idle_check";
      const twoStatements = "SELECT 1; REINDEX TABLE public.part_events;";
      // auto, the probe finds a partitioned target: split, each statement exactly once.
      expect(await sentFor(twoStatements)).toEqual([
        "<catalog probe>",
        "SELECT 1",
        "REINDEX TABLE public.part_events",
        idleCheck,
      ]);
      // auto, one statement: the script verbatim, no probe.
      expect(await sentFor("REINDEX TABLE public.part_events;")).toEqual([
        "REINDEX TABLE public.part_events;",
        idleCheck,
      ]);
      // transactional: the script verbatim, no probe.
      expect(await sentFor(twoStatements, "transactional")).toEqual([twoStatements, idleCheck]);
    } finally {
      await managedDriver.close();
      await rawPool.end().catch(() => {});
      await quietDriver.close();
      await quietPool.end().catch(() => {});
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1 & L2–L5 (live PG 18.7 + synthetic): 512+512 nullable tuple expansion, exact prosrc fallback, window functions, partitioned DROP INDEX, and CLUSTER ON", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r19_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r19_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // L3: live PG 18.7 user-defined window function (`prokind = 'w'`) detected as EXTRA_FUNCTION!
      await liveAdmin.execScript?.(`
        CREATE FUNCTION public.r19_win_rn() RETURNS bigint
          LANGUAGE internal WINDOW STRICT AS 'window_row_number';
      `);
      // L4: extra index on partitioned table emits `DROP INDEX` (NOT `DROP INDEX CONCURRENTLY`)!
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE INDEX idx_part_r19_extra ON public.part_events (id);
        ALTER TABLE public.items CLUSTER ON items_pkey;
        RESET ROLE;
      `);

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const exactDiff = diffCatalogSnapshots(liveSnap, refSnap, { mode: "exact" });

      // L3 assertion
      expect(liveSnap.functions.some((f) => f.name === "r19_win_rn" && f.kind === "w")).toBe(true);
      expect(
        exactDiff.errors.some(
          (e) => e.code === "EXTRA_FUNCTION" && e.object === "function:public.r19_win_rn()",
        ),
      ).toBe(true);

      // L4 assertion + live execution of emitted remediation SQL!
      const partIdxErr = exactDiff.errors.find(
        (e) =>
          e.code === "EXTRA_INDEX" && e.object === "index:public.part_events.idx_part_r19_extra",
      );
      expect(partIdxErr?.remediationSql).toBe('DROP INDEX "public"."idx_part_r19_extra";');
      if (partIdxErr?.remediationSql !== undefined) {
        await liveAdmin.query(partIdxErr.remediationSql);
      }

      // L5 assertion + live execution of emitted remediation SQL!
      const clusterErr = exactDiff.errors.find(
        (e) => e.code === "INDEX_CLUSTERED_DRIFT" && e.object === "index:public.items.items_pkey",
      );
      expect(clusterErr?.remediationSql).toContain("SET WITHOUT CLUSTER");
      if (clusterErr?.remediationSql !== undefined) {
        await liveAdmin.query(clusterErr.remediationSql);
      }
      await liveAdmin.query("DROP FUNCTION public.r19_win_rn()");
      expect(diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap).ok).toBe(true);

      // L6 live PG 18.7: custom `box` codec auto-uses `;` delimiter and binds cleanly to `::box[]`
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
      const boxArrCodec = codecs.array(boxCodec);
      const encodedBoxes = boxArrCodec.encode(["(2,2),(0,0)", "(5,5),(3,3)"]);
      expect(encodedBoxes).toBe('{"(2,2),(0,0)";"(5,5),(3,3)"}');
      const boxRes = await liveAdmin.query<{ readonly arr: string }>(
        `SELECT ${boxArrCodec.sqlExpr("$1::box[]")} AS arr`,
        [encodedBoxes],
      );
      expect(boxArrCodec.decode(boxRes.rows[0]?.arr ?? "[]")).toEqual([
        "(2,2),(0,0)",
        "(5,5),(3,3)",
      ]);

      // --- Astra M1 synthetic: 512 existing nullable bigint + 512 extra bigint DEFAULT 1 -> rejected! ---
      const makeCol = (name: string, hasDefault: boolean): CatalogColumnInfo => ({
        schema: "public",
        table: "m1_tbl",
        name,
        pgType: "bigint",
        notNull: false,
        hasDefault,
        defaultExpr: hasDefault ? "1" : null,
        generated: false,
        typeKind: "b",
        typeLen: 8,
        typeAlign: "d",
        typeSchema: "pg_catalog",
        typeName: "int8",
      });
      const baseM1: CatalogSnapshot = {
        serverVersionNum: 180_007,
        schemas: ["public"],
        runtimeRoles: [],
        tables: [
          {
            schema: "public",
            name: "m1_tbl",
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
        columns: Array.from({ length: 512 }, (_, i) => makeCol(`old_${i}`, false)),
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
      const liveM1: CatalogSnapshot = {
        ...baseM1,
        columns: [
          ...baseM1.columns,
          ...Array.from({ length: 512 }, (_, i) => makeCol(`new_${i}`, true)),
        ],
      };
      const m1Res = diffCatalogSnapshots(liveM1, baseM1, { mode: "compatible" });
      expect(m1Res.ok).toBe(false);
      expect(m1Res.errors.some((e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH")).toBe(true);

      // --- Astra L2 synthetic: trailing whitespace in fallback function source is preserved & detected ---
      const makeFn = (source: string): CatalogFunctionInfo => ({
        schema: "public",
        name: "c_sym",
        identityArgs: "",
        owner: "migrator",
        securityDefiner: false,
        kind: "f",
        language: "c",
        source,
        proconfig: [],
        publicExecute: false,
        executeByRole: {},
      });
      const l2Diff = diffCatalogSnapshots(
        { ...baseM1, functions: [makeFn("my_symbol ")] },
        { ...baseM1, functions: [makeFn("my_symbol")] },
        { mode: "exact" },
      );
      expect(l2Diff.errors.some((e) => e.code === "FUNCTION_BODY_DRIFT")).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M3, L1 & L7: asPgClient requires queryRaw, tenant lock canonicalizes UUID spellings, and tstzrange enforces canonical bounds & ordering", async () => {
    // --- Astra M3: raw-text-only PgConnection rejected by asPgClient ---
    const rawOnlyConn: PgConnection = {
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return { rows: [{ flag: "f" } as unknown as TRow], rowCount: 1, command: "SELECT" };
      },
    };
    const client = asPgClient(rawOnlyConn);
    await expect(client.query("SELECT false AS flag")).rejects.toMatchObject({
      code: "PGCANON_RAW_QUERY_UNSUPPORTED",
    });
    await expect(client.query({ text: "SELECT false AS flag" })).rejects.toMatchObject({
      code: "PGCANON_RAW_QUERY_UNSUPPORTED",
    });

    // --- Astra L1: uppercase and braced tenant UUID spellings pass compileOverlayLock ---
    const ov = defineOverlay({
      tables: { wallets: { scope: { kind: "tenant" } } },
    });
    const upperTenant = TENANT_ID.toUpperCase();
    const tenantScope = asTenant(upperTenant, "01950000-0000-7000-8000-000000000099");
    const compiled = compileOverlayLock(
      {
        kind: "rows",
        table: "wallets",
        keys: [{ tenant_id: `{${upperTenant}}`, id: 1 }],
        keyCodecs: { tenant_id: codecs.uuid, id: codecs.integer },
      },
      { overlay: ov, scope: tenantScope },
    );
    expect(compiled.params).toContain(TENANT_ID);

    // Different tenant still fails closed
    expect(() =>
      compileOverlayLock(
        {
          kind: "rows",
          table: "wallets",
          keys: [{ tenant_id: "01950000-0000-7000-8000-0000000000ff", id: 1 }],
          keyCodecs: { tenant_id: codecs.uuid, id: codecs.integer },
        },
        { overlay: ov, scope: tenantScope },
      ),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_TENANT_MISMATCH" }));

    // --- Astra L7: tstzrange rejects non-canonical unbounded, empty-equivalent, and inverted ranges ---
    expect(() => codecs.tstzrange.encode("[,]")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TSTZRANGE" }),
    );
    expect(() => codecs.tstzrange.encode("[,2026-01-01T00:00:00.000000Z)")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TSTZRANGE" }),
    );
    expect(() =>
      codecs.tstzrange.encode("[2026-01-01T00:00:00.000000Z,2026-01-01T00:00:00.000000Z)"),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_TSTZRANGE" }));
    expect(() =>
      codecs.tstzrange.encode("[2026-01-02T00:00:00.000000Z,2026-01-01T00:00:00.000000Z]"),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_TSTZRANGE" }));
    // Canonical forms pass!
    expect(codecs.tstzrange.encode("empty")).toBe("empty");
    expect(codecs.tstzrange.encode("(,)")).toBe("(,)");
    expect(
      codecs.tstzrange.encode("[2026-01-01T00:00:00.000000Z,2026-01-01T00:00:00.000000Z]"),
    ).toBe("[2026-01-01T00:00:00.000000Z,2026-01-01T00:00:00.000000Z]");
  });
});
