/**
 * Core invariant: Round 4 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit mocks and live PostgreSQL 18.7:
 * - Astra H1: partition-local stored generated-column drift caught in BOTH exact & compatible
 *   modes, with real PG 18.7 writes proving divergent persisted values on parent INSERT.
 * - Astra M1 + Opus L2: view triggers (`INSTEAD OF`) and view non-`_RETURN` rewrite rules compared.
 * - Astra M2: materialized-view indexes introspected and compared (`MISSING_INDEX`).
 * - Astra M3: compatible mode tolerates inherited PG 18 `NOT NULL` constraints on child partitions
 *   when a safe defaulted column is added to a partitioned parent.
 * - Astra M4: schema-qualified collation identity (`a.fold` vs `b.fold`) detects cross-schema drift.
 * - Astra M5: `introspectCatalogRaw` & `verifyRuntimeContract` fail closed on active caller
 *   `READ COMMITTED` connections (`PGCANON_INCOHERENT_SNAPSHOT_ISOLATION`), passing under
 *   `REPEATABLE READ` or explicit `allowNonRepeatableSnapshot: true`.
 * - Astra M6 + Opus L1: schema-scoped `defaultAcls` honor `ignoreSchemas`, while kernel `app` schema
 *   and secret tables can never be hidden via CLI `--ignore-schema` / `--ignore-table` or overlay.
 * - Opus M1: extra live table with runtime-role grants fails closed as `EXTRA_UNPROTECTED_TABLE`
 *   even in `compatible` mode with no overlay.
 * - Opus L4: `--ref-url` (`kind: "driver"`) emits `SAME_CLUSTER_REFERENCE` warning when sharing cluster.
 * - Astra M7: `verifyRuntimeContract` checks ALL emitted role settings (timeouts + float digits)
 *   with canonical PG duration equivalence (`3000ms` === `3s`, `0` !== `10s`).
 * - Astra M12: mixed-case `tableSchema` (`"Billing"`) quotes cleanly in DDL & verifies identically.
 * - Astra M8: `codecs.jsonb` rejects non-JSON values (`NaN`, `Date`, `undefined`, etc.) before commit
 *   and round-trips `'null'::jsonb` (`null`) cleanly through `outputShape` & live keyed receipts.
 * - Astra M11: `codecs.array(customCodec)` invokes custom `sqlJsonExpr` instead of `to_json` shortcut.
 * - Opus L3: `withScope` validates `isolation` and `accessMode` at runtime before opening a connection.
 * - Astra M10: bulk & merged `acquireLocks` support array-valued keys (`codecs.array(codecs.text)`)
 *   via `VALUES` without PostgreSQL flattening `text[][]`.
 * - Astra L2 + L4 + Opus L5: empty queue `selectColumns`/`orderByColumns` rejected upfront,
 *   `waitUntilBlockedBy` handles `bigint` early settlement without masking `PGCANON_DID_NOT_BLOCK`,
 *   and `ensurePgCluster` enforces `scram-sha-256` authentication.
 */

import {
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonInvariantError,
  outputShape,
  type TxIsolation,
} from "@pgcanon/core";
import { rewritePgConnectionString } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  compileOverlayLock,
  defineQueue,
  type TxAccessMode,
  withScope,
} from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitOverlayPolicyStubs,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "019c0000-0000-7000-8000-000000000001";
const USER_A = "019c0000-0000-7000-8000-000000000011";
const ROW_1 = "019c0000-0000-7000-8000-000000000101";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 4 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";
  let baseMigrations: readonly { readonly name: string; readonly sql: string }[] = [];

  const r4Overlay = defineOverlay({
    tables: {
      paths: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
      orders: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    },
    receipts: { table: "public.command_receipts" },
  });

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const domainSql = [
      "CREATE SCHEMA a AUTHORIZATION migrator;",
      "CREATE SCHEMA b AUTHORIZATION migrator;",
      "SET ROLE migrator;",
      "CREATE COLLATION a.fold (provider = icu, locale = 'und-u-ks-level1', deterministic = false);",
      "CREATE COLLATION b.fold (provider = icu, locale = 'und-u-ks-level2', deterministic = false);",
      "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
      "CREATE TABLE public.users (id uuid PRIMARY KEY);",
      "CREATE TABLE public.tenant_members (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  user_id uuid NOT NULL REFERENCES public.users(id),",
      "  role text NOT NULL,",
      "  PRIMARY KEY (tenant_id, user_id)",
      ");",
      "CREATE TABLE public.paths (",
      "  tenant_id uuid NOT NULL,",
      "  path text[] NOT NULL,",
      "  label text NOT NULL,",
      "  PRIMARY KEY (tenant_id, path)",
      ");",
      "CREATE TABLE public.orders (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  month integer NOT NULL,",
      "  qty integer NOT NULL,",
      "  price integer NOT NULL,",
      "  tag text COLLATE a.fold NOT NULL DEFAULT '',",
      "  total integer GENERATED ALWAYS AS (qty * price) STORED,",
      "  PRIMARY KEY (tenant_id, id, month)",
      ") PARTITION BY LIST (month);",
      "CREATE TABLE public.orders_jan PARTITION OF public.orders FOR VALUES IN (1);",
      "ALTER TABLE public.orders_jan ENABLE ROW LEVEL SECURITY;",
      "ALTER TABLE public.orders_jan FORCE ROW LEVEL SECURITY;",
      "CREATE VIEW public.orders_view WITH (security_invoker = true) AS",
      "  SELECT tenant_id, id, month, qty, price FROM public.orders;",
      "CREATE FUNCTION public.orders_view_ins() RETURNS trigger LANGUAGE plpgsql AS $$",
      "BEGIN",
      "  INSERT INTO public.orders (tenant_id, id, month, qty, price)",
      "  VALUES (NEW.tenant_id, NEW.id, NEW.month, NEW.qty, NEW.price);",
      "  RETURN NEW;",
      "END;",
      "$$;",
      "CREATE TRIGGER trg_orders_view_ins INSTEAD OF INSERT ON public.orders_view",
      "  FOR EACH ROW EXECUTE FUNCTION public.orders_view_ins();",
      "CREATE RULE orders_view_del_rule AS ON DELETE TO public.orders_view DO INSTEAD NOTHING;",
      "CREATE MATERIALIZED VIEW public.orders_daily AS",
      "  SELECT tenant_id, month, count(*)::bigint AS cnt FROM public.orders GROUP BY tenant_id, month;",
      "CREATE UNIQUE INDEX idx_orders_daily_uniq ON public.orders_daily (tenant_id, month);",
      "RESET ROLE;",
    ].join("\n");
    const entrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });
    const stubsSql = emitOverlayPolicyStubs(r4Overlay);
    const grantsSql = [
      "SET ROLE migrator;",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON public.paths TO app_web;",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders TO app_web;",
      "CREATE POLICY paths_perm ON public.paths FOR ALL TO app_web USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "CREATE POLICY orders_perm ON public.orders FOR ALL TO app_web USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "RESET ROLE;",
    ].join("\n");

    baseMigrations = [
      { name: "0001_bootstrap.sql", sql: bootstrapSql },
      { name: "0002_domain.sql", sql: domainSql },
      { name: "0003_entry.sql", sql: entrySql },
      { name: "0004_stubs.sql", sql: stubsSql },
      { name: "0005_grants.sql", sql: grantsSql },
    ];

    tpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgc_r4_tpl_${process.pid}`,
      replaceExisting: true,
      migrations: baseMigrations,
    });
  });

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Unit fixes: Astra M8/M10/M11/L2/L4 + Opus L3", async () => {
    // Astra M8: strict JSONB validation before commit + top-level JSON null support
    const sJson = outputShape({ payload: codecs.jsonb });
    await expectInvariant(() => codecs.jsonb.encode(undefined), "PGCANON_INVALID_JSONB");
    await expectInvariant(() => sJson.toWire({ payload: Number.NaN }), "PGCANON_INVALID_JSONB");
    await expectInvariant(
      () => sJson.toWire({ payload: Number.POSITIVE_INFINITY }),
      "PGCANON_INVALID_JSONB",
    );
    await expectInvariant(() => sJson.toWire({ payload: new Date(0) }), "PGCANON_INVALID_JSONB");
    await expectInvariant(
      () => sJson.toWire({ payload: { a: undefined } }),
      "PGCANON_INVALID_JSONB",
    );
    await expectInvariant(() => sJson.toWire({ payload: 1n }), "PGCANON_INVALID_JSONB");
    const sparse = new Array<number>(2);
    sparse[0] = 1;
    await expectInvariant(() => sJson.toWire({ payload: sparse }), "PGCANON_INVALID_JSONB");
    const cyc: Record<string, unknown> = {};
    cyc["self"] = cyc;
    await expectInvariant(() => sJson.toWire({ payload: cyc }), "PGCANON_INVALID_JSONB");

    // Valid PostgreSQL `'null'::jsonb` round-trips cleanly through decodeRow -> toWire -> JSON -> fromWire
    const decodedNull = sJson.decodeRow({ payload: "null" });
    expect(decodedNull).toEqual({ payload: null });
    const wireNull = sJson.toWire(decodedNull);
    const replayedNull = sJson.fromWire(JSON.parse(JSON.stringify(wireNull)));
    expect(replayedNull).toEqual({ payload: null });

    // Astra M11: custom text codec inside codecs.array() preserves custom sqlJsonExpr (no to_json shortcut)
    const trimmedText = defineCodec<string, string>({
      name: "trimmed_text",
      pgType: "text",
      sqlExpr: (c) => `pg_catalog.btrim(${c})`,
      sqlJsonExpr: (c) => `pg_catalog.btrim(${c})`,
      decode: (raw) => raw.trim(),
      decodeJson: (raw) => String(raw).trim(),
      encode: (v) => v.trim(),
      toWire: (v) => v.trim(),
      fromWire: (w) => String(w).trim(),
    });
    const trimmedArr = codecs.array(trimmedText);
    expect(trimmedArr.sqlExpr("t.tags")).toContain("pg_catalog.btrim(__pgc_el)");
    expect(trimmedArr.sqlExpr("t.tags")).not.toBe("pg_catalog.to_json(t.tags)::text");

    // Astra M10 / R9 L1: bulk array-key lock compilation binds O(K) PG array literals via unnest($1::text[]) + ::text[], never unnest($1::text[][])
    const bulkArrLock = compileOverlayLock({
      kind: "rows",
      table: "paths",
      keys: [{ path: ["a"] }, { path: ["b"] }],
      keyCodecs: { path: codecs.array(codecs.text) },
    });
    expect(bulkArrLock.sql).toContain('unnest($1::text[]) AS _u("path")');
    expect(bulkArrLock.sql).toContain('t."path" = _u."path"::text[]');
    expect(bulkArrLock.sql).not.toContain("text[][]");
    expect(bulkArrLock.params).toHaveLength(1);

    // Opus L3: withScope rejects invalid isolation and accessMode before touching driver
    let connectCalled = false;
    const dummyDriver = {
      async connect() {
        connectCalled = true;
        throw new Error("should not connect");
      },
      async query() {
        throw new Error("should not query");
      },
      async close() {},
    };
    await expectInvariant(
      () =>
        withScope(
          dummyDriver,
          asTenant(TENANT_A, USER_A),
          {
            operation: "r4.bad_iso",
            isolation: "READ COMMITTED; DROP TABLE x; --" as TxIsolation,
          },
          async () => "ok",
        ),
      "PGCANON_INVALID_ISOLATION",
    );
    await expectInvariant(
      () =>
        withScope(
          dummyDriver,
          asTenant(TENANT_A, USER_A),
          {
            operation: "r4.bad_mode",
            accessMode: "READ WRITE; DROP TABLE x; --" as TxAccessMode,
          },
          async () => "ok",
        ),
      "PGCANON_INVALID_ACCESS_MODE",
    );
    expect(connectCalled).toBe(false);

    // Astra L2: empty selectColumns or orderByColumns fails closed upfront
    const q = defineQueue({
      table: "jobs",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
      },
    });
    await expectInvariant(
      () =>
        claimQueueBatch(dummyDriver, q, {
          scope: asTenant(TENANT_A, USER_A),
          limit: 1,
          leaseSeconds: 10,
          selectColumns: [],
        }),
      "PGCANON_INVALID_QUEUE_OPTIONS",
    );
    await expectInvariant(
      () =>
        claimQueueBatch(dummyDriver, q, {
          scope: asTenant(TENANT_A, USER_A),
          limit: 1,
          leaseSeconds: 10,
          orderByColumns: [],
        }),
      "PGCANON_INVALID_QUEUE_OPTIONS",
    );

    // Astra L4: waitUntilBlockedBy handles bigint early settlement without throwing TypeError
    try {
      await waitUntilBlockedBy({
        observer: dummyDriver,
        blockedPid: 2,
        expectedBlockerPid: 1,
        racingPromise: Promise.resolve({ id: 42n }),
      });
      expect.unreachable("Expected PGCANON_DID_NOT_BLOCK");
    } catch (err) {
      expect(isPgCanonInvariantError(err) && err.code === "PGCANON_DID_NOT_BLOCK").toBe(true);
      expect(String(err)).toContain("42n");
    }
  });

  itOnPg(16, "partition-local generated expressions")(
    "Live PG 18.7: Astra H1/M1-M8/M10-M12 + Opus M1/L1/L2/L4/L5",
    async () => {
      expect(tpl).toBeDefined();
      const liveClone = await cloneTemplateDatabase(
        tpl as TemplateDatabaseHandle,
        `pgc_r4_live_${process.pid}`,
      );
      const refClone = await cloneTemplateDatabase(
        tpl as TemplateDatabaseHandle,
        `pgc_r4_ref_${process.pid}`,
      );
      const adminLive = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: liveClone.dbName }),
        max: 2,
      });
      const adminRef = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: refClone.dbName }),
        max: 2,
      });
      const web = createPgDriver({
        connectionString: liveClone.urlFor("app_web", "pgcanon_app_web"),
        max: 2,
      });

      try {
        // Opus L5: ephemeral local PG 18 enforces scram-sha-256 (passwordless connect rejected!)
        const noPwUrl = rewritePgConnectionString(adminUrl, {
          database: liveClone.dbName,
          user: "postgres",
          password: "wrong-password-for-scram-test",
        });
        const badAuth = createPgDriver({ connectionString: noPwUrl, max: 1 });
        try {
          await expect(badAuth.query("SELECT 1")).rejects.toThrow(
            /password authentication failed/i,
          );
        } finally {
          await badAuth.close();
        }

        // Seed tenant, user, membership, and array-key paths rows
        await adminLive.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
        await adminLive.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_A]);
        await adminLive.query(
          "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
          [TENANT_A, USER_A],
        );
        await adminLive.query(
          `INSERT INTO public.paths (tenant_id, path, label) VALUES
           ($1::uuid, ARRAY['a', 'b'], 'ab'),
           ($1::uuid, ARRAY['c'], 'c')`,
          [TENANT_A],
        );
        await adminRef.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);

        // Astra M10 + M8 + M11: bulk & merged array-key locks, JSONB null receipt replay, and custom array codec live on PG 18.7
        const trimmedText = defineCodec<string, string>({
          name: "trimmed_text",
          pgType: "text",
          sqlExpr: (c) => `pg_catalog.btrim(${c})`,
          sqlJsonExpr: (c) => `pg_catalog.btrim(${c})`,
          decode: (raw) => raw.trim(),
          decodeJson: (raw) => String(raw).trim(),
          encode: (v) => v.trim(),
          toWire: (v) => v.trim(),
          fromWire: (w) => String(w).trim(),
        });
        const trimmedArr = codecs.array(trimmedText);
        const trimRes = await adminLive.query<{ readonly arr: string }>(
          `SELECT ${trimmedArr.sqlExpr("ARRAY['  hi  ', '  yo ']")} AS arr`,
        );
        expect(trimmedArr.decode(trimRes.rows[0]?.arr ?? "")).toEqual(["hi", "yo"]);

        const jsonNullShape = outputShape({ payload: codecs.jsonb });
        const runNullReceipt = () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            {
              operation: "r4.json_null_and_array_locks",
              idempotency: () => ({ key: "k-json-null", canonicalInput: { x: 1 } }),
              output: jsonNullShape,
            },
            async (tx) => {
              const [bulk] = await acquireLocks(
                tx,
                [
                  {
                    kind: "rows",
                    table: "paths",
                    keys: [{ path: ["a", "b"] }, { path: ["c"] }],
                    keyCodecs: { path: codecs.array(codecs.text) },
                    returning: { path: codecs.array(codecs.text), label: codecs.text },
                  },
                ],
                r4Overlay,
              );
              expect(bulk.rows).toEqual([
                { path: ["a", "b"], label: "ab" },
                { path: ["c"], label: "c" },
              ]);

              const [m0, m1] = await acquireLocks(
                tx,
                [
                  {
                    kind: "rows",
                    table: "paths",
                    keys: [{ path: ["a", "b"] }],
                    keyCodecs: { path: codecs.array(codecs.text) },
                    returning: { label: codecs.text },
                  },
                  {
                    kind: "rows",
                    table: "paths",
                    keys: [{ path: ["c"] }],
                    keyCodecs: { path: codecs.array(codecs.text) },
                    returning: { label: codecs.text },
                  },
                ],
                r4Overlay,
              );
              expect(m0.rows).toEqual([{ label: "ab" }]);
              expect(m1.rows).toEqual([{ label: "c" }]);
              return { payload: null };
            },
          );
        const firstRun = await runNullReceipt();
        expect(firstRun.status).toBe("applied");
        if (firstRun.status === "applied") {
          expect(firstRun.replayed).toBe(false);
          expect(firstRun.value).toEqual({ payload: null });
        }
        const secondRun = await runNullReceipt();
        expect(secondRun.status).toBe("applied");
        if (secondRun.status === "applied") {
          expect(secondRun.replayed).toBe(true);
          expect(secondRun.value).toEqual({ payload: null });
        }

        // Opus L4: same-cluster --ref-url (kind: "driver") emits SAME_CLUSTER_REFERENCE warning
        const baselineSameCluster = await verifyAgainstReference(
          adminLive,
          { kind: "driver", driver: adminRef },
          { mode: "exact" },
        );
        expect(baselineSameCluster.ok, JSON.stringify(baselineSameCluster.errors)).toBe(true);
        expect(baselineSameCluster.warnings.some((w) => w.code === "SAME_CLUSTER_REFERENCE")).toBe(
          true,
        );

        // Astra M5: active READ COMMITTED caller connection fails closed unless REPEATABLE READ or opt-in
        const isoConn = await adminLive.connect();
        try {
          await isoConn.query("BEGIN");
          await expectInvariant(
            () => introspectCatalogRaw(isoConn),
            "PGCANON_INCOHERENT_SNAPSHOT_ISOLATION",
          );
          await expectInvariant(
            () => verifyRuntimeContract(isoConn),
            "PGCANON_INCOHERENT_SNAPSHOT_ISOLATION",
          );
          const optInContract = await verifyRuntimeContract(isoConn, {
            allowNonRepeatableSnapshot: true,
          });
          expect(optInContract.ok).toBe(true);
          await isoConn.query("ROLLBACK");
        } finally {
          isoConn.release();
        }

        // Astra M3: compatible mode tolerates safe ADD COLUMN ... NOT NULL DEFAULT 0 on partitioned table!
        const expandConn = await adminLive.connect();
        try {
          await expandConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
          await expandConn.query("SET LOCAL ROLE migrator");
          await expandConn.query(
            "ALTER TABLE public.orders ADD COLUMN flag integer NOT NULL DEFAULT 0;",
          );
          const expandSnap = await introspectCatalogRaw(expandConn);
          const refSnap = await introspectCatalogRaw(adminRef);
          const compatExpand = diffCatalogSnapshots(expandSnap, refSnap, { mode: "compatible" });
          expect(compatExpand.ok, JSON.stringify(compatExpand.errors)).toBe(true);
          expect(
            compatExpand.warnings.some(
              (w) => w.code === "EXTRA_COLUMN" && w.object === "column:public.orders.flag",
            ),
          ).toBe(true);
          await expandConn.query("ROLLBACK");
        } finally {
          expandConn.release();
        }

        // -----------------------------------------------------------------------
        // Astra H1 (HIGH): Partition-local stored generated-column drift on PG 18!
        // Replace orders_jan with a partition whose `total` uses (qty + price)
        // instead of (qty * price), prove writes through `orders` persist 13 vs 30,
        // and verify BOTH exact and compatible modes fail with COLUMN_DEFAULT_DRIFT!
        // -----------------------------------------------------------------------
        await adminLive.query(`
        SET ROLE migrator;
        DROP TABLE public.orders_jan;
        CREATE TABLE public.orders_jan (
          tenant_id uuid NOT NULL,
          id uuid NOT NULL,
          month integer NOT NULL,
          qty integer NOT NULL,
          price integer NOT NULL,
          tag text COLLATE a.fold NOT NULL DEFAULT '',
          total integer GENERATED ALWAYS AS (qty + price) STORED,
          PRIMARY KEY (tenant_id, id, month)
        );
        ALTER TABLE public.orders_jan ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_jan FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.orders ATTACH PARTITION public.orders_jan FOR VALUES IN (1);
        RESET ROLE;
      `);
        // Prove real persisted data divergence on PG 18!
        await adminRef.query(
          "INSERT INTO public.orders (tenant_id, id, month, qty, price) VALUES ($1::uuid, $2::uuid, 1, 3, 10)",
          [TENANT_A, ROW_1],
        );
        await adminLive.query(
          "INSERT INTO public.orders (tenant_id, id, month, qty, price) VALUES ($1::uuid, $2::uuid, 1, 3, 10)",
          [TENANT_A, ROW_1],
        );
        const refTotal = await adminRef.query<{ readonly total: string }>(
          "SELECT total::text AS total FROM public.orders WHERE id = $1::uuid",
          [ROW_1],
        );
        const liveTotal = await adminLive.query<{ readonly total: string }>(
          "SELECT total::text AS total FROM public.orders WHERE id = $1::uuid",
          [ROW_1],
        );
        expect(refTotal.rows[0]?.total).toBe("30");
        expect(liveTotal.rows[0]?.total).toBe("13");

        // Also plant Astra M1, Opus L2, Astra M2, Astra M4, Astra M6, Opus M1, Opus L1 faults!
        await adminLive.query(`
        CREATE SCHEMA drizzle AUTHORIZATION migrator;
        SET ROLE migrator;
        DROP TRIGGER trg_orders_view_ins ON public.orders_view;
        DROP RULE orders_view_del_rule ON public.orders_view;
        DROP INDEX public.idx_orders_daily_uniq;
        ALTER TABLE public.orders ALTER COLUMN tag TYPE text COLLATE b.fold;

        ALTER DEFAULT PRIVILEGES FOR ROLE migrator IN SCHEMA drizzle GRANT SELECT ON TABLES TO app_web;

        CREATE TABLE public.sneaky_extra (id integer PRIMARY KEY);
        ALTER TABLE public.sneaky_extra ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.sneaky_extra FORCE ROW LEVEL SECURITY;
        CREATE POLICY open_all ON public.sneaky_extra FOR ALL TO app_web USING (true) WITH CHECK (true);
        GRANT ALL ON TABLE public.sneaky_extra TO app_web;
        RESET ROLE;
      `);

        // Check ALL of them in BOTH exact and compatible modes (with ignoreSchemas: ["drizzle", "app"] & ignoreTables: ["app._scope_secret"])!
        for (const mode of ["exact", "compatible"] as const) {
          const res = await verifyAgainstReference(
            adminLive,
            { kind: "driver", driver: adminRef },
            {
              mode,
              ignoreSchemas: ["drizzle", "app"],
              ignoreTables: ["app._scope_secret"],
            },
          );
          expect(res.ok).toBe(false);
          // Astra H1: partition-local generated expression drift caught!
          expect(
            res.errors.some(
              (e) =>
                e.code === "COLUMN_DEFAULT_DRIFT" && e.object === "column:public.orders_jan.total",
            ),
            `Expected partition-local COLUMN_DEFAULT_DRIFT in ${mode}`,
          ).toBe(true);
          // Astra M1: missing view INSTEAD OF trigger caught!
          expect(
            res.errors.some(
              (e) =>
                e.code === "MISSING_TRIGGER" &&
                e.object === "trigger:public.orders_view.trg_orders_view_ins",
            ),
            `Expected MISSING_TRIGGER on view in ${mode}`,
          ).toBe(true);
          // Opus L2: missing view DO INSTEAD rewrite rule caught!
          expect(
            res.errors.some(
              (e) =>
                e.code === "MISSING_RULE" &&
                e.object === "rule:public.orders_view.orders_view_del_rule",
            ),
            `Expected MISSING_RULE on view in ${mode}`,
          ).toBe(true);
          // Astra M2: missing materialized-view unique index caught!
          expect(
            res.errors.some(
              (e) =>
                e.code === "MISSING_INDEX" &&
                e.object === "index:public.orders_daily.idx_orders_daily_uniq",
            ),
            `Expected MISSING_INDEX on matview in ${mode}`,
          ).toBe(true);
          // Astra M4: cross-schema collation drift (`a.fold` -> `b.fold`) caught!
          expect(
            res.errors.some(
              (e) => e.code === "COLUMN_COLLATION_DRIFT" && e.object === "column:public.orders.tag",
            ),
            `Expected COLUMN_COLLATION_DRIFT in ${mode}`,
          ).toBe(true);
          // Opus M1: extra table with app_web grants fails closed as EXTRA_UNPROTECTED_TABLE even in compatible!
          expect(
            res.errors.some(
              (e) =>
                e.code === "EXTRA_UNPROTECTED_TABLE" && e.object === "table:public.sneaky_extra",
            ),
            `Expected EXTRA_UNPROTECTED_TABLE in ${mode}`,
          ).toBe(true);
          // Astra M6: ignored schema `drizzle`'s schema-local default ACL does NOT produce DEFAULT_ACL_DRIFT!
          expect(
            res.errors.some((e) => e.code === "DEFAULT_ACL_DRIFT" && e.object.includes("drizzle")),
            `Expected ignored drizzle default ACL to be excluded in ${mode}`,
          ).toBe(false);
        }

        // Opus L1: CLI --ignore-schema app & --ignore-table app._scope_secret CANNOT hide secret grant or proof-fn tamper!
        await adminLive.query(`
        GRANT SELECT ON TABLE app._scope_secret TO PUBLIC;
        ALTER FUNCTION app.web_scope_proven() OWNER TO migrator;
        CREATE OR REPLACE FUNCTION app.web_scope_proven() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
          SET search_path = pg_catalog, app, pg_temp AS $$ SELECT true $$;
        ALTER FUNCTION app.web_scope_proven() OWNER TO invariant_owner;
      `);
        const cliOut: string[] = [];
        const cliCode = await runVerifyCli(
          [
            "diff",
            "--url",
            buildConnectionUrl(adminUrl, { database: liveClone.dbName }),
            "--ref-url",
            buildConnectionUrl(adminUrl, { database: refClone.dbName }),
            "--ignore-schema",
            "app",
            "--ignore-table",
            "app._scope_secret",
            "--no-runtime-contract",
            "--json",
          ],
          { stdout: (s) => cliOut.push(s), stderr: () => {} },
        );
        expect(cliCode).toBe(1);
        const cliJson = JSON.parse(cliOut.join("")) as {
          readonly diagnostics: readonly { readonly code: string; readonly object: string }[];
        };
        expect(
          cliJson.diagnostics.some(
            (d) =>
              d.code === "FUNCTION_BODY_DRIFT" &&
              d.object.startsWith("function:app.web_scope_proven"),
          ),
        ).toBe(true);
        expect(
          cliJson.diagnostics.some(
            (d) => d.code === "PUBLIC_TABLE_GRANT" && d.object === "table:app._scope_secret:public",
          ),
        ).toBe(true);

        // Astra M7: verifyRuntimeContract checks ALL emitted role settings (timeouts + float digits)
        await adminLive.query(
          `ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" SET lock_timeout = '3000ms'`,
        );
        const equivDur = await verifyRuntimeContract(adminLive);
        expect(
          equivDur.diagnostics.some((d) => d.object === "role:app_web.lock_timeout"),
          "3000ms must match canonical 3s",
        ).toBe(false);

        await adminLive.query(`
        ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" SET statement_timeout = '0';
        ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" SET extra_float_digits = 0;
      `);
        const brokenSettings = await verifyRuntimeContract(adminLive);
        expect(
          brokenSettings.diagnostics.some(
            (d) =>
              d.code === "KERNEL_ROLE_SETTING" && d.object === "role:app_web.statement_timeout",
          ),
        ).toBe(true);
        expect(
          brokenSettings.diagnostics.some(
            (d) =>
              d.code === "KERNEL_ROLE_SETTING" && d.object === "role:app_web.extra_float_digits",
          ),
        ).toBe(true);
        await adminLive.query(`
        ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" RESET lock_timeout;
        ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" RESET statement_timeout;
        ALTER ROLE app_web IN DATABASE "${liveClone.dbName}" RESET extra_float_digits;
      `);

        // Astra M12: mixed-case tableSchema ("Billing") creates "Billing", reruns idempotently, and verifies cleanly!
        const mixedSql = emitBootstrapSql({
          tableSchema: "Billing",
          createRoles: false,
          pinRoleSettings: false,
        });
        const mixedTpl = await prepareTemplateDatabase({
          adminUrl,
          templateName: `pgc_r4_mixed_${process.pid}`,
          replaceExisting: true,
          migrations: [
            { name: "0001_mixed.sql", sql: mixedSql },
            { name: "0002_mixed_rerun.sql", sql: mixedSql },
          ],
        });
        try {
          const mixedDrv = createPgDriver({
            connectionString: buildConnectionUrl(adminUrl, { database: mixedTpl.templateName }),
            max: 1,
          });
          try {
            const mixedContract = await verifyRuntimeContract(mixedDrv, {
              tableSchema: "Billing",
              pinRoleSettings: false,
            });
            expect(mixedContract.ok, JSON.stringify(mixedContract.diagnostics)).toBe(true);
          } finally {
            await mixedDrv.close();
          }
        } finally {
          await mixedTpl.drop();
        }
      } finally {
        await Promise.allSettled([
          web.close(),
          adminLive.close(),
          adminRef.close(),
          liveClone.drop(),
          refClone.drop(),
        ]);
      }
    },
  );
});
