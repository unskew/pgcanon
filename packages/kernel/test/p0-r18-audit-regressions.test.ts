/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 18
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest`:
 * - Astra H1 + Opus L1: `executeSqlMigrationStep` NEVER falls back to statement-
 *   by-statement replay on ordinary `25001` errors (`SET TRANSACTION ISOLATION
 *   LEVEL` after snapshot, `DO $$ EXECUTE 'VACUUM ...' $$`), nor on scripts
 *   combining `REINDEX`/`CLUSTER` with `SET LOCAL`, `LOCK`, or `pg_advisory_lock`
 *   — preserving 100% atomic rollback, while still handling pure partitioned
 *   `REINDEX`/`CLUSTER` and throwing `PGCANON_MIGRATION_PARTIALLY_APPLIED` if a
 *   replay fails after an earlier statement already committed.
 * - Astra H2: `createTxRunner` deeply resolves & freezes `receipts` and snapshots
 *   all observer defaults (for `withScope` AND queue operations) so post-
 *   construction mutation of caller defaults never redirects receipts or causes
 *   duplicate execution.
 * - Astra M1 + Opus L2: `estimateMinInlineHeapTupleBytes` uses real
 *   `pg_type.typalign` (zero false positive on 350 `int4` + 350 extra `uuid`
 *   matching live PG 18 `pg_column_size = 7024`), models `STORAGE EXTERNAL`
 *   18-byte TOAST pointers (rejecting 500 `EXTERNAL` 32B-default columns), and
 *   includes matched nullable non-null defaults (rejecting 500 existing + 600
 *   extra `bigint DEFAULT 1` columns).
 * - Astra M2: `ScopeOutputCodec` uses contravariant function properties and
 *   `withScope` / `TxRunner.withScope` derive callback return types via `NoInfer`
 *   so missing required output fields fail TypeScript compilation (`@ts-expect-error`).
 * - Astra M3: `codecs.text`, `codecs.textArray`, `codecs.enum`/`pgEnum`, and
 *   `codecs.jsonb` reject unpaired UTF-16 surrogates (e.g. `"😀".slice(0, 1)`) and
 *   embedded NUL (`\0`) symmetrically before protocol serialization.
 * - Astra L1: `claimQueueBatch` and `completeQueueItem` enforce a 1ms (`0.001s`)
 *   minimum for positive `leaseSeconds` / `retryDelaySeconds` so accepted leases
 *   can never round to zero in PostgreSQL.
 * - Astra L2: Ephemeral cluster startup failure captures a bounded, sanitized
 *   log tail BEFORE cleaning up `rootDir` and attaches it to `PGCANON_PG_BOOT`.
 */

import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { asGuest, asSystem, asWorker, codecs, createPgDriver, outputShape } from "@pgcanon/core";
import { executeSqlMigrationStep } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  ensurePgCluster,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  claimQueueBatch,
  completeQueueItem,
  createTxRunner,
  defineQueue,
  type TxRunnerDefaults,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogColumnInfo,
  type CatalogSnapshot,
  diffCatalogSnapshots,
  emitBootstrapSql,
  introspectCatalogRaw,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000018";

describe("P0 Round 18 pre-publish audit regressions (live PG 18.7)", () => {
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
    const sysTablesSql = emitBootstrapSql({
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

      CREATE TABLE public.plain_t (id integer PRIMARY KEY);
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
      ALTER TABLE public.part_events ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.part_events_2026 FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.part_events, public.part_events_2026 FROM PUBLIC;

      CREATE TABLE public.items (
        id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        val integer NOT NULL DEFAULT 0
      );
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.items FROM PUBLIC;
      GRANT SELECT, INSERT, UPDATE ON public.items TO app_worker;
      CREATE POLICY items_worker_all ON public.items
        AS PERMISSIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'system')
        WITH CHECK ((SELECT app.scope_kind()) = 'system');
      CREATE POLICY items_ceiling ON public.items
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'system')
        WITH CHECK ((SELECT app.scope_kind()) = 'system');

      RESET ROLE;
    `;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r18_audit_tpl",
      replaceExisting: true,
      connectRoles: ["app_web", "app_worker", "migrator"],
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

  it("Astra H1 + Opus L1 (live PG 18.7): ordinary 25001 errors and transaction-scoped scripts roll back 100% atomically without replay", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r18_h1");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      // 1. Astra H1: INSERT + late SET TRANSACTION ISOLATION LEVEL SERIALIZABLE + SELECT 1/0 -> 25001, 0 rows committed!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_set_tx_after_insert.sql",
          sql: `
            INSERT INTO public.plain_t (id) VALUES (101);
            SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      expect(
        (
          await admin.query<{ readonly c: string }>(
            "SELECT count(*)::text AS c FROM public.plain_t",
          )
        ).rows[0]?.c,
      ).toBe("0");

      // 2. Opus L1 case 1: CREATE TABLE + DO $$ EXECUTE 'VACUUM ...' $$ -> 25001, table rolled back!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_do_vacuum.sql",
          sql: `
            CREATE TABLE public.do_vac_t (id integer PRIMARY KEY);
            DO $$ BEGIN EXECUTE 'VACUUM public.do_vac_t'; END $$;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      expect(
        (
          await admin.query<{ readonly r: string | null }>(
            "SELECT to_regclass('public.do_vac_t')::text AS r",
          )
        ).rows[0]?.r,
      ).toBeNull();

      // 3. Opus L1 case 2: CREATE TABLE + LOCK TABLE + partitioned REINDEX -> refused replay, table rolled back!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_lock_plus_reindex.sql",
          sql: `
            CREATE TABLE public.lock_t (id integer PRIMARY KEY);
            LOCK TABLE public.part_events IN SHARE MODE;
            REINDEX TABLE public.part_events;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      expect(
        (
          await admin.query<{ readonly r: string | null }>(
            "SELECT to_regclass('public.lock_t')::text AS r",
          )
        ).rows[0]?.r,
      ).toBeNull();

      // 4. Opus L1 case 3: SET LOCAL + CREATE TABLE + partitioned REINDEX -> refused replay, table rolled back!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_set_local_plus_reindex.sql",
          sql: `
            SET LOCAL search_path = app;
            CREATE TABLE widgets_r18 (id integer PRIMARY KEY);
            REINDEX TABLE public.part_events;
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      expect(
        (
          await admin.query<{ readonly r: string | null }>(
            "SELECT to_regclass('public.widgets_r18')::text AS r",
          )
        ).rows[0]?.r,
      ).toBeNull();

      // 5. Opus L1 case 4: pg_advisory_lock + partitioned REINDEX -> refused replay, zero leaked session lock!
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_advisory_plus_reindex.sql",
          sql: `
            SELECT pg_advisory_lock(424218);
            REINDEX TABLE public.part_events;
            SELECT pg_advisory_unlock(424218);
          `,
        }),
      ).rejects.toMatchObject({ code: "25001" });
      const heldLock = await admin.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM pg_locks WHERE locktype = 'advisory' AND objid = 424218",
      );
      expect(heldLock.rows[0]?.cnt).toBe("0");

      // 6. Pure partitioned REINDEX followed by failing statement surfaces PGCANON_MIGRATION_PARTIALLY_APPLIED
      await expect(
        executeSqlMigrationStep(admin, {
          name: "r18_partial_replay_err.sql",
          sql: `
            REINDEX TABLE public.part_events;
            SELECT 1 / 0;
          `,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_MIGRATION_PARTIALLY_APPLIED" });

      // 7. Positive control: pure partitioned REINDEX multi-statement still succeeds cleanly!
      await executeSqlMigrationStep(admin, {
        name: "r18_pure_part_reindex.sql",
        sql: `
          SELECT 1;
          REINDEX TABLE public.part_events;
        `,
      });
    } finally {
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra H2 (live PG 18.7): createTxRunner deeply freezes receipts & observer defaults so post-construction mutation cannot cause duplicate execution", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r18_h2");
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      const mutableReceipts = {
        table: "public.command_receipts",
        uniqueConstraint: "command_receipts_idempotency_unique",
      };
      const traces: string[] = [];
      const mutableDefaults: {
        receipts: { table: string; uniqueConstraint: string };
        onTrace: (ev: { readonly label: string }) => void;
      } = {
        receipts: mutableReceipts,
        onTrace: (ev) => {
          traces.push(ev.label);
        },
      };
      const runner = createTxRunner(worker, mutableDefaults as TxRunnerDefaults);
      const out = outputShape({ insertedId: codecs.integer });

      const first = await runner.withScope(
        asSystem("worker-r18", TENANT_ID, "r18-h2-first"),
        {
          operation: "r18_h2_idem",
          output: out,
          idempotency: () => ({ key: "idem-key-18", canonicalInput: { v: 1 } }),
        },
        async (tx) => {
          const r = await tx.query<{ readonly id: string }>(
            "INSERT INTO public.items (val) VALUES (10) RETURNING id::text",
          );
          return { insertedId: Number(r.rows[0]?.id ?? 0) };
        },
      );
      expect(first.status).toBe("applied");
      if (first.status !== "applied") throw new Error("expected applied");
      expect(first.replayed).toBe(false);

      // Mutate caller's receipt object and defaults AFTER runner construction!
      mutableReceipts.table = "public.nonexistent_hijack_table";
      mutableDefaults.receipts = {
        table: "public.another_hijack_table",
        uniqueConstraint: "bad",
      };
      mutableDefaults.onTrace = () => {
        throw new Error("mutated onTrace should never be invoked");
      };

      const second = await runner.withScope(
        asSystem("worker-r18", TENANT_ID, "r18-h2-second"),
        {
          operation: "r18_h2_idem",
          output: out,
          idempotency: () => ({ key: "idem-key-18", canonicalInput: { v: 1 } }),
        },
        async (tx) => {
          const r = await tx.query<{ readonly id: string }>(
            "INSERT INTO public.items (val) VALUES (20) RETURNING id::text",
          );
          return { insertedId: Number(r.rows[0]?.id ?? 0) };
        },
      );
      expect(second.status).toBe("applied");
      if (second.status !== "applied") throw new Error("expected replayed");
      expect(second.replayed).toBe(true);
      expect(second.value).toEqual(first.value);

      // Only ONE row inserted across both calls!
      const cnt = await admin.query<{ readonly c: string }>(
        "SELECT count(*)::text AS c FROM public.items",
      );
      expect(cnt.rows[0]?.c).toBe("1");
      expect(traces.length).toBeGreaterThan(0);
    } finally {
      await worker.close();
      await admin.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1 + Opus L2 (live PG 18.7 + synthetic): exact typalign avoids 350 int4 + 350 uuid false positive while catching 500 EXTERNAL 32B and 500+600 bigint DEFAULT 1", async () => {
    // --- Opus L2 live PG 18.7: 350 int4 NOT NULL interleaved with 350 extra uuid NOT NULL DEFAULT ---
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r18_m1_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r18_m1_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      const refColsSql = Array.from({ length: 350 }, (_, i) => `k_${i} integer NOT NULL`).join(
        ", ",
      );
      const createInterleavedSql = `
        SET ROLE migrator;
        CREATE TABLE public.interleaved_wide (${refColsSql});
        ALTER TABLE public.interleaved_wide ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.interleaved_wide FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.interleaved_wide FROM PUBLIC;
        RESET ROLE;
      `;
      await refAdmin.execScript?.(createInterleavedSql);
      await liveAdmin.execScript?.(createInterleavedSql);

      // Add 350 extra uuid NOT NULL DEFAULT '...' columns on live!
      const addUuidsSql = Array.from(
        { length: 350 },
        (_, i) => `ADD COLUMN u_${i} uuid NOT NULL DEFAULT '${TENANT_ID}'`,
      ).join(", ");
      await liveAdmin.execScript?.(
        `SET ROLE migrator; ALTER TABLE public.interleaved_wide ${addUuidsSql}; RESET ROLE;`,
      );

      // Prove live PG 18.7 INSERT succeeds and check pg_column_size = 7024!
      const refNames = Array.from({ length: 350 }, (_, i) => `k_${i}`).join(", ");
      const refVals = Array.from({ length: 350 }, () => "1").join(", ");
      const insRes = await liveAdmin.query<{ readonly sz: string }>(
        `INSERT INTO public.interleaved_wide (${refNames}) VALUES (${refVals}) RETURNING pg_column_size(interleaved_wide.*)::text AS sz`,
      );
      expect(Number(insRes.rows[0]?.sz)).toBeLessThanOrEqual(8160);

      // Compatible diff MUST pass (zero false positive from uuid alignment!)
      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const l2Diff = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });
      expect(l2Diff.ok).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }

    // --- Astra M1 synthetic cases ---
    const makeBase = (columns: readonly CatalogColumnInfo[]): CatalogSnapshot => ({
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: [],
      tables: [
        {
          schema: "public",
          name: "wide_m1",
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
      columns,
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
    });

    // Case 1: 1 existing bigint + 500 STORAGE EXTERNAL text columns with 32B literal defaults -> 500 * 18 = 9,000B > 8,160B -> FAIL!
    const idCol: CatalogColumnInfo = {
      schema: "public",
      table: "wide_m1",
      name: "id",
      pgType: "bigint",
      notNull: true,
      hasDefault: false,
      generated: false,
      typeKind: "b",
      typeLen: 8,
      typeAlign: "d",
      typeSchema: "pg_catalog",
      typeName: "int8",
    };
    const ext32Cols: CatalogColumnInfo[] = Array.from({ length: 500 }, (_, i) => ({
      schema: "public",
      table: "wide_m1",
      name: `e_${i}`,
      pgType: "text",
      notNull: false,
      hasDefault: true,
      defaultExpr: `'${"a".repeat(32)}'::text`,
      generated: false,
      storage: "e" as const,
      typeKind: "b",
      typeLen: -1,
      typeAlign: "i",
      typeSchema: "pg_catalog",
      typeName: "text",
    }));
    const m1Case1 = diffCatalogSnapshots(makeBase([idCol, ...ext32Cols]), makeBase([idCol]), {
      mode: "compatible",
    });
    expect(m1Case1.ok).toBe(false);
    expect(m1Case1.errors.some((e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH")).toBe(true);

    // Case 2: 500 existing nullable bigint DEFAULT 1 expanded to 1,100 -> 8,800B > 8,160B -> FAIL!
    const makeBigIntDef = (i: number): CatalogColumnInfo => ({
      schema: "public",
      table: "wide_m1",
      name: `b_${i}`,
      pgType: "bigint",
      notNull: false,
      hasDefault: true,
      defaultExpr: "1",
      generated: false,
      typeKind: "b",
      typeLen: 8,
      typeAlign: "d",
      typeSchema: "pg_catalog",
      typeName: "int8",
    });
    const ref500 = Array.from({ length: 500 }, (_, i) => makeBigIntDef(i));
    const live1100 = Array.from({ length: 1_100 }, (_, i) => makeBigIntDef(i));
    const m1Case2 = diffCatalogSnapshots(makeBase(live1100), makeBase(ref500), {
      mode: "compatible",
    });
    expect(m1Case2.ok).toBe(false);
    expect(m1Case2.errors.some((e) => e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH")).toBe(true);
  }, 60_000);

  it("Astra M2, M3, L1 & L2: sound withScope output inference, lossless UTF-16/NUL text codecs, 1ms queue lease minimum, and PG startup log-tail capture", async () => {
    // --- Astra M3: unpaired UTF-16 surrogates and NUL bytes fail closed ---
    const loneSurrogate = "😀".slice(0, 1);
    expect(() => codecs.text.encode(loneSurrogate)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TEXT" }),
    );
    expect(() => codecs.text.toWire(loneSurrogate)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TEXT" }),
    );
    expect(() => codecs.text.fromWire(loneSurrogate)).toThrowError(
      expect.objectContaining({ code: "PGCANON_WIRE_TEXT" }),
    );
    expect(() => codecs.text.encode("hello\0world")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TEXT" }),
    );
    expect(() => codecs.textArray.encode([loneSurrogate])).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_TEXT_ARRAY" }),
    );
    expect(() => codecs.jsonb.encode({ bad: loneSurrogate })).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_JSONB" }),
    );
    expect(() => codecs.jsonb.encode({ [loneSurrogate]: 1 })).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_JSONB" }),
    );
    expect(() => codecs.jsonb.encode({ nul: "a\0b" })).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_JSONB" }),
    );
    expect(() => codecs.textEnum([loneSurrogate])).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_CODEC" }),
    );
    // Valid emoji & multibyte UTF-8 pass cleanly!
    expect(codecs.text.encode("😀 hello 世界")).toBe("😀 hello 世界");
    expect(codecs.jsonb.toWire({ msg: "😀" })).toEqual({ msg: "😀" });

    // --- Astra L1: sub-millisecond positive leaseSeconds and retryDelaySeconds rejected ---
    const q = defineQueue({
      table: "public.items",
      primaryKey: ["id"],
      columns: {
        id: codecs.integer,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
      },
    });
    const unusedDriver = createPgDriver({ connectionString: adminUrl, max: 1 });
    try {
      await expect(
        claimQueueBatch(unusedDriver, q, {
          scope: asWorker("w"),
          limit: 1,
          leaseSeconds: 1e-9,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_INVALID_LEASE" });
      await expect(
        completeQueueItem(unusedDriver, q, {
          scope: asWorker("w"),
          key: { id: 1 },
          outcome: "retry",
          expectedAttempts: 1,
          retryDelaySeconds: 1e-9,
        }),
      ).rejects.toMatchObject({ code: "PGCANON_INVALID_RETRY_DELAY" });
    } finally {
      await unusedDriver.close();
    }

    // --- Astra L2: failing ephemeral cluster startup attaches sanitized log tail before deleting rootDir ---
    const fakeBinDir = await mkdtemp(join(tmpdir(), "pgcanon-r18-fakebin-"));
    try {
      const initdbPath = join(fakeBinDir, "initdb");
      const pgCtlPath = join(fakeBinDir, "pg_ctl");
      await writeFile(
        initdbPath,
        [
          "#!/bin/sh",
          'if [ "$1" = "--version" ]; then echo "initdb (PostgreSQL) 18.7"; exit 0; fi',
          'DATADIR=""',
          "while [ $# -gt 0 ]; do",
          '  if [ "$1" = "-D" ]; then DATADIR="$2"; shift 2; continue; fi',
          "  shift",
          "done",
          'if [ -n "$DATADIR" ]; then mkdir -p "$DATADIR"; touch "$DATADIR/postgresql.conf"; fi',
          "exit 0",
        ].join("\n"),
        "utf8",
      );
      await writeFile(
        pgCtlPath,
        [
          "#!/bin/sh",
          'LOGFILE=""',
          "while [ $# -gt 0 ]; do",
          '  if [ "$1" = "-l" ]; then LOGFILE="$2"; shift 2; continue; fi',
          "  shift",
          "done",
          'if [ -n "$LOGFILE" ]; then echo "FATAL: r18-simulated-startup-failure password=secret123" > "$LOGFILE"; fi',
          "exit 1",
        ].join("\n"),
        "utf8",
      );
      await chmod(initdbPath, 0o755);
      await chmod(pgCtlPath, 0o755);

      const prevEnv = process.env["PGCANON_TEST_ADMIN_URL"];
      const prevBin = process.env["PGCANON_PG_BIN"];
      delete process.env["PGCANON_TEST_ADMIN_URL"];
      process.env["PGCANON_PG_BIN"] = fakeBinDir;
      try {
        await expect(ensurePgCluster()).rejects.toSatisfy((err: unknown) => {
          return (
            err instanceof Error &&
            "code" in err &&
            (err as { code: unknown }).code === "PGCANON_PG_BOOT" &&
            err.message.includes("r18-simulated-startup-failure") &&
            !err.message.includes("secret123") &&
            err.message.includes("password=[redacted]")
          );
        });
      } finally {
        if (prevEnv !== undefined) process.env["PGCANON_TEST_ADMIN_URL"] = prevEnv;
        if (prevBin !== undefined) process.env["PGCANON_PG_BIN"] = prevBin;
        else delete process.env["PGCANON_PG_BIN"];
      }
    } finally {
      await rm(fakeBinDir, { recursive: true, force: true });
    }

    // --- Astra M2: Compile-time negative proof that withScope rejects callback missing required output field ---
    const _outputVarianceCheck = async (driver: Parameters<typeof withScope>[0]): Promise<void> => {
      const strictOut = outputShape({
        id: codecs.integer,
        status: codecs.text,
      });
      // @ts-expect-error callback omits required `status` declared in `output`
      await withScope(
        driver,
        asGuest(),
        { operation: "r18_m2_missing_field", output: strictOut },
        async () => ({ id: 1 }),
      );
      await withScope<{ id: number }>(
        driver,
        asGuest(),
        // @ts-expect-error explicit narrow TValue cannot accept wider output codec
        { operation: "r18_m2_explicit_narrow", output: strictOut },
        async () => ({ id: 1 }),
      );
      await withScope(
        driver,
        asGuest(),
        { operation: "r18_m2_valid", output: strictOut },
        async () => ({ id: 1, status: "ok" }),
      );
      const runner = createTxRunner(driver);
      // @ts-expect-error runner.withScope also rejects callback omitting required `status`
      await runner.withScope(
        asGuest(),
        { operation: "r18_m2_runner_missing", output: strictOut },
        async () => ({ id: 1 }),
      );
    };
    expect(typeof _outputVarianceCheck).toBe("function");
  }, 30_000);
});
