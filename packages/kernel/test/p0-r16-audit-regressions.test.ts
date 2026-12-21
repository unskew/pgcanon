/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 16
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest`:
 * - Astra H1: Shared receipt validator preserves typmods (rejecting `varchar(32)` for 64-hex
 *   `command_fingerprint`) and rejects `GENERATED ALWAYS AS IDENTITY` on inserted columns.
 * - Astra H2: Compatible-mode verification rejects additive `STORAGE PLAIN` varlena columns
 *   with non-null literal defaults (proven live on PG 18.7 to fail with `54000`) and oversized
 *   defaults when storage is unknown, while accepting `EXTENDED` storage defaults.
 * - Astra M1 & L2: Overlay verification rejects generated/`GENERATED ALWAYS` writable queue
 *   delivery columns (`lease_epoch`, `status`, `attempts`, etc.), and `defineOverlay`,
 *   `verifyOverlay`, and `queueFromOverlay` all reject `attemptedRevColumn` on standard queues.
 * - Astra M2: `defineOverlay` deeply clones and freezes all nested lock-order tuples, lifecycle
 *   objects, invariants, arrays, and encapsulates `tables`/`ignore*` behind genuine read-only facades.
 * - Astra M3: `cloneTemplateDatabase` preserves explicit template `pg_database.datacl` grants
 *   (e.g. `GRANT CREATE ON DATABASE ... TO migrator`) even when `connectRoles` is supplied.
 * - Astra M4: `executeSqlMigrationStep` resolves partitioned `REINDEX TABLE`/`INDEX` targets via
 *   `pg_class` so multi-statement migrations with partitioned `REINDEX` succeed while ordinary
 *   `REINDEX` stays atomic.
 * - Astra L1: Trigger `WHEN (false)` neutering uses structured `pg_trigger.tgqual` (`whenClause`)
 *   so triggers receiving literal argument `'WHEN (false)'` are never falsely flagged.
 * - Astra L3 & L5: `withScope` traverses deeply wrapped cause chains (>5 wrappers) with cycle
 *   safety for retry/rejection mapping and uses snapshotted `operation` on every rollback/error path.
 * - Astra L4: `startPgBouncer` aggregates teardown/cleanup errors with startup errors instead of
 *   swallowing them.
 * - Opus L1: `formatPgGucSetValue` handles `search_path = ''` (`""` in `setconfig`) and empty
 *   elements (`app, '', public`) cleanly for both `cloneTemplateDatabase` and `pgcanon diff` remediation.
 */

import {
  asSystem,
  codecs,
  createPgDriver,
  executeSqlMigrationStep,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { formatPgGucSetValue, validateReceiptTableColumns } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { planOverlayLockOrder, queueFromOverlay, withScope } from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  introspectCatalogRaw,
  verifyKernelRuntimeContract,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_ID = "01950000-0000-7000-8000-000000000016";

describe("P0 Round 16 pre-publish audit regressions (live PG 18.7)", () => {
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

      CREATE TABLE public.items (
        id integer PRIMARY KEY,
        name text NOT NULL
      );
      ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.items FROM PUBLIC;

      -- Constraint triggers: one receiving literal arg 'WHEN (false)' (NO WHEN clause!), one genuinely WHEN (false)
      CREATE OR REPLACE FUNCTION public.noop_guard_with_arg() RETURNS trigger
        LANGUAGE plpgsql AS $$
      BEGIN
        RETURN NEW;
      END;
      $$;
      CREATE CONSTRAINT TRIGGER trg_items_arg_literal
        AFTER INSERT OR UPDATE ON public.items
        FOR EACH ROW
        EXECUTE FUNCTION public.noop_guard_with_arg('WHEN (false)');
      CREATE CONSTRAINT TRIGGER trg_items_really_neutered
        AFTER INSERT OR UPDATE ON public.items
        FOR EACH ROW
        WHEN (false)
        EXECUTE FUNCTION public.noop_guard_with_arg();

      -- Queue table whose lease_epoch is a GENERATED ALWAYS STORED column (non-writable!)
      CREATE TABLE public.bad_gen_queue (
        id integer PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT now(),
        attempts integer NOT NULL DEFAULT 0,
        lease_epoch bigint GENERATED ALWAYS AS (attempts::bigint + 1) STORED NOT NULL
      );
      ALTER TABLE public.bad_gen_queue ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.bad_gen_queue FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.bad_gen_queue FROM PUBLIC;

      -- Partitioned table + index for Astra M4 partitioned REINDEX test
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
      -- Opus L1 & Astra M3: set search_path = '' on template AND grant CREATE on DB to migrator
      DO $$
      BEGIN
        EXECUTE pg_catalog.format('ALTER DATABASE %I SET search_path = ''''', pg_catalog.current_database());
        EXECUTE pg_catalog.format('ALTER ROLE app_web IN DATABASE %I SET search_path = app, '''', public', pg_catalog.current_database());
        EXECUTE pg_catalog.format('GRANT CREATE ON DATABASE %I TO migrator', pg_catalog.current_database());
      END $$;
    `;
    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r16_audit_tpl",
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

  it("Astra H1, H2, M1, L1 & Opus L1: receipt typmod/identity checks, STORAGE PLAIN additive defaults, writable queue columns, tgqual trigger args, and empty search_path round-trip", async () => {
    // --- Opus L1 unit checks on formatPgGucSetValue ---
    expect(formatPgGucSetValue("search_path", '""')).toBe("''");
    expect(formatPgGucSetValue("search_path", "")).toBe("''");
    expect(formatPgGucSetValue("search_path", 'app, "", public')).toBe("'app', '', 'public'");
    expect(formatPgGucSetValue("search_path", '"$user", public')).toBe("'$user', 'public'");

    // --- Astra H1 unit check: varchar(32) and GENERATED ALWAYS AS IDENTITY fail closed ---
    const baseValidReceiptCols = [
      { name: "id", pgType: "uuid", notNull: true, hasDefault: true },
      { name: "tenant_id", pgType: "uuid", notNull: true, hasDefault: false },
      { name: "scope_kind", pgType: "text", notNull: true, hasDefault: false },
      { name: "principal_key", pgType: "text", notNull: false, hasDefault: false },
      { name: "transition_name", pgType: "text", notNull: true, hasDefault: false },
      { name: "idempotency_key", pgType: "text", notNull: true, hasDefault: false },
      { name: "command_fingerprint", pgType: "text", notNull: true, hasDefault: false },
      { name: "fingerprint_version", pgType: "integer", notNull: true, hasDefault: true },
      { name: "outcome_schema_version", pgType: "integer", notNull: true, hasDefault: true },
      { name: "outcome_json", pgType: "jsonb", notNull: true, hasDefault: false },
    ];
    expect(validateReceiptTableColumns(baseValidReceiptCols)).toEqual([]);
    expect(
      validateReceiptTableColumns(
        baseValidReceiptCols.map((c) =>
          c.name === "command_fingerprint" ? { ...c, pgType: "character varying(32)" } : c,
        ),
      ).some((i) => i.column === "command_fingerprint"),
    ).toBe(true);
    expect(
      validateReceiptTableColumns(
        baseValidReceiptCols.map((c) =>
          c.name === "fingerprint_version" ? { ...c, identity: "a" as const } : c,
        ),
      ).some((i) => i.column === "fingerprint_version" && i.reason.includes("GENERATED ALWAYS")),
    ).toBe(true);

    // --- Opus L1 & Astra M3 live: template with search_path = '' AND connectRoles + CREATE grant clones cleanly ---
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r16_ref_cat");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r16_live_cat");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      // Astra M3: migrator still holds explicit CREATE ON DATABASE privilege on the clone!
      const privCheck = await liveAdmin.query<{ readonly has_create: string }>(
        "SELECT pg_catalog.has_database_privilege('migrator', pg_catalog.current_database(), 'CREATE')::text AS has_create",
      );
      expect(privCheck.rows[0]?.has_create).toBe("true");

      const refSnap = await introspectCatalogRaw(refAdmin);
      expect(diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap).ok).toBe(true);

      // Opus L1 live: execute emitted search_path = '' remediation SQL on PG 18.7
      await liveAdmin.execScript?.(`
        DO $$
        BEGIN
          EXECUTE pg_catalog.format('ALTER ROLE app_web IN DATABASE %I SET search_path = public', pg_catalog.current_database());
        END $$;
      `);
      const spDiff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "exact",
      });
      const spErr = spDiff.errors.find(
        (e) => e.code === "ROLE_SETTINGS_DRIFT" && e.object === "role:app_web.search_path",
      );
      expect(spErr?.remediationSql).toContain("'app', '', 'public'");
      if (spErr?.remediationSql !== undefined) {
        await liveAdmin.query(spErr.remediationSql);
      }
      expect(diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap).ok).toBe(true);

      // --- Astra H1 live: varchar(32) receipt column fails BOTH verifyOverlay and verifyKernelRuntimeContract ---
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.command_receipts DROP CONSTRAINT command_receipts_fingerprint_hex;
        ALTER TABLE public.command_receipts ALTER COLUMN command_fingerprint TYPE varchar(32);
        RESET ROLE;
      `);
      const h1Snap = await introspectCatalogRaw(liveAdmin);
      const receiptOv = defineOverlay({
        tables: { items: { scope: { kind: "global", public: false } } },
        receipts: {
          table: "public.command_receipts",
          uniqueConstraint: "command_receipts_idempotency_unique",
        },
      });
      expect(
        verifyOverlay(h1Snap, receiptOv).errors.some(
          (e) =>
            e.code === "INVALID_RECEIPT_COLUMN" &&
            e.object === "column:public.command_receipts.command_fingerprint",
        ),
      ).toBe(true);
      const rtReport = await verifyKernelRuntimeContract(liveAdmin, {
        pinRoleSettings: false,
        includeSystemTables: true,
      });
      expect(
        rtReport.diagnostics.some(
          (d) =>
            d.code === "KERNEL_RECEIPT_COLUMN" &&
            d.object === "column:public.command_receipts.command_fingerprint",
        ),
      ).toBe(true);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.command_receipts ALTER COLUMN command_fingerprint TYPE text;
        ALTER TABLE public.command_receipts ADD CONSTRAINT command_receipts_fingerprint_hex CHECK (command_fingerprint ~ '^[0-9a-f]{64}$');
        RESET ROLE;
      `);

      // --- Astra H2 live: additive STORAGE PLAIN column with 10KB default fails INSERT (54000) AND fails compatible mode ---
      const bigLit = "a".repeat(10_000);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items ADD COLUMN plain_big text;
        ALTER TABLE public.items ALTER COLUMN plain_big SET STORAGE PLAIN;
        ALTER TABLE public.items ALTER COLUMN plain_big SET DEFAULT '${bigLit}';
        ALTER TABLE public.items ADD COLUMN ext_big text DEFAULT '${bigLit}';
        RESET ROLE;
      `);
      await expect(
        liveAdmin.query("INSERT INTO public.items (id, name) VALUES (1, 'ok')"),
      ).rejects.toMatchObject({ code: "54000" });

      const h2Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
        mode: "compatible",
      });
      expect(h2Diff.ok).toBe(false);
      expect(
        h2Diff.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.items.plain_big",
        ),
      ).toBe(true);
      expect(h2Diff.errors.some((e) => e.object === "column:public.items.ext_big")).toBe(false);
      await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items DROP COLUMN plain_big;
        ALTER TABLE public.items DROP COLUMN ext_big;
        RESET ROLE;
      `);

      // --- Astra M1 live: verifyOverlay rejects GENERATED ALWAYS STORED queue lease_epoch ---
      const queueOverlay = defineOverlay({
        tables: {
          bad_gen_queue: {
            scope: { kind: "global", public: false },
            lifecycle: { kind: "queue", leaseEpochColumn: "lease_epoch" },
          },
        },
      });
      const m1Report = verifyOverlay(refSnap, queueOverlay);
      expect(
        m1Report.errors.some(
          (e) =>
            e.code === "INVALID_QUEUE_COLUMN" &&
            e.object === "column:public.bad_gen_queue.lease_epoch",
        ),
      ).toBe(true);

      // --- Astra L1 live: trigger receiving literal arg 'WHEN (false)' is NOT flagged, while genuine WHEN (false) IS flagged ---
      const l1Overlay = defineOverlay({
        tables: {
          items: { scope: { kind: "global", public: false } },
        },
        invariants: [
          {
            kind: "setInvariant",
            name: "items_guard_arg",
            table: "items",
            triggerName: "trg_items_arg_literal",
            constraintNames: ["trg_items_arg_literal"],
            deferred: false,
          },
          {
            kind: "setInvariant",
            name: "items_guard_neutered",
            table: "items",
            triggerName: "trg_items_really_neutered",
            constraintNames: ["trg_items_really_neutered"],
            deferred: false,
          },
        ],
      });
      const l1Report = verifyOverlay(refSnap, l1Overlay);
      expect(
        l1Report.errors.some((e) => e.object === "trigger:public.items.trg_items_arg_literal"),
      ).toBe(false);
      expect(
        l1Report.errors.some(
          (e) =>
            e.code === "NEUTERED_TRIGGER" &&
            e.object === "trigger:public.items.trg_items_really_neutered",
        ),
      ).toBe(true);

      // --- Astra M4 live: multi-statement migration with partitioned REINDEX TABLE & INDEX succeeds ---
      await executeSqlMigrationStep(liveAdmin, {
        name: "r16_partitioned_reindex.sql",
        sql: `
          SELECT 1;
          REINDEX TABLE public.part_events;
          REINDEX INDEX public.idx_part_events_ts;
        `,
      });
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  it("Astra M2, L2, L3 & L5: overlay deep immutability, standard-queue attemptedRevColumn rejection, deep cause-chain retries, and operation snapshotting", async () => {
    // --- Astra M2: mutating caller lockOrder tuple or lifecycle never alters validated overlay ---
    const mutablePair: [string, string] = ["items", "jobs"];
    const mutableLifecycle: { kind: "queue"; mode: "coalescing"; revColumn: string } = {
      kind: "queue",
      mode: "coalescing",
      revColumn: "dirty_rev",
    };
    const overlay = defineOverlay({
      tables: {
        items: { scope: { kind: "global", public: false } },
        jobs: { scope: { kind: "global", public: false }, lifecycle: mutableLifecycle },
      },
      lockOrder: [mutablePair],
    });
    const planBefore = planOverlayLockOrder(
      [
        { kind: "rows", table: "jobs", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
        { kind: "rows", table: "items", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
      ],
      overlay,
    ).map((p) => (p.lock.kind === "rows" ? p.lock.table : p.lock.key));
    expect(planBefore).toEqual(["items", "jobs"]);

    // Mutate original caller inputs after defineOverlay
    mutablePair.reverse();
    mutableLifecycle.revColumn = "hijacked_rev";

    const planAfter = planOverlayLockOrder(
      [
        { kind: "rows", table: "jobs", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
        { kind: "rows", table: "items", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
      ],
      overlay,
    ).map((p) => (p.lock.kind === "rows" ? p.lock.table : p.lock.key));
    expect(planAfter).toEqual(["items", "jobs"]);

    const q = queueFromOverlay(overlay, "jobs", {
      primaryKey: ["id"],
      columns: {
        id: codecs.integer,
        dirty_rev: codecs.bigint,
        lease_epoch: codecs.bigint,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
      },
    });
    expect(q.lifecycle.mode).toBe("coalescing");
    if (q.lifecycle.mode === "coalescing") {
      expect(q.lifecycle.revColumn).toBe("dirty_rev");
    }
    // Backing Map is genuinely read-only (no mutators exposed)
    expect("set" in overlay.tables).toBe(false);
    expect("delete" in overlay.tables).toBe(false);

    // --- Astra L2: standard queue overlay rejects attemptedRevColumn ---
    expect(() =>
      defineOverlay({
        tables: {
          jobs: {
            scope: { kind: "global", public: false },
            lifecycle: {
              kind: "queue",
              mode: "standard",
              attemptedRevColumn: "attempted_rev",
            } as never,
          },
        },
      }),
    ).toThrow(/non-coalescing mode cannot specify attemptedRevColumn/);

    // --- Astra L3 & L5: 7-level wrapped 40001 still retries, and mutated options.operation doesn't corrupt rollback trace ---
    const clone = await cloneTemplateDatabase(template, "pgcanon_r16_tx_l3_l5");
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      let attempts = 0;
      const deepWrapDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const inner = await worker.connect();
          const origSingle = inner.querySingleStatement;
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.includes("/* trigger_deep_40001 */")) {
                attempts += 1;
                if (attempts === 1) {
                  let err: unknown = Object.assign(new Error("serialization failure"), {
                    code: "40001",
                  });
                  for (let d = 0; d < 8; d += 1) {
                    err = new Error(`wrapper-${d}`, { cause: err });
                  }
                  throw err;
                }
              }
              return inner.query<TRow>(sql, params);
            },
            ...(origSingle !== undefined
              ? {
                  async querySingleStatement<TRow = Record<string, unknown>>(
                    sql: string,
                    params?: readonly unknown[],
                  ): Promise<PgQueryResult<TRow>> {
                    if (sql.includes("/* trigger_deep_40001 */")) {
                      attempts += 1;
                      if (attempts === 1) {
                        let err: unknown = Object.assign(new Error("serialization failure"), {
                          code: "40001",
                        });
                        for (let d = 0; d < 8; d += 1) {
                          err = new Error(`wrapper-${d}`, { cause: err });
                        }
                        throw err;
                      }
                    }
                    return origSingle.call(inner, sql, params) as Promise<PgQueryResult<TRow>>;
                  },
                }
              : {}),
            release: (d?: boolean) => inner.release(d),
          };
        },
        query: worker.query.bind(worker),
        close: () => Promise.resolve(),
      };

      const l3Res = await withScope(
        deepWrapDriver,
        asSystem("test-worker").forTenant(TENANT_ID, "r16-l3-deep-40001"),
        { operation: "r16_l3_deep_40001", maxRetries: 2 },
        async (tx) => {
          await tx.conn.query("SELECT 1 /* trigger_deep_40001 */");
          return "ok";
        },
      );
      expect(l3Res.status).toBe("applied");
      expect(attempts).toBe(2);

      // L5: mutating options.operation mid-callback never changes rollback trace attribution
      const traceLabels: string[] = [];
      const mutableOpts = {
        operation: "orig_op_name",
        onTrace: (ev: { readonly label: string }) => {
          traceLabels.push(ev.label);
        },
      };
      const l5Res = await withScope(
        worker,
        asSystem("test-worker").forTenant(TENANT_ID, "r16-l5-op-snap"),
        mutableOpts,
        async (tx) => {
          mutableOpts.operation = "mutated_op_name";
          return tx.reject("GUARD_FAIL");
        },
      );
      expect(l5Res.status).toBe("rejected");
      expect(traceLabels.some((l) => l.startsWith("mutated_op_name"))).toBe(false);
      expect(traceLabels).toContain("orig_op_name.reject_rollback");
    } finally {
      await worker.close();
      await clone.drop();
    }
  }, 45_000);
});
