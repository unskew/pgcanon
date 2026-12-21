/**
 * Round 13 pre-publish audit regression tests covering EVERY hard defect found by
 * GPT-6.3-Astra xhigh (H1, M1–M6, L1–L3) and Claude Opus xhigh (M1, L1) against
 * live PostgreSQL 18.7 and deterministic concurrency/timer tests.
 */

import {
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonInvariantError,
  nullableField,
  type PgConnection,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";
import { claimQueueBatch, completeQueueItem, defineQueue, withScope } from "@pgcanon/tx";
import {
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "01960000-0000-7000-8000-00000000d001";
const USER_A = "01960000-0000-7000-8000-00000000d002";

describe("Round 13 pre-publish audit regressions (live PG 18.7 + unit)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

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
    const domainSql = `
      CREATE SCHEMA audit AUTHORIZATION migrator;
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      CREATE TABLE public.users (id uuid PRIMARY KEY);
      CREATE TABLE public.tenant_members (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL REFERENCES public.users(id),
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );
      CREATE TABLE public.accounts (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        code varchar(32),
        blob bytea,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.orders (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        account_id bigint NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id, created_at)
      ) PARTITION BY RANGE (created_at);
      CREATE TABLE public.orders_2026 PARTITION OF public.orders
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      CREATE TABLE public.orders_default PARTITION OF public.orders DEFAULT;
      CREATE TABLE public.invoices (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        account_id bigint NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE audit.log (
        tenant_id uuid NOT NULL,
        id bigint NOT NULL,
        account_id bigint NOT NULL,
        PRIMARY KEY (tenant_id, id),
        CONSTRAINT log_account_fkey FOREIGN KEY (tenant_id, account_id)
          REFERENCES public.accounts (tenant_id, id) ON DELETE CASCADE
      );

      CREATE TABLE public.tile_queue (
        rx integer NOT NULL,
        ry integer NOT NULL,
        dirty_rev bigint NOT NULL DEFAULT 1,
        attempted_rev bigint,
        lease_epoch bigint NOT NULL DEFAULT 0,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (rx, ry)
      );
      CREATE TABLE public.tile_queue_no_attrev (
        rx integer NOT NULL,
        ry integer NOT NULL,
        dirty_rev bigint NOT NULL DEFAULT 1,
        lease_epoch bigint NOT NULL DEFAULT 0,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (rx, ry)
      );

      DO $$
      DECLARE t text;
      BEGIN
        FOREACH t IN ARRAY ARRAY[
          'public.tenants', 'public.users', 'public.tenant_members',
          'public.accounts', 'public.orders', 'public.orders_2026', 'public.orders_default',
          'public.invoices', 'audit.log', 'public.tile_queue', 'public.tile_queue_no_attrev'
        ] LOOP
          EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
          EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
          EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', t);
        END LOOP;
      END $$;

      GRANT SELECT, INSERT, UPDATE, DELETE ON public.accounts, public.invoices TO app_web;
      CREATE POLICY accounts_ceil ON public.accounts AS RESTRICTIVE FOR ALL TO app_web
        USING (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id())
        WITH CHECK (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id());
      CREATE POLICY accounts_allow ON public.accounts FOR ALL TO app_web USING (true) WITH CHECK (true);

      GRANT SELECT ON public.tile_queue, public.tile_queue_no_attrev TO app_worker;
      GRANT UPDATE (status, attempts, attempted_rev, lease_epoch, available_at, updated_at)
        ON public.tile_queue TO app_worker;
      GRANT UPDATE (status, attempts, lease_epoch, available_at, updated_at)
        ON public.tile_queue_no_attrev TO app_worker;
      CREATE POLICY tq_ceil ON public.tile_queue AS RESTRICTIVE FOR ALL TO app_worker
        USING (app.scope_kind() = 'worker') WITH CHECK (app.scope_kind() = 'worker');
      CREATE POLICY tq_allow ON public.tile_queue FOR ALL TO app_worker USING (true) WITH CHECK (true);
      CREATE POLICY tqn_ceil ON public.tile_queue_no_attrev AS RESTRICTIVE FOR ALL TO app_worker
        USING (app.scope_kind() = 'worker') WITH CHECK (app.scope_kind() = 'worker');
      CREATE POLICY tqn_allow ON public.tile_queue_no_attrev FOR ALL TO app_worker USING (true) WITH CHECK (true);
      RESET ROLE;
    `;
    const entrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });

    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r13_tpl",
      replaceExisting: true,
      migrations: [
        { name: "0001_bootstrap.sql", sql: bootstrapSql },
        { name: "0002_domain.sql", sql: domainSql },
        { name: "0003_entries.sql", sql: entrySql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await template?.drop();
  });

  itOnPg(18, "NOT ENFORCED constraints")(
    "Astra H1, M3, M4, M5, M6, L1 & Opus M1, L1: unified FK TRUNCATE-CASCADE closure, ignore-schema parity, replica identity, bounded indexes, identity capacity, and precision timestamps (live PG 18.7)",
    async () => {
      const refClone = await cloneTemplateDatabase(template, "pgcanon_r13_ref_cat");
      const liveClone = await cloneTemplateDatabase(template, "pgcanon_r13_live_cat");
      const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
      const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

      try {
        const refSnap = await introspectCatalogRaw(refAdmin);

        // --- Astra M6 + Opus M1: Identical catalogs with --ignore-schema / --ignore-table MUST pass ---
        const identicalLive = await introspectCatalogRaw(liveAdmin);
        for (const mode of ["exact", "compatible"] as const) {
          const ignSchema = diffCatalogSnapshots(identicalLive, refSnap, {
            mode,
            ignoreSchemas: ["audit"],
          });
          expect(ignSchema.errors).toEqual([]);
          expect(ignSchema.ok).toBe(true);

          const ignTable = diffCatalogSnapshots(identicalLive, refSnap, {
            mode,
            ignoreTables: ["audit.log"],
          });
          expect(ignTable.errors).toEqual([]);
          expect(ignTable.ok).toBe(true);
        }

        // --- Astra H1: NOT ENFORCED FK between two matched tables expands TRUNCATE CASCADE ---
        await liveAdmin.execScript?.(`
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.accounts (tenant_id, id) VALUES ('${TENANT_A}', 1);
        INSERT INTO public.invoices (tenant_id, id, account_id) VALUES ('${TENANT_A}', 10, 1);
        SET ROLE migrator;
        ALTER TABLE public.invoices ADD CONSTRAINT inv_acc_not_enforced_fkey
          FOREIGN KEY (tenant_id, account_id) REFERENCES public.accounts (tenant_id, id) NOT ENFORCED;
        RESET ROLE;
      `);
        // Live PG 18 proof: TRUNCATE public.accounts CASCADE empties public.invoices too!
        const truncConn = await liveAdmin.connect();
        try {
          await truncConn.query("BEGIN");
          await truncConn.query("TRUNCATE public.accounts CASCADE");
          const remaining = await truncConn.query<{ readonly c: string }>(
            "SELECT count(*)::text AS c FROM public.invoices",
          );
          expect(remaining.rows[0]?.c).toBe("0");
          await truncConn.query("ROLLBACK");
        } finally {
          truncConn.release(false);
        }
        const h1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(h1Diff.ok).toBe(false);
        expect(
          h1Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.invoices.inv_acc_not_enforced_fkey",
          ),
        ).toBe(true);
        await liveAdmin.execScript?.(
          "SET ROLE migrator; ALTER TABLE public.invoices DROP CONSTRAINT inv_acc_not_enforced_fkey; RESET ROLE;",
        );

        // --- Opus L1: Local NOT ENFORCED FK on an extra partition targeting a matched table fails closed ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.orders_2027 PARTITION OF public.orders
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.orders_2027 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_2027 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_2027 FROM PUBLIC;
        ALTER TABLE public.orders_2027 ADD CONSTRAINT orders_2027_acc_ne_fkey
          FOREIGN KEY (tenant_id, account_id) REFERENCES public.accounts (tenant_id, id) NOT ENFORCED;
        RESET ROLE;
      `);
        const opusL1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(opusL1Diff.ok).toBe(false);
        expect(
          opusL1Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.orders_2027.orders_2027_acc_ne_fkey",
          ),
        ).toBe(true);
        await liveAdmin.execScript?.(
          "SET ROLE migrator; DROP TABLE public.orders_2027; RESET ROLE;",
        );

        // --- Astra M3: Replica identity drift on tables, partitions, and REPLICA IDENTITY USING INDEX ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.accounts REPLICA IDENTITY NOTHING;
        ALTER TABLE public.orders_2026 REPLICA IDENTITY FULL;
        ALTER TABLE public.invoices REPLICA IDENTITY USING INDEX invoices_pkey;
        RESET ROLE;
      `);
        const m3Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "exact",
        });
        expect(m3Diff.ok).toBe(false);
        expect(
          m3Diff.errors.some(
            (e) => e.code === "REPLICA_IDENTITY_DRIFT" && e.object === "table:public.accounts",
          ),
        ).toBe(true);
        expect(
          m3Diff.errors.some(
            (e) =>
              e.code === "PARTITION_REPLICA_IDENTITY_DRIFT" &&
              e.object === "partition:public.orders_2026",
          ),
        ).toBe(true);
        expect(
          m3Diff.errors.some(
            (e) =>
              e.code === "INDEX_REPLICA_IDENTITY_DRIFT" &&
              e.object === "index:public.invoices.invoices_pkey",
          ),
        ).toBe(true);
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.accounts REPLICA IDENTITY DEFAULT;
        ALTER TABLE public.orders_2026 REPLICA IDENTITY DEFAULT;
        ALTER TABLE public.invoices REPLICA IDENTITY DEFAULT;
        RESET ROLE;
      `);

        // --- Astra M4: Unbounded extra btree index (bytea / INCLUDE bytea) fails compatible; bounded passes ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE INDEX idx_acc_blob ON public.accounts (blob);
        CREATE INDEX idx_acc_id_inc_blob ON public.accounts (id) INCLUDE (blob);
        CREATE INDEX idx_acc_code_bounded ON public.accounts (code);
        RESET ROLE;
      `);
        const m4Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(m4Diff.ok).toBe(false);
        expect(
          m4Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
              e.object === "index:public.accounts.idx_acc_blob",
          ),
        ).toBe(true);
        expect(
          m4Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
              e.object === "index:public.accounts.idx_acc_id_inc_blob",
          ),
        ).toBe(true);
        expect(
          m4Diff.errors.some((e) => e.object === "index:public.accounts.idx_acc_code_bounded"),
        ).toBe(false);
        expect(
          m4Diff.warnings.some(
            (w) =>
              w.code === "EXTRA_INDEX" && w.object === "index:public.accounts.idx_acc_code_bounded",
          ),
        ).toBe(true);
        await liveAdmin.execScript?.(
          "SET ROLE migrator; DROP INDEX public.idx_acc_blob, public.idx_acc_id_inc_blob, public.idx_acc_code_bounded; RESET ROLE;",
        );

        // --- Astra M5 & L1: Bounded/exhaustible identity sequence fails; high-capacity identity & precision timestamps pass ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.invoices
          ADD COLUMN tiny_id integer GENERATED ALWAYS AS IDENTITY (START WITH 2 MINVALUE 1 MAXVALUE 2 NO CYCLE),
          ADD COLUMN big_id bigint GENERATED ALWAYS AS IDENTITY,
          ADD COLUMN ts_ms timestamp(3) with time zone NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
          ADD COLUMN t_ms time(3) without time zone NOT NULL DEFAULT LOCALTIME(3);
        RESET ROLE;
      `);
        const m5L1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(m5L1Diff.ok).toBe(false);
        expect(
          m5L1Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
              e.object === "column:public.invoices.tiny_id",
          ),
        ).toBe(true);
        for (const safeCol of ["big_id", "ts_ms", "t_ms"]) {
          expect(
            m5L1Diff.errors.some((e) => e.object === `column:public.invoices.${safeCol}`),
          ).toBe(false);
          expect(
            m5L1Diff.warnings.some(
              (w) => w.code === "EXTRA_COLUMN" && w.object === `column:public.invoices.${safeCol}`,
            ),
          ).toBe(true);
        }
      } finally {
        await Promise.allSettled([refAdmin.close(), liveAdmin.close()]);
        await Promise.allSettled([refClone.drop(), liveClone.drop()]);
      }
    },
    60_000,
  );

  it("Astra M1, M2, L2, L3: mutable options cannot skip receipt, JSONB key-order parity on initial vs replay, coalescing revision-aware attempt recovery after crash, and zero leaked timers in waitUntilBlockedBy (live PG 18.7)", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r13_tx_clone");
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
      await admin.execScript?.(`
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.users (id) VALUES ('${USER_A}');
        INSERT INTO public.tenant_members (tenant_id, user_id, role)
          VALUES ('${TENANT_A}', '${USER_A}', 'admin');
      `);

      // --- Astra M1 + L2: Mutating caller `options` mid-body cannot skip receipt; initial return matches PG JSONB key order ---
      // PostgreSQL JSONB orders keys by length first, then lexicographically (`"a"` before `"long_key"`).
      const orderedEntriesCodec = defineCodec<
        readonly (readonly [string, number])[],
        Readonly<Record<string, number>>
      >({
        name: "r13_ordered_entries",
        pgType: "jsonb",
        sqlExpr: (c) => `${c}::text`,
        sqlJsonExpr: (c) => c,
        decode: (r) => Object.entries(JSON.parse(String(r)) as Record<string, number>),
        decodeJson: (r) => Object.entries(r as Record<string, number>),
        encode: (entries) => JSON.stringify(Object.fromEntries(entries)),
        toWire: (entries) => Object.fromEntries(entries),
        fromWire: (wire) => Object.entries(wire as Record<string, number>),
      });

      const mutableOpts: {
        operation: string;
        output: typeof orderedEntriesCodec;
        idempotency: () => {
          readonly key: string;
          readonly canonicalInput: { readonly n: number };
        };
      } = {
        operation: "r13_m1_l2_keyed",
        output: orderedEntriesCodec,
        idempotency: () => ({ key: "idem-r13-m1-l2", canonicalInput: { n: 1 } }),
      };

      const first = await withScope(web, asTenant(TENANT_A, USER_A), mutableOpts, async (tx) => {
        // Mutate caller's shared options object mid-flight, deleting `output` and `idempotency`!
        delete (mutableOpts as { output?: unknown }).output;
        delete (mutableOpts as { idempotency?: unknown }).idempotency;
        await tx.query("INSERT INTO public.accounts (tenant_id, id) VALUES ($1::uuid, 77)", [
          TENANT_A,
        ]);
        // Return keys in reverse JSONB order (`long_key` before `a`)
        return [
          ["long_key", 1],
          ["a", 2],
        ] as const;
      });
      expect(first.status).toBe("applied");

      // Receipt MUST have been written despite options mutation, and replay MUST match key order identically!
      const replay = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r13_m1_l2_keyed",
          output: orderedEntriesCodec,
          idempotency: () => ({ key: "idem-r13-m1-l2", canonicalInput: { n: 1 } }),
        },
        async () => {
          throw new Error("must replay from persisted receipt");
        },
      );
      expect(replay.status).toBe("applied");
      if (first.status === "applied" && replay.status === "applied") {
        expect(replay.replayed).toBe(true);
        // Both initial and replay MUST decode PG JSONB's key order (`"a"` before `"long_key"`)!
        expect(first.value).toEqual([
          ["a", 2],
          ["long_key", 1],
        ]);
        expect(first.value).toEqual(replay.value);
      }

      // --- Astra M2: Coalescing queue revision-aware attempt budgeting after crash on maxAttempts ---
      const tileQueue = defineQueue({
        table: "tile_queue",
        primaryKey: ["rx", "ry"] as const,
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          rx: codecs.integer,
          ry: codecs.integer,
          dirty_rev: codecs.bigint,
          attempted_rev: nullableField(codecs.bigint),
          lease_epoch: codecs.bigint,
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
          updated_at: codecs.timestamptz,
        },
      });

      // Queue without attempted_rev fails closed when maxAttempts is requested
      const tileQueueNoAttRev = defineQueue({
        table: "tile_queue_no_attrev",
        primaryKey: ["rx", "ry"] as const,
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          rx: codecs.integer,
          ry: codecs.integer,
          dirty_rev: codecs.bigint,
          lease_epoch: codecs.bigint,
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
          updated_at: codecs.timestamptz,
        },
      });
      await expect(
        claimQueueBatch(worker, tileQueueNoAttRev, {
          scope: asWorker("w"),
          limit: 1,
          leaseSeconds: 30,
          maxAttempts: 3,
        }),
      ).rejects.toSatisfy(
        (e: unknown) =>
          isPgCanonInvariantError(e) && e.code === "PGCANON_COALESCING_REQUIRES_ATTEMPTED_REV",
      );

      // Reproduce Astra M2 exact schedule on live PG 18.7:
      // Row starts at rev 7, attempts 2, attempted_rev 7, expired lease (maxAttempts = 3).
      await admin.execScript?.(`
        INSERT INTO public.tile_queue (rx, ry, dirty_rev, attempted_rev, lease_epoch, status, attempts, available_at)
        VALUES (1, 2, 7, 7, 2, 'processing', 2, now() - interval '10 seconds');
      `);

      // 1. Final permitted claim of rev 7 -> attempts becomes 3, lease_epoch becomes 3
      const claimRev7 = await claimQueueBatch(worker, tileQueue, {
        scope: asWorker("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 3,
      });
      expect(claimRev7.items).toHaveLength(1);
      expect(claimRev7.items[0]?.row.dirty_rev).toBe(7n);
      expect(claimRev7.items[0]?.row.attempts).toBe(3);
      expect(claimRev7.items[0]?.row.attempted_rev).toBe(7n);
      expect(claimRev7.items[0]?.row.lease_epoch).toBe(3n);

      // 2. New write arrives -> increments dirty_rev to 8 WITHOUT resetting attempts (still 3!)
      //    and worker crashes (no completeCoalescingItem) -> lease expires!
      await admin.execScript?.(`
        UPDATE public.tile_queue
           SET dirty_rev = dirty_rev + 1,
               available_at = now() - interval '5 seconds'
         WHERE rx = 1 AND ry = 2;
      `);

      // 3. Subsequent claim MUST NOT strand rev 8: claims rev 8 with fresh attempts = 1, attempted_rev = 8, lease_epoch = 4!
      const claimRev8 = await claimQueueBatch(worker, tileQueue, {
        scope: asWorker("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 3,
      });
      expect(claimRev8.items).toHaveLength(1);
      expect(claimRev8.items[0]?.row.dirty_rev).toBe(8n);
      expect(claimRev8.items[0]?.row.attempts).toBe(1);
      expect(claimRev8.items[0]?.row.attempted_rev).toBe(8n);
      expect(claimRev8.items[0]?.row.lease_epoch).toBe(4n);

      // 4. Exhaust rev 8 (2 more crashes -> attempts = 3 on rev 8) -> now rev 8 IS excluded by maxAttempts = 3
      for (const expectedAtt of [2, 3]) {
        await admin.execScript?.(
          "UPDATE public.tile_queue SET available_at = now() - interval '5 seconds' WHERE rx = 1 AND ry = 2;",
        );
        const retryClaim = await claimQueueBatch(worker, tileQueue, {
          scope: asWorker("tile-worker"),
          limit: 5,
          leaseSeconds: 60,
          maxAttempts: 3,
        });
        expect(retryClaim.items).toHaveLength(1);
        expect(retryClaim.items[0]?.row.attempts).toBe(expectedAtt);
      }
      await admin.execScript?.(
        "UPDATE public.tile_queue SET available_at = now() - interval '5 seconds' WHERE rx = 1 AND ry = 2;",
      );
      const exhausted = await claimQueueBatch(worker, tileQueue, {
        scope: asWorker("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 3,
      });
      expect(exhausted.items).toHaveLength(0);

      // 5. Complete cleanly when bumped to rev 9 -> succeeds with monotonic lease_epoch
      await admin.execScript?.(
        "UPDATE public.tile_queue SET dirty_rev = 9, available_at = now() - interval '5 seconds' WHERE rx = 1 AND ry = 2;",
      );
      const claimRev9 = await claimQueueBatch(worker, tileQueue, {
        scope: asWorker("tile-worker"),
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 3,
      });
      expect(claimRev9.items).toHaveLength(1);
      const done9 = await completeQueueItem(worker, tileQueue, {
        scope: asWorker("tile-worker"),
        key: { rx: 1, ry: 2 },
        claimedRev: 9n,
        expectedLeaseEpoch: claimRev9.items[0]?.row.lease_epoch ?? 0n,
      });
      expect(done9.updated).toBe(true);
      if (done9.updated) {
        expect(done9.statusAfter).toBe("done");
      }

      // --- Astra L3: waitUntilBlockedBy clears observer deadline timer immediately on mid-flight early settlement ---
      const activeTimers = new Set<ReturnType<typeof setTimeout>>();
      let armedCount = 0;
      const origSetTimeout = globalThis.setTimeout;
      const origClearTimeout = globalThis.clearTimeout;
      globalThis.setTimeout = ((...args: Parameters<typeof setTimeout>) => {
        const handle = origSetTimeout(...args);
        activeTimers.add(handle);
        armedCount += 1;
        return handle;
      }) as typeof setTimeout;
      globalThis.clearTimeout = ((handle: ReturnType<typeof setTimeout>) => {
        activeTimers.delete(handle);
        return origClearTimeout(handle);
      }) as typeof clearTimeout;
      try {
        let resolveRace: ((v: string) => void) | undefined;
        const midFlightRace = new Promise<string>((resolve) => {
          resolveRace = resolve;
        });
        const hangingObserver: PgConnection = {
          query: () => {
            // Settle racingPromise right after observer query starts (so 30s deadline timer is armed!)
            queueMicrotask(() => resolveRace?.("settled-mid-flight"));
            return new Promise(() => {});
          },
        };
        await expect(
          waitUntilBlockedBy({
            observer: hangingObserver,
            blockedPid: 111,
            expectedBlockerPid: 222,
            racingPromise: midFlightRace,
            timeoutMs: 30_000,
          }),
        ).rejects.toSatisfy(
          (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_DID_NOT_BLOCK",
        );
        expect(armedCount).toBeGreaterThan(0);
        expect(activeTimers.size).toBe(0);
      } finally {
        globalThis.setTimeout = origSetTimeout;
        globalThis.clearTimeout = origClearTimeout;
      }
    } finally {
      await Promise.allSettled([admin.close(), web.close(), worker.close()]);
      await clone.drop();
    }
  }, 60_000);
});
