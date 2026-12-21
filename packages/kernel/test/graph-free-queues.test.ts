/**
 * Core invariant: Pure unit tests and live PostgreSQL 18.7 proof for graph-free
 * queues (`defineQueue` and `queueFromOverlay`) in `@pgcanon/tx`, covering
 * descriptor validation, overlay derivation, `SKIP LOCKED` lease claiming,
 * expired-lease reclaim, `expectedAttempts` fencing, `maxAttempts` dead-letter
 * cutoffs, and coalescing `dirty_rev` CAS completion with `attempts` reset.
 */

import {
  asWorker,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  isPgDatabaseError,
  nullableField,
  type PgDriver,
} from "@pgcanon/core";
import { claimQueueBatch, completeQueueItem, defineQueue, queueFromOverlay } from "@pgcanon/tx";
import { defineOverlay, emitBootstrapSql } from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import {
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "../src/testing/index.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const MSG_1 = "01940000-0000-7000-8000-000000000101";
const MSG_2 = "01940000-0000-7000-8000-000000000102";
const MSG_3 = "01940000-0000-7000-8000-000000000103";

const unusedDriver: PgDriver = {
  async connect() {
    throw new Error("Unexpected database connection during pure validation test");
  },
  async query() {
    throw new Error("Unexpected database query during pure validation test");
  },
  async close() {},
};

const QUEUES_MIGRATION_SQL = [
  "CREATE SCHEMA jobs AUTHORIZATION migrator;",
  "GRANT USAGE ON SCHEMA jobs TO app_worker;",
  "",
  "SET ROLE migrator;",
  "",
  "CREATE TABLE public.email_outbox (",
  "  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),",
  "  recipient text NOT NULL,",
  "  payload jsonb NOT NULL DEFAULT '{}'::jsonb,",
  "  status text NOT NULL DEFAULT 'pending'",
  "    CONSTRAINT email_outbox_status_check CHECK (status IN ('pending', 'processing', 'delivered', 'failed')),",
  "  attempts integer NOT NULL DEFAULT 0,",
  "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  delivered_at timestamptz,",
  "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  last_error text",
  ");",
  "",
  "ALTER TABLE public.email_outbox ENABLE ROW LEVEL SECURITY;",
  "ALTER TABLE public.email_outbox FORCE ROW LEVEL SECURITY;",
  "REVOKE ALL ON public.email_outbox FROM PUBLIC;",
  "GRANT SELECT ON public.email_outbox TO app_worker;",
  "GRANT UPDATE (status, attempts, available_at, delivered_at, updated_at, last_error) ON public.email_outbox TO app_worker;",
  "CREATE POLICY email_outbox_worker_ceiling ON public.email_outbox",
  "  AS RESTRICTIVE FOR ALL TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker')",
  "  WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
  "CREATE POLICY email_outbox_worker_select ON public.email_outbox",
  "  FOR SELECT TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker');",
  "CREATE POLICY email_outbox_worker_update ON public.email_outbox",
  "  FOR UPDATE TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker')",
  "  WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
  "",
  "CREATE TABLE jobs.tile_dirty_outbox (",
  "  rx integer NOT NULL,",
  "  ry integer NOT NULL,",
  "  dirty_rev bigint NOT NULL DEFAULT 1,",
  "  attempted_rev bigint,",
  "  lease_epoch bigint NOT NULL DEFAULT 0,",
  "  status text NOT NULL DEFAULT 'pending'",
  "    CONSTRAINT tile_dirty_outbox_status_check CHECK (status IN ('pending', 'processing', 'done')),",
  "  attempts integer NOT NULL DEFAULT 0,",
  "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
  "  PRIMARY KEY (rx, ry)",
  ");",
  "",
  "ALTER TABLE jobs.tile_dirty_outbox ENABLE ROW LEVEL SECURITY;",
  "ALTER TABLE jobs.tile_dirty_outbox FORCE ROW LEVEL SECURITY;",
  "REVOKE ALL ON jobs.tile_dirty_outbox FROM PUBLIC;",
  "GRANT SELECT ON jobs.tile_dirty_outbox TO app_worker;",
  "GRANT UPDATE (status, attempts, attempted_rev, lease_epoch, available_at, updated_at) ON jobs.tile_dirty_outbox TO app_worker;",
  "CREATE POLICY tile_dirty_outbox_worker_ceiling ON jobs.tile_dirty_outbox",
  "  AS RESTRICTIVE FOR ALL TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker')",
  "  WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
  "CREATE POLICY tile_dirty_outbox_worker_select ON jobs.tile_dirty_outbox",
  "  FOR SELECT TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker');",
  "CREATE POLICY tile_dirty_outbox_worker_update ON jobs.tile_dirty_outbox",
  "  FOR UPDATE TO app_worker",
  "  USING ((SELECT app.scope_kind()) = 'worker')",
  "  WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
  "",
  "RESET ROLE;",
].join("\n");

const queueOverlay = defineOverlay({
  defaultSchema: "public",
  tables: {
    email_outbox: {
      scope: { kind: "world", readPolicy: "custom" },
      sensitive: ["recipient", "internal_dkim_token"],
      lifecycle: {
        kind: "queue",
        ageColumn: "updated_at",
        mutableDeliveryColumns: [
          "status",
          "attempts",
          "available_at",
          "delivered_at",
          "updated_at",
          "last_error",
        ],
      },
    },
    "jobs.tile_dirty_outbox": {
      scope: { kind: "world", readPolicy: "custom" },
      lifecycle: {
        kind: "queue",
        mode: "coalescing",
        revColumn: "dirty_rev",
        ageColumn: "created_at",
        mutableDeliveryColumns: [
          "status",
          "attempts",
          "attempted_rev",
          "lease_epoch",
          "available_at",
          "updated_at",
        ],
      },
    },
    non_queue_table: {
      scope: { kind: "world", readPolicy: "public" },
      lifecycle: { kind: "mutable" },
    },
  },
});

const emailQueueColumns = {
  id: codecs.uuid,
  recipient: codecs.text,
  payload: codecs.jsonb,
  status: codecs.text,
  attempts: codecs.integer,
  available_at: codecs.timestamptz,
  delivered_at: nullableField(codecs.timestamptz),
  updated_at: codecs.timestamptz,
  last_error: nullableField(codecs.text),
};

const tileQueueColumns = {
  rx: codecs.integer,
  ry: codecs.integer,
  dirty_rev: codecs.bigint,
  attempted_rev: nullableField(codecs.bigint),
  lease_epoch: codecs.bigint,
  status: codecs.text,
  attempts: codecs.integer,
  available_at: codecs.timestamptz,
  updated_at: codecs.timestamptz,
};

describe("defineQueue & queueFromOverlay pure validation", () => {
  it("parses qualified names, freezes descriptors, and marks sensitive columns", () => {
    const pk: ("rx" | "ry")[] = ["rx", "ry"];
    const desc = defineQueue({
      table: "jobs.tile_dirty_outbox",
      primaryKey: pk,
      columns: tileQueueColumns,
      sensitive: ["rx"],
      mode: "coalescing",
      revColumn: "dirty_rev",
    });
    (pk as string[]).push("extra");

    expect(desc.kind).toBe("pgcanon.queue");
    expect(desc.schema).toBe("jobs");
    expect(desc.name).toBe("tile_dirty_outbox");
    expect(desc.primaryKey).toEqual(["rx", "ry"]);
    expect(desc.columns["rx"]?.isSensitive).toBe(true);
    expect(desc.columns["ry"]?.isSensitive).toBe(false);
    expect(desc.lifecycle).toEqual({
      kind: "queue",
      mode: "coalescing",
      revColumn: "dirty_rev",
    });
    expect(Object.isFrozen(desc)).toBe(true);
    expect(Object.isFrozen(desc.primaryKey)).toBe(true);
    expect(Object.isFrozen(desc.columns)).toBe(true);
    expect(Object.isFrozen(desc.lifecycle)).toBe(true);
  });

  it("rejects empty PK, duplicate PK, missing PK codec, bad codec, and unknown sensitive columns", () => {
    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: [],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_PK" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id", "id"],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_PK" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["tenant_id" as "id", "id"],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_UNKNOWN_COLUMN" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id"],
        columns: { id: {} as typeof codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_CODEC" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
        sensitive: ["secret_token" as "id"],
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_UNKNOWN_COLUMN" }));
  });

  it("rejects schema conflicts, multi-dot names, coalescing without revColumn, and revColumn on standard mode", () => {
    expect(() =>
      defineQueue({
        table: "jobs.outbox",
        schema: "public",
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_QUEUE_SCHEMA_CONFLICT" }));

    expect(() =>
      defineQueue({
        table: "a.b.c",
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_IDENTIFIER" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
        mode: "coalescing",
      } as never),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_NOT_COALESCING_QUEUE" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
        mode: "coalescing",
        revColumn: "dirty_rev",
      } as never),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_NOT_COALESCING_QUEUE" }));

    expect(() =>
      defineQueue({
        table: "outbox",
        primaryKey: ["id"],
        columns: { id: codecs.uuid, dirty_rev: codecs.bigint },
        revColumn: "dirty_rev",
      } as never),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_SPEC" }));
  });

  it("derives standard and coalescing descriptors via queueFromOverlay and fails closed on invalid entries", () => {
    const emailDesc = queueFromOverlay(queueOverlay, "email_outbox", {
      primaryKey: ["id"],
      columns: emailQueueColumns,
    });
    expect(emailDesc.schema).toBe("public");
    expect(emailDesc.name).toBe("email_outbox");
    expect(emailDesc.lifecycle).toEqual({ kind: "queue", mode: "standard" });
    expect(emailDesc.columns["recipient"]?.isSensitive).toBe(true);
    expect(emailDesc.columns["status"]?.isSensitive).toBe(false);

    const tileDesc = queueFromOverlay(queueOverlay, "jobs.tile_dirty_outbox", {
      primaryKey: ["rx", "ry"],
      columns: tileQueueColumns,
    });
    expect(tileDesc.schema).toBe("jobs");
    expect(tileDesc.name).toBe("tile_dirty_outbox");
    expect(tileDesc.lifecycle).toEqual({
      kind: "queue",
      mode: "coalescing",
      revColumn: "dirty_rev",
    });

    // Bare name resolves strictly against defaultSchema ("public"), never fuzzy-matching "jobs".
    expect(() =>
      // @ts-expect-error — "tile_dirty_outbox" is not a declared queue table key in queueOverlay
      queueFromOverlay(queueOverlay, "tile_dirty_outbox", {
        primaryKey: ["rx", "ry"],
        columns: tileQueueColumns,
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_UNKNOWN_TABLE" }));

    expect(() =>
      // @ts-expect-error — "non_queue_table" is not a queue-lifecycle table in queueOverlay
      queueFromOverlay(queueOverlay, "non_queue_table", {
        primaryKey: ["id"],
        columns: { id: codecs.uuid },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_NOT_QUEUE_TABLE" }));

    expect(() =>
      defineOverlay({
        tables: {
          broken_coalescing: {
            scope: { kind: "world", readPolicy: "custom" },
            lifecycle: {
              kind: "queue",
              claimable: true,
              mode: "coalescing",
            } as never,
          },
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_OVERLAY_INVALID_LIFECYCLE" }));

    expect(() =>
      queueFromOverlay(queueOverlay, "jobs.tile_dirty_outbox", {
        primaryKey: ["rx"],
        columns: { rx: codecs.integer },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_NOT_COALESCING_QUEUE" }));
  });

  it("rejects mismatched table names and wrong completion options before touching the DB", async () => {
    const standardDesc = queueFromOverlay(queueOverlay, "email_outbox", {
      primaryKey: ["id"],
      columns: emailQueueColumns,
    });
    const coalescingDesc = queueFromOverlay(queueOverlay, "jobs.tile_dirty_outbox", {
      primaryKey: ["rx", "ry"],
      columns: tileQueueColumns,
    });
    const scope = asWorker("unit-worker");

    await expect(
      claimQueueBatch(unusedDriver, standardDesc, {
        table: "other_outbox",
        scope,
        limit: 1,
        leaseSeconds: 30,
      } as never),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_QUEUE_TABLE_MISMATCH",
    );

    await expect(
      completeQueueItem(unusedDriver, coalescingDesc, {
        scope,
        key: { rx: 0, ry: 0 },
        outcome: "delivered",
        expectedAttempts: 1,
      } as never),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );

    await expect(
      completeQueueItem(unusedDriver, standardDesc, {
        scope,
        key: { id: MSG_1 },
        claimedRev: 1n,
        expectedAttempts: 1,
      } as never),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );
  });

  it("redacts sensitive descriptor key parameters in onTrace", async () => {
    const redacted: unknown[][] = [];
    const stubDriver: PgDriver = {
      async connect() {
        return {
          async query(sql) {
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-20T00:00:00.000000Z" }] as never,
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("COMMIT")) return { rows: [], rowCount: null, command: "COMMIT" };
            return {
              rows: [{ status_after: "delivered" }] as never,
              rowCount: 1,
              command: "UPDATE",
            };
          },
          release() {},
        };
      },
      async query() {
        throw new Error("Unused");
      },
      async close() {},
    };

    const sensitivePkQueue = defineQueue({
      table: "public.token_jobs",
      primaryKey: ["token"],
      columns: {
        token: codecs.text,
        status: codecs.text,
        attempts: codecs.integer,
      },
      sensitive: ["token"],
    });

    await completeQueueItem(stubDriver, sensitivePkQueue, {
      scope: asWorker("trace-worker"),
      key: { token: "super-secret-value" },
      outcome: "delivered",
      expectedAttempts: 1,
      onTrace: (event) => {
        if (event.phase === "body") redacted.push([...event.redactedParams]);
      },
    });

    expect(redacted).toHaveLength(1);
    expect(redacted[0]).not.toContain("super-secret-value");
    expect(redacted[0]).toContain("[REDACTED]");
  });
});

describe("Graph-free queues live PostgreSQL 18.7 proof", () => {
  let template: TemplateDatabaseHandle;
  let clone: ClonedDatabaseHandle;
  let admin: PgDriver;
  let worker: PgDriver;

  const emailQueueDirect = defineQueue({
    table: "email_outbox",
    primaryKey: ["id"],
    columns: emailQueueColumns,
    sensitive: ["recipient"],
  });

  const emailQueueOverlay = queueFromOverlay(queueOverlay, "email_outbox", {
    primaryKey: ["id"],
    columns: emailQueueColumns,
  });

  const tileQueueOverlay = queueFromOverlay(queueOverlay, "jobs.tile_dirty_outbox", {
    primaryKey: ["rx", "ry"],
    columns: tileQueueColumns,
  });

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    template = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgcanon_tpl_gfq_${process.pid}`,
      migratorPassword: "pgcanon_migrator",
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "0001_kernel_bootstrap.sql",
          sql: emitBootstrapSql(),
          runAs: "admin",
        },
        {
          name: "0002_queues.sql",
          sql: QUEUES_MIGRATION_SQL,
          runAs: "admin",
        },
      ],
    });

    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: template.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_gfq_${process.pid}`,
    );

    admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 4 });
    worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 6,
    });

    await admin.query(
      `INSERT INTO public.email_outbox (id, recipient, payload, status, attempts, available_at)
       VALUES ($1::uuid, 'alice@example.com', '{"tpl":"welcome"}'::jsonb, 'pending', 0, pg_catalog.now() - interval '10 seconds'),
              ($2::uuid, 'bob@example.com', '{"tpl":"digest"}'::jsonb, 'pending', 0, pg_catalog.now() - interval '5 seconds'),
              ($3::uuid, 'exhausted@example.com', '{"tpl":"retry"}'::jsonb, 'pending', 2, pg_catalog.now() - interval '20 seconds')`,
      [MSG_1, MSG_2, MSG_3],
    );

    await admin.query(
      `INSERT INTO jobs.tile_dirty_outbox (rx, ry, dirty_rev, status)
       VALUES (0, 0, 1, 'pending'), (1, 0, 1, 'pending')`,
    );
  });

  afterAll(async () => {
    await Promise.allSettled([worker?.close(), admin?.close()]);
    if (clone !== undefined) await clone.drop().catch(() => {});
    if (template !== undefined) await template.drop().catch(() => {});
  });

  it("claims, SKIP LOCKED skips, fences, completes, reclaims expired leases, and enforces maxAttempts on a standard outbox", async () => {
    const scope = asWorker("email-worker");

    // Hold a row lock on MSG_2 via admin so SKIP LOCKED must skip MSG_2 and claim only MSG_1.
    const blocker = await admin.connect();
    try {
      await blocker.query("BEGIN");
      await blocker.query(
        "SELECT id FROM public.email_outbox WHERE id = $1::uuid FOR NO KEY UPDATE",
        [MSG_2],
      );

      const claimedFirst = await claimQueueBatch(worker, emailQueueDirect, {
        scope,
        limit: 10,
        leaseSeconds: 60,
        maxAttempts: 2,
      });
      expect(claimedFirst.items).toHaveLength(1);
      expect(claimedFirst.items[0]?.row).toMatchObject({
        id: MSG_1,
        recipient: "alice@example.com",
        status: "processing",
        attempts: 1,
        delivered_at: null,
      });

      await blocker.query("ROLLBACK");
    } finally {
      blocker.release();
    }

    // Lease was committed immediately before returning (visible to a separate connection).
    const afterClaim = await admin.query<{
      readonly status: string;
      readonly attempts: string;
    }>("SELECT status, attempts::text AS attempts FROM public.email_outbox WHERE id = $1::uuid", [
      MSG_1,
    ]);
    expect(afterClaim.rows[0]).toEqual({ status: "processing", attempts: "1" });

    // Stale worker with wrong expectedAttempts cannot complete MSG_1.
    const stale = await completeQueueItem(worker, emailQueueOverlay, {
      scope,
      key: { id: MSG_1 },
      outcome: "delivered",
      expectedAttempts: 99,
    });
    expect(stale.updated).toBe(false);

    // Active worker completes MSG_1 with expectedAttempts: 1, stamping DB delivered_at.
    const completed = await completeQueueItem(worker, emailQueueOverlay, {
      scope,
      key: { id: MSG_1 },
      outcome: "delivered",
      expectedAttempts: 1,
    });
    expect(completed.updated).toBe(true);
    if (completed.updated) {
      expect(completed.statusAfter).toBe("delivered");
      expect(completed.deliveredAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
      expect(completed.updatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
    }

    // Claim remaining due rows with maxAttempts: 2 — MSG_3 (attempts = 2) is dead-letter excluded.
    const claimedSecond = await claimQueueBatch(worker, emailQueueOverlay, {
      scope,
      limit: 10,
      leaseSeconds: 60,
      maxAttempts: 2,
    });
    expect(claimedSecond.items).toHaveLength(1);
    expect(claimedSecond.items[0]?.row).toMatchObject({
      id: MSG_2,
      recipient: "bob@example.com",
      attempts: 1,
    });

    // Simulate expired processing lease on MSG_2; next claim reclaims it with attempts = 2.
    await admin.query(
      `UPDATE public.email_outbox
          SET available_at = pg_catalog.now() - interval '5 seconds'
        WHERE id = $1::uuid`,
      [MSG_2],
    );
    const reclaimed = await claimQueueBatch(worker, emailQueueDirect, {
      scope,
      limit: 10,
      leaseSeconds: 60,
      maxAttempts: 2,
    });
    expect(reclaimed.items).toHaveLength(1);
    expect(reclaimed.items[0]?.row).toMatchObject({
      id: MSG_2,
      attempts: 2,
    });

    // Original stale lease holder (expectedAttempts: 1) fails; current holder (2) succeeds.
    const staleReclaim = await completeQueueItem(worker, emailQueueDirect, {
      scope,
      key: { id: MSG_2 },
      outcome: "delivered",
      expectedAttempts: 1,
    });
    expect(staleReclaim.updated).toBe(false);

    const activeReclaim = await completeQueueItem(worker, emailQueueDirect, {
      scope,
      key: { id: MSG_2 },
      outcome: "delivered",
      expectedAttempts: 2,
    });
    expect(activeReclaim.updated).toBe(true);
    if (activeReclaim.updated) {
      expect(activeReclaim.statusAfter).toBe("delivered");
    }
  });

  it("enforces coalescing dirty_rev CAS via unified completeQueueItem and resets attempts on done past maxAttempts", async () => {
    const scope = asWorker("tile-worker");

    await expect(
      completeQueueItem(worker, tileQueueOverlay, {
        scope,
        key: { rx: 0, ry: 0 },
        outcome: "delivered",
        expectedAttempts: 1,
      } as never),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_QUEUE_OPTIONS",
    );

    const claimed = await claimQueueBatch(worker, tileQueueOverlay, {
      scope,
      limit: 10,
      leaseSeconds: 60,
    });
    expect(claimed.items).toHaveLength(2);
    expect(claimed.items.map((r) => [r.row.rx, r.row.ry, r.row.attempts, r.row.dirty_rev])).toEqual(
      [
        [0, 0, 1, 1n],
        [1, 0, 1, 1n],
      ],
    );

    // Worker cannot mutate dirty_rev directly (column UPDATE grant omitted).
    await expect(
      worker.query("UPDATE jobs.tile_dirty_outbox SET dirty_rev = 99 WHERE rx = 0 AND ry = 0"),
    ).rejects.toSatisfy((err: unknown) => isPgDatabaseError(err) && err.code === "42501");

    // Concurrent invalidation bumps dirty_rev on (0, 0) while worker renders rev 1.
    await admin.query(
      "UPDATE jobs.tile_dirty_outbox SET dirty_rev = dirty_rev + 1 WHERE rx = 0 AND ry = 0",
    );

    const requeued = await completeQueueItem(worker, tileQueueOverlay, {
      scope,
      key: { rx: 0, ry: 0 },
      claimedRev: 1n,
      expectedLeaseEpoch: 1n,
    });
    expect(requeued).toMatchObject({
      updated: true,
      statusAfter: "pending",
      revAfter: 2n,
      requeued: true,
    });

    // Clean completion on (1, 0) marks done and resets attempts = 0 while preserving monotonic lease_epoch = 1.
    const cleanDone = await completeQueueItem(worker, tileQueueOverlay, {
      scope,
      key: { rx: 1, ry: 0 },
      claimedRev: 1n,
      expectedLeaseEpoch: 1n,
    });
    expect(cleanDone).toMatchObject({
      updated: true,
      statusAfter: "done",
      revAfter: 1n,
      requeued: false,
    });

    // Re-dirty, claim with maxAttempts: 2, and complete (1, 0) 3 times past maxAttempts,
    // verifying a delayed completion from an earlier cycle (epoch 1) cannot clobber a later cycle!
    for (let cycle = 1; cycle <= 3; cycle += 1) {
      await admin.query(
        `UPDATE jobs.tile_dirty_outbox
            SET status = 'pending',
                dirty_rev = dirty_rev + 1,
                available_at = pg_catalog.now() - interval '5 seconds'
          WHERE rx = 1 AND ry = 0`,
      );

      const batch = await claimQueueBatch(worker, tileQueueOverlay, {
        scope,
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: 2,
      });
      const tile = batch.items.find((r) => r.row.rx === 1 && r.row.ry === 0);
      expect(tile).toBeDefined();
      expect(tile?.row.attempts).toBe(1);
      const claimedRev = tile?.row.dirty_rev as bigint;
      const claimedEpoch = tile?.row.lease_epoch as bigint;
      expect(claimedEpoch).toBe(BigInt(cycle + 1));

      // Delayed ABA completion carrying earlier cycle's lease_epoch = 1n + attempts = 1 MUST fail!
      const staleAba = await completeQueueItem(worker, tileQueueOverlay, {
        scope,
        key: { rx: 1, ry: 0 },
        claimedRev,
        expectedLeaseEpoch: 1n,
        expectedAttempts: 1,
      });
      expect(staleAba).toMatchObject({ updated: false, requeued: false });

      const done = await completeQueueItem(worker, tileQueueOverlay, {
        scope,
        key: { rx: 1, ry: 0 },
        claimedRev,
        expectedLeaseEpoch: claimedEpoch,
      });
      expect(done).toMatchObject({ updated: true, statusAfter: "done", requeued: false });

      const dbRow = await admin.query<{ readonly status: string; readonly attempts: string }>(
        "SELECT status, attempts::text AS attempts FROM jobs.tile_dirty_outbox WHERE rx = 1 AND ry = 0",
      );
      expect(dbRow.rows[0]).toEqual({ status: "done", attempts: "0" });
    }
  });
});
