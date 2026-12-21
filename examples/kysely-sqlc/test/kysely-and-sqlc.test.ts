/**
 * Core invariant: Live PostgreSQL 18.7 proof covering:
 * - Kysely (`createScopedKysely(tx.pgClient)`): typed SELECT/INSERT/UPDATE,
 *   standard pg JS parsing (boolean/integer/jsonb/timestamptz), tenant RLS
 *   isolation, and fail-closed rejection of Kysely `db.transaction()`
 * - `sqlc-gen-ts` (`pg` driver `rowMode: "array"` interface): zero-cast
 *   `tx.pgClient` passthrough, RLS isolation, and `preview: true` rollback
 * - `emitOverlayPolicyStubs` & `pgcanon stubs --overlay *.ts`: applied live on
 *   PG 18.7 and verified with `verifyOverlay` (0 errors) across tenant,
 *   principal, sink queue, appendOnly, appendOnlyWithRetention, companionOf,
 *   and global scopes
 * - `createTxRunner` (`P2.2`) + nullability-aware typed `acquireLocks` and
 *   `claimQueueBatch` / `completeQueueItem` (`P2.1`, including `nullableField`
 *   and fail-closed SQL NULL errors `PGCANON_LOCK_NULL_COLUMN` / `PGCANON_QUEUE_NULL_COLUMN`)
 * - Generic `asShareToken` -> `tx.runtime.shareResourceId` + `app.share_resource_id()`.
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  asShareToken,
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  createTxRunner,
  defineOverlay,
  defineQueue,
  isPgCanonInvariantError,
  nullableField,
  queueFromOverlay,
} from "@pgcanon/tx";
import {
  emitBootstrapSql,
  emitOverlayPolicyStubs,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import type { Generated } from "kysely";
import { afterAll, describe, expect, inject, it } from "vitest";
import { createItem, createScopedKysely, listItems } from "../src/index.js";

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

interface ItemsTable {
  tenant_id: string;
  id: string;
  title: string;
  is_active: boolean;
  qty: number;
  memo: string | null;
  meta: Record<string, unknown>;
  created_at: Generated<Date>;
}

interface DemoDb {
  items: ItemsTable;
}

const TENANT_A = "01980000-0000-7000-8000-000000000101";
const TENANT_B = "01980000-0000-7000-8000-000000000102";
const USER_A = "01980000-0000-7000-8000-000000000201";
const USER_B = "01980000-0000-7000-8000-000000000202";
const ITEM_1 = "01980000-0000-7000-8000-000000000301";
const ITEM_2 = "01980000-0000-7000-8000-000000000302";
const ITEM_3 = "01980000-0000-7000-8000-000000000303";
const JOB_1 = "01980000-0000-7000-8000-000000000401";

const PASSWORDS = {
  migrator: "pgcanon_migrator",
  appWeb: "pgcanon_app_web",
  appWorker: "pgcanon_app_worker",
} as const;

const demoOverlay = defineOverlay({
  tables: {
    tenants: { scope: { kind: "tenant", tenantKey: "id" }, lifecycle: { kind: "mutable" } },
    users: { scope: { kind: "principal", userKey: "id" }, lifecycle: { kind: "mutable" } },
    tenant_members: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    items: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    item_secrets: {
      scope: { kind: "tenant" },
      companionOf: "items",
      lifecycle: { kind: "mutable" },
    },
    item_audit: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    item_retention_log: {
      scope: { kind: "tenant" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        ageColumn: "logged_at",
        minAgeDays: 30,
        actor: "retention_owner",
      },
    },
    job_outbox: {
      scope: { kind: "sink", tenantKey: "tenant_id" },
      lifecycle: {
        kind: "queue",
        mode: "standard",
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
    currencies: { scope: { kind: "global", public: true }, lifecycle: { kind: "mutable" } },
    internal_flags: { scope: { kind: "global", public: false }, lifecycle: { kind: "mutable" } },
  },
  lockOrder: [["tenants", "items"]],
  receipts: { table: "public.command_receipts" },
});

const DOMAIN_DDL = `
SET ROLE migrator;

CREATE TABLE public.tenants (
  id uuid PRIMARY KEY
);
CREATE TABLE public.users (
  id uuid PRIMARY KEY
);
CREATE TABLE public.tenant_members (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id),
  user_id uuid NOT NULL REFERENCES public.users(id),
  role text NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE public.items (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id),
  id uuid NOT NULL,
  title text NOT NULL,
  is_active boolean NOT NULL DEFAULT false,
  qty integer NOT NULL DEFAULT 0,
  memo text,
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  share_token_hash text,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE public.item_secrets (
  tenant_id uuid NOT NULL,
  item_id uuid NOT NULL,
  secret_key text NOT NULL,
  PRIMARY KEY (tenant_id, item_id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES public.items(tenant_id, id)
);
CREATE TABLE public.item_audit (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id),
  id uuid NOT NULL,
  action text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE public.item_retention_log (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id),
  id uuid NOT NULL,
  logged_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE public.job_outbox (
  tenant_id uuid NOT NULL REFERENCES public.tenants(id),
  id uuid NOT NULL,
  topic text NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  delivered_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  last_error text,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE public.currencies (
  code text PRIMARY KEY
);
CREATE TABLE public.internal_flags (
  key text PRIMARY KEY,
  enabled boolean NOT NULL DEFAULT false
);

-- Generic app.enter_share_token returning (now_utc, tenant_id, resource_id) and setting app.share_resource_id!
CREATE OR REPLACE FUNCTION app.enter_share_token(p_token text)
RETURNS TABLE (now_utc text, tenant_id uuid, resource_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, app, pg_temp
AS $$
DECLARE
  v_row record;
BEGIN
  IF app.web_scope_pinned() OR app.system_scope_pinned() OR app.web_scope_proven() OR app.scope_kind() = 'system' THEN
    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';
  END IF;
  IF session_user <> 'app_web' AND NOT pg_catalog.pg_has_role(session_user, 'app_web', 'MEMBER') THEN
    RAISE EXCEPTION 'INVALID_SCOPE_ROLE: app.enter_share_token requires app_web' USING ERRCODE = 'PGC02';
  END IF;
  SELECT i.tenant_id, i.id INTO v_row
    FROM public.items i
   WHERE i.share_token_hash = app.sha256_hex(p_token);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Share token not found' USING ERRCODE = 'P0002';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1885823794, pg_catalog.pg_backend_pid());
  PERFORM pg_catalog.set_config('app.scope_kind', 'share', true);
  PERFORM pg_catalog.set_config('app.tenant_id', v_row.tenant_id::text, true);
  PERFORM pg_catalog.set_config('app.share_resource_id', v_row.id::text, true);
  PERFORM pg_catalog.set_config('app.user_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_id', '', true);
  PERFORM pg_catalog.set_config('app.actor_role', '', true);
  PERFORM pg_catalog.set_config('app.invite_id', '', true);
  PERFORM pg_catalog.set_config('app.system_actor', '', true);
  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);
  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);
  PERFORM pg_catalog.set_config('app.web_scope_proof', app._web_scope_mac(), true);
  RETURN QUERY SELECT app.canonical_instant(pg_catalog.transaction_timestamp()), v_row.tenant_id, v_row.id;
END;
$$;
RESET ROLE;

ALTER FUNCTION app.enter_share_token(text) OWNER TO invariant_owner;
REVOKE ALL ON FUNCTION app.enter_share_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.enter_share_token(text) TO app_web;
GRANT SELECT ON TABLE public.items TO invariant_owner;
CREATE POLICY items_invariant_select ON public.items
  AS PERMISSIVE FOR SELECT TO invariant_owner USING (true);
`;

describe("Live PG 18.7 Kysely + sqlc-gen-ts + emitOverlayPolicyStubs + createTxRunner + typed locks/queues + shareResourceId", () => {
  const createdTemplates: TemplateDatabaseHandle[] = [];

  afterAll(async () => {
    for (const tpl of createdTemplates) {
      await tpl.drop().catch(() => {});
    }
  });

  it("emits valid RLS/trigger stubs (passing verifyOverlay with 0 errors), runs Kysely & sqlc-gen-ts with RLS, typed acquireLocks/queues, createTxRunner, and shareResourceId", async () => {
    const cfg = inject("pgTestConfig");
    const stubsSql = emitOverlayPolicyStubs(demoOverlay);

    // Also test `pgcanon stubs --overlay ./overlay.ts --no-set-role` CLI end-to-end!
    const tmpRoot = await mkdtemp(join(tmpdir(), "pgc-stubs-cli-"));
    try {
      const verifyDist = resolve("packages/verify/dist/index.js");
      const overlayTs = join(tmpRoot, "overlay.ts");
      await writeFile(
        overlayTs,
        [
          `import { defineOverlay } from ${JSON.stringify(verifyDist)};`,
          `export const overlay = defineOverlay({`,
          `  tables: {`,
          `    items: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },`,
          `  },`,
          `});`,
        ].join("\n"),
        "utf8",
      );
      let cliOut = "";
      let cliErr = "";
      const code = await runVerifyCli(["stubs", "--overlay", overlayTs, "--no-set-role"], {
        stdout: (c) => {
          cliOut += c;
        },
        stderr: (c) => {
          cliErr += c;
        },
      });
      expect(cliErr).toBe("");
      expect(code).toBe(0);
      expect(cliOut).toContain('ALTER TABLE "public"."items" FORCE ROW LEVEL SECURITY;');
      expect(cliOut).toContain("BEGIN;");
      expect(cliOut).toContain("COMMIT;");
      expect(cliOut).toContain("BEFORE UPDATE OR DELETE ON");
      expect(cliOut).toContain("BEFORE TRUNCATE ON");
      expect(cliOut).not.toContain("SET LOCAL ROLE ");
      expect(cliOut).not.toContain("SET ROLE ");
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }

    const tpl = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_kysely_sqlc_${process.pid}`,
      migrations: [
        { name: "0001_bootstrap.sql", sql: emitBootstrapSql({ passwords: PASSWORDS }) },
        { name: "0002_domain.sql", sql: DOMAIN_DDL },
        { name: "0003_stubs.sql", sql: stubsSql },
        {
          name: "0004_tenant_entry.sql",
          sql: emitTenantEntrySql({
            tenantsTable: "public.tenants",
            usersTable: "public.users",
            membersTable: "public.tenant_members",
          }),
        },
      ],
    });
    createdTemplates.push(tpl);

    const clone = await cloneTemplateDatabase(tpl, `pgc_kysely_sqlc_run_${process.pid}`);
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(cfg.adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", PASSWORDS.appWeb),
      max: 4,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", PASSWORDS.appWorker),
      max: 4,
    });

    try {
      // 1. Verify runtime contract + stubs pass verifyOverlay with ZERO errors on real PG 18.7!
      const rtReport = await verifyRuntimeContract(admin);
      const rtErrors = rtReport.diagnostics.filter((d) => d.severity === "error");
      expect(rtErrors, JSON.stringify(rtErrors, null, 2)).toEqual([]);
      expect(rtReport.ok).toBe(true);
      const liveSnap = await introspectCatalogRaw(admin);
      const ovReport = verifyOverlay(liveSnap, demoOverlay, {
        verifiedSystemTableSchema: "public",
      });
      expect(ovReport.errors, JSON.stringify(ovReport.errors, null, 2)).toEqual([]);
      expect(ovReport.ok).toBe(true);

      // Seed tenants, users, memberships, and one outbox job
      await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid), ($2::uuid)", [
        TENANT_A,
        TENANT_B,
      ]);
      await admin.query("INSERT INTO public.users (id) VALUES ($1::uuid), ($2::uuid)", [
        USER_A,
        USER_B,
      ]);
      await admin.query(
        `INSERT INTO public.tenant_members (tenant_id, user_id, role)
         VALUES ($1::uuid, $2::uuid, 'owner'), ($3::uuid, $4::uuid, 'owner')`,
        [TENANT_A, USER_A, TENANT_B, USER_B],
      );
      await admin.query(
        `INSERT INTO public.job_outbox (tenant_id, id, topic, available_at)
         VALUES ($1::uuid, $2::uuid, 'item.created', pg_catalog.now() - interval '5 seconds')`,
        [TENANT_A, JOB_1],
      );

      // 2. createTxRunner (P2.2) + Kysely (P1.2) + typed acquireLocks with nullableField (P2.1)
      const tracedOps: string[] = [];
      const webRunner = createTxRunner(web, {
        overlay: demoOverlay,
        applicationName: true,
        onTrace: (ev) => tracedOps.push(ev.operation),
      });

      const kyselyInsert = await webRunner.withScope(
        asTenant(TENANT_A, USER_A),
        { operation: "kysely.create_and_lock" },
        async (tx) => {
          const db = createScopedKysely<DemoDb>(tx.pgClient);

          // Kysely db.transaction() MUST fail closed with PGCANON_TX_CONTROL_FORBIDDEN!
          let nestedErr: unknown;
          try {
            await db.transaction().execute(async () => {});
          } catch (err) {
            nestedErr = err;
          }
          expect(
            isPgCanonInvariantError(nestedErr) && nestedErr.code === "PGCANON_TX_CONTROL_FORBIDDEN",
          ).toBe(true);

          // tx.savepoint isolates a failing Kysely step instead: its rows are undone.
          const failing = {
            tenant_id: TENANT_A,
            id: ITEM_1,
            title: "Undone",
            is_active: true,
            qty: 1,
            memo: null,
            meta: {},
          };
          const savepointErr = await tx
            .savepoint(async () => {
              await db.insertInto("items").values(failing).execute();
              await db.insertInto("items").values(failing).execute();
            })
            .catch((err: { readonly code?: string }) => err.code);
          expect(savepointErr).toBe("23505");

          const inserted = await db
            .insertInto("items")
            .values({
              tenant_id: TENANT_A,
              id: ITEM_1,
              title: "Kysely Widget",
              is_active: false,
              qty: 7,
              memo: null,
              meta: { source: "kysely", tags: ["a", "b"] },
            })
            .returningAll()
            .executeTakeFirstOrThrow();

          // Typed tx.acquireLocks with nullableField(codecs.text) for memo: ZERO casts!
          const [advLock, itemLock] = await tx.acquireLocks([
            { kind: "advisory", key: `tenant:${TENANT_A}:items` },
            {
              kind: "rows",
              table: "items",
              keys: [{ id: ITEM_1 }],
              keyCodecs: { id: codecs.uuid },
              returning: {
                id: codecs.uuid,
                qty: codecs.integer,
                memo: nullableField(codecs.text),
              },
            },
          ]);

          const locked = itemLock.rows[0];
          const lockedQty: number | undefined = locked?.qty;
          const lockedMemo: string | null | undefined = locked?.memo;
          return { inserted, advKey: advLock.key, lockedQty, lockedMemo };
        },
      );
      expect(kyselyInsert.status).toBe("applied");
      if (kyselyInsert.status === "applied") {
        expect(kyselyInsert.value.inserted.is_active).toBe(false);
        expect(kyselyInsert.value.inserted.qty).toBe(7);
        expect(kyselyInsert.value.inserted.memo).toBeNull();
        expect(kyselyInsert.value.inserted.meta).toEqual({ source: "kysely", tags: ["a", "b"] });
        expect(kyselyInsert.value.inserted.created_at).toBeInstanceOf(Date);
        expect(kyselyInsert.value.advKey).toBe(`tenant:${TENANT_A}:items`);
        expect(kyselyInsert.value.lockedQty).toBe(7);
        expect(kyselyInsert.value.lockedMemo).toBeNull();
      }
      expect(tracedOps).toContain("kysely.create_and_lock");

      // Negative null-soundness test: acquiring lock with bare codecs.text on NULL memo throws PGCANON_LOCK_NULL_COLUMN!
      let lockNullErr: unknown;
      try {
        await webRunner.withScope(
          asTenant(TENANT_A, USER_A),
          { operation: "lock.null_soundness", maxRetries: 0 },
          async (tx) => {
            await tx.acquireLocks([
              {
                kind: "rows",
                table: "items",
                keys: [{ id: ITEM_1 }],
                keyCodecs: { id: codecs.uuid },
                returning: { id: codecs.uuid, memo: codecs.text },
              },
            ]);
          },
        );
      } catch (err) {
        lockNullErr = err;
      }
      expect(
        isPgCanonInvariantError(lockNullErr) && lockNullErr.code === "PGCANON_LOCK_NULL_COLUMN",
      ).toBe(true);

      // 3. sqlc-gen-ts (`rowMode: "array"`) zero-cast passthrough + RLS isolation + preview rollback!
      const sqlcCreate = await webRunner.withScope(
        asTenant(TENANT_B, USER_B),
        { operation: "sqlc.create_item" },
        async (tx) => {
          const created = await createItem(tx.pgClient, {
            tenantId: TENANT_B,
            id: ITEM_2,
            title: "sqlc Gadget",
            isActive: true,
            qty: 12,
            memo: "hello sqlc",
            meta: { engine: "sqlc-gen-ts" },
          });
          // Tenant B MUST only see ITEM_2 (never Tenant A's ITEM_1!)
          const visible = await listItems(tx.pgClient);
          return { created, visible };
        },
      );
      expect(sqlcCreate.status).toBe("applied");
      if (sqlcCreate.status === "applied") {
        expect(sqlcCreate.value.created?.isActive).toBe(true);
        expect(sqlcCreate.value.created?.qty).toBe(12);
        expect(sqlcCreate.value.created?.memo).toBe("hello sqlc");
        expect(sqlcCreate.value.created?.meta).toEqual({ engine: "sqlc-gen-ts" });
        expect(sqlcCreate.value.created?.createdAt).toBeInstanceOf(Date);
        expect(sqlcCreate.value.visible.map((r) => r.id)).toEqual([ITEM_2]);
      }

      // Preview mode rolls back sqlc insert cleanly
      const sqlcPreview = await webRunner.withScope(
        asTenant(TENANT_B, USER_B),
        { operation: "sqlc.preview_item", preview: true },
        async (tx) =>
          createItem(tx.pgClient, {
            tenantId: TENANT_B,
            id: ITEM_3,
            title: "Rolled Back",
            isActive: false,
            qty: 1,
            memo: null,
            meta: {},
          }),
      );
      expect(sqlcPreview.status).toBe("previewed");
      const verifyRollback = await webRunner.withScope(
        asTenant(TENANT_B, USER_B),
        { operation: "kysely.verify_rls", accessMode: "READ ONLY" },
        async (tx) => {
          const db = createScopedKysely<DemoDb>(tx.pgClient);
          return db.selectFrom("items").select(["id", "title"]).execute();
        },
      );
      expect(verifyRollback.status).toBe("applied");
      if (verifyRollback.status === "applied") {
        expect(verifyRollback.value.map((r) => r.id)).toEqual([ITEM_2]);
      }

      // 4. Generic shareResourceId via asShareToken (P1.4)
      await admin.query(
        "UPDATE public.items SET share_token_hash = app.sha256_hex($1::text) WHERE tenant_id = $2::uuid AND id = $3::uuid",
        ["share-secret-token-1", TENANT_A, ITEM_1],
      );
      const shareRes = await webRunner.withScope(
        asShareToken("share-secret-token-1"),
        { operation: "share.verify_resource_id", accessMode: "READ ONLY" },
        async (tx) => {
          const guc = await tx.query<{ readonly rid: string }>(
            "SELECT app.share_resource_id()::text AS rid",
          );
          return {
            runtimeTenantId: tx.runtime.tenantId,
            runtimeShareResourceId: tx.runtime.shareResourceId,
            dbShareResourceId: guc.rows[0]?.rid,
          };
        },
      );
      expect(shareRes.status).toBe("applied");
      if (shareRes.status === "applied") {
        expect(shareRes.value).toEqual({
          runtimeTenantId: TENANT_A,
          runtimeShareResourceId: ITEM_1,
          dbShareResourceId: ITEM_1,
        });
      }

      // 5. Typed worker queue inference (`selectColumns` + `nullableField` + typed PK + SQL NULL soundness)
      const workerRunner = createTxRunner(worker, { overlay: demoOverlay });
      const outboxQueue = queueFromOverlay(demoOverlay, "job_outbox", {
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          topic: codecs.text,
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
          delivered_at: nullableField(codecs.timestamptz),
          updated_at: codecs.timestamptz,
          last_error: nullableField(codecs.text),
        },
      });
      const claimed = await workerRunner.claimQueueBatch(outboxQueue, {
        scope: asWorker("demo-worker"),
        limit: 5,
        leaseSeconds: 60,
        selectColumns: ["tenant_id", "id", "topic", "attempts", "delivered_at"],
      });
      expect(claimed.items).toHaveLength(1);
      const job = claimed.items[0];
      expect(job).toBeDefined();
      if (job !== undefined) {
        // Exact compile-time types: string, number, PgInstant | null — zero casts!
        const jobTenantId: string = job.row.tenant_id;
        const jobId: string = job.row.id;
        const jobAttempts: number = job.row.attempts;
        const jobDeliveredAt: string | null = job.row.delivered_at;
        expect(jobTenantId).toBe(TENANT_A);
        expect(jobId).toBe(JOB_1);
        expect(jobAttempts).toBe(1);
        expect(jobDeliveredAt).toBeNull();

        const completed = await workerRunner.completeQueueItem(outboxQueue, {
          scope: asWorker("demo-worker"),
          claim: job.claim,
          outcome: "delivered",
        });
        expect(completed.updated).toBe(true);
      }

      // Negative queue null-soundness test: non-nullable codec on NULL column throws PGCANON_QUEUE_NULL_COLUMN!
      const badQueue = defineQueue({
        table: "job_outbox",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
          delivered_at: codecs.timestamptz,
          last_error: codecs.text,
        },
      });
      await admin.query(
        `INSERT INTO public.job_outbox (tenant_id, id, topic, available_at)
         VALUES ($1::uuid, pg_catalog.gen_random_uuid(), 'null.probe', pg_catalog.now() - interval '5 seconds')`,
        [TENANT_A],
      );
      let queueNullErr: unknown;
      try {
        await workerRunner.claimQueueBatch(badQueue, {
          scope: asWorker("demo-worker"),
          limit: 1,
          leaseSeconds: 30,
          selectColumns: ["tenant_id", "id", "last_error"],
        });
      } catch (err) {
        queueNullErr = err;
      }
      expect(
        isPgCanonInvariantError(queueNullErr) && queueNullErr.code === "PGCANON_QUEUE_NULL_COLUMN",
      ).toBe(true);
    } finally {
      await Promise.allSettled([web.close(), worker.close(), admin.close()]);
      await clone.drop();
    }
  });
});
