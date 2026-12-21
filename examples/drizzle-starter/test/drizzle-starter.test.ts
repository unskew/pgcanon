/**
 * End-to-end live PostgreSQL 18.7 verification for the standalone Graph-free
 * Drizzle starter (`@pgcanon/tx`, `@pgcanon/verify`, `@pgcanon/pgtest`).
 */

import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildConnectionUrl,
  type ClonedDatabaseHandle,
  cloneTemplateDatabase,
  getBackendPid,
  inspectActiveLocks,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
  waitUntilBlockedBy,
} from "@pgcanon/pgtest";
import {
  asSystem,
  asTenant,
  asWorker,
  claimQueueBatch,
  completeQueueItem,
  createPgDriver,
  fromPgPool,
  type PgDriver,
  type ScopedTxQueryContext,
  withScope,
} from "@pgcanon/tx";
import {
  type BootstrapPasswords,
  emitBootstrapSql,
  emitTenantEntrySql,
  type SqlMigrationStep,
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { sql as drizzleSql, eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import {
  bigint as pgBigint,
  boolean as pgBoolean,
  integer as pgInteger,
  jsonb as pgJsonb,
  serial as pgSerial,
  pgTable,
  timestamp as pgTimestamp,
  uuid as pgUuid,
} from "drizzle-orm/pg-core";
import pg from "pg";
import { afterAll, afterEach, beforeAll, describe, expect, inject, it } from "vitest";
import {
  billingOverlay,
  getWalletSummary,
  processOutboxBatch,
  transferBetweenWallets,
  walletEvents,
  wallets,
  webhookOutboxQueue,
} from "../src/index.js";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const SCHEMA_SQL_PATH = resolve(THIS_DIR, "../sql/0001_billing_schema.sql");

async function loadStarterMigrations(options?: {
  readonly passwords?: BootstrapPasswords;
}): Promise<readonly SqlMigrationStep[]> {
  const billingSchemaSql = await readFile(SCHEMA_SQL_PATH, "utf8");
  return [
    {
      name: "0000_kernel_bootstrap.sql",
      sql: emitBootstrapSql({
        includeSystemTables: false,
        ...(options?.passwords !== undefined ? { passwords: options.passwords } : {}),
      }),
      runAs: "admin",
    },
    {
      name: "0001_billing_schema.sql",
      sql: billingSchemaSql,
      runAs: "admin",
    },
    {
      name: "0002_kernel_system_tables.sql",
      sql: [
        emitBootstrapSql({
          tenantsTable: "public.tenants",
          includeSystemTables: true,
          createRoles: false,
          pinRoleSettings: false,
        }),
        emitTenantEntrySql({
          tenantsTable: "public.tenants",
          membersTable: "public.tenant_members",
        }),
      ].join("\n"),
      runAs: "admin",
    },
  ];
}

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

const TENANT_A = "01970000-0000-7000-8000-000000000a01";
const TENANT_B = "01970000-0000-7000-8000-000000000b01";
const USER_OWNER_A = "01970000-0000-7000-8000-000000000a11";
const USER_VIEWER_A = "01970000-0000-7000-8000-000000000a12";
const USER_OWNER_B = "01970000-0000-7000-8000-000000000b11";
const WALLET_A1 = "01970000-0000-7000-8000-000000000a21";
const WALLET_A2 = "01970000-0000-7000-8000-000000000a22";
const WALLET_B1 = "01970000-0000-7000-8000-000000000b21";

const BIG_BALANCE = 9_007_199_254_741_500n; // > 2^53 - 1
const BIG_TRANSFER = 9_007_199_254_740_993n; // 2^53 + 1
const CANONICAL_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

const TEST_PASSWORDS = {
  migrator: "pgcanon_migrator",
  appWeb: "pgcanon_app_web",
  appWorker: "pgcanon_app_worker",
} as const;

let starterTemplate: TemplateDatabaseHandle | undefined;
let cloneSeq = 0;

interface StarterHarness {
  readonly clone: ClonedDatabaseHandle;
  readonly admin: PgDriver;
  readonly migrator: PgDriver;
  readonly web: PgDriver;
  readonly worker: PgDriver;
  cleanup(): Promise<void>;
}

function deferred<T = void>(): {
  readonly promise: Promise<T>;
  resolve(value: T): void;
} {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

async function openHarness(label: string): Promise<StarterHarness> {
  if (starterTemplate === undefined) {
    throw new Error("Starter template database not initialized");
  }
  cloneSeq += 1;
  const clone = await cloneTemplateDatabase(
    starterTemplate,
    `pgc_dz_${label}_${process.pid}_${cloneSeq}`,
  );
  const admin = createPgDriver({
    connectionString: buildConnectionUrl(starterTemplate.adminUrl, { database: clone.dbName }),
    max: 2,
    applicationName: "dz_starter_admin",
  });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", TEST_PASSWORDS.migrator),
    max: 4,
    applicationName: "dz_starter_migrator",
  });
  const web = createPgDriver({
    connectionString: clone.urlFor("app_web", TEST_PASSWORDS.appWeb),
    max: 4,
    applicationName: "dz_starter_web",
  });
  const worker = createPgDriver({
    connectionString: clone.urlFor("app_worker", TEST_PASSWORDS.appWorker),
    max: 4,
    applicationName: "dz_starter_worker",
  });

  const seedConn = await migrator.connect();
  try {
    await seedConn.query("BEGIN");
    await seedConn.query(
      `INSERT INTO public.tenants (id, name) VALUES
         ($1::uuid, 'Tenant A'),
         ($2::uuid, 'Tenant B')`,
      [TENANT_A, TENANT_B],
    );
    await seedConn.query(
      `INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES
         ($1::uuid, $2::uuid, 'owner'),
         ($1::uuid, $3::uuid, 'viewer'),
         ($4::uuid, $5::uuid, 'owner')`,
      [TENANT_A, USER_OWNER_A, USER_VIEWER_A, TENANT_B, USER_OWNER_B],
    );
    await seedConn.query(
      `INSERT INTO public.wallets (tenant_id, id, code, balance_minor) VALUES
         ($1::uuid, $2::uuid, 'main', $3::bigint),
         ($1::uuid, $4::uuid, 'reserve', 500),
         ($5::uuid, $6::uuid, 'main', 999)`,
      [TENANT_A, WALLET_A1, BIG_BALANCE.toString(), WALLET_A2, TENANT_B, WALLET_B1],
    );
    await seedConn.query("COMMIT");
  } catch (error) {
    await seedConn.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    seedConn.release();
  }

  return {
    clone,
    admin,
    migrator,
    web,
    worker,
    async cleanup(): Promise<void> {
      await Promise.allSettled([admin.close(), migrator.close(), web.close(), worker.close()]);
      await clone.drop();
    },
  };
}

describe("examples/drizzle-starter (Graph-free @pgcanon/tx + @pgcanon/verify + @pgcanon/pgtest)", () => {
  let harness: StarterHarness | undefined;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    const migrations = await loadStarterMigrations({ passwords: TEST_PASSWORDS });
    starterTemplate = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_dz_tpl_${process.pid}`,
      migratorPassword: TEST_PASSWORDS.migrator,
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: migrations.map((step) => ({
        name: step.name,
        sql: step.sql,
        runAs: step.runAs ?? "admin",
      })),
    });
  });

  afterEach(async () => {
    if (harness !== undefined) {
      await harness.cleanup();
      harness = undefined;
    }
  });

  afterAll(async () => {
    if (starterTemplate !== undefined) {
      await starterTemplate.drop().catch(() => {});
      starterTemplate = undefined;
    }
  });

  it("passes Reference-DB verify gate & runtime contract, and catches every planted custody fault", async () => {
    const h = await openHarness("verify");
    harness = h;
    const migrations = await loadStarterMigrations();
    const adminUrl = starterTemplate?.adminUrl ?? "";

    const cleanReport = await verifyAgainstReference(
      h.admin,
      {
        kind: "migrations",
        adminUrl,
        migrations,
        migratorPassword: TEST_PASSWORDS.migrator,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      { overlay: billingOverlay, allowSameCluster: true },
    );
    expect(cleanReport.errors).toEqual([]);
    expect(cleanReport.ok).toBe(true);
    expect(cleanReport.runtimeContractChecked).toBe(true);
    expect(cleanReport.warnings.some((w) => w.code === "SAME_CLUSTER_REFERENCE")).toBe(true);

    const runtimeReport = await verifyRuntimeContract(h.admin);
    expect(runtimeReport.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    expect(runtimeReport.ok).toBe(true);

    // Live DB invariant probes: last owner cannot be demoted/deleted; ownerless tenant cannot commit; wallet_events is append-only.
    await expect(
      h.migrator.query(
        "INSERT INTO public.tenants (id, name) VALUES ('01950000-0000-7000-8000-000000000099'::uuid, 'Orphan')",
      ),
    ).rejects.toMatchObject({ code: "23514", constraint: "tenants_owner_count_positive" });

    await expect(
      h.migrator.query(
        "DELETE FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [TENANT_A, USER_OWNER_A],
      ),
    ).rejects.toMatchObject({ code: "23514", constraint: "tenants_owner_count_positive" });

    await expect(
      h.migrator.query("UPDATE public.wallet_events SET reason = 'tampered'"),
    ).rejects.toMatchObject({ code: "23514", constraint: "wallet_events_append_only" });

    const verifyFault = async (
      faultSql: string,
      opts?: { readonly code?: string; readonly objectContains?: string },
    ): Promise<void> => {
      const faultHarness = await openHarness("fault");
      try {
        await faultHarness.admin.query(faultSql);
        const report = await verifyAgainstReference(
          faultHarness.admin,
          {
            kind: "migrations",
            adminUrl,
            migrations,
            migratorPassword: TEST_PASSWORDS.migrator,
            connectRoles: ["migrator", "app_web", "app_worker"],
          },
          { overlay: billingOverlay, allowSameCluster: true },
        );
        expect(report.ok, `Expected fault to fail verification: ${faultSql}`).toBe(false);
        expect(report.errors.length).toBeGreaterThan(0);
        if (opts?.code !== undefined) {
          expect(
            report.errors.some((e) => e.code === opts.code),
            `Expected code ${opts.code}, got: ${report.errors.map((e) => e.code).join(", ")}`,
          ).toBe(true);
        }
        if (opts?.objectContains !== undefined) {
          expect(
            report.errors.some((e) => e.object.includes(opts.objectContains as string)),
            `Expected object matching ${opts.objectContains}, got: ${report.errors.map((e) => e.object).join(", ")}`,
          ).toBe(true);
        }
      } finally {
        await faultHarness.cleanup();
      }
    };

    // Fault 1: drop FORCE ROW LEVEL SECURITY on wallets.
    await verifyFault("ALTER TABLE public.wallets NO FORCE ROW LEVEL SECURITY;", {
      code: "MISSING_FORCE_RLS",
    });

    // Fault 2: grant UPDATE (owner_count) to app_web.
    await verifyFault("GRANT UPDATE (owner_count) ON TABLE public.tenants TO app_web;", {
      code: "COUNTER_COLUMN_MUTABLE",
    });

    // Fault 3: disable wallet_events_append_only trigger.
    await verifyFault(
      "ALTER TABLE public.wallet_events DISABLE TRIGGER wallet_events_append_only;",
      { code: "MISSING_APPEND_ONLY_TRIGGER" },
    );

    // Fault 4: neuter app.web_scope_proven() body.
    await verifyFault(
      `CREATE OR REPLACE FUNCTION app.web_scope_proven()
       RETURNS boolean
       LANGUAGE plpgsql
       STABLE
       SECURITY DEFINER
       SET search_path = pg_catalog, app, pg_temp
       AS $$
       BEGIN
         IF false THEN
           PERFORM 1;
         END IF;
         RETURN true;
       END;
       $$;
       ALTER FUNCTION app.web_scope_proven() OWNER TO invariant_owner;`,
      { objectContains: "web_scope_proven" },
    );
  });

  it("enforces RLS isolation, system audit logs, role checks, lossless bigint, idempotency, and preview rollback", async () => {
    const h = await openHarness("ops");
    harness = h;

    // Cross-tenant isolation under asTenant.
    const ownSummary = await getWalletSummary(h.web, asTenant(TENANT_A, USER_OWNER_A), WALLET_A1);
    expect(ownSummary.status).toBe("applied");
    if (ownSummary.status === "applied") {
      expect(ownSummary.value?.balanceMinor).toBe(BIG_BALANCE);
    }

    const crossSummary = await getWalletSummary(h.web, asTenant(TENANT_A, USER_OWNER_A), WALLET_B1);
    expect(crossSummary.status).toBe("applied");
    if (crossSummary.status === "applied") {
      expect(crossSummary.value).toBeNull();
    }

    // Audited READ ONLY system scope persists a committed system_access_log entry.
    const sysSummary = await getWalletSummary(
      h.worker,
      asSystem("support-bot", TENANT_A, "ticket-123"),
      WALLET_A1,
    );
    expect(sysSummary.status).toBe("applied");
    if (sysSummary.status === "applied") {
      expect(sysSummary.value?.balanceMinor).toBe(BIG_BALANCE);
    }
    const auditRes = await h.migrator.query<{
      readonly actor: string;
      readonly reason: string;
    }>("SELECT actor, reason FROM public.system_access_log WHERE tenant_id = $1::uuid", [TENANT_A]);
    expect(auditRes.rows).toEqual([{ actor: "support-bot", reason: "ticket-123" }]);

    // requiredRoles rejects viewer with Forbidden.
    const viewerAttempt = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_VIEWER_A), {
      fromWalletId: WALLET_A1,
      toWalletId: WALLET_A2,
      amountMinor: 10n,
    });
    expect(viewerAttempt.status).toBe("rejected");
    if (viewerAttempt.status === "rejected") {
      expect(viewerAttempt.reason.kind).toBe("Forbidden");
    }

    // Constraint mapping: overdraft maps to InsufficientFunds.
    const overdraft = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A2,
      toWalletId: WALLET_A1,
      amountMinor: 501n,
    });
    expect(overdraft.status).toBe("rejected");
    if (overdraft.status === "rejected") {
      expect(overdraft.reason).toMatchObject({
        kind: "ConstraintViolation",
        code: "InsufficientFunds",
      });
    }

    // preview: true executes constraints then rolls back cleanly.
    const previewRes = await transferBetweenWallets(
      h.web,
      asTenant(TENANT_A, USER_OWNER_A),
      {
        fromWalletId: WALLET_A1,
        toWalletId: WALLET_A2,
        amountMinor: 250n,
        reason: "dry-run",
      },
      { preview: true },
    );
    expect(previewRes.status).toBe("previewed");
    if (previewRes.status === "previewed") {
      expect(previewRes.value.fromBalanceMinor).toBe(BIG_BALANCE - 250n);
      expect(previewRes.value.toBalanceMinor).toBe(750n);
      expect(previewRes.value.transferredAt).toMatch(CANONICAL_INSTANT_RE);
    }
    const postPreviewCount = await h.migrator.query<{
      readonly events: string;
      readonly outbox: string;
    }>(
      `SELECT (SELECT count(*)::text FROM public.wallet_events) AS events,
              (SELECT count(*)::text FROM public.webhook_outbox) AS outbox`,
    );
    expect(postPreviewCount.rows[0]).toEqual({ events: "0", outbox: "0" });

    // Real transfer with lossless bigint > 2^53 - 1 and keyed idempotency.
    const first = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A1,
      toWalletId: WALLET_A2,
      amountMinor: BIG_TRANSFER,
      reason: "settlement",
      idempotencyKey: "xfer-001",
    });
    expect(first.status).toBe("applied");
    if (first.status !== "applied") return;
    expect(first.replayed).toBe(false);
    expect(first.value.fromBalanceMinor).toBe(BIG_BALANCE - BIG_TRANSFER);
    expect(first.value.toBalanceMinor).toBe(500n + BIG_TRANSFER);
    expect(first.value.transferredAt).toMatch(CANONICAL_INSTANT_RE);

    // Nested Drizzle RQB read preserves bigint > 2^53 - 1 via ::text extras.
    const afterSummary = await getWalletSummary(h.web, asTenant(TENANT_A, USER_OWNER_A), WALLET_A1);
    expect(afterSummary.status).toBe("applied");
    if (afterSummary.status === "applied") {
      expect(afterSummary.value?.events).toHaveLength(1);
      expect(afterSummary.value?.events[0]?.deltaMinor).toBe(-BIG_TRANSFER);
    }

    // Duplicate idempotency key with identical payload replays exact receipt.
    const replay = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A1,
      toWalletId: WALLET_A2,
      amountMinor: BIG_TRANSFER,
      reason: "settlement",
      idempotencyKey: "xfer-001",
    });
    expect(replay.status).toBe("applied");
    if (replay.status === "applied") {
      expect(replay.replayed).toBe(true);
      expect(replay.value).toEqual(first.value);
    }

    // Duplicate idempotency key with changed payload fails with IdempotencyConflict.
    const conflict = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A1,
      toWalletId: WALLET_A2,
      amountMinor: BIG_TRANSFER - 1n,
      reason: "settlement",
      idempotencyKey: "xfer-001",
    });
    expect(conflict.status).toBe("rejected");
    if (conflict.status === "rejected") {
      expect(conflict.reason.kind).toBe("IdempotencyConflict");
    }
  });

  it("serializes opposing concurrent transfers deterministically with zero 40P01 deadlocks", async () => {
    const h = await openHarness("concurrency");
    harness = h;

    const conn1Driver = createPgDriver({
      connectionString: h.clone.urlFor("app_web", TEST_PASSWORDS.appWeb),
      max: 1,
      applicationName: "dz_race_1",
    });
    const conn2Driver = createPgDriver({
      connectionString: h.clone.urlFor("app_web", TEST_PASSWORDS.appWeb),
      max: 1,
      applicationName: "dz_race_2",
    });

    try {
      const probeConn2 = await conn2Driver.connect();
      const pid2 = await getBackendPid(probeConn2);
      probeConn2.release();

      const pid1Ready = deferred<number>();
      const releaseTx1 = deferred<void>();

      const tx1Promise = transferBetweenWallets(
        conn1Driver,
        asTenant(TENANT_A, USER_OWNER_A),
        {
          fromWalletId: WALLET_A1,
          toWalletId: WALLET_A2,
          amountMinor: 100n,
          reason: "tx1",
        },
        {
          maxRetries: 0,
          afterLocks: async (tx) => {
            const pid1 = await getBackendPid(tx.conn);
            pid1Ready.resolve(pid1);
            await releaseTx1.promise;
          },
        },
      );

      const pid1 = await pid1Ready.promise;

      const tx2Promise = transferBetweenWallets(
        conn2Driver,
        asTenant(TENANT_A, USER_OWNER_A),
        {
          fromWalletId: WALLET_A2,
          toWalletId: WALLET_A1,
          amountMinor: 40n,
          reason: "tx2",
        },
        { maxRetries: 0 },
      );

      const blockers = await waitUntilBlockedBy({
        observer: h.migrator,
        blockedPid: pid2,
        expectedBlockerPid: pid1,
        racingPromise: tx2Promise,
        timeoutMs: 5_000,
      });
      expect(blockers).toContain(pid1);

      const activeLocks = await inspectActiveLocks(h.migrator, [pid1, pid2]);
      expect(
        activeLocks.some(
          (lk) =>
            lk.pid === pid1 &&
            lk.relation === "wallets" &&
            lk.mode === "RowShareLock" &&
            lk.granted,
        ),
      ).toBe(true);
      expect(activeLocks.some((lk) => lk.pid === pid2 && !lk.granted)).toBe(true);

      releaseTx1.resolve();
      const [res1, res2] = await Promise.all([tx1Promise, tx2Promise]);
      expect(res1.status).toBe("applied");
      expect(res2.status).toBe("applied");

      const finalBalances = await h.migrator.query<{
        readonly id: string;
        readonly balance_minor: string;
      }>(
        `SELECT id::text AS id, balance_minor::text AS balance_minor
           FROM public.wallets
          WHERE tenant_id = $1::uuid
          ORDER BY id ASC`,
        [TENANT_A],
      );
      expect(finalBalances.rows).toEqual([
        { id: WALLET_A1, balance_minor: (BIG_BALANCE - 60n).toString() },
        { id: WALLET_A2, balance_minor: "560" },
      ]);

      const eventCount = await h.migrator.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM public.wallet_events WHERE tenant_id = $1::uuid",
        [TENANT_A],
      );
      expect(eventCount.rows[0]?.cnt).toBe("4");
    } finally {
      await Promise.allSettled([conn1Driver.close(), conn2Driver.close()]);
    }
  });

  it("claims, fences stale attempts, and delivers webhook_outbox items via Graph-free worker helpers", async () => {
    const h = await openHarness("outbox");
    harness = h;

    const xfer = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A1,
      toWalletId: WALLET_A2,
      amountMinor: 10n,
      reason: "outbox-test",
    });
    expect(xfer.status).toBe("applied");

    // Claim batch directly and prove stale expectedAttempts is rejected.
    const workerScope = asWorker("webhook-dispatcher");
    const claimed = await claimQueueBatch(h.worker, webhookOutboxQueue, {
      scope: workerScope,
      limit: 10,
      leaseSeconds: 30,
      maxAttempts: 3,
    });
    expect(claimed.items).toHaveLength(1);
    const firstItem = claimed.items[0];
    expect(firstItem?.row.topic).toBe("billing.wallet.transferred");
    const claimedAttempts = firstItem?.row.attempts ?? 0;
    expect(claimedAttempts).toBe(1);
    expect(typeof firstItem?.claim.leaseEpoch).toBe("string");

    const staleComplete = await completeQueueItem(h.worker, webhookOutboxQueue, {
      scope: workerScope,
      key: firstItem?.claim.key ?? { tenant_id: "", id: "" },
      outcome: "delivered",
      expectedLeaseEpoch: "01950000-0000-7000-8000-000000000000",
      expectedAttempts: claimedAttempts - 1,
    });
    expect(staleComplete.updated).toBe(false);

    // Return item to pending for retry using the claim handle, then deliver via processOutboxBatch.
    const requeued = await completeQueueItem(h.worker, webhookOutboxQueue, {
      scope: workerScope,
      claim: firstItem?.claim as NonNullable<typeof firstItem>["claim"],
      outcome: "retry",
      retryDelaySeconds: 0,
    });
    expect(requeued.updated).toBe(true);

    const seenTopics: string[] = [];
    const processed = await processOutboxBatch(h.worker, "webhook-dispatcher", 10, async (item) => {
      seenTopics.push(item.topic);
      return "delivered";
    });
    expect(seenTopics).toEqual(["billing.wallet.transferred"]);
    expect(processed).toHaveLength(1);
    expect(processed[0]?.updated).toBe(true);
    expect(processed[0]?.deliveredAt).toMatch(CANONICAL_INSTANT_RE);

    // Astra A14 + A7: uppercase UUID transfer canonicalizes cleanly and terminal attempts >= 3 transitions to "failed"!
    const upperXfer = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
      fromWalletId: WALLET_A1.toUpperCase(),
      toWalletId: WALLET_A2.toUpperCase(),
      amountMinor: 5n,
      reason: "upper-uuid-test",
    });
    expect(upperXfer.status).toBe("applied");
    if (upperXfer.status === "applied") {
      expect(upperXfer.value.fromBalanceMinor).toBe(BIG_BALANCE - 15n);
      expect(upperXfer.value.toBalanceMinor).toBe(515n);
    }

    // Repeated retry up to attempt 3 transitions to terminal "failed" instead of stranding in "pending"!
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const batch = await processOutboxBatch(
        h.worker,
        "webhook-dispatcher",
        10,
        async () => "retry",
      );
      expect(batch).toHaveLength(1);
      expect(batch[0]?.outcome).toBe("retry");
      await h.migrator.query(
        "UPDATE public.webhook_outbox SET available_at = pg_catalog.now() - interval '1 second' WHERE status = 'pending'",
      );
    }
    const terminalBatch = await processOutboxBatch(
      h.worker,
      "webhook-dispatcher",
      10,
      async () => "retry",
    );
    expect(terminalBatch).toHaveLength(1);
    expect(terminalBatch[0]?.outcome).toBe("failed");
    expect(terminalBatch[0]?.updated).toBe(true);
    const failedRow = await h.migrator.query<{ readonly status: string }>(
      "SELECT status FROM public.webhook_outbox WHERE id = $1::uuid",
      [terminalBatch[0]?.id],
    );
    expect(failedRow.rows[0]?.status).toBe("failed");

    // Wave 3 Astra A7: a rejecting deliverFn on item 1 must NOT abandon item 2 in the same batch,
    // AND an expired final-attempt (attempt=3) lease must be reclaimed & terminalized to "failed"
    // without re-invoking deliverFn!
    for (const reason of ["batch-reject-item-1", "batch-ok-item-2"]) {
      const r = await transferBetweenWallets(h.web, asTenant(TENANT_A, USER_OWNER_A), {
        fromWalletId: WALLET_A1,
        toWalletId: WALLET_A2,
        amountMinor: 1n,
        reason,
      });
      expect(r.status).toBe("applied");
    }
    let callIdx = 0;
    const mixedBatch = await processOutboxBatch(h.worker, "webhook-dispatcher", 10, async () => {
      callIdx += 1;
      if (callIdx === 1) {
        throw new Error("Simulated transient webhook timeout");
      }
      return "delivered";
    });
    expect(mixedBatch).toHaveLength(2);
    expect(mixedBatch[0]?.outcome).toBe("retry");
    expect(mixedBatch[0]?.updated).toBe(true);
    expect(mixedBatch[1]?.outcome).toBe("delivered");
    expect(mixedBatch[1]?.updated).toBe(true);

    // Simulate a worker crash during attempt 3: row stuck in processing with attempts=3 & expired lease.
    const crashItemId = mixedBatch[0]?.id;
    await h.migrator.query(
      `UPDATE public.webhook_outbox
          SET status = 'processing',
              attempts = 3,
              available_at = pg_catalog.now() - interval '1 second'
        WHERE id = $1::uuid`,
      [crashItemId],
    );
    let redelivered = 0;
    const recoveredBatch = await processOutboxBatch(
      h.worker,
      "webhook-dispatcher",
      10,
      async () => {
        redelivered += 1;
        return "delivered";
      },
    );
    expect(redelivered).toBe(0);
    expect(recoveredBatch).toHaveLength(1);
    expect(recoveredBatch[0]?.id).toBe(crashItemId);
    expect(recoveredBatch[0]?.outcome).toBe("failed");
    expect(recoveredBatch[0]?.updated).toBe(true);
    const recoveredRow = await h.migrator.query<{ readonly status: string }>(
      "SELECT status FROM public.webhook_outbox WHERE id = $1::uuid",
      [crashItemId],
    );
    expect(recoveredRow.rows[0]?.status).toBe("failed");
  });

  it("composes Drizzle service functions on one tx, isolating an optional step with tx.savepoint", async () => {
    harness = await openHarness("compose");
    const { web, migrator } = harness;

    const recordEvent = async (tx: ScopedTxQueryContext, walletId: string, delta: bigint) => {
      await drizzle(tx.pgClient)
        .insert(walletEvents)
        .values({ tenantId: TENANT_A, walletId, deltaMinor: delta, reason: "compose" });
    };
    const debit = async (tx: ScopedTxQueryContext, walletId: string, amount: bigint) => {
      await recordEvent(tx, walletId, -amount);
      await drizzle(tx.pgClient)
        .update(wallets)
        .set({ balanceMinor: drizzleSql`${wallets.balanceMinor} - ${amount.toString()}::bigint` })
        .where(eq(wallets.id, walletId));
    };

    const res = await withScope(
      web,
      asTenant(TENANT_A, USER_OWNER_A),
      { operation: "compose.debit" },
      async (tx) => {
        await debit(tx, WALLET_A2, 100n);
        // Overdraws: `wallets_balance_nonnegative` fails after the event row was inserted.
        return await tx
          .savepoint(() => debit(tx, WALLET_A2, 10_000n))
          .then(
            () => "debited",
            () => "skipped",
          );
      },
    );
    expect(res.status === "applied" && res.value).toBe("skipped");

    const state = await migrator.query<{ readonly balance: string; readonly deltas: string }>(
      `SELECT w.balance_minor::text AS balance,
              (SELECT pg_catalog.string_agg(e.delta_minor::text, ',')
                 FROM public.wallet_events e WHERE e.wallet_id = w.id) AS deltas
         FROM public.wallets w WHERE w.id = $1::uuid`,
      [WALLET_A2],
    );
    expect(state.rows[0]).toEqual({ balance: "400", deltas: "-100" });
  });

  it("parses Drizzle boolean, serial, integer, bigint, jsonb, timestamptz, and db.execute natively on both borrowed and owned pools", async () => {
    const h = await openHarness("drizzle_types");
    harness = h;

    await h.migrator.query(`
      CREATE TABLE public.typed_probe (
        seq serial PRIMARY KEY,
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        flag boolean NOT NULL,
        qty integer NOT NULL,
        big_amount bigint NOT NULL,
        meta jsonb NOT NULL,
        created_at timestamptz NOT NULL
      );
      ALTER TABLE public.typed_probe ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.typed_probe FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON TABLE public.typed_probe FROM PUBLIC;
      GRANT SELECT, INSERT ON TABLE public.typed_probe TO app_web;
      GRANT USAGE, SELECT ON SEQUENCE public.typed_probe_seq_seq TO app_web;
      CREATE POLICY typed_probe_allow ON public.typed_probe
        AS PERMISSIVE FOR ALL TO app_web
        USING (tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY typed_probe_ceiling ON public.typed_probe
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.scope_kind()) = 'tenant')
        WITH CHECK ((SELECT app.scope_kind()) = 'tenant');
    `);

    const typedProbe = pgTable("typed_probe", {
      seq: pgSerial("seq").primaryKey(),
      tenantId: pgUuid("tenant_id").notNull(),
      flag: pgBoolean("flag").notNull(),
      qty: pgInteger("qty").notNull(),
      bigAmount: pgBigint("big_amount", { mode: "bigint" }).notNull(),
      meta: pgJsonb("meta").$type<{ readonly ok: boolean; readonly n: number }>().notNull(),
      createdAt: pgTimestamp("created_at", { withTimezone: true }).notNull(),
    });
    const hugeBigInt = 9007199254740995n;
    const insertedAt = new Date("2026-06-15T12:34:56.123Z");

    const borrowedPool = new pg.Pool({
      connectionString: h.clone.urlFor("app_web", TEST_PASSWORDS.appWeb),
      max: 2,
    });
    borrowedPool.on("error", () => {});
    const borrowedDriver = fromPgPool(borrowedPool);
    try {
      for (const driver of [h.web, borrowedDriver]) {
        const res = await withScope(
          driver,
          asTenant(TENANT_A, USER_OWNER_A),
          { operation: "drizzle.typed_probe", requiredRoles: ["owner"] },
          async (tx) => {
            const db = drizzle(tx.pgClient, { schema: { typedProbe } });
            const [inserted] = await db
              .insert(typedProbe)
              .values({
                tenantId: TENANT_A,
                flag: false,
                qty: 42,
                bigAmount: hugeBigInt,
                meta: { ok: true, n: 7 },
                createdAt: insertedAt,
              })
              .returning();
            const execRes = await db.execute(
              drizzleSql`SELECT false AS b, 99::int4 AS n, '{"k":true}'::jsonb AS j`,
            );
            return { inserted, execRow: execRes.rows[0] };
          },
        );
        expect(res.status).toBe("applied");
        if (res.status === "applied") {
          expect(typeof res.value.inserted?.seq).toBe("number");
          expect(res.value.inserted?.flag).toBe(false);
          expect(res.value.inserted?.qty).toBe(42);
          expect(res.value.inserted?.bigAmount).toBe(hugeBigInt);
          expect(res.value.inserted?.meta).toEqual({ ok: true, n: 7 });
          expect(res.value.inserted?.createdAt).toBeInstanceOf(Date);
          expect(res.value.execRow).toEqual({ b: false, n: 99, j: { k: true } });
        }
      }
      // Closing the borrowed wrapper must leave the caller's pool open.
      await borrowedDriver.close();
      const alive = await borrowedPool.query("SELECT 1 AS ok");
      expect(alive.rows[0]).toEqual({ ok: 1 });
    } finally {
      await borrowedPool.end();
    }
  });
});
