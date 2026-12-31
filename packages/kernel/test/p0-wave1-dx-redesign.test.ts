/**
 * Wave 1 pre-publish DX redesign & safety test suite (live PG 18.7 + pure unit):
 * - `defineOverlay` from `@pgcanon/tx` / `@pgcanon/core` (zero `@pgcanon/verify` runtime import)
 *   + `"__proto__"`-safe deep freeze + `unclassifiedTables` + bootstrap system-table auto-classification
 * - `asWorker(actor)` vs `asSystem(actor, tenantId, reason)` + eager PG UUID validation + token whitespace check
 * - `withScope` top-level `status: "commit_unknown"`, `guards` allowlist (compile-time + `PGCANON_UNKNOWN_GUARD`),
 *   narrowed `tx.runtime.tenantId: string`, bound `tx.acquireLocks` + `PGCANON_MISSING_LOCK_OVERLAY`,
 *   3-RT folded `lockTimeoutMs` + `applicationName`, and `PGCANON_BOOTSTRAP_MISSING` diagnostics
 * - Completion-ready `{ row, claim }` with minimal `selectColumns`, descriptor-level `statuses`/`lastErrorColumn`,
 *   `lastError` trace redaction, `queueFromOverlay` PK inheritance, unified `completeQueueItem` on both standard
 *   and coalescing queues, and bounded pre-COMMIT retry releasing connections before sleep
 * - `verifyAgainstReference` defaulting `checkRuntimeContract: "auto"` + `runtimeContractChecked`
 *   + CLI `pgcanon diff --json` structured redacted exit-2 JSON errors
 * - `@pgcanon/pgtest` `withClonedDatabase(template, fn)` auto-name + URL-error drop cleanup,
 *   and `withTwoConnections` bounded `acquireTimeoutMs` & unified `teardownTimeoutMs`
 * - `codecs.textEnum` & `codecs.sumNumeric` (and removal of `codecs.count`)
 */

import {
  asShareToken,
  asSystem,
  asTenant,
  asUser,
  asWorker,
  codecs,
  createPgDriver,
  defineOverlay as defineOverlayCore,
  isPgCanonInvariantError,
  nullableField,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import {
  createBarrier,
  waitUntilBlockedBy,
  withClonedDatabase,
  withPgCluster,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  createTxRunner,
  defineOverlay,
  defineQueue,
  queueFromOverlay,
  type TraceEvent,
  withScope,
} from "@pgcanon/tx";
import {
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { describe, expect, it } from "vitest";

const TENANT_A = "01970000-0000-7000-8000-00000000a001";
const USER_A = "01970000-0000-7000-8000-00000000b001";
const WALLET_1 = "01970000-0000-7000-8000-00000000c001";
const WALLET_2 = "01970000-0000-7000-8000-00000000c002";
const JOB_1 = "01970000-0000-7000-8000-00000000d001";
const JOB_2 = "01970000-0000-7000-8000-00000000d002";

describe("Wave 1 DX redesign — pure unit & contract guarantees", () => {
  it("validates scopes eagerly (asWorker vs asSystem, UUIDs, token whitespace) and codec renames", () => {
    const workerScope = asWorker("billing-worker");
    expect(workerScope.kind).toBe("worker");
    expect(workerScope.actor).toBe("billing-worker");
    const scopedWorker = workerScope.forTenant(TENANT_A, "nightly_billing");
    expect(scopedWorker.kind).toBe("system");
    expect(scopedWorker.tenantId).toBe(TENANT_A);
    expect(scopedWorker.reason).toBe("nightly_billing");

    const sysScope = asSystem("audit-bot", TENANT_A, "reconcile");
    expect(sysScope.kind).toBe("system");
    expect(sysScope.actor).toBe("audit-bot");
    expect(sysScope.tenantId).toBe(TENANT_A);

    // Eager UUID validation before touching PostgreSQL
    expect(() => asTenant("not-a-uuid", USER_A)).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );
    expect(() => asTenant(TENANT_A, "not-a-uuid")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );
    expect(() => asSystem("audit-bot", "bad-tenant-uuid", "reason")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );
    // Token whitespace rejection
    expect(() => asUser(USER_A).withInvitation(" tok-leading")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );
    expect(() => asShareToken("tok-trailing ")).toThrowError(
      expect.objectContaining({ code: "PGCANON_INVALID_SCOPE_ARG" }),
    );

    // Codec renames & subtractions
    const statusCodec = codecs.textEnum(["pending", "done"]);
    expect(statusCodec.decode("pending")).toBe("pending");
    expect(codecs.numeric.decode("9007199254740993")).toBe("9007199254740993");
    expect("sumNumeric" in codecs).toBe(false);
    expect("count" in codecs).toBe(false);
    expect("sumBigInt" in codecs).toBe(false);
  });

  it("exports defineOverlay from @pgcanon/core and @pgcanon/tx and safely freezes __proto__ keys", () => {
    expect(defineOverlay).toBe(defineOverlayCore);

    const tablesWithProto = Object.defineProperty(
      {
        wallets: { scope: { kind: "tenant" as const }, lifecycle: { kind: "mutable" as const } },
      },
      "__proto__",
      {
        value: {
          scope: { kind: "global" as const, public: true },
          lifecycle: { kind: "mutable" as const },
        },
        enumerable: true,
        configurable: true,
      },
    );
    const ov = defineOverlay({ tables: tablesWithProto });
    expect(Object.hasOwn(ov.spec.tables, "__proto__")).toBe(true);
    expect(ov.tables.has("public.__proto__")).toBe(true);
    expect(Object.getPrototypeOf(ov.spec.tables)).toBe(Object.prototype);
  });

  it("CLI pgcanon diff --json emits structured redacted exit-2 JSON on usage AND real connection errors", async () => {
    // 1. Usage error (missing --ref-url / --migrations)
    const usageOut: string[] = [];
    const usageErr: string[] = [];
    const usageCode = await runVerifyCli(
      ["diff", "--url", "postgres://app:super_secret_pw@127.0.0.1:1/bad", "--json"],
      {
        stdout: (s) => usageOut.push(s),
        stderr: (s) => usageErr.push(s),
      },
    );
    expect(usageCode).toBe(2);
    const usageParsed = JSON.parse(usageOut.join("")) as {
      readonly ok: boolean;
      readonly exitCode: number;
      readonly error: { readonly code: string; readonly message: string };
    };
    expect(usageParsed.ok).toBe(false);
    expect(usageParsed.exitCode).toBe(2);
    expect(usageParsed.error.code).toBe("PGCANON_CLI_ERROR");
    expect(usageOut.join("")).not.toContain("super_secret_pw");
    expect(usageErr.join("")).not.toContain("super_secret_pw");

    // 2. Real connection error (both --url and --ref-url provided, unreachable port)
    const connOut: string[] = [];
    const connErr: string[] = [];
    const connCode = await runVerifyCli(
      [
        "diff",
        "--url",
        "postgres://app:live_secret_pw@127.0.0.1:1/bad",
        "--ref-url",
        "postgres://ref:ref_secret_pw@127.0.0.1:1/refbad",
        "--json",
      ],
      {
        stdout: (s) => connOut.push(s),
        stderr: (s) => connErr.push(s),
      },
    );
    expect(connCode).toBe(2);
    const connParsed = JSON.parse(connOut.join("")) as {
      readonly ok: boolean;
      readonly exitCode: number;
      readonly error: { readonly code: string; readonly message: string };
    };
    expect(connParsed.ok).toBe(false);
    expect(connParsed.exitCode).toBe(2);
    expect(connParsed.error.code).not.toBe("PGCANON_CLI_ERROR");
    expect(connOut.join("")).not.toContain("live_secret_pw");
    expect(connOut.join("")).not.toContain("ref_secret_pw");
    expect(connErr.join("")).not.toContain("live_secret_pw");
    expect(connErr.join("")).not.toContain("ref_secret_pw");
  });

  it("queue and withScope pre-COMMIT 40001 retries release their connection BEFORE sleeping", async () => {
    let activeLeases = 0;
    let maxConcurrentDuringBackoff = 0;
    let attempt = 0;
    const retryQueue = defineQueue({
      table: "public.retry_q",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        attempts: codecs.integer,
        available_at: codecs.timestamptz,
      },
    });
    const fakeDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        activeLeases += 1;
        attempt += 1;
        const cur = attempt;
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.startsWith("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("UPDATE") && cur === 1) {
              throw Object.assign(new Error("could not serialize access"), { code: "40001" });
            }
            if (sql.startsWith("ROLLBACK"))
              return { rows: [], rowCount: null, command: "ROLLBACK" };
            if (sql === "COMMIT") return { rows: [], rowCount: null, command: "COMMIT" };
            return { rows: [], rowCount: 0, command: "UPDATE" };
          },
          release() {
            activeLeases -= 1;
          },
        };
      },
      async close() {},
    };

    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = ((
      fn: (...args: unknown[]) => void,
      ms?: number,
      ...rest: unknown[]
    ) => {
      maxConcurrentDuringBackoff = Math.max(maxConcurrentDuringBackoff, activeLeases);
      return origSetTimeout(fn, Math.min(ms ?? 0, 5), ...rest);
    }) as typeof setTimeout;
    // The backoff sleep is the only timer either path starts: sample the leases held then.
    try {
      const batch = await claimQueueBatch(fakeDriver, retryQueue, {
        scope: asWorker("retry-worker"),
        limit: 5,
        leaseSeconds: 30,
        maxRetries: 2,
      });
      expect(batch.items).toEqual([]);
      expect(attempt).toBe(2);
      expect(maxConcurrentDuringBackoff).toBe(0);

      attempt = 0;
      maxConcurrentDuringBackoff = -1;
      const scoped = await withScope(
        fakeDriver,
        asWorker("retry-worker"),
        { operation: "wave1.retry_release", maxRetries: 1 },
        async (tx) => {
          await tx.query("UPDATE public.retry_q SET status = 'seen'");
          return "ok";
        },
      );
      expect(scoped.status).toBe("applied");
      expect(attempt).toBe(2);
      expect(maxConcurrentDuringBackoff).toBe(0);
      expect(activeLeases).toBe(0);
    } finally {
      globalThis.setTimeout = origSetTimeout;
    }
  });

  it("bounds PID reads and disposes a dedicated observer even when its query hangs", async () => {
    const released: boolean[] = [];
    const driver: PgDriver = {
      async query() {
        throw new Error("observer must lease");
      },
      async connect() {
        return {
          query: () => new Promise(() => {}),
          txStatus: () => "I",
          release(destroy) {
            released.push(destroy === true);
          },
        };
      },
      async close() {},
    };
    await expect(
      withTwoConnections(driver, async () => "never", { acquireTimeoutMs: 50 }),
    ).rejects.toMatchObject({ code: "PGCANON_CONCURRENCY_ACQUIRE_TIMEOUT" });
    expect(released).toEqual([true, true]);
    await expect(
      waitUntilBlockedBy({
        observer: driver,
        blockedPid: 1,
        expectedBlockerPid: 2,
        racingPromise: new Promise(() => {}),
        timeoutMs: 50,
      }),
    ).rejects.toMatchObject({ code: "PGCANON_BLOCK_TIMEOUT" });
    expect(released).toEqual([true, true, true]);
  });

  it("aborts waiting and late arrivals, times out an incomplete barrier and leaves a completed one open", async () => {
    const stopped = createBarrier(3);
    const pending = stopped.arrive();
    const reason = new Error("participant failed");
    stopped.abort(reason);
    await expect(pending).rejects.toBe(reason);
    await expect(stopped.arrive()).rejects.toBe(reason);
    const early = createBarrier(2);
    early.abort();
    await expect(early.arrive()).rejects.toMatchObject({ code: "PGCANON_BARRIER_ABORTED" });
    const timed = createBarrier(2, { timeoutMs: 25 });
    await expect(timed.arrive()).rejects.toMatchObject({ code: "PGCANON_BARRIER_TIMEOUT" });
    const complete = createBarrier(2, { timeoutMs: 100 });
    await Promise.all([complete.arrive(), complete.arrive()]);
    complete.abort();
    await expect(complete.arrive()).resolves.toBeUndefined();
  });

  it("withTwoConnections enforces bounded acquireTimeoutMs on hung connect()", async () => {
    const hungDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect() {
        return new Promise<PgLeasedConnection>(() => {
          // intentionally never resolves
        });
      },
      async close() {},
    };
    await expect(
      withTwoConnections(hungDriver, async () => "never", {
        acquireTimeoutMs: 50,
        teardownTimeoutMs: 100,
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_CONCURRENCY_ACQUIRE_TIMEOUT",
    );
  });
});

describe("Wave 1 DX redesign — live PostgreSQL 18.7 proof", () => {
  it("proves 3-RT folded scope entry, guards allowlist, bound tx.acquireLocks, {row,claim} minimal selectColumns, lastError redaction, auto runtime contract, and auto-named withClonedDatabase", async () => {
    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.tenant_members",
    });
    const appMigrationSql = [
      "SET ROLE migrator;",
      "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
      "CREATE TABLE public.tenant_members (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  user_id uuid NOT NULL,",
      "  role text NOT NULL,",
      "  PRIMARY KEY (tenant_id, user_id)",
      ");",
      "CREATE TABLE public.wallets (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  balance bigint NOT NULL CHECK (balance >= 0),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.std_jobs (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  topic text NOT NULL,",
      "  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'dead')),",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch uuid,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  delivered_at timestamptz,",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  last_error text,",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.coal_jobs (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  topic text NOT NULL,",
      "  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'done')),",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  dirty_rev bigint NOT NULL DEFAULT 1,",
      "  attempted_rev bigint,",
      "  lease_epoch uuid,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.no_err_jobs (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  status text NOT NULL DEFAULT 'pending',",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "REVOKE ALL ON TABLE public.tenants, public.tenant_members, public.wallets, public.std_jobs, public.coal_jobs, public.no_err_jobs FROM PUBLIC;",
      "GRANT SELECT ON TABLE public.tenants, public.tenant_members TO app_web, app_worker, invariant_owner;",
      "GRANT SELECT, INSERT, UPDATE (balance) ON TABLE public.wallets TO app_web;",
      "GRANT SELECT ON TABLE public.wallets TO app_worker;",
      "GRANT INSERT (tenant_id, id, topic, available_at) ON TABLE public.std_jobs TO app_web;",
      "GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at, last_error) ON TABLE public.std_jobs TO app_worker;",
      "GRANT SELECT, UPDATE (status, attempts, attempted_rev, lease_epoch, available_at, updated_at) ON TABLE public.coal_jobs TO app_worker;",
      "GRANT SELECT, UPDATE (status, attempts, available_at) ON TABLE public.no_err_jobs TO app_worker;",
      "ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY; ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY; ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY; ALTER TABLE public.wallets FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.std_jobs ENABLE ROW LEVEL SECURITY; ALTER TABLE public.std_jobs FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.coal_jobs ENABLE ROW LEVEL SECURITY; ALTER TABLE public.coal_jobs FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.no_err_jobs ENABLE ROW LEVEL SECURITY; ALTER TABLE public.no_err_jobs FORCE ROW LEVEL SECURITY;",
      // Tenant policies
      "CREATE POLICY tenants_web_ceil ON public.tenants AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY tenants_web_sel ON public.tenants FOR SELECT TO app_web USING (id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY tenants_wrk_ceil ON public.tenants AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY tenants_wrk_sel ON public.tenants FOR SELECT TO app_worker USING (id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY members_web_ceil ON public.tenant_members AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY members_web_sel ON public.tenant_members FOR SELECT TO app_web USING (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY members_wrk_ceil ON public.tenant_members AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY members_wrk_sel ON public.tenant_members FOR SELECT TO app_worker USING (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY wallets_web_ceil ON public.wallets AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY wallets_web_all ON public.wallets FOR ALL TO app_web USING (tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY wallets_wrk_ceil ON public.wallets AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY wallets_wrk_sel ON public.wallets FOR SELECT TO app_worker USING (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY std_jobs_web_ceil ON public.std_jobs AS RESTRICTIVE FOR ALL TO app_web USING (false) WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY std_jobs_web_ins ON public.std_jobs FOR INSERT TO app_web WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY std_jobs_wrk_ceil ON public.std_jobs AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY std_jobs_wrk_all ON public.std_jobs FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY coal_jobs_wrk_ceil ON public.coal_jobs AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY coal_jobs_wrk_all ON public.coal_jobs FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY no_err_jobs_wrk_ceil ON public.no_err_jobs AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY no_err_jobs_wrk_all ON public.no_err_jobs FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "RESET ROLE;",
    ].join("\n");

    const migrations = [
      { name: "0001_bootstrap.sql", sql: bootstrapSql, runAs: "admin" as const },
      { name: "0002_schema.sql", sql: appMigrationSql, runAs: "admin" as const },
      { name: "0003_tenant_entry.sql", sql: tenantEntrySql, runAs: "admin" as const },
    ];

    // Overlay intentionally OMITS command_receipts & system_access_log — bootstrap auto-classification covers them!
    const appOverlay = defineOverlay({
      tables: {
        tenants: { scope: { kind: "tenant", tenantKey: "id" }, primaryKey: ["id"] },
        tenant_members: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "user_id"] },
        wallets: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
        std_jobs: {
          scope: { kind: "sink" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: {
            kind: "queue",
            mode: "standard",
            leaseEpochColumn: "lease_epoch",
            mutableDeliveryColumns: [
              "status",
              "attempts",
              "lease_epoch",
              "available_at",
              "delivered_at",
              "updated_at",
              "last_error",
            ],
          },
        },
        coal_jobs: {
          scope: { kind: "system" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: {
            kind: "queue",
            mode: "coalescing",
            revColumn: "dirty_rev",
            attemptedRevColumn: "attempted_rev",
            leaseEpochColumn: "lease_epoch",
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
        no_err_jobs: {
          scope: { kind: "system" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: {
            kind: "queue",
            mode: "standard",
            mutableDeliveryColumns: ["status", "attempts", "available_at"],
          },
        },
      },
      lockOrder: [["tenants", "wallets"]],
      receipts: { table: "public.command_receipts" },
    });

    await withPgCluster(async (cluster) => {
      await withTemplateDatabase(
        {
          adminUrl: cluster.adminUrl,
          templateName: `pgc_tpl_wave1_${process.pid}`,
          migrations,
          connectRoles: ["app_web", "app_worker", "migrator"],
        },
        async (template) => {
          // 1. 2-arg auto-named withClonedDatabase(template, fn)
          await withClonedDatabase(template, async ({ clone, driver: admin }) => {
            expect(clone.dbName).toMatch(/^pgc_clone_/);
            await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
            await admin.query(
              "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
              [TENANT_A, USER_A],
            );
            await admin.query(
              "INSERT INTO public.wallets (tenant_id, id, balance) VALUES ($1::uuid, $2::uuid, 500), ($1::uuid, $3::uuid, 100)",
              [TENANT_A, WALLET_1, WALLET_2],
            );

            const web = createPgDriver({
              connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
              max: 2,
            });
            const worker = createPgDriver({
              connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
              max: 2,
            });
            try {
              // 2. Folded 3-RT scope entry with lockTimeoutMs + applicationName + narrowed tx.runtime + bound tx.acquireLocks + guards
              const runner = createTxRunner(web, { overlay: appOverlay, applicationName: true });
              const scopeRes = await runner.withScope(
                asTenant(TENANT_A, USER_A),
                {
                  operation: "wallet.transfer",
                  lockTimeoutMs: 1234,
                  guards: ["SELF_TRANSFER", "LOW_BALANCE"] as const,
                },
                async (tx) => {
                  // Narrowed runtime.tenantId: string (compile-time & runtime)
                  const scopedTenantId: string = tx.runtime.tenantId;
                  expect(scopedTenantId).toBe(TENANT_A);

                  const cfgRow = await tx.query<{
                    readonly lt: string;
                    readonly app_name: string;
                  }>(
                    "SELECT current_setting('lock_timeout') AS lt, current_setting('application_name') AS app_name",
                  );
                  expect(cfgRow.rows[0]?.lt).toBe("1234ms");
                  expect(cfgRow.rows[0]?.app_name).toContain("wallet.transfer");

                  // Bound tx.acquireLocks inherits overlay automatically!
                  const [locked] = await tx.acquireLocks([
                    {
                      kind: "rows",
                      table: "wallets",
                      keys: [{ id: WALLET_2 }, { id: WALLET_1 }],
                      keyCodecs: { id: codecs.uuid },
                      returning: { id: codecs.uuid, balance: codecs.bigint },
                    },
                  ]);
                  expect(locked.rows).toHaveLength(2);
                  return locked.rows[0]?.balance ?? 0n;
                },
              );
              expect(scopeRes.status).toBe("applied");
              if (scopeRes.status === "applied") {
                // BEGIN (1) + folded WITH _cfg + enter_tenant_user (2) + COMMIT (3) + DISCARD ALL (4) = exactly 4 envelope RTs!
                expect(scopeRes.metrics.envelopeRoundTrips).toBe(4);
                expect(scopeRes.value).toBe(500n);
              }

              // Declared guard rejection returns GuardFailed cleanly
              const guardRej = await runner.withScope(
                asTenant(TENANT_A, USER_A),
                { operation: "wallet.transfer", guards: ["SELF_TRANSFER", "LOW_BALANCE"] as const },
                async (tx) => tx.reject("LOW_BALANCE"),
              );
              expect(guardRej.status).toBe("rejected");
              if (guardRej.status === "rejected") {
                expect(guardRej.reason).toEqual({ kind: "GuardFailed", guard: "LOW_BALANCE" });
              }

              // Undeclared guard fails closed at runtime with PGCANON_UNKNOWN_GUARD!
              await expect(
                runner.withScope(
                  asTenant(TENANT_A, USER_A),
                  { operation: "wallet.transfer", guards: ["SELF_TRANSFER"] as const },
                  async (tx) => tx.reject("TYPO_GUARD" as never),
                ),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_UNKNOWN_GUARD",
              );

              // Unbound withScope tx.acquireLocks fails at compile time AND fails closed at runtime with PGCANON_MISSING_LOCK_OVERLAY unless explicit null!
              await expect(
                withScope(
                  web,
                  asTenant(TENANT_A, USER_A),
                  { operation: "wallet.unbound_lock" },
                  async (tx) =>
                    // @ts-expect-error — unbound withScope requires explicit 2nd argument (overlay | null)
                    tx.acquireLocks([
                      {
                        kind: "rows",
                        table: "wallets",
                        keys: [{ id: WALLET_1 }],
                        keyCodecs: { id: codecs.uuid },
                      },
                    ]),
                ),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_MISSING_LOCK_OVERLAY",
              );

              // Explicit `null` opt-out succeeds on tx.acquireLocks and standalone acquireLocks
              const explicitNullLock = await withScope(
                web,
                asTenant(TENANT_A, USER_A),
                { operation: "wallet.explicit_null_lock" },
                async (tx) => {
                  const [r1] = await tx.acquireLocks(
                    [
                      {
                        kind: "rows",
                        table: "wallets",
                        keys: [{ id: WALLET_1 }],
                        keyCodecs: { id: codecs.uuid },
                      },
                    ],
                    null,
                  );
                  const [r2] = await acquireLocks(
                    tx,
                    [
                      {
                        kind: "rows",
                        table: "wallets",
                        keys: [{ id: WALLET_2 }],
                        keyCodecs: { id: codecs.uuid },
                      },
                    ],
                    null,
                  );
                  return r1.rows.length + r2.rows.length;
                },
              );
              expect(explicitNullLock.status).toBe("applied");
              if (explicitNullLock.status === "applied") {
                expect(explicitNullLock.value).toBe(2);
              }

              // 3. Completion-ready { row, claim } with minimal selectColumns + custom statuses + lastError redaction
              //    AND queueFromOverlay PK inheritance (omitting primaryKey)!
              const stdQueue = queueFromOverlay(appOverlay, "std_jobs", {
                columns: {
                  tenant_id: codecs.uuid,
                  id: codecs.uuid,
                  topic: codecs.text,
                  status: codecs.text,
                  attempts: codecs.integer,
                  lease_epoch: nullableField(codecs.uuid),
                  available_at: codecs.timestamptz,
                  delivered_at: nullableField(codecs.timestamptz),
                  updated_at: codecs.timestamptz,
                  last_error: nullableField(codecs.text),
                },
                statuses: {
                  pending: "queued",
                  processing: "running",
                  done: "done",
                  failed: "dead",
                },
              });
              const coalQueue = queueFromOverlay(appOverlay, "coal_jobs", {
                columns: {
                  tenant_id: codecs.uuid,
                  id: codecs.uuid,
                  topic: codecs.text,
                  status: codecs.text,
                  attempts: codecs.integer,
                  dirty_rev: codecs.bigint,
                  attempted_rev: nullableField(codecs.bigint),
                  lease_epoch: nullableField(codecs.uuid),
                  available_at: codecs.timestamptz,
                  updated_at: codecs.timestamptz,
                },
              });
              const noErrQueue = queueFromOverlay(appOverlay, "no_err_jobs", {
                columns: {
                  tenant_id: codecs.uuid,
                  id: codecs.uuid,
                  status: codecs.text,
                  attempts: codecs.integer,
                  available_at: codecs.timestamptz,
                },
              });

              await admin.query(
                `INSERT INTO public.std_jobs (tenant_id, id, topic, available_at)
               VALUES ($1::uuid, $2::uuid, 'invoice.send', pg_catalog.now() - interval '5 seconds')`,
                [TENANT_A, JOB_1],
              );
              await admin.query(
                `INSERT INTO public.coal_jobs (tenant_id, id, topic, dirty_rev, available_at)
               VALUES ($1::uuid, $2::uuid, 'search.reindex', 3, pg_catalog.now() - interval '5 seconds')`,
                [TENANT_A, JOB_2],
              );

              // Minimal selectColumns: ["topic"] — row ONLY contains { topic }, claim has full PK + leaseEpoch + attempts!
              const stdBatch = await claimQueueBatch(worker, stdQueue, {
                scope: asWorker("wave1-worker"),
                limit: 5,
                leaseSeconds: 60,
                selectColumns: ["topic"],
                lockTimeoutMs: 2500,
                applicationName: true,
              });
              expect(stdBatch.items).toHaveLength(1);
              const stdItem = stdBatch.items[0];
              expect(stdItem).toBeDefined();
              if (stdItem !== undefined) {
                expect(stdItem.row).toEqual({ topic: "invoice.send" });
                expect(stdItem.claim.key).toEqual({ tenant_id: TENANT_A, id: JOB_1 });
                expect(stdItem.claim.attempts).toBe(1);
                expect(typeof stdItem.claim.leaseEpoch).toBe("string");

                // Complete with retry + lastError -> lastError is persisted in DB AND redacted in onTrace!
                const traceEvents: TraceEvent[] = [];
                const retried = await completeQueueItem(worker, stdQueue, {
                  scope: asWorker("wave1-worker"),
                  claim: stdItem.claim,
                  outcome: "retry",
                  retryDelaySeconds: 0,
                  lastError: "Bearer secret_api_key_999 failed upstream",
                  onTrace: (ev) => traceEvents.push(ev),
                });
                expect(retried.updated).toBe(true);
                if (retried.updated) {
                  expect(retried.statusAfter).toBe("queued");
                }
                const bodyTrace = traceEvents.find((e) => e.phase === "body");
                expect(bodyTrace).toBeDefined();
                expect(bodyTrace?.redactedParams).toContain("[REDACTED]");
                expect(JSON.stringify(bodyTrace?.redactedParams)).not.toContain(
                  "secret_api_key_999",
                );

                const dbErrRow = await admin.query<{ readonly last_error: string | null }>(
                  "SELECT last_error FROM public.std_jobs WHERE id = $1::uuid",
                  [JOB_1],
                );
                expect(dbErrRow.rows[0]?.last_error).toBe(
                  "Bearer secret_api_key_999 failed upstream",
                );
              }

              // Passing lastError on a queue without a lastError column fails closed!
              await expect(
                completeQueueItem(worker, noErrQueue, {
                  scope: asWorker("wave1-worker"),
                  key: { tenant_id: TENANT_A, id: JOB_1 },
                  outcome: "failed",
                  expectedAttempts: 1,
                  lastError: "boom",
                }),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_UNKNOWN_COLUMN",
              );

              // Coalescing queue with minimal selectColumns: ["topic"] + unified completeQueueItem({ claim })!
              const coalBatch = await claimQueueBatch(worker, coalQueue, {
                scope: asWorker("wave1-worker"),
                limit: 5,
                leaseSeconds: 60,
                selectColumns: ["topic"],
              });
              expect(coalBatch.items).toHaveLength(1);
              const coalItem = coalBatch.items[0];
              expect(coalItem).toBeDefined();
              if (coalItem !== undefined) {
                expect(coalItem.row).toEqual({ topic: "search.reindex" });
                expect(coalItem.claim.rev).toBe(3n);
                expect(typeof coalItem.claim.leaseEpoch).toBe("string");
                const coalDone = await completeQueueItem(worker, coalQueue, {
                  scope: asWorker("wave1-worker"),
                  claim: coalItem.claim,
                });
                expect(coalDone.updated).toBe(true);
                expect(coalDone.requeued).toBe(false);
                if (coalDone.updated) {
                  expect(coalDone.statusAfter).toBe("done");
                }
              }

              // Real-PG 55P03 lock-contention retry on completeQueueItem:
              // re-claim std_jobs row, hold an explicit FOR UPDATE lock from an admin connection,
              // then release it after the first lockTimeoutMs=40ms timeout so retry #2 succeeds!
              const stdReclaimed = await claimQueueBatch(worker, stdQueue, {
                scope: asWorker("wave1-worker"),
                limit: 1,
                leaseSeconds: 60,
                selectColumns: ["topic"],
              });
              expect(stdReclaimed.items).toHaveLength(1);
              const contenderClaim = stdReclaimed.items[0]?.claim;
              expect(contenderClaim).toBeDefined();
              if (contenderClaim !== undefined) {
                const blockerConn = await admin.connect();
                let blockerDone = false;
                let releaseBlockerTimer: ReturnType<typeof setTimeout> | undefined;
                try {
                  await blockerConn.query("BEGIN");
                  await blockerConn.query(
                    "SELECT 1 FROM public.std_jobs WHERE tenant_id = $1::uuid AND id = $2::uuid FOR UPDATE",
                    [TENANT_A, JOB_1],
                  );
                  releaseBlockerTimer = setTimeout(() => {
                    void blockerConn.query("ROLLBACK").finally(() => {
                      blockerDone = true;
                    });
                  }, 90);
                  const contendedTraces: TraceEvent[] = [];
                  const contended = await completeQueueItem(worker, stdQueue, {
                    scope: asWorker("wave1-worker"),
                    claim: contenderClaim,
                    outcome: "delivered",
                    lockTimeoutMs: 40,
                    maxRetries: 6,
                    onTrace: (ev) => contendedTraces.push(ev),
                  });
                  expect(contended.updated).toBe(true);
                  if (contended.updated) {
                    expect(contended.statusAfter).toBe("done");
                  }
                  expect(
                    contendedTraces.filter((e) => e.phase === "body").length,
                  ).toBeGreaterThanOrEqual(2);
                } finally {
                  if (releaseBlockerTimer !== undefined) clearTimeout(releaseBlockerTimer);
                  if (!blockerDone) {
                    await blockerConn.query("ROLLBACK").catch(() => {});
                  }
                  blockerConn.release();
                }
              }

              // 4. Bootstrap auto-classification + checkRuntimeContract: "auto" default!
              // Wave 2 (Opus H1 / Astra A5): standalone verifyOverlay fails closed on unverified
              // command_receipts/system_access_log unless verifiedSystemTableSchema is provided!
              const liveSnap = await introspectCatalogRaw(admin);
              const standaloneOvReport = verifyOverlay(liveSnap, appOverlay, { mode: "exact" });
              expect(standaloneOvReport.ok).toBe(false);
              expect(
                standaloneOvReport.errors.filter((d) => d.code === "UNCLASSIFIED_TABLE").length,
              ).toBeGreaterThanOrEqual(2);

              const ovReport = verifyOverlay(liveSnap, appOverlay, {
                mode: "exact",
                verifiedSystemTableSchema: "public",
              });
              expect(ovReport.errors).toEqual([]);
              expect(ovReport.ok).toBe(true);

              const refReport = await verifyAgainstReference(
                admin,
                { kind: "migrations", adminUrl: cluster.adminUrl, migrations },
                { mode: "exact", overlay: appOverlay, allowSameCluster: true },
              );
              expect(refReport.ok).toBe(true);
              expect(refReport.runtimeContractChecked).toBe(true);
              expect(refReport.errors).toEqual([]);

              // Tamper app.enter_guest() metadata identically on live AND reference -> 0 catalog drift,
              // proving automatic checkRuntimeContract: "auto" catches it independently!
              const tamperSql = "ALTER FUNCTION app.enter_guest() SECURITY INVOKER;";
              await admin.query(tamperSql);
              await withClonedDatabase(template, async ({ driver: refAdmin }) => {
                await refAdmin.query(tamperSql);
                const tamperedSnap = await introspectCatalogRaw(admin);
                const refTamperedSnap = await introspectCatalogRaw(refAdmin);
                expect(diffCatalogSnapshots(tamperedSnap, refTamperedSnap).ok).toBe(true);
                const autoCatchReport = await verifyAgainstReference(
                  admin,
                  { kind: "driver", driver: refAdmin },
                  { mode: "exact", overlay: appOverlay, allowSameCluster: true },
                );
                expect(autoCatchReport.runtimeContractChecked).toBe(true);
                expect(autoCatchReport.ok).toBe(false);
                expect(autoCatchReport.errors.some((d) => d.object.includes("enter_guest"))).toBe(
                  true,
                );
              });
            } finally {
              await Promise.allSettled([web.close(), worker.close()]);
            }
          });

          // 5. PGCANON_BOOTSTRAP_MISSING on unbootstrapped database!
          await withTemplateDatabase(
            {
              adminUrl: cluster.adminUrl,
              templateName: `pgc_tpl_noboot_${process.pid}`,
              migrations: [{ name: "0001_empty.sql", sql: "SELECT 1;", runAs: "admin" }],
              connectRoles: ["app_web"],
            },
            async (emptyTpl) => {
              await withClonedDatabase(emptyTpl, async ({ driver: emptyAdmin }) => {
                await expect(
                  withScope(
                    emptyAdmin,
                    asWorker("unbootstrapped-worker"),
                    { operation: "probe.noboot" },
                    async () => 1,
                  ),
                ).rejects.toSatisfy(
                  (err: unknown) =>
                    isPgCanonInvariantError(err) &&
                    err.code === "PGCANON_BOOTSTRAP_MISSING" &&
                    (err.remediation ?? "").includes("pgcanon bootstrap"),
                );
              });
            },
          );
        },
      );
    });
  }, 60_000);
});
