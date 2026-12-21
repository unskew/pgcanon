/**
 * Core invariant: Wave 3 final pre-`0.1.0` hardening & DX regression suite proving
 * every Round 3 A-item and key B-item across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, and `@pgcanon/pgtest` (both pure unit contracts and live
 * isolated PostgreSQL 18.7 executions).
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  asSystem,
  asWorker,
  codecs,
  createPgDriver,
  defineOverlay,
  fromPgPool,
  isPgCanonInvariantError,
  nullableField,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { toSecurityBreachError } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  ensurePgCluster,
  withPgCluster,
  withTwoConnections,
} from "@pgcanon/pgtest";
import { claimQueueBatch, completeQueueItem, defineQueue, withScope } from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  emitBootstrapSql,
  emitOverlayPolicyStubs,
  verifyAgainstReference,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import * as verifyCliModule from "@pgcanon/verify/cli";
import { describe, expect, it } from "vitest";

const TENANT_A = "01960000-0000-7000-8000-0000000000a1";

function buildQueueSnapshot(options: {
  readonly columns: readonly {
    readonly name: string;
    readonly pgType: string;
    readonly notNull?: boolean;
  }[];
  readonly workerUpdateCols: readonly string[];
  readonly tableUpdate?: boolean;
}): CatalogSnapshot {
  return {
    serverVersionNum: 180_007,
    schemas: ["public"],
    runtimeRoles: ["app_web", "app_worker"],
    tables: [
      {
        schema: "public",
        name: "jobs",
        owner: "migrator",
        rlsEnabled: true,
        rlsForced: true,
        hasPublicGrants: false,
        comment: null,
        isPartitioned: false,
      },
    ],
    columns: options.columns.map((c) => ({
      schema: "public",
      table: "jobs",
      name: c.name,
      pgType: c.pgType,
      notNull: c.notNull ?? true,
      hasDefault: false,
      defaultExpr: null,
      identity: "",
      generated: false,
    })),
    constraints: [
      {
        schema: "public",
        table: "jobs",
        name: "jobs_pkey",
        type: "p",
        columns: ["id"],
        refSchema: null,
        refTable: null,
        refColumns: [],
        deleteAction: " ",
        updateAction: " ",
        deferrable: false,
        initDeferred: false,
        validated: true,
        enforced: true,
        definition: "PRIMARY KEY (id)",
      },
    ],
    indexes: [],
    triggers: [],
    constraintTriggers: [],
    policies: [
      {
        schema: "public",
        table: "jobs",
        name: "jobs_worker_sel",
        permissive: true,
        command: "SELECT",
        roles: ["app_worker"],
        qual: "true",
        withCheck: null,
      },
      {
        schema: "public",
        table: "jobs",
        name: "jobs_worker_upd",
        permissive: true,
        command: "UPDATE",
        roles: ["app_worker"],
        qual: "true",
        withCheck: "true",
      },
      {
        schema: "public",
        table: "jobs",
        name: "jobs_web_ceiling",
        permissive: false,
        command: "ALL",
        roles: ["app_web"],
        qual: "false",
        withCheck: "(SELECT app.scope_kind()) = 'tenant'",
      },
      {
        schema: "public",
        table: "jobs",
        name: "jobs_worker_ceiling",
        permissive: false,
        command: "ALL",
        roles: ["app_worker"],
        qual: "(SELECT app.scope_kind()) = 'worker'",
        withCheck: "(SELECT app.scope_kind()) = 'worker'",
      },
    ],
    functions: [],
    views: [],
    matviews: [],
    rules: [],
    enums: [],
    extensions: [],
    roles: [
      {
        name: "app_web",
        login: true,
        superuser: false,
        bypassRls: false,
        createDb: false,
        createRole: false,
        replication: false,
        settings: {},
      },
      {
        name: "app_worker",
        login: true,
        superuser: false,
        bypassRls: false,
        createDb: false,
        createRole: false,
        replication: false,
        settings: {},
      },
    ],
    runtimeMemberships: [],
    defaultAcls: [],
    parameterAcls: [],
    partitions: [],
    privileges: {
      schemaCreate: {},
      tablePrivs: {
        "public.jobs": {
          app_web: { INSERT: true },
          app_worker: {
            SELECT: true,
            ...(options.tableUpdate ? { UPDATE: true } : {}),
          },
        },
      },
      anyColumnPrivs: {},
      columnPrivs: {
        "public.jobs": {
          app_worker: {
            SELECT: [],
            INSERT: [],
            UPDATE: [...options.workerUpdateCols],
          },
        },
      },
    },
  };
}

describe("Wave 3 final pre-0.1.0 polish & hardening regressions", () => {
  it("Astra A1/A2/A5/A8/A10 & Opus A1/B1/B3/B7/B10: pure unit & contract guards fail closed", async () => {
    // 1. Astra A1: queue PK rejects jsonb and array types upfront
    expect(() =>
      defineQueue({
        table: "public.bad_json_pk",
        primaryKey: ["id"],
        columns: {
          id: codecs.jsonb,
          status: codecs.text,
          available_at: codecs.timestamptz,
          lease_epoch: nullableField(codecs.uuid),
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_PK" }));

    expect(() =>
      defineQueue({
        table: "public.bad_arr_pk",
        primaryKey: ["id"],
        columns: {
          id: codecs.array(codecs.text),
          status: codecs.text,
          available_at: codecs.timestamptz,
          lease_epoch: nullableField(codecs.uuid),
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_INVALID_QUEUE_PK" }));

    // 2. Astra A2: cross-descriptor claim mismatch rejected even on the same table name
    const qEpochA = defineQueue({
      table: "public.shared_q",
      primaryKey: ["id"],
      leaseEpochColumn: "lease_epoch_a",
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        lease_epoch_a: nullableField(codecs.uuid),
        lease_epoch_b: nullableField(codecs.uuid),
      },
    });
    const qEpochB = defineQueue({
      table: "public.shared_q",
      primaryKey: ["id"],
      leaseEpochColumn: "lease_epoch_b",
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        lease_epoch_a: nullableField(codecs.uuid),
        lease_epoch_b: nullableField(codecs.uuid),
      },
    });
    const fakeDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        throw new Error("should not reach DB");
      },
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        throw new Error("should not reach DB");
      },
      async close(): Promise<void> {},
    };
    await expect(
      completeQueueItem(fakeDriver, qEpochB, {
        scope: asWorker("w1"),
        claim: {
          queue: {
            schema: "public",
            table: "shared_q",
            mode: "standard",
            fence: "lease_epoch",
            primaryKey: ["id"],
            statusColumn: "status",
            processingStatus: "processing",
            fenceColumn: "lease_epoch_a",
          },
          key: { id: TENANT_A },
          leaseEpoch: TENANT_A,
        },
        outcome: "delivered",
      }),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_QUEUE_CLAIM_MISMATCH",
    );
    void qEpochA;

    // 3. Astra A5: defineOverlay rejects contradictory mutableDeliveryColumns omitting declared leaseEpochColumn or including revColumn
    expect(() =>
      defineOverlay({
        tables: {
          jobs: {
            scope: { kind: "sink" },
            lifecycle: {
              kind: "queue",
              leaseEpochColumn: "lease_epoch",
              mutableDeliveryColumns: ["status", "available_at"],
            },
          },
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_OVERLAY_INVALID_LIFECYCLE" }));

    expect(() =>
      defineOverlay({
        tables: {
          dirty_jobs: {
            scope: { kind: "sink" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "rev",
              leaseEpochColumn: "lease_epoch",
              mutableDeliveryColumns: ["status", "available_at", "lease_epoch", "rev"],
            },
          },
        },
      }),
    ).toThrowError(expect.objectContaining({ code: "PGCANON_OVERLAY_INVALID_LIFECYCLE" }));

    // 4. Astra A5 + Opus B1: queue with trigger-maintained updated_at excluded from mutableDeliveryColumns passes verifyOverlay with 0 errors
    const triggerMaintainedOverlay = defineOverlay({
      tables: {
        jobs: {
          scope: { kind: "sink" },
          primaryKey: ["id"],
          lifecycle: {
            kind: "queue",
            leaseEpochColumn: "lease_epoch",
            mutableDeliveryColumns: ["status", "available_at", "lease_epoch"],
          },
        },
      },
    });
    const triggerSnap = buildQueueSnapshot({
      columns: [
        { name: "id", pgType: "uuid" },
        { name: "status", pgType: "text" },
        { name: "available_at", pgType: "timestamp with time zone" },
        { name: "lease_epoch", pgType: "uuid", notNull: false },
        { name: "updated_at", pgType: "timestamp with time zone" },
      ],
      workerUpdateCols: ["status", "available_at", "lease_epoch"],
    });
    const triggerReport = verifyOverlay(triggerSnap, triggerMaintainedOverlay);
    expect(triggerReport.errors, JSON.stringify(triggerReport.errors)).toEqual([]);

    // Default queue (omitting mutableDeliveryColumns) with physical last_error flags missing last_error UPDATE grant
    const defaultQueueOverlay = defineOverlay({
      tables: {
        jobs: {
          scope: { kind: "sink" },
          primaryKey: ["id"],
          lifecycle: {
            kind: "queue",
            leaseEpochColumn: "lease_epoch",
          },
        },
      },
    });
    const missingLastErrSnap = buildQueueSnapshot({
      columns: [
        { name: "id", pgType: "uuid" },
        { name: "status", pgType: "text" },
        { name: "available_at", pgType: "timestamp with time zone" },
        { name: "attempts", pgType: "integer" },
        { name: "lease_epoch", pgType: "uuid", notNull: false },
        { name: "last_error", pgType: "text", notNull: false },
      ],
      workerUpdateCols: ["status", "available_at", "attempts", "lease_epoch"],
    });
    const missingLastErrReport = verifyOverlay(missingLastErrSnap, defaultQueueOverlay);
    expect(
      missingLastErrReport.errors.some(
        (d) => d.code === "MISSING_QUEUE_WORKER_UPDATE" && d.message.includes("last_error"),
      ),
    ).toBe(true);

    // emitOverlayPolicyStubs matches shared plan: includes last_error by default, omits delivered_at on coalescing queues
    const defaultStub = emitOverlayPolicyStubs(defaultQueueOverlay);
    expect(defaultStub).toContain("last_error");
    const coalescingStub = emitOverlayPolicyStubs(
      defineOverlay({
        tables: {
          jobs: {
            scope: { kind: "sink" },
            primaryKey: ["id"],
            lifecycle: { kind: "queue", mode: "coalescing", revColumn: "rev" },
          },
        },
      }),
    );
    expect(coalescingStub).not.toContain("delivered_at");
    expect(coalescingStub).toContain("last_error");

    // 5. Opus A1 / Astra A4: checkRuntimeContract rejects booleans & unknown strings BEFORE any I/O
    for (const invalidVal of [true, false, "bogus", { when: "never" }] as const) {
      await expect(
        verifyAgainstReference(
          fakeDriver,
          { kind: "driver", driver: { ...fakeDriver } },
          { checkRuntimeContract: invalidVal as never },
        ),
      ).rejects.toSatisfy(
        (err: unknown) =>
          isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_RUNTIME_CONTRACT_MODE",
      );
    }

    // 6. Astra A8: withTwoConnections ALWAYS releases both connections even if txStatus() throws
    const released: boolean[] = [];
    let connCounter = 0;
    const throwingStatusDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        connCounter += 1;
        const pid = String(1000 + connCounter);
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("pg_backend_pid")) {
              return { rows: [{ pid } as unknown as TRow], rowCount: 1, command: "SELECT" };
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          txStatus() {
            throw new Error("custom adapter txStatus explosion");
          },
          release(destroy?: boolean) {
            released.push(destroy === true);
          },
        };
      },
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close(): Promise<void> {},
    };
    await expect(
      withTwoConnections(throwingStatusDriver, async () => {
        throw new Error("primary test failure");
      }),
    ).rejects.toThrow("primary test failure");
    expect(released).toEqual([true, true]);

    // 7. Astra A10: getter-mutating array cannot bypass validateAndSnapshotParams (single read per slot)
    const sentParams: unknown[][] = [];
    const mockClient = {
      async query(cfg: { readonly values?: readonly unknown[] }) {
        sentParams.push([...(cfg.values ?? [])]);
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      on() {
        return this;
      },
      off() {
        return this;
      },
      removeListener() {
        return this;
      },
      release() {},
    };
    const mockPool = {
      query: mockClient.query,
      async connect() {
        return mockClient;
      },
      async end() {},
    };
    const poolDriver = fromPgPool(mockPool as never);
    let readCount = 0;
    const evilParams: unknown[] = [];
    Object.defineProperty(evilParams, 0, {
      enumerable: true,
      configurable: true,
      get() {
        readCount += 1;
        return readCount === 1 ? "safe_value" : undefined;
      },
    });
    evilParams.length = 1;
    await poolDriver.query("SELECT $1::text", evilParams);
    expect(readCount).toBe(1);
    expect(sentParams[0]).toEqual(["safe_value"]);

    // 8. Opus B3: PGC02 security breach includes actionable remediation naming app_web/app_worker
    const rawPgc02 = Object.assign(
      new Error("Runtime scope entry forbidden for SUPERUSER or BYPASSRLS role postgres"),
      { code: "PGC02" },
    );
    const pgc02Breach = toSecurityBreachError(rawPgc02);
    expect(pgc02Breach.code).toBe("PGC02");
    expect(pgc02Breach.remediation).toContain("app_web");
    expect(pgc02Breach.remediation).toContain("app_worker");

    // 9. Opus B7 + Astra B4: @pgcanon/verify/cli exports ONLY runCli, and rejects contradictory repeated flags
    expect(Object.keys(verifyCliModule).sort()).toEqual(["runCli"]);
    const runDiffErr = async (
      argv: readonly string[],
    ): Promise<{ code: number; stderr: string }> => {
      let stderr = "";
      const code = await verifyCliModule.runCli(argv, {
        stdout: () => {},
        stderr: (c) => {
          stderr += c;
        },
        env: {},
      });
      return { code, stderr };
    };
    const dupContract = await runDiffErr([
      "diff",
      "--url",
      "postgres://u:secretpass@localhost:5432/live",
      "--ref-url",
      "postgres://u:secretpass@localhost:5432/ref",
      "--runtime-contract",
      "always",
      "--runtime-contract",
      "never",
    ]);
    expect(dupContract.code).toBe(2);
    expect(dupContract.stderr).toContain("Contradictory repeated flag");

    const dupSysTables = await runDiffErr([
      "diff",
      "--url",
      "postgres://u:secretpass@localhost:5432/live",
      "--ref-url",
      "postgres://u:secretpass@localhost:5432/ref",
      "--system-tables",
      "--no-system-tables",
    ]);
    expect(dupSysTables.code).toBe(2);
    expect(dupSysTables.stderr).toContain("Contradictory repeated flag");

    // 10. Opus B10 / Astra B6: PGCANON_PG_BIN pointing to non-executable files fails with PGCANON_PG_BIN_INVALID
    const fakeBinDir = await mkdtemp(join(tmpdir(), "pgcanon-fake-pgbin-"));
    const prevPgBin = process.env["PGCANON_PG_BIN"];
    const prevAdminUrl = process.env["PGCANON_TEST_ADMIN_URL"];
    try {
      await writeFile(join(fakeBinDir, "initdb"), "not executable", { mode: 0o644 });
      await writeFile(join(fakeBinDir, "pg_ctl"), "not executable", { mode: 0o644 });
      process.env["PGCANON_PG_BIN"] = fakeBinDir;
      delete process.env["PGCANON_TEST_ADMIN_URL"];
      await expect(ensurePgCluster()).rejects.toSatisfy(
        (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_PG_BIN_INVALID",
      );
    } finally {
      if (prevPgBin === undefined) delete process.env["PGCANON_PG_BIN"];
      else process.env["PGCANON_PG_BIN"] = prevPgBin;
      if (prevAdminUrl === undefined) delete process.env["PGCANON_TEST_ADMIN_URL"];
      else process.env["PGCANON_TEST_ADMIN_URL"] = prevAdminUrl;
      await rm(fakeBinDir, { recursive: true, force: true });
    }
  });

  it("Live PG 18.7: Opus A1/A2/B1/B2/B7 & Astra A3/A6/B3 end-to-end verification", async () => {
    await withPgCluster(async (cluster) => {
      const admin = createPgDriver({ connectionString: cluster.adminUrl, max: 2 });
      const liveDb = "pgc_wave3_live";
      const refDb = "pgc_wave3_ref";
      let liveAdmin: PgDriver | undefined;
      let refAdmin: PgDriver | undefined;
      let worker: PgDriver | undefined;

      try {
        await admin.query(`CREATE DATABASE "${liveDb}"`);
        await admin.query(`CREATE DATABASE "${refDb}"`);
        liveAdmin = createPgDriver({
          connectionString: buildConnectionUrl(cluster.adminUrl, { database: liveDb }),
          max: 2,
        });
        refAdmin = createPgDriver({
          connectionString: buildConnectionUrl(cluster.adminUrl, { database: refDb }),
          max: 2,
        });

        // Opus B2: verifyRuntimeContract on a fresh DB missing kernel roles returns KERNEL_MISSING_ROLE instead of throwing PG 42704!
        const unbootstrapped = await verifyRuntimeContract(liveAdmin);
        expect(unbootstrapped.ok).toBe(false);
        expect(unbootstrapped.verifiedSystemTableSchema).toBeUndefined();
        expect(unbootstrapped.diagnostics.some((d) => d.code === "KERNEL_MISSING_ROLE")).toBe(true);

        // Bootstrap both live & ref DBs cleanly with passwords (including operation column on command_receipts!)
        const bootSql = emitBootstrapSql({
          passwords: {
            migrator: "mig_pw_wave3",
            appWeb: "web_pw_wave3",
            appWorker: "wrk_pw_wave3",
          },
        });
        await liveAdmin.execScript?.(bootSql);
        await refAdmin.execScript?.(bootSql);

        // Create queue + domain side_effects table on both DBs
        const domainSql = `
          SET ROLE migrator;
          CREATE TABLE public.outbox_jobs (
            id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
            payload text NOT NULL,
            status text NOT NULL DEFAULT 'pending',
            available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
            attempts integer NOT NULL DEFAULT 0,
            lease_epoch uuid,
            delivered_at timestamptz,
            updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
            last_error text
          );
          CREATE TABLE public.side_effects (
            id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
            job_id uuid NOT NULL,
            worker text NOT NULL
          );
          REVOKE ALL ON TABLE public.outbox_jobs, public.side_effects FROM PUBLIC;
          GRANT SELECT, INSERT, UPDATE (status, available_at, attempts, lease_epoch, delivered_at, updated_at, last_error)
            ON TABLE public.outbox_jobs TO app_worker;
          GRANT SELECT, INSERT ON TABLE public.side_effects TO app_worker;
          ALTER TABLE public.outbox_jobs ENABLE ROW LEVEL SECURITY;
          ALTER TABLE public.outbox_jobs FORCE ROW LEVEL SECURITY;
          ALTER TABLE public.side_effects ENABLE ROW LEVEL SECURITY;
          ALTER TABLE public.side_effects FORCE ROW LEVEL SECURITY;
          CREATE POLICY outbox_jobs_worker_all ON public.outbox_jobs AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
          CREATE POLICY outbox_jobs_worker_ceiling ON public.outbox_jobs AS RESTRICTIVE FOR ALL TO app_worker
            USING ((SELECT app.scope_kind()) IN ('worker', 'system'))
            WITH CHECK ((SELECT app.scope_kind()) IN ('worker', 'system'));
          CREATE POLICY side_effects_worker_all ON public.side_effects AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
          CREATE POLICY side_effects_worker_ceiling ON public.side_effects AS RESTRICTIVE FOR ALL TO app_worker
            USING ((SELECT app.scope_kind()) IN ('worker', 'system'))
            WITH CHECK ((SELECT app.scope_kind()) IN ('worker', 'system'));
          RESET ROLE;
        `;
        await liveAdmin.execScript?.(domainSql);
        await refAdmin.execScript?.(domainSql);

        const appOverlay = defineOverlay({
          tables: {
            outbox_jobs: {
              scope: { kind: "system" },
              primaryKey: ["id"],
              lifecycle: {
                kind: "queue",
                leaseEpochColumn: "lease_epoch",
                mutableDeliveryColumns: [
                  "status",
                  "available_at",
                  "attempts",
                  "lease_epoch",
                  "delivered_at",
                  "updated_at",
                  "last_error",
                ],
              },
            },
            side_effects: {
              scope: { kind: "system" },
              primaryKey: ["id"],
              lifecycle: { kind: "mutable" },
            },
          },
          receipts: {
            table: "public.command_receipts",
            uniqueConstraint: "command_receipts_idempotency_unique",
          },
        });

        // Verify clean checkRuntimeContract: "always" passes and verifies receipt `operation` column!
        const cleanContract = await verifyRuntimeContract(liveAdmin);
        expect(cleanContract.ok, JSON.stringify(cleanContract.diagnostics)).toBe(true);
        expect(cleanContract.verifiedSystemTableSchema).toBe("public");

        const cleanRef = await verifyAgainstReference(
          liveAdmin,
          { kind: "driver", driver: refAdmin },
          { overlay: appOverlay, checkRuntimeContract: "always", allowSameCluster: true },
        );
        expect(cleanRef.ok, JSON.stringify(cleanRef.errors)).toBe(true);
        expect(cleanRef.runtimeContractChecked).toBe(true);

        // Opus B7: CLI `pgcanon diff --json` emits ONE `diagnostics` array (no duplicate catalogDiagnostics/overlayDiagnostics)
        let jsonOut = "";
        const cliCode = await verifyCliModule.runCli(
          [
            "diff",
            "--url",
            buildConnectionUrl(cluster.adminUrl, { database: liveDb }),
            "--ref-url",
            buildConnectionUrl(cluster.adminUrl, { database: refDb }),
            "--runtime-contract",
            "always",
            "--json",
          ],
          {
            stdout: (c) => {
              jsonOut += c;
            },
            stderr: () => {},
            env: {},
          },
        );
        expect(cliCode).toBe(0);
        const parsedCli = JSON.parse(jsonOut) as Record<string, unknown>;
        expect(parsedCli["ok"]).toBe(true);
        expect(Array.isArray(parsedCli["diagnostics"])).toBe(true);
        expect("catalogDiagnostics" in parsedCli).toBe(false);
        expect("overlayDiagnostics" in parsedCli).toBe(false);

        // Astra B3: broken runtime contract MUST NOT grant verifiedSystemTableSchema exemption to verifyOverlay!
        await liveAdmin.query(
          "DROP POLICY command_receipts_web_scope_ceiling ON public.command_receipts",
        );
        const brokenContractReport = await verifyAgainstReference(
          liveAdmin,
          { kind: "driver", driver: refAdmin },
          {
            overlay: defineOverlay({ tables: appOverlay.spec.tables }),
            checkRuntimeContract: "always",
            allowSameCluster: true,
          },
        );
        expect(brokenContractReport.ok).toBe(false);
        expect(
          brokenContractReport.overlayDiagnostics.some(
            (d) => d.code === "UNCLASSIFIED_TABLE" && d.object === "table:public.system_access_log",
          ),
        ).toBe(true);
        // Restore policy cleanly before continuing
        await liveAdmin.execScript?.(
          emitBootstrapSql({ createRoles: false, pinRoleSettings: false }),
        );

        // --- Live PG 18.7 worker tests: Opus A2 + Astra A3 + Opus B1 + Astra A6 ---
        worker = createPgDriver({
          connectionString: buildConnectionUrl(cluster.adminUrl, {
            database: liveDb,
            user: "app_worker",
            password: "wrk_pw_wave3",
          }),
          max: 4,
        });

        const jobsQueue = defineQueue({
          table: "public.outbox_jobs",
          primaryKey: ["id"],
          columns: {
            id: codecs.uuid,
            payload: codecs.text,
            status: codecs.text,
            available_at: codecs.timestamptz,
            attempts: codecs.integer,
            lease_epoch: nullableField(codecs.uuid),
            delivered_at: nullableField(codecs.timestamptz),
            updated_at: codecs.timestamptz,
            last_error: nullableField(codecs.text),
          },
        });

        // Seed 1 job
        await liveAdmin.query("INSERT INTO public.outbox_jobs (payload) VALUES ('job-race-1')");

        // Worker A claims with short 50ms lease; wait for lease expiry; Worker B reclaims!
        const batchA = await claimQueueBatch(worker, jobsQueue, {
          scope: asWorker("worker-a"),
          limit: 1,
          leaseSeconds: 0.05,
        });
        expect(batchA.items).toHaveLength(1);
        const itemA = batchA.items[0];
        if (itemA === undefined) throw new Error("expected itemA");

        await new Promise((r) => setTimeout(r, 90));

        const batchB = await claimQueueBatch(worker, jobsQueue, {
          scope: asWorker("worker-b"),
          limit: 1,
          leaseSeconds: 30,
        });
        expect(batchB.items).toHaveLength(1);
        const itemB = batchB.items[0];
        if (itemB === undefined) throw new Error("expected itemB");
        expect(itemB.row.id).toBe(itemA.row.id);
        expect(itemB.claim.leaseEpoch).not.toBe(itemA.claim.leaseEpoch);

        // Opus A2: stale Worker A tries atomic in-tx completeQueueItem -> rolls back domain write & returns LeaseLost!
        const staleRes = await withScope(
          worker,
          asWorker("worker-a"),
          { operation: "job.process_stale" },
          async (tx) => {
            await tx.query(
              "INSERT INTO public.side_effects (job_id, worker) VALUES ($1::uuid, 'worker-a')",
              [itemA.row.id],
            );
            await completeQueueItem(tx, jobsQueue, {
              claim: itemA.claim,
              outcome: "delivered",
            });
            return "committed";
          },
        );
        expect(staleRes.status).toBe("rejected");
        if (staleRes.status === "rejected") {
          expect(staleRes.reason).toEqual({ kind: "LeaseLost", queue: "public.outbox_jobs" });
        }

        // Opus A2 + Astra A3: even if Worker A wraps completeQueueItem in try/catch, LeaseLost STILL rolls back domain writes!
        const caughtStaleRes = await withScope(
          worker,
          asWorker("worker-a"),
          { operation: "job.process_stale_caught" },
          async (tx) => {
            await tx.query(
              "INSERT INTO public.side_effects (job_id, worker) VALUES ($1::uuid, 'worker-a-caught')",
              [itemA.row.id],
            );
            try {
              await completeQueueItem(tx, jobsQueue, {
                claim: itemA.claim,
                outcome: "delivered",
              });
            } catch {
              // Swallowed by caller — latch MUST still abort!
            }
            return "swallowed";
          },
        );
        expect(caughtStaleRes.status).toBe("rejected");
        if (caughtStaleRes.status === "rejected") {
          expect(caughtStaleRes.reason).toEqual({ kind: "LeaseLost", queue: "public.outbox_jobs" });
        }

        const effectsAfterStale = await liveAdmin.query<{ readonly cnt: string }>(
          "SELECT count(*)::text AS cnt FROM public.side_effects",
        );
        expect(effectsAfterStale.rows[0]?.cnt).toBe("0");

        // Explicit opt-out `onStale: "return"` returns { updated: false } without rolling back
        const explicitReturnRes = await withScope(
          worker,
          asWorker("worker-a"),
          { operation: "job.process_stale_opt_out" },
          async (tx) => {
            const done = await completeQueueItem(tx, jobsQueue, {
              claim: itemA.claim,
              outcome: "delivered",
              onStale: "return",
            });
            return done.updated;
          },
        );
        expect(explicitReturnRes.status).toBe("applied");
        if (explicitReturnRes.status === "applied") {
          expect(explicitReturnRes.value).toBe(false);
        }

        // Worker B succeeds atomically with domain write + queue completion!
        const winnerRes = await withScope(
          worker,
          asWorker("worker-b"),
          { operation: "job.process_winner" },
          async (tx) => {
            await tx.query(
              "INSERT INTO public.side_effects (job_id, worker) VALUES ($1::uuid, 'worker-b')",
              [itemB.row.id],
            );
            const done = await completeQueueItem(tx, jobsQueue, {
              claim: itemB.claim,
              outcome: "delivered",
            });
            return done.statusAfter;
          },
        );
        expect(winnerRes.status).toBe("applied");
        if (winnerRes.status === "applied") {
          expect(winnerRes.value).toBe("delivered");
        }
        const effectsAfterWin = await liveAdmin.query<{ readonly worker: string }>(
          "SELECT worker FROM public.side_effects",
        );
        expect(effectsAfterWin.rows).toEqual([{ worker: "worker-b" }]);

        // Astra A3: post-dispatch integrity error (INHERITS child table) caught inside try/catch STILL latches fatal & rolls back!
        await liveAdmin.query(
          "INSERT INTO public.outbox_jobs (payload) VALUES ('job-inherit-probe')",
        );
        const inhBatch = await claimQueueBatch(worker, jobsQueue, {
          scope: asWorker("worker-inh"),
          limit: 1,
          leaseSeconds: 30,
        });
        const inhItem = inhBatch.items[0];
        if (inhItem === undefined) throw new Error("expected inhItem");
        await liveAdmin.query(
          "SET ROLE migrator; CREATE TABLE public.outbox_jobs_child () INHERITS (public.outbox_jobs); RESET ROLE;",
        );
        await expect(
          withScope(worker, asWorker("worker-inh"), { operation: "job.inh_caught" }, async (tx) => {
            await tx.query(
              "INSERT INTO public.side_effects (job_id, worker) VALUES ($1::uuid, 'worker-inh')",
              [inhItem.row.id],
            );
            try {
              await completeQueueItem(tx, jobsQueue, {
                claim: inhItem.claim,
                outcome: "delivered",
              });
            } catch {
              // Swallowed by caller — fatal latch MUST still throw and roll back!
            }
            return "swallowed";
          }),
        ).rejects.toSatisfy(
          (err: unknown) =>
            isPgCanonInvariantError(err) && err.code === "PGCANON_QUEUE_INHERITANCE_UNSUPPORTED",
        );
        const effectsAfterInh = await liveAdmin.query<{ readonly worker: string }>(
          "SELECT worker FROM public.side_effects WHERE worker = 'worker-inh'",
        );
        expect(effectsAfterInh.rows).toEqual([]);
        await liveAdmin.query(
          "SET ROLE migrator; DROP TABLE public.outbox_jobs_child; RESET ROLE;",
        );

        // Opus B1: missing column UPDATE grant on completion throws PGCANON_PRIVILEGE_MISCONFIG with remediation!
        await liveAdmin.query(
          "SET ROLE migrator; REVOKE UPDATE ON TABLE public.outbox_jobs FROM app_worker; GRANT UPDATE (status, available_at, attempts, lease_epoch, delivered_at, updated_at) ON TABLE public.outbox_jobs TO app_worker; RESET ROLE;",
        );
        await expect(
          completeQueueItem(worker, jobsQueue, {
            scope: asWorker("worker-inh"),
            claim: inhItem.claim,
            outcome: "failed",
            lastError: "simulated failure",
          }),
        ).rejects.toSatisfy(
          (err: unknown) =>
            isPgCanonInvariantError(err) &&
            err.code === "PGCANON_PRIVILEGE_MISCONFIG" &&
            (err.remediation?.includes("last_error") ?? false),
        );

        // Astra A6: system-scope retry after BEGIN failure reuses already-issued audit ticket (only 1 row in system_access_log!)
        let failFirstBegin = true;
        const baseWorker = worker;
        const flakyBeginWorker: PgDriver = {
          async connect(): Promise<PgLeasedConnection> {
            const inner = await baseWorker.connect();
            return {
              async query<TRow = Record<string, unknown>>(
                sql: string,
                params?: readonly unknown[],
              ): Promise<PgQueryResult<TRow>> {
                if (failFirstBegin && sql.includes("BEGIN ISOLATION LEVEL")) {
                  failFirstBegin = false;
                  const err = new Error("Connection terminated unexpectedly") as Error & {
                    code?: string;
                  };
                  err.code = "ECONNRESET";
                  throw err;
                }
                return inner.query<TRow>(sql, params);
              },
              ...(inner.querySingleStatement !== undefined
                ? {
                    querySingleStatement: inner.querySingleStatement.bind(inner),
                  }
                : {}),
              ...(inner.queryRaw !== undefined ? { queryRaw: inner.queryRaw.bind(inner) } : {}),
              ...(inner.txStatus !== undefined ? { txStatus: inner.txStatus.bind(inner) } : {}),
              release(destroy?: boolean) {
                inner.release(destroy);
              },
            };
          },
          query: baseWorker.query.bind(baseWorker),
          close: baseWorker.close.bind(baseWorker),
        };
        const sysRetryRes = await withScope(
          flakyBeginWorker,
          asSystem("retry-audit-test", TENANT_A, "verify single ticket reuse"),
          { operation: "sys.audit_reuse", maxRetries: 1 },
          async (tx) => tx.auditId,
        );
        expect(sysRetryRes.status).toBe("applied");
        const auditRows = await liveAdmin.query<{ readonly id: string }>(
          "SELECT id::text AS id FROM public.system_access_log WHERE actor = 'retry-audit-test'",
        );
        expect(auditRows.rows).toHaveLength(1);
        if (sysRetryRes.status === "applied") {
          expect(auditRows.rows[0]?.id).toBe(sysRetryRes.value);
        }
      } finally {
        await Promise.allSettled([worker?.close(), liveAdmin?.close(), refAdmin?.close()]);
        await admin.query(`DROP DATABASE IF EXISTS "${liveDb}" WITH (FORCE)`).catch(() => {});
        await admin.query(`DROP DATABASE IF EXISTS "${refDb}" WITH (FORCE)`).catch(() => {});
        await admin.close();
      }
    });
  }, 60_000);
});
