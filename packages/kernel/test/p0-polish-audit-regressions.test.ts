/**
 * Core invariant: Comprehensive unit + live PostgreSQL 18.7 regression tests
 * proving every Critical, High, and Medium finding from the pre-`0.1.0`
 * publishing polish audits (GPT-6.3-Astra XHigh + Claude Opus XHigh):
 * - Opus C1 + Arch 1: `emitOverlayPolicyStubs` tenant isolation under forged
 *   `app_worker` GUCs + forged advisory pin (`pg_advisory_xact_lock_shared`),
 *   plus `pg_depend` proof checks in `verifyOverlay` (`UNSAFE_POLICY_PROOF_FUNCTION`,
 *   `UNPROVEN_SCOPE_CEILING`).
 * - Opus H1: `sink` cross-tenant `INSERT` protection (`tenantKey` & fail-closed default).
 * - Astra C1 / Opus M1: `compareClusters` fails closed (`PGCANON_UNVERIFIED_CLUSTER_ISOLATION`)
 *   when `pg_control_system()` is unavailable even if endpoints differ (socket vs loopback).
 * - Astra C2 / M1: `rewritePgConnectionString` strips `?user=`/`?password=`/`?dbname=`
 *   and supports Unix socket (`host=/tmp`) & hostless libpq strings (verified via `pg.Client`).
 * - Astra C3 / Opus Polish-5: 63-byte UTF-8 collision-safe `emitOverlayPolicyStubs` names
 *   and `principal.userKey: "user_id"` support.
 * - Astra H1, H2, H3, H5, H6, H8, H9, H10: coalescing `lease_epoch` requirement,
 *   claim rollback before commit on decode error, lock-merge codec conflict rejection,
 *   symmetric integer/smallint/countNumber codec validation, `createTxRunner` explicit
 *   `undefined` preservation, live `retention_owner` pruning under `FORCE RLS`,
 *   queue stub `verifyOverlay` compatibility, and 3-arg `asPgClient` callback rejection.
 * - Opus M2, M3, M5, Arch 2, Arch 3: `exec-scope.ts` scope/label validation, `BEGIN...COMMIT`
 *   stubs, `defineOverlay` lifecycle validation, `PGC01` web re-entry guard, and
 *   `KERNEL_RUNTIME_ROLE_MEMBERSHIP` detection.
 * - Astra M2, M3, M4, M5, M8, Arch 3: multi-statement Simple Query array results,
 *   statement-leading `requiresNonTransactionalExecution`, live PG 18 partition key/bound
 *   drift, write-breaking `compatible` extra constraints/unique indexes/triggers,
 *   `receipts: {}` default table verification, and bounded `waitUntilBlockedBy` timeout.
 */

import {
  asPgClient,
  asSystem,
  asTenant,
  asUser,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  normalizePgConnectionString,
  outputShape,
  type PgConnection,
  type PgDriver,
  rewritePgConnectionString,
} from "@pgcanon/core";
import { requiresNonTransactionalExecution } from "@pgcanon/core/internal";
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
  completeCoalescingItem,
  createTxRunner,
  defineQueue,
  withScope,
} from "@pgcanon/tx";
import {
  buildApplicationNameStatement,
  buildPreEntryRuntimeContext,
  buildScopeEntryStatement,
  enterScopeOnConn,
  issueSystemAuditTicket,
  prepareScopedTransaction,
} from "@pgcanon/tx/internal";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitOverlayPolicyStubs,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyKernelRuntimeContract,
  verifyOverlay,
} from "@pgcanon/verify";
import pg from "pg";
import { afterAll, describe, expect, inject, it } from "vitest";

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

const TENANT_A = "01990000-0000-7000-8000-000000000001";
const TENANT_B = "01990000-0000-7000-8000-000000000002";
const USER_A = "01990000-0000-7000-8000-000000000011";
const PASSWORDS = {
  migrator: "pgcanon_migrator",
  appWeb: "pgcanon_app_web",
  appWorker: "pgcanon_app_worker",
} as const;

async function expectInvariant(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Pre-0.1.0 publishing polish audit regressions (Astra XHigh + Opus XHigh)", () => {
  const createdTemplates: TemplateDatabaseHandle[] = [];

  afterAll(async () => {
    for (const tpl of createdTemplates) {
      await tpl.drop().catch(() => {});
    }
  });

  it("Astra C2 + M1: rewritePgConnectionString strips superseded query params and handles socket/hostless libpq strings cleanly in pg.Client", () => {
    // 1. URI with ?user=admin&password=old&dbname=old must resolve to overridden credentials in pg.Client!
    const rewritten = rewritePgConnectionString(
      "postgresql://orig:origpw@127.0.0.1:5432/origdb?user=admin&password=querypw&dbname=querydb&sslmode=disable",
      { user: "migrator", password: "newpw", database: "ref_db" },
    );
    const parsedClient = new pg.Client({ connectionString: rewritten });
    expect(parsedClient.user).toBe("migrator");
    expect(parsedClient.password).toBe("newpw");
    expect(parsedClient.database).toBe("ref_db");
    expect(parsedClient.host).toBe("127.0.0.1");

    // 2. Unix socket libpq string must NOT throw ERR_INVALID_URL and must parse cleanly in pg.Client!
    const sockNorm = normalizePgConnectionString("host=/tmp port=5433 dbname=postgres user=admin");
    expect(() => new URL(sockNorm)).not.toThrow();
    const sockRewritten = rewritePgConnectionString(
      "host=/tmp port=5433 dbname=postgres user=admin",
      { database: "pgc_ref_1", user: "migrator", password: "mpw" },
    );
    const sockClient = new pg.Client({ connectionString: sockRewritten });
    expect(sockClient.host).toBe("/tmp");
    expect(sockClient.port).toBe(5433);
    expect(sockClient.database).toBe("pgc_ref_1");
    expect(sockClient.user).toBe("migrator");
    expect(sockClient.password).toBe("mpw");

    // 3. Hostless libpq string must NOT throw ERR_INVALID_URL!
    const hostlessRewritten = rewritePgConnectionString("dbname=postgres user=admin", {
      database: "pgc_ref_2",
    });
    expect(() => new URL(hostlessRewritten)).not.toThrow();
    const hostlessClient = new pg.Client({ connectionString: hostlessRewritten });
    expect(hostlessClient.database).toBe("pgc_ref_2");
    expect(hostlessClient.user).toBe("admin");

    // 4. Empty-host URI with authority credentials (`postgresql://admin:pw@/postgres?host=/tmp`)
    const emptyHostUri = rewritePgConnectionString("postgresql://admin:pw@/postgres?host=/tmp", {
      database: "pgc_ref_3",
    });
    const emptyHostClient = new pg.Client({ connectionString: emptyHostUri });
    expect(emptyHostClient.host).toBe("/tmp");
    expect(emptyHostClient.user).toBe("admin");
    expect(emptyHostClient.password).toBe("pw");
    expect(emptyHostClient.database).toBe("pgc_ref_3");
  });

  it("Astra H5 + H10 + M3 + Opus M2 + M5: codec range symmetry, 3-arg callback rejection, statement-leading SQL split, exec-scope validation, and defineOverlay lifecycle validation", async () => {
    // Astra H5: integer, smallint, countNumber validate identically in encode, toWire, decode, decodeJson, fromWire
    const intShape = outputShape({ n: codecs.integer, s: codecs.smallint, c: codecs.countNumber });
    expect(() => intShape.toWire({ n: 1.5, s: 1, c: 0 })).toThrow(/integer/i);
    expect(() => intShape.toWire({ n: 2147483648, s: 1, c: 0 })).toThrow(/integer/i);
    expect(() => intShape.toWire({ n: 1, s: 40000, c: 0 })).toThrow(/smallint/i);
    expect(() => intShape.toWire({ n: 1, s: 1, c: -1 })).toThrow(/safe integer/i);
    expect(() => codecs.integer.encode(1.5)).toThrow();
    expect(() => codecs.smallint.encode(32768)).toThrow();
    expect(() => codecs.smallint.decode("32768")).toThrow();
    expect(() => codecs.countNumber.encode(-5)).toThrow();
    expect(intShape.fromWire(intShape.toWire({ n: -2147483648, s: -32768, c: 42 }))).toEqual({
      n: -2147483648,
      s: -32768,
      c: 42,
    });

    // Astra H10: 3-argument callback overload rejected on asPgClient
    const dummyConn: PgConnection = {
      async query() {
        throw new Error("Should not dispatch when callback passed");
      },
    };
    const pgClient = asPgClient(dummyConn);
    await expectInvariant(
      () =>
        (
          pgClient.query as unknown as (
            sql: string,
            vals: unknown[],
            cb: () => void,
          ) => Promise<unknown>
        )("SELECT $1", [1], () => {}),
      "PGCANON_RAW_QUERY_UNSUPPORTED",
    );

    // Astra M3: statement-leading detection
    expect(requiresNonTransactionalExecution("SELECT 1 AS vacuum; SELECT 2;")).toBe(false);
    expect(
      requiresNonTransactionalExecution("SELECT 1; REINDEX (CONCURRENTLY) INDEX items_idx;"),
    ).toBe(true);
    expect(
      requiresNonTransactionalExecution("SELECT 1; REINDEX (VERBOSE, CONCURRENTLY) TABLE items;"),
    ).toBe(true);
    expect(requiresNonTransactionalExecution("-- pgcanon: non-transactional\nSELECT 1;")).toBe(
      true,
    );

    // Opus M2: exec-scope helpers validate branded scopes and operation labels directly
    const forgedScope = { kind: "tenant", tenantId: TENANT_A, userId: USER_A } as never;
    expect(() => buildPreEntryRuntimeContext(forgedScope)).toThrow(/forged scope|scope/i);
    expect(() => buildScopeEntryStatement(forgedScope, "ok.op")).toThrow(/scope/i);
    expect(() => buildScopeEntryStatement(asUser(USER_A), "bad */ DROP TABLE x; /*")).toThrow();
    expect(() => buildApplicationNameStatement("bad */ ;", true)).toThrow();
    await expectInvariant(
      () => enterScopeOnConn(dummyConn, forgedScope, "ok.op"),
      "PGCANON_FORGED_SCOPE",
    );
    await expectInvariant(
      () => enterScopeOnConn(dummyConn, asUser(USER_A), "bad */ op"),
      "PGCANON_INVALID_OPERATION_NAME",
    );
    await expectInvariant(
      () =>
        prepareScopedTransaction(dummyConn, forgedScope, "ok.op", {
          readOnly: true,
          onEnvelopeQuery: () => {},
        }),
      "PGCANON_FORGED_SCOPE",
    );
    await expectInvariant(
      () =>
        issueSystemAuditTicket(
          dummyConn,
          asSystem("w").forTenant(TENANT_A, "why"),
          "bad */ op",
          () => {},
        ),
      "PGCANON_INVALID_OPERATION_NAME",
    );

    // Opus M5 + Polish-5: defineOverlay validates lifecycle fields & allows principal.userKey: "user_id"
    expect(() =>
      defineOverlay({
        tables: {
          audit: {
            scope: { kind: "tenant" },
            lifecycle: { kind: "appendOnlyWithRetention", minAgeDays: -5, ageColumn: "created_at" },
          },
        },
      }),
    ).toThrow(/minAgeDays/i);
    expect(() =>
      defineOverlay({
        tables: {
          audit: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "appendOnlyWithRetention",
              minAgeDays: 1.5,
              ageColumn: "created_at",
            },
          },
        },
      }),
    ).toThrow(/minAgeDays/i);
    expect(() =>
      defineOverlay({
        tables: {
          audit: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "appendOnlyWithRetention",
              minAgeDays: 30,
              ageColumn: "bad; DROP TABLE x",
            },
          },
        },
      }),
    ).toThrow();
    const userSessionsOverlay = defineOverlay({
      tables: {
        user_sessions: { scope: { kind: "principal", userKey: "user_id" } },
        global_sink: { scope: { kind: "sink" } },
      },
    });
    const sinkStubs = emitOverlayPolicyStubs(userSessionsOverlay);
    expect(sinkStubs).toContain('"user_id" = (SELECT "app".current_user_id())');
    expect(sinkStubs).toContain("WITH CHECK (false);");
    expect(sinkStubs).toContain("TODO: sink table public.global_sink omits scope.tenantKey");
  });

  it("Astra C1 / Opus M1 + Astra H1 + H3 + H6 + M8: cluster isolation, coalescing lease_epoch, lock-merge codec conflict, createTxRunner undefined defaults, and bounded observer timeout", async () => {
    // Astra C1 / Opus M1: mock live connection without pg_control_system() visibility (returns socket addr=null)
    // against a reference migration adminUrl on 127.0.0.1 — MUST fail closed as PGCANON_UNVERIFIED_CLUSTER_ISOLATION!
    const cfg = inject("pgTestConfig");
    const liveMockConn: PgConnection = {
      async query(sql: string) {
        if (sql.includes("server_version_num")) {
          return {
            rows: [{ server_version: "18.7", server_version_num: "180007" }],
            rowCount: 1,
            command: "SELECT",
          } as never;
        }
        if (sql.includes("pg_control_system")) {
          throw new Error("permission denied for function pg_control_system");
        }
        if (sql.includes("inet_server_addr")) {
          return { rows: [{ addr: null, port: "5432" }], rowCount: 1, command: "SELECT" } as never;
        }
        return { rows: [], rowCount: 0, command: "SELECT" } as never;
      },
    };
    await expectInvariant(
      () =>
        verifyAgainstReference(liveMockConn, {
          kind: "migrations",
          adminUrl: cfg.adminUrl,
          migrations: [{ name: "0001.sql", sql: "SELECT 1;" }],
        }),
      "PGCANON_UNVERIFIED_CLUSTER_ISOLATION",
    );

    // Astra H1: coalescing queue without lease_epoch throws PGCANON_MISSING_LEASE_FENCE even if expectedAttempts is passed
    const noEpochCoalescing = defineQueue({
      table: "tile_no_epoch",
      primaryKey: ["rx"],
      columns: {
        rx: codecs.integer,
        dirty_rev: codecs.bigint,
        attempts: codecs.integer,
      },
      mode: "coalescing",
      revColumn: "dirty_rev",
    });
    const unusedDriver: PgDriver = {
      async connect() {
        throw new Error("unused");
      },
      async query() {
        throw new Error("unused");
      },
      async close() {},
    };
    await expectInvariant(
      () =>
        completeCoalescingItem(unusedDriver, noEpochCoalescing, {
          scope: asSystem("worker"),
          key: { rx: 1 },
          claimedRev: 1n,
          expectedAttempts: 1,
        }),
      "PGCANON_MISSING_LEASE_FENCE",
    );

    // Astra H3: acquireLocks rejects conflicting codecs on merged same-table requests
    const mockTx = {
      scope: asTenant(TENANT_A, USER_A),
      runtime: { tenantId: TENANT_A, userId: USER_A },
      conn: {
        async query() {
          throw new Error("should fail before query");
        },
      },
    } as never;
    await expectInvariant(
      () =>
        acquireLocks(mockTx, [
          {
            kind: "rows",
            table: "wallets",
            keys: [{ id: USER_A }],
            keyCodecs: { id: codecs.uuid },
            returning: { id: codecs.uuid, n: codecs.bigint },
          },
          {
            kind: "rows",
            table: "wallets",
            keys: [{ id: TENANT_A }],
            keyCodecs: { id: codecs.uuid },
            returning: { id: codecs.uuid, n: codecs.countNumber },
          },
        ]),
      "PGCANON_SPLIT_TABLE_LOCK",
    );

    // Astra H6: createTxRunner preserves defaults when explicit undefined is passed
    const traced: string[] = [];
    let commitAttempts = 0;
    const retryDriver: PgDriver = {
      async connect() {
        return {
          async query(sql: string) {
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-01-01T00:00:00.000000Z", actor_role: "owner" }],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("BEGIN")) {
              return { rows: [], rowCount: null, command: "BEGIN" } as never;
            }
            if (sql === "COMMIT") {
              commitAttempts += 1;
              if (commitAttempts === 1) {
                const err = Object.assign(new Error("serialization failure"), { code: "40001" });
                throw err;
              }
              return { rows: [], rowCount: null, command: "COMMIT" } as never;
            }
            if (sql === "ROLLBACK") {
              return { rows: [], rowCount: null, command: "ROLLBACK" } as never;
            }
            return { rows: [], rowCount: 0, command: "SELECT" } as never;
          },
          release() {},
        };
      },
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
      async close() {},
    };
    const runner = createTxRunner(retryDriver, {
      maxRetries: 0,
      receipts: { table: "app.custom_receipts" },
      onTrace: (ev) => traced.push(ev.label),
    });
    await expect(
      runner.withScope(
        asTenant(TENANT_A, USER_A),
        {
          operation: "runner.undef_test",
          maxRetries: undefined,
          receipts: undefined,
          onTrace: undefined,
        },
        async () => "ok",
      ),
    ).resolves.toMatchObject({ status: "rejected", reason: { kind: "Contended", code: "40001" } });
    // maxRetries: 0 default MUST NOT have been erased to 2 by explicit undefined!
    expect(commitAttempts).toBe(1);
    // onTrace default MUST NOT have been erased by explicit undefined!
    expect(traced.length).toBeGreaterThan(0);

    // Astra M8: waitUntilBlockedBy bounds hanging observer.query to timeoutMs
    const hangingObserver: PgConnection = {
      query: () => new Promise(() => {}),
    };
    const start = Date.now();
    await expectInvariant(
      () =>
        waitUntilBlockedBy({
          observer: hangingObserver,
          blockedPid: 100,
          expectedBlockerPid: 200,
          racingPromise: new Promise(() => {}),
          timeoutMs: 80,
        }),
      "PGCANON_BLOCK_TIMEOUT",
    );
    expect(Date.now() - start).toBeLessThan(1_000);
  });

  it("Live PG 18.7: Opus C1/H1/Arch1-3 + Astra C3/H2/H8/H9/M2/M4/M5 — stubs isolation, forged advisory pin, sink cross-tenant block, retention pruning, 63-char names, claim rollback, web re-entry PGC01, runtime memberships, partition drift, receipts:{}", async () => {
    const cfg = inject("pgTestConfig");
    const longTable63 = "a".repeat(63);

    const polishOverlay = defineOverlay({
      tables: {
        tenants: { scope: { kind: "tenant", tenantKey: "id" }, lifecycle: { kind: "mutable" } },
        users: { scope: { kind: "principal", userKey: "id" }, lifecycle: { kind: "mutable" } },
        tenant_members: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
        secrets_data: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
        [longTable63]: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
        audit_retention: {
          scope: { kind: "tenant" },
          lifecycle: {
            kind: "appendOnlyWithRetention",
            ageColumn: "created_at",
            minAgeDays: 30,
            actor: "retention_owner",
          },
        },
        tenant_queue: {
          scope: { kind: "tenant" },
          lifecycle: {
            kind: "queue",
            mode: "standard",
            mutableDeliveryColumns: ["status", "attempts", "available_at", "updated_at"],
          },
        },
        outbox_sink: {
          scope: { kind: "sink", tenantKey: "tenant_id" },
          lifecycle: {
            kind: "queue",
            mode: "standard",
            mutableDeliveryColumns: ["status", "attempts", "available_at", "updated_at"],
          },
        },
        system_queue: {
          scope: { kind: "system" },
          lifecycle: {
            kind: "queue",
            mode: "standard",
            mutableDeliveryColumns: ["status", "attempts", "available_at", "updated_at"],
          },
        },
      },
      // Astra M5: receipts: {} without table MUST still verify default public.command_receipts!
      receipts: {},
      ignoreOverlayTables: ["public.system_access_log", "public.command_receipts"],
    });

    const stubsSql = emitOverlayPolicyStubs(polishOverlay, { lockTimeout: "2s" });
    // Opus M3: stubs wrapped in BEGIN; ... COMMIT;
    expect(stubsSql).toContain(
      "BEGIN;\nSET LOCAL lock_timeout = '2s';\nSET LOCAL ROLE \"migrator\";",
    );
    expect(stubsSql).toContain("\nCOMMIT;\n");
    // Opus C1: ZERO references to system_scope_pinned() in stubs!
    expect(stubsSql).not.toContain("system_scope_pinned");

    const domainDdl = `
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      CREATE TABLE public.users (id uuid PRIMARY KEY);
      CREATE TABLE public.tenant_members (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL REFERENCES public.users(id),
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );
      CREATE TABLE public.secrets_data (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        secret_text text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.${longTable63} (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        payload text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.audit_retention (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.tenant_queue (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.outbox_sink (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id uuid NOT NULL,
        memo text,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.system_queue (
        id uuid PRIMARY KEY,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
      );
      RESET ROLE;
    `;

    const tpl = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_polish_audit_${process.pid}`,
      migrations: [
        {
          name: "0001_boot.sql",
          sql: emitKernelBootstrapSql({ includeSystemTables: false, passwords: PASSWORDS }),
        },
        { name: "0002_domain.sql", sql: domainDdl },
        {
          name: "0003_entries_and_sys.sql",
          sql: [
            emitKernelBootstrapSql({
              tenantsTable: "public.tenants",
              includeSystemTables: true,
              createRoles: false,
              pinRoleSettings: false,
            }),
            emitTenantEntrySql({
              tenantsTable: "public.tenants",
              usersTable: "public.users",
              membersTable: "public.tenant_members",
            }),
          ].join("\n"),
        },
        { name: "0004_stubs.sql", sql: stubsSql },
      ],
    });
    createdTemplates.push(tpl);

    const clone = await cloneTemplateDatabase(tpl, `pgc_polish_audit_run_${process.pid}`);
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(cfg.adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", PASSWORDS.appWeb),
      max: 2,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", PASSWORDS.appWorker),
      max: 2,
    });

    try {
      // 1. Stubs on ALL scope + lifecycle combos (incl. 63-char table, tenant/sink/system queues,
      //    appendOnlyWithRetention, and receipts: {}) MUST pass verifyOverlay with ZERO errors!
      const snap = await introspectCatalogRaw(admin);
      const ovReport = verifyOverlay(snap, polishOverlay);
      expect(ovReport.errors, JSON.stringify(ovReport.errors, null, 2)).toEqual([]);

      // Astra C3: verify the 63-char table actually received ALL distinct policies and triggers in PG!
      const longPols = snap.policies.filter((p) => p.table === longTable63);
      expect(longPols.length).toBeGreaterThanOrEqual(5);
      const longTrigs = snap.triggers.filter((t) => t.table === longTable63);
      expect(longTrigs.length).toBe(2);

      // Seed Tenant A and Tenant B rows
      await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid), ($2::uuid)", [
        TENANT_A,
        TENANT_B,
      ]);
      await admin.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_A]);
      await admin.query(
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [TENANT_A, USER_A],
      );
      const ROW_A = "01990000-0000-7000-8000-000000000101";
      const ROW_B = "01990000-0000-7000-8000-000000000102";
      await admin.query(
        "INSERT INTO public.secrets_data (tenant_id, id, secret_text) VALUES ($1::uuid, $2::uuid, 'alpha'), ($3::uuid, $4::uuid, 'beta')",
        [TENANT_A, ROW_A, TENANT_B, ROW_B],
      );

      // 2. Opus C1 LIVE NEGATIVE CONTROL:
      //    Forged app_worker GUC ('worker') AND forged 'system' GUC + forged advisory pin
      //    (pg_advisory_xact_lock_shared(1885823793, pg_backend_pid())) MUST return 0 rows!
      const wConn = await worker.connect();
      try {
        await wConn.query("BEGIN");
        await wConn.query("SELECT pg_catalog.set_config('app.scope_kind', 'worker', true)");
        const forgedWorkerRead = await wConn.query("SELECT id FROM public.secrets_data");
        expect(forgedWorkerRead.rows).toEqual([]);

        await wConn.query("SELECT pg_catalog.set_config('app.scope_kind', 'system', true)");
        await wConn.query("SELECT pg_catalog.set_config('app.tenant_id', $1::text, true)", [
          TENANT_B,
        ]);
        await wConn.query(
          "SELECT pg_catalog.pg_advisory_xact_lock_shared(1885823793, pg_catalog.pg_backend_pid())",
        );
        const forgedPinRead = await wConn.query("SELECT id FROM public.secrets_data");
        expect(forgedPinRead.rows).toEqual([]);
        await wConn.query("ROLLBACK");
      } finally {
        wConn.release();
      }

      // Legitimate audited system scope for Tenant A sees ONLY Tenant A!
      const sysRead = await withScope(
        worker,
        asSystem("billing-auditor").forTenant(TENANT_A, "regression check"),
        { operation: "polish.sys_read", accessMode: "READ ONLY" },
        async (tx) => {
          const r = await tx.pgClient.query<{ readonly secret_text: string }>(
            "SELECT secret_text FROM public.secrets_data",
          );
          return r.rows.map((x) => x.secret_text);
        },
      );
      expect(sysRead.status).toBe("applied");
      if (sysRead.status === "applied") {
        expect(sysRead.value).toEqual(["alpha"]);
      }

      // 3. Opus H1 LIVE NEGATIVE CONTROL: sink table with tenantKey blocks Tenant A inserting Tenant B's row!
      await expect(
        withScope(
          web,
          asTenant(TENANT_A, USER_A),
          { operation: "polish.sink_cross_tenant" },
          async (tx) => {
            await tx.pgClient.query(
              "INSERT INTO public.outbox_sink (tenant_id, id, memo) VALUES ($1::uuid, $2::uuid, 'spoof')",
              [TENANT_B, ROW_B],
            );
          },
        ),
      ).resolves.toMatchObject({ status: "rejected", reason: { kind: "Forbidden" } });

      // Own-tenant insert into outbox_sink succeeds!
      const ownSink = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "polish.sink_own_tenant" },
        async (tx) => {
          await tx.pgClient.query(
            "INSERT INTO public.outbox_sink (tenant_id, id, memo) VALUES ($1::uuid, $2::uuid, NULL)",
            [TENANT_A, ROW_A],
          );
          return "inserted";
        },
      );
      expect(ownSink.status).toBe("applied");

      // 4. Astra H2 LIVE TEST: claimQueueBatch decode error (SQL NULL on non-nullable memo) MUST ROLL BACK
      //    before COMMIT, leaving status = 'pending' and attempts = 0!
      const strictSinkQueue = defineQueue({
        table: "outbox_sink",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          memo: codecs.text, // NOT wrapped in nullableField -> triggers PGCANON_QUEUE_NULL_COLUMN!
          status: codecs.text,
          attempts: codecs.integer,
          available_at: codecs.timestamptz,
          updated_at: codecs.timestamptz,
        },
      });
      await expectInvariant(
        () =>
          claimQueueBatch(worker, strictSinkQueue, {
            scope: asSystem("sink-worker"),
            limit: 5,
            leaseSeconds: 60,
          }),
        "PGCANON_QUEUE_NULL_COLUMN",
      );
      const afterFailedClaim = await admin.query<{
        readonly status: string;
        readonly attempts: string;
      }>("SELECT status, attempts::text AS attempts FROM public.outbox_sink WHERE id = $1::uuid", [
        ROW_A,
      ]);
      expect(afterFailedClaim.rows[0]).toEqual({ status: "pending", attempts: "0" });

      // 5. Astra H8 LIVE TEST: retention_owner CAN prune old rows under FORCE RLS and CANNOT see/delete fresh rows!
      const OLD_ID = "01990000-0000-7000-8000-000000000201";
      const NEW_ID = "01990000-0000-7000-8000-000000000202";
      await admin.query(
        `INSERT INTO public.audit_retention (tenant_id, id, created_at)
         VALUES ($1::uuid, $2::uuid, pg_catalog.now() - interval '45 days'),
                ($1::uuid, $3::uuid, pg_catalog.now() - interval '5 days')`,
        [TENANT_A, OLD_ID, NEW_ID],
      );
      const retConn = await admin.connect();
      try {
        await retConn.query("BEGIN");
        await retConn.query("SET LOCAL ROLE retention_owner");
        const pruned = await retConn.query<{ readonly id: string }>(
          "DELETE FROM public.audit_retention RETURNING id::text AS id",
        );
        expect(pruned.rows.map((r) => r.id)).toEqual([OLD_ID]);
        await retConn.query("COMMIT");
      } finally {
        retConn.release();
      }
      const remainingRet = await admin.query<{ readonly id: string }>(
        "SELECT id::text AS id FROM public.audit_retention",
      );
      expect(remainingRet.rows.map((r) => r.id)).toEqual([NEW_ID]);

      // 6. Opus Arch 2 LIVE TEST: web scope re-entry inside withScope fails closed with PGC01!
      await expectInvariant(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: "polish.web_reentry" },
            async (tx) => {
              await tx.pgClient.query("SELECT * FROM app.enter_guest()");
            },
          ),
        "PGC01",
      );

      // 7. Astra M2 LIVE TEST: multi-statement Simple Query returns valid array rows + results!
      const multiRes = await admin.query<{ readonly val: string }>(
        "SELECT 'first' AS val; SELECT 'second' AS val;",
      );
      expect(multiRes.rows).toEqual([{ val: "second" }]);
      expect(multiRes.results).toHaveLength(2);
      expect(multiRes.results?.[0]?.rows).toEqual([{ val: "first" }]);

      // 8. Opus Arch 1 LIVE NEGATIVE CONTROL: planting unsafe policy using system_scope_pinned()
      //    or dropping web_scope_proven() fails verifyOverlay via pg_depend!
      const plantConn = await admin.connect();
      try {
        await plantConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await plantConn.query("SET LOCAL ROLE migrator");
        await plantConn.query(`
          ALTER POLICY secrets_data_worker_ceiling ON public.secrets_data
            USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_scope_pinned()))
            WITH CHECK ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_scope_pinned()));
          ALTER POLICY secrets_data_web_ceiling ON public.secrets_data
            USING ((SELECT app.scope_kind()) = 'tenant')
            WITH CHECK ((SELECT app.scope_kind()) = 'tenant');
        `);
        const tamperedSnap = await introspectCatalogRaw(plantConn);
        const tamperedReport = verifyOverlay(tamperedSnap, polishOverlay);
        expect(tamperedReport.ok).toBe(false);
        const tamperedCodes = new Set(tamperedReport.errors.map((d) => d.code));
        expect(tamperedCodes.has("UNSAFE_POLICY_PROOF_FUNCTION")).toBe(true);
        expect(tamperedCodes.has("UNPROVEN_SCOPE_CEILING")).toBe(true);
        await plantConn.query("ROLLBACK");
      } finally {
        plantConn.release();
      }

      // 9. Opus Arch 3 LIVE NEGATIVE CONTROL: granting a role membership to app_web fails verifyKernelRuntimeContract!
      //    Run inside a rolled-back transaction so cluster-global pg_auth_members never leaks to parallel test files.
      const memberConn = await admin.connect();
      try {
        await memberConn.query("BEGIN");
        await memberConn.query("GRANT invariant_owner TO app_web");
        const memberContract = await verifyKernelRuntimeContract(memberConn, {
          allowNonRepeatableSnapshot: true,
        });
        expect(memberContract.ok).toBe(false);
        expect(
          memberContract.diagnostics.some((d) => d.code === "KERNEL_RUNTIME_ROLE_MEMBERSHIP"),
        ).toBe(true);
        await memberConn.query("ROLLBACK");
      } finally {
        memberConn.release();
      }

      // 10. Astra M4 + Arch 3 LIVE TEST: partition key drift, partition bound drift, and
      //     write-breaking compatible-mode extra constraint / unique index / enabled trigger!
      await admin.query(`
        SET ROLE migrator;
        CREATE TABLE public.events_part (
          id integer NOT NULL,
          region text NOT NULL
        ) PARTITION BY LIST (region);
        CREATE TABLE public.events_part_us PARTITION OF public.events_part FOR VALUES IN ('us');
        ALTER TABLE public.events_part ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_part FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.events_part_us ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_part_us FORCE ROW LEVEL SECURITY;
        RESET ROLE;
      `);
      const refPartSnap = await introspectCatalogRaw(admin);

      const driftConn = await admin.connect();
      try {
        await driftConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await driftConn.query("SET LOCAL ROLE migrator");
        // Change partition bound ('us' -> 'eu') AND add write-breaking extra constraint, unique index, enabled trigger!
        await driftConn.query(`
          ALTER TABLE public.events_part DETACH PARTITION public.events_part_us;
          ALTER TABLE public.events_part ATTACH PARTITION public.events_part_us FOR VALUES IN ('eu');
          ALTER TABLE public.secrets_data ADD CONSTRAINT extra_enforced_chk CHECK (secret_text <> '');
          CREATE UNIQUE INDEX extra_unique_secret_idx ON public.secrets_data (tenant_id, secret_text);
          CREATE TRIGGER extra_enabled_trg BEFORE INSERT ON public.secrets_data FOR EACH ROW EXECUTE FUNCTION app.forbid_mutation();
        `);
        const livePartSnap = await introspectCatalogRaw(driftConn);
        const compatDiff = diffCatalogSnapshots(livePartSnap, refPartSnap, { mode: "compatible" });
        expect(compatDiff.ok).toBe(false);
        const diffCodes = new Set(compatDiff.errors.map((d) => d.code));
        expect(diffCodes.has("PARTITION_BOUND_DRIFT")).toBe(true);
        expect(diffCodes.has("INCOMPATIBLE_EXTRA_CONSTRAINT")).toBe(true);
        expect(diffCodes.has("INCOMPATIBLE_EXTRA_UNIQUE_INDEX")).toBe(true);
        expect(diffCodes.has("INCOMPATIBLE_EXTRA_TRIGGER")).toBe(true);

        // Also test partition key drift directly on pure diffCatalogSnapshots
        const mutatedKeyLive = {
          ...refPartSnap,
          tables: refPartSnap.tables.map((t) =>
            t.name === "events_part" ? { ...t, partitionKey: "RANGE (id)" } : t,
          ),
        };
        const keyDiff = diffCatalogSnapshots(mutatedKeyLive, refPartSnap, { mode: "exact" });
        expect(keyDiff.errors.some((d) => d.code === "TABLE_PARTITION_KEY_DRIFT")).toBe(true);

        // Astra M5: dropping public.command_receipts fails verifyOverlay when overlay declares receipts: {}!
        await driftConn.query("DROP TABLE public.command_receipts");
        const noReceiptSnap = await introspectCatalogRaw(driftConn);
        const noReceiptOv = verifyOverlay(noReceiptSnap, polishOverlay);
        expect(noReceiptOv.errors.some((d) => d.code === "MISSING_RECEIPT_TABLE")).toBe(true);

        await driftConn.query("ROLLBACK");
      } finally {
        driftConn.release();
      }
    } finally {
      await Promise.allSettled([admin.close(), web.close(), worker.close()]);
      await clone.drop();
    }
  }, 60_000);
});
