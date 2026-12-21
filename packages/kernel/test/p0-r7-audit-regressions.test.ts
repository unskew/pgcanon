/**
 * Core invariant: Round 7 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1: `CommitUnknown` unconditionally takes precedence over every subsequent DB-error
 *   classifier including throwing `42501 permission denied for table command_receipts` branches.
 * - Astra H2: `verifyAgainstReference` builds one unified protected-table set combining
 *   bootstrap secrets, caller `protectedTables`, all overlay-declared tables, receipt/system
 *   tables, and descendant partitions so `ignoreSchemas`/`ignoreTables` can never hide drift.
 * - Astra H3: direct `{ kind: "driver" }` references reject identical drivers/URLs and
 *   indeterminate cluster identity with matching database names fail closed unless opted in.
 * - Astra H4 + M1: `@pgcanon/pgtest` coordinates lifecycle locks on a cluster-canonical
 *   database across distinct admin URLs and binds `cloneTemplateDatabase` to `templateOid`.
 * - Astra M2: string-based scalar codecs reject non-string runtime values (`12.5`, `["..."]`)
 *   before regex coercion so unreplayable receipts can never be committed.
 * - Astra M3: `codecs.array(codecs.jsonb)` distinguishes JSON `'null'::jsonb` from SQL `NULL`
 *   array elements (rejecting SQL `NULL` with `PGCANON_NULL_ARRAY_ELEMENT`).
 * - Astra M4: `assertNoUndefinedParams` recursively rejects nested `undefined` and sparse
 *   array holes while allowing explicit `null`.
 * - Astra M5: `createPgDriver`, `fromPgPool`, and `asPgClient` reject `binary: true`.
 * - Astra M6: centralized queue role validation rejects nullable/non-integer `attempts`,
 *   `leaseEpochColumn: "attempts"`, and all pairwise column-role collisions.
 * - Astra M7: `diffCatalogSnapshots` detects child-partition ownership drift (`PARTITION_OWNER_DRIFT`).
 * - Astra L1: `pgcanon diff` rejects blank `--overlay ""` and `--overlay-export` without `--overlay`.
 * - Astra L2: `emitKernelBootstrapSql` and `emitTenantEntrySql` quote reserved schema/table names
 *   (`"order".tenants`, `"order"."user"`).
 * - Astra L3: `verifyAgainstReference` propagates `allowNonRepeatableSnapshot: true` to
 *   `verifyKernelRuntimeContract`.
 * - Opus M1: non-forced zero-policy RLS on `app._scope_secret`/`app._system_audit_secret` blocks
 *   `pg_read_all_data`/`pg_write_all_data` rows, and `verifyKernelRuntimeContract` audits every
 *   non-superuser role via `has_table_privilege` + transitive `pg_has_role` (catching
 *   `pg_read_all_data`, `pg_write_all_data`, and indirect admin-role inheritance `GRANT mgadmin TO rogue`).
 * - Opus L1: standalone `verifyKernelRuntimeContract` rejects `OR true` bypasses on system ceilings.
 * - Opus L2: PG 16+ multi-grantor `pg_auth_members` rows are aggregated via `bool_or`.
 * - Opus L3: `--allow-member` and contract-tuning flags preserve `"auto"` gating on non-kernel DBs.
 * - Opus Design #3: `pgcanon bootstrap --emit-passwords --out` writes files with `0o600` mode.
 */

import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  asPgClient,
  asTenant,
  codecs,
  createPgDriver,
  fromPgPool,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { apply, col, defineGraph, defineTable, transition } from "@pgcanon/kernel";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { claimQueueBatch, completeQueueItem, defineQueue, withScope } from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyKernelRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_A = "019e0000-0000-7000-8000-000000000001";
const USER_A = "019e0000-0000-7000-8000-000000000011";
const RECEIPT_ID = "019e0000-0000-7000-8000-000000000901";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

function makeCommitLossDriver(lookupErr: Error & { code?: string }, triggerLoss = true): PgDriver {
  let connectCount = 0;
  const makeConn = (attempt: number): PgLeasedConnection => ({
    async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
      if (sql.includes("enter_tenant_user")) {
        return {
          rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "admin" } as TRow],
          rowCount: 1,
        };
      }
      if (!triggerLoss && sql.includes("command_receipts")) {
        throw lookupErr;
      }
      if (attempt === 1 && sql.includes("INSERT INTO") && sql.includes("command_receipts")) {
        return { rows: [{ id: RECEIPT_ID } as TRow], rowCount: 1 };
      }
      if (attempt === 1 && sql.startsWith("COMMIT")) {
        throw Object.assign(new Error("Connection terminated unexpectedly"), { code: "57P01" });
      }
      if (attempt >= 2 && sql.includes("command_receipts")) {
        throw lookupErr;
      }
      return { rows: [], rowCount: 0 };
    },
    async pipeline() {
      return [];
    },
    release() {},
  });
  return {
    async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
      return { rows: [], rowCount: 0 };
    },
    async connect(): Promise<PgLeasedConnection> {
      connectCount += 1;
      return makeConn(connectCount);
    },
    async close() {},
  };
}

describe("Round 7 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    const baseSql = [
      emitKernelBootstrapSql({
        passwords: {
          migrator: "pgcanon_migrator",
          appWeb: "pgcanon_app_web",
          appWorker: "pgcanon_app_worker",
        },
      }),
      `
        SET ROLE migrator;
        CREATE TABLE public.tenants (id uuid PRIMARY KEY);
        CREATE TABLE public.users (id uuid PRIMARY KEY);
        CREATE TABLE public.tenant_members (
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          user_id uuid NOT NULL REFERENCES public.users(id),
          role text NOT NULL,
          PRIMARY KEY (tenant_id, user_id)
        );
        ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.users FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;

        CREATE TABLE public.items (
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          id uuid NOT NULL,
          quantity integer NOT NULL DEFAULT 0,
          PRIMARY KEY (tenant_id, id)
        );
        ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.items FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.items FROM PUBLIC;
        GRANT SELECT, INSERT, UPDATE ON TABLE public.items TO app_web;
        CREATE POLICY items_web_all ON public.items AS PERMISSIVE FOR ALL TO app_web
          USING (tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
        CREATE POLICY items_web_ceiling ON public.items AS RESTRICTIVE FOR ALL TO app_web
          USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
        CREATE POLICY items_worker_ceiling ON public.items AS RESTRICTIVE FOR ALL TO app_worker
          USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));

        CREATE TABLE public.r7_events (
          bucket integer NOT NULL,
          id integer NOT NULL,
          PRIMARY KEY (bucket, id)
        ) PARTITION BY LIST (bucket);
        ALTER TABLE public.r7_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.r7_events FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.r7_events FROM PUBLIC;
        CREATE TABLE public.r7_events_p1 PARTITION OF public.r7_events FOR VALUES IN (1);
        ALTER TABLE public.r7_events_p1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.r7_events_p1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.r7_events_p1 FROM PUBLIC;
        RESET ROLE;
      `,
      emitTenantEntrySql({
        tenantsTable: "public.tenants",
        usersTable: "public.users",
        membersTable: "public.tenant_members",
      }),
    ].join("\n");

    tpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_tpl_r7_regressions",
      migrations: [{ name: "0001_r7_base.sql", sql: baseSql }],
      replaceExisting: true,
    });
  }, 60_000);

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Astra H1: CommitUnknown takes precedence over throwing 42501 privilege-misconfig classifier (withScope & apply)", async () => {
    const privErr = Object.assign(new Error("permission denied for table command_receipts"), {
      code: "42501",
    });

    // After uncertain COMMIT: BOTH withScope and apply MUST preserve CommitUnknown (never throw!)
    const txRes = await withScope(
      makeCommitLossDriver(privErr, true),
      asTenant(TENANT_A, USER_A),
      {
        operation: "r7.commit_unknown_42501_tx",
        idempotency: () => ({ key: "idem-r7-1", canonicalInput: { op: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async () => ({ ok: true }),
    );
    expect(txRes.status).toBe("rejected");
    if (txRes.status === "rejected") {
      expect(txRes.reason.kind).toBe("CommitUnknown");
    }

    const graph = defineGraph({
      tenants: defineTable("tenants", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid() },
        primaryKey: ["id"],
        grants: {},
      }),
    });
    const tr = transition(graph, "r7.commit_unknown_42501_apply")
      .scopes("tenant")
      .idempotency(() => ({ key: "idem-r7-2", canonicalInput: { op: 2 } }))
      .output(outputShape({ ok: codecs.boolean }))
      .sql({ execute: async () => ({ kind: "applied", value: { ok: true } }) });
    const applyRes = await apply(
      makeCommitLossDriver(privErr, true),
      tr,
      asTenant(TENANT_A, USER_A),
      {},
    );
    expect(applyRes.status).toBe("rejected");
    if (applyRes.status === "rejected") {
      expect(applyRes.reason.kind).toBe("CommitUnknown");
    }

    // Negative control: WITHOUT uncertain COMMIT, 42501 permission denied STILL throws PGCANON_PRIVILEGE_MISCONFIG
    await expectInvariant(
      () =>
        withScope(
          makeCommitLossDriver(privErr, false),
          asTenant(TENANT_A, USER_A),
          {
            operation: "r7.direct_42501_tx",
            idempotency: () => ({ key: "idem-r7-3", canonicalInput: { op: 3 } }),
            output: outputShape({ ok: codecs.boolean }),
          },
          async () => ({ ok: true }),
        ),
      "PGCANON_PRIVILEGE_MISCONFIG",
    );
  });

  it("Astra M2, M4, M5, M6, L1 + Opus Design #3: strict codec types, nested-array params, binary-mode rejection, queue role validation, CLI flags & 0o600 password files", async () => {
    // Astra M2: non-string runtime values rejected BEFORE regex coercion across every scalar codec
    const shapeTest = outputShape({
      n: codecs.numeric,
      d: codecs.date,
      ts: codecs.timestamptz,
      b: codecs.bytea,
      iv: codecs.interval,
      r: codecs.tstzrange,
      e: codecs.enum("open", "closed"),
      pe: codecs.pgEnum("public.state", ["open", "closed"]),
    });
    await expectInvariant(
      () => codecs.numeric.toWire(12.5 as unknown as string),
      "PGCANON_NON_FINITE_NUMERIC",
    );
    await expectInvariant(
      () => codecs.numeric.encode(12.5 as unknown as string),
      "PGCANON_NON_FINITE_NUMERIC",
    );
    await expectInvariant(
      () => codecs.date.toWire(["2026-12-21"] as unknown as string),
      "PGCANON_INVALID_DATE",
    );
    await expectInvariant(
      () => codecs.timestamptz.toWire(["2026-12-21T00:00:00.000000Z"] as unknown as string),
      "PGCANON_INVALID_INSTANT",
    );
    await expectInvariant(
      () => codecs.bytea.toWire(["\\x01"] as unknown as string),
      "PGCANON_INVALID_BYTEA",
    );
    await expectInvariant(
      () => codecs.interval.toWire(["P1D"] as unknown as string),
      "PGCANON_INVALID_INTERVAL",
    );
    await expectInvariant(
      () => codecs.tstzrange.toWire(["empty"] as unknown as string),
      "PGCANON_INVALID_TSTZRANGE",
    );
    await expectInvariant(
      () => codecs.enum("open", "closed").toWire(["open"] as unknown as "open"),
      "PGCANON_INVALID_ENUM",
    );
    await expectInvariant(
      () =>
        shapeTest.toWire({
          n: 12.5 as unknown as string,
          d: "2026-12-21",
          ts: "2026-12-21T00:00:00.000000Z",
          b: "\\x01",
          iv: "P1D",
          r: "empty",
          e: "open",
          pe: "open",
        }),
      "PGCANON_NON_FINITE_NUMERIC",
    );
    // Buffer passed to text/uuid decode rejected
    await expectInvariant(
      () => codecs.text.decode(Buffer.from("hi") as unknown as string),
      "PGCANON_INVALID_TEXT",
    );
    await expectInvariant(
      () => codecs.uuid.decode(Buffer.from("hi") as unknown as string),
      "PGCANON_INVALID_UUID",
    );

    // Astra M5: binary: true rejected on createPgDriver, fromPgPool, and asPgClient
    await expectInvariant(
      () =>
        createPgDriver({ connectionString: adminUrl, binary: true } as unknown as Parameters<
          typeof createPgDriver
        >[0]),
      "PGCANON_UNSUPPORTED_DRIVER_OPTION",
    );
    const binPool = new pg.Pool({
      connectionString: adminUrl,
      binary: true,
    } as pg.PoolConfig);
    try {
      await expectInvariant(() => fromPgPool(binPool), "PGCANON_UNSUPPORTED_DRIVER_OPTION");
    } finally {
      await binPool.end();
    }
    const dummyConn: PgConnection = {
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return { rows: [], rowCount: 0 };
      },
      async pipeline() {
        return [];
      },
    };
    const client = asPgClient(dummyConn);
    await expectInvariant(
      () =>
        (client.query as unknown as (q: unknown) => unknown)({ text: "SELECT 1", binary: true }),
      "PGCANON_UNSUPPORTED_DRIVER_OPTION",
    );

    // Astra M6: centralized queue role validation rejects nullable/non-int attempts, leaseEpochColumn="attempts", and runtime overrides
    await expectInvariant(
      () =>
        defineQueue({
          table: "public.q",
          primaryKey: ["id"],
          columns: {
            id: codecs.uuid,
            status: codecs.text,
            available_at: codecs.timestamptz,
            attempts: nullableField(codecs.integer),
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );
    await expectInvariant(
      () =>
        defineQueue({
          table: "public.q",
          primaryKey: ["id"],
          columns: {
            id: codecs.uuid,
            status: codecs.text,
            available_at: codecs.timestamptz,
            attempts: codecs.text,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );
    await expectInvariant(
      () =>
        defineQueue({
          table: "public.q",
          primaryKey: ["id"],
          leaseEpochColumn: "attempts",
          columns: {
            id: codecs.uuid,
            status: codecs.text,
            available_at: codecs.timestamptz,
            attempts: codecs.integer,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    const validQueue = defineQueue({
      table: "public.q",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
        lease_epoch: codecs.bigint,
        updated_at: nullableField(codecs.timestamptz),
      },
    });
    const fakeDriver = makeCommitLossDriver(new Error("unused"), false);
    await expectInvariant(
      () =>
        claimQueueBatch(fakeDriver, validQueue, {
          scope: asTenant(TENANT_A, USER_A),
          limit: 1,
          leaseSeconds: 10,
          attemptsColumn: "lease_epoch",
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );
    await expectInvariant(
      () =>
        completeQueueItem(fakeDriver, validQueue, {
          scope: asTenant(TENANT_A, USER_A),
          key: { id: TENANT_A },
          outcome: "delivered",
          expectedLeaseEpoch: 1n,
          lastErrorColumn: "updated_at",
          lastError: "boom",
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    // Astra L1: CLI rejects blank --overlay "" and --overlay-export without --overlay
    let errBuf = "";
    const exitBlankOverlay = await runVerifyCli(
      [
        "diff",
        "--url",
        adminUrl,
        "--ref-url",
        buildConnectionUrl(adminUrl, { database: "template1" }),
        "--overlay",
        "",
      ],
      {
        stderr: (s) => {
          errBuf += s;
        },
      },
    );
    expect(exitBlankOverlay).toBe(2);
    expect(errBuf).toContain("Invalid empty --overlay");

    errBuf = "";
    const exitOrphanExport = await runVerifyCli(
      [
        "diff",
        "--url",
        adminUrl,
        "--ref-url",
        buildConnectionUrl(adminUrl, { database: "template1" }),
        "--overlay-export",
        "myOverlay",
      ],
      {
        stderr: (s) => {
          errBuf += s;
        },
      },
    );
    expect(exitOrphanExport).toBe(2);
    expect(errBuf).toContain("--overlay-export requires --overlay");

    // Astra H3: CLI refuses identical --url and --ref-url immediately
    errBuf = "";
    const exitIdenticalUrl = await runVerifyCli(
      ["diff", "--url", adminUrl, "--ref-url", adminUrl],
      {
        stderr: (s) => {
          errBuf += s;
        },
      },
    );
    expect(exitIdenticalUrl).toBe(2);
    expect(errBuf).toContain("identical --url and --ref-url");

    // Opus Design #3: bootstrap --emit-passwords --out writes 0o600 permissions
    const tmpDir = await mkdtemp(join(tmpdir(), "pgcanon-r7-pw-"));
    try {
      const outPath = join(tmpDir, "0001_bootstrap.sql");
      const exitBoot = await runVerifyCli(["bootstrap", "--emit-passwords", "--out", outPath], {
        env: {
          PGCANON_MIGRATOR_PASSWORD: "secret_mig_pw",
          PGCANON_APP_WEB_PASSWORD: "secret_web_pw",
          PGCANON_APP_WORKER_PASSWORD: "secret_wrk_pw",
        },
      });
      expect(exitBoot).toBe(0);
      const st = await stat(outPath);
      expect(st.mode & 0o777).toBe(0o600);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("Astra H3: indeterminate cluster identity with matching database name fails closed on direct driver reference", async () => {
    let reachedCatalogIntrospection = false;
    const makeSocketMockDriver = (dbName: string): PgDriver => {
      const execQuery = async <TRow = Record<string, unknown>>(
        sql: string,
      ): Promise<PgQueryResult<TRow>> => {
        if (sql.includes("server_version_num")) {
          return {
            rows: [{ server_version: "18.7", server_version_num: "180007" } as TRow],
            rowCount: 1,
          };
        }
        if (sql.includes("pg_control_system")) {
          throw Object.assign(new Error("permission denied for function pg_control_system"), {
            code: "42501",
          });
        }
        if (sql.includes("inet_server_addr")) {
          return { rows: [{ addr: null, port: null, db_name: dbName } as TRow], rowCount: 1 };
        }
        if (sql.includes("pg_namespace") || sql.includes("pg_class")) {
          reachedCatalogIntrospection = true;
        }
        return { rows: [], rowCount: 0 };
      };
      return {
        query: execQuery,
        async connect(): Promise<PgLeasedConnection> {
          return {
            query: execQuery,
            async pipeline() {
              return [];
            },
            release() {},
          };
        },
        async close() {},
      };
    };

    const d1 = makeSocketMockDriver("app_prod");
    const d2 = makeSocketMockDriver("app_prod");

    // Same driver instance -> PGCANON_SAME_DATABASE_REFERENCE
    await expectInvariant(
      () => verifyAgainstReference(d1, { kind: "driver", driver: d1 }),
      "PGCANON_SAME_DATABASE_REFERENCE",
    );

    // Distinct driver instances, indeterminate Unix-socket cluster identity, SAME dbName -> fails closed!
    await expectInvariant(
      () => verifyAgainstReference(d1, { kind: "driver", driver: d2 }),
      "PGCANON_UNVERIFIED_CLUSTER_ISOLATION",
    );
    expect(reachedCatalogIntrospection).toBe(false);
  });

  it("Live PG 18.7: Opus M1/L1/L2/L3 + Astra H2/H4/M1/M3/M4/M7/L2/L3 — all-role secret custody & RLS, OR-true ceiling reject, multi-grantor bool_or, non-kernel --allow-member, overlay protection under ignores, cross-admin-DB locking & stale clone OID rejection, jsonb[] SQL NULL vs JSON null, partition owner drift, reserved schema SQL, READ COMMITTED opt-in", async () => {
    if (tpl === undefined) throw new Error("template missing");
    const liveClone = await cloneTemplateDatabase(tpl, "pgcanon_r7_live");
    const refClone = await cloneTemplateDatabase(tpl, "pgcanon_r7_ref");
    const liveUrl = buildConnectionUrl(adminUrl, { database: liveClone.dbName });
    const refUrl = buildConnectionUrl(adminUrl, { database: refClone.dbName });
    const liveDriver = createPgDriver({ connectionString: liveUrl, max: 2 });
    const refDriver = createPgDriver({ connectionString: refUrl, max: 1 });
    const clusterAdmin = createPgDriver({ connectionString: adminUrl, max: 2 });

    try {
      // 1. Astra M3 & M4: live PG 18.7 jsonb[] SQL NULL vs JSON 'null'::jsonb + nested-array undefined/sparse params
      const arrJsonb = codecs.array(codecs.jsonb);
      const validJsonNullRes = await liveDriver.query<{ readonly v: string }>(
        `SELECT ${arrJsonb.sqlExpr(`ARRAY['null'::jsonb, '{"a":1}'::jsonb]`)} AS v`,
      );
      expect(arrJsonb.decode(validJsonNullRes.rows[0]?.v ?? "")).toEqual([null, { a: 1 }]);

      const sqlNullElemRes = await liveDriver.query<{ readonly v: string }>(
        `SELECT ${arrJsonb.sqlExpr(`ARRAY[NULL::jsonb, 'null'::jsonb]`)} AS v`,
      );
      await expectInvariant(
        () => arrJsonb.decode(sqlNullElemRes.rows[0]?.v ?? ""),
        "PGCANON_NULL_ARRAY_ELEMENT",
      );

      // Astra M4: nested undefined / sparse array rejected, explicit null allowed on live PG 18.7
      await expectInvariant(
        () => liveDriver.query("SELECT $1::text[]", [["a", undefined, "c"]]),
        "PGCANON_UNDEFINED_PARAM",
      );
      const sparseArr: string[] = [];
      sparseArr[0] = "a";
      sparseArr[2] = "c";
      await expectInvariant(
        () => liveDriver.query("SELECT $1::text[]", [sparseArr]),
        "PGCANON_UNDEFINED_PARAM",
      );
      const explicitNullArrRes = await liveDriver.query<{ readonly v: string }>(
        "SELECT ($1::text[])[2] IS NULL AS v",
        [["a", null, "c"]],
      );
      expect(explicitNullArrRes.rows[0]?.v).toBe("t");

      // 2. Opus M1: pg_read_all_data, pg_write_all_data, indirect admin inheritance, and secret-table RLS
      await liveDriver.execScript?.(`
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_reporting') THEN
            CREATE ROLE r7_reporting LOGIN NOBYPASSRLS PASSWORD 'r7_pw';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_etl') THEN
            CREATE ROLE r7_etl LOGIN NOBYPASSRLS PASSWORD 'r7_pw';
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_mgadmin') THEN
            CREATE ROLE r7_mgadmin NOLOGIN NOBYPASSRLS;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_rogue') THEN
            CREATE ROLE r7_rogue NOLOGIN NOBYPASSRLS;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_owner') THEN
            CREATE ROLE r7_owner NOLOGIN NOBYPASSRLS;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'r7_ops') THEN
            CREATE ROLE r7_ops NOLOGIN NOBYPASSRLS;
          END IF;
        END $$;
        GRANT pg_read_all_data TO r7_reporting;
        GRANT pg_write_all_data TO r7_etl;
        GRANT invariant_owner, audit_writer TO r7_mgadmin WITH ADMIN OPTION;
        GRANT r7_mgadmin TO r7_rogue;
      `);

      // Defense in depth: non-forced zero-policy RLS hides ALL rows from pg_read_all_data & pg_write_all_data!
      const reportingDrv = createPgDriver({
        connectionString: liveClone.urlFor("r7_reporting", "r7_pw"),
        max: 1,
      });
      const etlDrv = createPgDriver({
        connectionString: liveClone.urlFor("r7_etl", "r7_pw"),
        max: 1,
      });
      try {
        const readRows = await reportingDrv.query("SELECT id FROM app._scope_secret");
        expect(readRows.rows).toEqual([]);
        const updRes = await etlDrv.query(
          "UPDATE app._scope_secret SET secret = pg_catalog.decode(repeat('ab', 32), 'hex')",
        );
        expect(updRes.rowCount).toBe(0);
      } finally {
        await reportingDrv.close();
        await etlDrv.close();
      }

      // verifyKernelRuntimeContract catches r7_reporting, r7_etl, AND r7_rogue even when r7_mgadmin is allowlisted!
      const m1Contract = await verifyKernelRuntimeContract(liveDriver, {
        allowedRoleMembers: ["r7_mgadmin"],
      });
      expect(m1Contract.ok).toBe(false);
      const m1Exposed = m1Contract.diagnostics.find(
        (d) => d.code === "KERNEL_SECRET_TABLE_EXPOSED" && d.object === "table:app._scope_secret",
      );
      expect(m1Exposed?.message).toContain("r7_reporting");
      expect(m1Exposed?.message).toContain("r7_etl");
      expect(m1Exposed?.message).toContain("r7_rogue");
      expect(m1Exposed?.message).not.toContain("r7_mgadmin");
      expect(
        m1Contract.diagnostics.some(
          (d) =>
            d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
            d.object === "role_membership:r7_rogue->invariant_owner",
        ),
      ).toBe(true);
      expect(
        m1Contract.diagnostics.some(
          (d) =>
            d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
            d.object === "role_membership:r7_mgadmin->invariant_owner",
        ),
      ).toBe(false);

      // Clean up M1 roles before testing RLS-disable & L1
      await liveDriver.execScript?.(`
        REVOKE pg_read_all_data FROM r7_reporting;
        REVOKE pg_write_all_data FROM r7_etl;
        REVOKE r7_mgadmin FROM r7_rogue;
        REVOKE invariant_owner, audit_writer FROM r7_mgadmin;
      `);

      // Secret-table RLS tamper caught by KERNEL_SECRET_TABLE_RLS
      await liveDriver.execScript?.("ALTER TABLE app._scope_secret DISABLE ROW LEVEL SECURITY;");
      const rlsTamper = await verifyKernelRuntimeContract(liveDriver);
      expect(rlsTamper.ok).toBe(false);
      expect(rlsTamper.diagnostics.map((d) => d.code)).toContain("KERNEL_SECRET_TABLE_RLS");
      await liveDriver.execScript?.("ALTER TABLE app._scope_secret ENABLE ROW LEVEL SECURITY;");

      // 3. Opus L1: standalone verifyKernelRuntimeContract rejects `app.web_scope_proven() OR true`
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING (app.web_scope_proven() OR true)
          WITH CHECK (app.web_scope_proven() OR true);
        RESET ROLE;
      `);
      const l1Contract = await verifyKernelRuntimeContract(liveDriver);
      expect(l1Contract.ok).toBe(false);
      expect(
        l1Contract.diagnostics.some(
          (d) =>
            d.code === "KERNEL_SYSTEM_TABLE_RLS" &&
            d.object === "policy:public.command_receipts:app_web",
        ),
      ).toBe(true);
      // Restore ceiling so subsequent contract checks start clean
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text))
          WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text));
        RESET ROLE;
      `);

      // 4. Astra L3: allowNonRepeatableSnapshot: true propagates into verifyKernelRuntimeContract!
      const callerConn = await liveDriver.connect();
      try {
        await callerConn.query("BEGIN ISOLATION LEVEL READ COMMITTED");
        const rcReport = await verifyAgainstReference(
          callerConn,
          { kind: "driver", driver: refDriver },
          { allowNonRepeatableSnapshot: true, checkRuntimeContract: "auto" },
        );
        expect(rcReport.ok, JSON.stringify(rcReport.errors)).toBe(true);
        await callerConn.query("ROLLBACK");
      } finally {
        callerConn.release();
      }

      // 5. Opus L2: multi-grantor pg_auth_members aggregates via bool_or deterministically
      await liveDriver.execScript?.(`
        GRANT r7_owner TO r7_mgadmin WITH ADMIN OPTION;
        GRANT r7_owner TO r7_ops WITH INHERIT FALSE, SET FALSE;
        GRANT r7_owner TO r7_ops WITH ADMIN OPTION, INHERIT TRUE, SET TRUE GRANTED BY r7_mgadmin;
      `);
      try {
        const multiSnap = await introspectCatalogRaw(liveDriver, {
          trackedRoles: ["r7_owner", "r7_ops"],
          runtimeRoles: [],
        });
        const mRow = multiSnap.trackedMemberships?.find(
          (m) => m.member === "r7_ops" && m.granted === "r7_owner",
        );
        expect(mRow).toBeDefined();
        expect(mRow?.adminOption).toBe(true);
        expect(mRow?.inheritOption).toBe(true);
        expect(mRow?.setOption).toBe(true);
      } finally {
        await liveDriver.execScript?.(`
          REVOKE r7_owner FROM r7_ops GRANTED BY r7_mgadmin;
          REVOKE r7_owner FROM r7_ops;
          REVOKE r7_owner FROM r7_mgadmin;
        `);
      }

      // 6. Astra H2 + M7: overlay-declared table drift survives ignoreSchemas=["public"] & ignoreTables=["public.items"],
      //    and child-partition owner drift is caught as PARTITION_OWNER_DRIFT!
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.items ALTER COLUMN quantity TYPE text USING quantity::text;
        RESET ROLE;
        ALTER TABLE public.r7_events_p1 OWNER TO r7_owner;
      `);
      const itemsOverlay = defineOverlay({
        tables: {
          "public.tenants": { scope: { kind: "global", public: true } },
          "public.users": { scope: { kind: "global", public: true } },
          "public.tenant_members": { scope: { kind: "global", public: true } },
          "public.items": { scope: { kind: "tenant" } },
          "public.r7_events": { scope: { kind: "global", public: true } },
        },
        receipts: {},
      });
      const h2IgnoreSchema = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { overlay: itemsOverlay, ignoreSchemas: ["public"], checkRuntimeContract: false },
      );
      expect(h2IgnoreSchema.ok).toBe(false);
      expect(h2IgnoreSchema.catalogDiagnostics.map((d) => d.code)).toEqual(
        expect.arrayContaining(["COLUMN_TYPE_DRIFT", "PARTITION_OWNER_DRIFT"]),
      );
      const h2IgnoreTable = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { overlay: itemsOverlay, ignoreTables: ["public.items"], checkRuntimeContract: false },
      );
      expect(h2IgnoreTable.catalogDiagnostics.map((d) => d.code)).toContain("COLUMN_TYPE_DRIFT");

      // ignoreOwners: true suppresses PARTITION_OWNER_DRIFT
      const liveSnapOwner = await introspectCatalogRaw(liveDriver);
      const refSnapOwner = await introspectCatalogRaw(refDriver);
      const ownerIgnored = diffCatalogSnapshots(liveSnapOwner, refSnapOwner, {
        ignoreOwners: true,
      });
      expect(ownerIgnored.errors.map((d) => d.code)).not.toContain("PARTITION_OWNER_DRIFT");

      // 7. Opus L3: non-kernel DB with --allow-member does NOT force verifyKernelRuntimeContract!
      const plainTpl = await prepareTemplateDatabase({
        adminUrl,
        templateName: "pgcanon_r7_plain_tpl",
        migrations: [{ name: "0001.sql", sql: "CREATE TABLE public.notes (id int PRIMARY KEY);" }],
        replaceExisting: true,
      });
      const plainLive = await cloneTemplateDatabase(plainTpl, "pgcanon_r7_plain_live");
      const plainRef = await cloneTemplateDatabase(plainTpl, "pgcanon_r7_plain_ref");
      try {
        let out = "";
        let err = "";
        const exitCode = await runVerifyCli(
          [
            "diff",
            "--url",
            buildConnectionUrl(adminUrl, { database: plainLive.dbName }),
            "--ref-url",
            buildConnectionUrl(adminUrl, { database: plainRef.dbName }),
            "--allow-member",
            "r7_mgadmin",
          ],
          {
            stdout: (s) => {
              out += s;
            },
            stderr: (s) => {
              err += s;
            },
          },
        );
        expect(exitCode, `${out}\n${err}`).toBe(0);
      } finally {
        await plainLive.drop();
        await plainRef.drop();
        await plainTpl.drop();
      }

      // 8. Astra L2: reserved schema ("order") & table ("user") work cleanly in bootstrap + tenant entry SQL on live PG 18.7
      const reservedDb = "pgcanon_r7_reserved_sql";
      await clusterAdmin.query(`DROP DATABASE IF EXISTS "${reservedDb}" WITH (FORCE)`);
      await clusterAdmin.query(`CREATE DATABASE "${reservedDb}"`);
      const resDrv = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: reservedDb }),
        max: 1,
      });
      try {
        await resDrv.execScript?.(`
          CREATE SCHEMA "order" AUTHORIZATION migrator;
          GRANT USAGE ON SCHEMA "order" TO app_web, app_worker, invariant_owner, audit_writer;
          SET ROLE migrator;
          CREATE TABLE "order".tenants (id uuid PRIMARY KEY);
          CREATE TABLE "order"."user" (id uuid PRIMARY KEY);
          CREATE TABLE "order".members (
            tenant_id uuid NOT NULL REFERENCES "order".tenants(id),
            user_id uuid NOT NULL REFERENCES "order"."user"(id),
            role text NOT NULL,
            PRIMARY KEY (tenant_id, user_id)
          );
          RESET ROLE;
        `);
        const bootSql = emitKernelBootstrapSql({
          tableSchema: "order",
          tenantsTable: "order.tenants",
          createRoles: false,
          pinRoleSettings: false,
          managePublicSchema: false,
        });
        const entrySql = emitTenantEntrySql({
          tenantsTable: "order.tenants",
          usersTable: "order.user",
          membersTable: "order.members",
        });
        expect(bootSql).toContain('REFERENCES "order".tenants (id)');
        expect(entrySql).toContain('GRANT SELECT ON TABLE "order"."user" TO invariant_owner;');
        await resDrv.execScript?.(bootSql);
        await resDrv.execScript?.(entrySql);
      } finally {
        await resDrv.close();
        await clusterAdmin.query(`DROP DATABASE IF EXISTS "${reservedDb}" WITH (FORCE)`);
      }

      // 9. Astra H4 + M1: cross-admin-DB lifecycle locking & stale handle drop/clone safety
      const altAdminDb = "pgcanon_r7_alt_admin";
      await clusterAdmin.query(`DROP DATABASE IF EXISTS "${altAdminDb}" WITH (FORCE)`);
      await clusterAdmin.query(`CREATE DATABASE "${altAdminDb}"`);
      const altAdminUrl = buildConnectionUrl(adminUrl, { database: altAdminDb });
      let gen1: TemplateDatabaseHandle | undefined;
      let gen2: TemplateDatabaseHandle | undefined;
      try {
        gen1 = await prepareTemplateDatabase({
          adminUrl,
          templateName: "pgcanon_r7_gen_tpl",
          migrations: [{ name: "0001.sql", sql: "CREATE TABLE public.v1 (id int);" }],
          replaceExisting: true,
        });
        // Replace through a DIFFERENT administrative database on the same cluster!
        gen2 = await prepareTemplateDatabase({
          adminUrl: altAdminUrl,
          templateName: "pgcanon_r7_gen_tpl",
          migrations: [{ name: "0001.sql", sql: "CREATE TABLE public.v2 (id int);" }],
          replaceExisting: true,
        });
        expect(gen2.templateOid).not.toBe(gen1.templateOid);

        // Stale gen1 handle MUST NOT clone gen2 (Astra M1)!
        await expectInvariant(
          () => cloneTemplateDatabase(gen1 as TemplateDatabaseHandle, "pgcanon_r7_stale_clone"),
          "PGCANON_TEMPLATE_REPLACED",
        );

        // Stale gen1.drop() MUST NOT drop gen2 (Astra H4)!
        await gen1.drop();
        const stillExists = await clusterAdmin.query<{ readonly oid: string }>(
          "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = 'pgcanon_r7_gen_tpl'",
        );
        expect(stillExists.rows[0]?.oid).toBe(gen2.templateOid);
      } finally {
        await gen2?.drop();
        await gen1?.drop();
        await clusterAdmin.query(`DROP DATABASE IF EXISTS "${altAdminDb}" WITH (FORCE)`);
      }
    } finally {
      await liveDriver
        .execScript?.(`
          REVOKE pg_read_all_data FROM r7_reporting;
          REVOKE pg_write_all_data FROM r7_etl;
          REVOKE r7_mgadmin FROM r7_rogue;
          REVOKE invariant_owner, audit_writer FROM r7_mgadmin;
          REVOKE r7_owner FROM r7_ops;
          REVOKE r7_owner FROM r7_mgadmin;
          ALTER TABLE public.r7_events_p1 OWNER TO migrator;
          DROP ROLE IF EXISTS r7_reporting, r7_etl, r7_rogue, r7_ops, r7_mgadmin, r7_owner;
        `)
        .catch(() => {});
      await liveDriver.close();
      await refDriver.close();
      await clusterAdmin.close();
      await liveClone.drop();
      await refClone.drop();
    }
  }, 60_000);
});
