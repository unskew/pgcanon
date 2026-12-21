/**
 * Core invariant: Round 6 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1: uncertain `COMMIT` followed by unmapped PG SQLSTATE (`42P01`) during receipt
 *   lookup preserves `CommitUnknown` in both `withScope` and `apply`.
 * - Astra H2: `compatible` mode uses an affirmative provably-non-null DEFAULT / IDENTITY check,
 *   rejecting `NOT NULL DEFAULT NULLIF(1, 1)` and missing `defaultExpr` while accepting literal,
 *   sequence, timestamp, UUID, and IDENTITY defaults.
 * - Opus M1: untracked-role grants on secret tables (`app._scope_secret`), app tables, functions,
 *   and secret-owner role memberships (`invariant_owner`/`audit_writer`) are caught by
 *   `verifyRuntimeContract`, `diffCatalogSnapshots` / `verifyAgainstReference`, and `verifyOverlay`.
 * - Opus M2: managed-host admin role memberships fail closed by default and pass cleanly via
 *   `--allow-member` / `allowedRoleMembers`, while runtime roles (`app_web`/`app_worker`) can never
 *   be exempted.
 * - Opus L1: neutralizing `command_receipts_web_scope_ceiling` to `USING (true)` cannot be hidden
 *   by `--ignore-schema public` and fails both `verifyAgainstReference` and `verifyRuntimeContract`.
 * - Opus L2: `set_config('standard_conforming_strings', 'off', false)` inside `withScope` marks
 *   the pooled connection tainted via `ParameterStatus` and destroys it on release.
 * - Opus L3 + Astra L4: `asPgClient` / `tx.pgClient` synchronously rejects callback queries and
 *   callable `Submittable` instances (such as `new pg.Query(...)`) instead of hanging or bypassing.
 * - Opus L4: `MAINTAIN` on materialized views is caught by `diffCatalogSnapshots` and `verifyOverlay`.
 * - Astra M1 + M2: `prepareTemplateDatabase` holds its advisory lock across the entire creation,
 *   OID capture, migration, ACL, and teardown lifecycle.
 * - Astra M3 + M4 + M5: `defineQueue` forbids coalescing `revColumn` collisions and nullable /
 *   non-integer `leaseEpochColumn`; `completeQueueItem` / `completeCoalescingItem` decode
 *   `statusAfter` via the declared status codec and compute `requeued` in SQL.
 * - Astra M6: `introspectCatalogRaw(tx.conn)` works over Extended Query Protocol inside a
 *   `SERIALIZABLE` `withScope` callback (separate `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT`).
 * - Astra M7 + M8: `codecs.jsonArray`, `shape.object`, `shape.array` decode via `fromWire`;
 *   `codecs.array(codecs.jsonArray(codecs.bigint))` round-trips 1D `jsonb[]` holding JSON arrays
 *   while rejecting 2D `jsonb[][]` via `PGCANON_MULTIDIM_ARRAY`.
 * - Astra M9: `planOverlayLockOrder` / `acquireLocks` encode tie-breaker keys through declared
 *   codecs (supporting custom `Date` codecs and `jsonb` values containing `$pgcanon_bigint`).
 * - Astra M10: `inherits` and `collation` use `quote_ident(schema) || '.' || quote_ident(name)` so
 *   dotted schema/object names (`"r6.a".b` vs `r6."a.b"`) never collide.
 * - Astra M11 + L2: `emitTenantEntrySql` quotes mixed-case custom columns and caps generated policy
 *   names to 63 UTF-8 bytes without collision.
 * - Astra M12 + L3: `sql-lex.ts` respects UTF-8 identifier boundaries (`πend`) inside `BEGIN ATOMIC`
 *   and treats `REINDEX (CONCURRENTLY FALSE|OFF|0|'false')` as transactional.
 * - Astra L1 + L5 + L6: zero-column snapshots still emit `MISSING_OVERLAY_COLUMN`; 200-char
 *   operation labels work with scope suffixes; `scripts/release.mjs` covers all 9 private packages.
 */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  asPgClient,
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  shape,
} from "@pgcanon/core";
import {
  assertOperationLabel,
  opComment,
  requiresNonTransactionalExecution,
  splitTopLevelSqlStatements,
} from "@pgcanon/core/internal";
import { apply, col, defineGraph, defineTable, transition } from "@pgcanon/kernel";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  ensurePgCluster,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  defineQueue,
  planOverlayLockOrder,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "019d0000-0000-7000-8000-000000000001";
const USER_A = "019d0000-0000-7000-8000-000000000011";
const JOB_1 = "019d0000-0000-7000-8000-000000000201";
const JOB_2 = "019d0000-0000-7000-8000-000000000202";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

function makeCommitUnknownDriver(receiptLookupErr: Error & { code?: string }): PgDriver {
  let connectCount = 0;
  const makeConn = (attempt: number): PgLeasedConnection => ({
    async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
      if (sql.includes("enter_tenant_user")) {
        return {
          rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "admin" } as TRow],
          rowCount: 1,
        };
      }
      if (sql.startsWith("COMMIT")) {
        const drop = Object.assign(new Error("Connection terminated unexpectedly"), {
          code: "57P01",
        });
        throw drop;
      }
      if (attempt === 1 && sql.includes("INSERT INTO") && sql.includes("command_receipts")) {
        return { rows: [{ id: JOB_1 } as TRow], rowCount: 1 };
      }
      if (attempt >= 2 && sql.includes("command_receipts")) {
        throw receiptLookupErr;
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

describe("Round 6 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    const baseSql = [
      emitBootstrapSql({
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
        CREATE TABLE public.wallets (
          tenant_id uuid NOT NULL REFERENCES public.tenants(id),
          id uuid NOT NULL,
          balance integer NOT NULL DEFAULT 0,
          created_day date NOT NULL DEFAULT CURRENT_DATE,
          PRIMARY KEY (tenant_id, id)
        );
        ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.wallets FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.wallets FROM PUBLIC;
        GRANT SELECT, INSERT, UPDATE ON TABLE public.wallets TO app_web;
        CREATE POLICY wallets_web_all ON public.wallets AS PERMISSIVE FOR ALL TO app_web
          USING (tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
        CREATE POLICY wallets_web_ceiling ON public.wallets AS RESTRICTIVE FOR ALL TO app_web
          USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
        CREATE POLICY wallets_worker_ceiling ON public.wallets AS RESTRICTIVE FOR ALL TO app_worker
          USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
          WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));

        CREATE MATERIALIZED VIEW public.wallet_summary_mv AS
          SELECT tenant_id, count(*)::int AS wallet_count FROM public.wallets GROUP BY tenant_id;
        REVOKE ALL ON public.wallet_summary_mv FROM PUBLIC;

        CREATE FUNCTION public.r6_helper(x integer) RETURNS integer
          LANGUAGE sql IMMUTABLE
          SET search_path = pg_catalog
          AS $$ SELECT x + 1 $$;
        REVOKE ALL ON FUNCTION public.r6_helper(integer) FROM PUBLIC;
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
      templateName: "pgcanon_tpl_r6_regressions",
      migrations: [{ name: "0001_r6_base.sql", sql: baseSql }],
      replaceExisting: true,
    });
  }, 60_000);

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Astra H1: preserves CommitUnknown when post-COMMIT receipt lookup fails with an unmapped SQLSTATE (withScope & apply)", async () => {
    const missingRelErr = Object.assign(
      new Error('relation "public.command_receipts" does not exist'),
      { code: "42P01" },
    );

    const txDriver = makeCommitUnknownDriver(missingRelErr);
    const txRes = await withScope(
      txDriver,
      asTenant(TENANT_A, USER_A),
      {
        operation: "r6.commit_unknown_tx",
        idempotency: () => ({ key: "idem-r6-1", canonicalInput: { op: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async () => ({ ok: true }),
    );
    expect(txRes.status).toBe("commit_unknown");

    const graph = defineGraph({
      tenants: defineTable("tenants", {
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: { id: col.uuid() },
        primaryKey: ["id"],
        grants: {},
      }),
    });
    const tr = transition(graph, "r6.commit_unknown_apply")
      .scopes("tenant")
      .idempotency(() => ({ key: "idem-r6-2", canonicalInput: { n: 1 } }))
      .output(outputShape({ ok: codecs.boolean }))
      .sql({
        execute: async () => ({ kind: "applied", value: { ok: true } }),
      });
    const applyDriver = makeCommitUnknownDriver(missingRelErr);
    const applyRes = await apply(applyDriver, tr, asTenant(TENANT_A, USER_A), {});
    expect(applyRes.status).toBe("rejected");
    if (applyRes.status === "rejected") {
      expect(applyRes.reason.kind).toBe("CommitUnknown");
    }
  });

  it("Astra M3, M4, M7, M8, M9, M12, L1, L2, L3, L5, L6 + Opus L3 + Astra L4: pure unit regressions", async () => {
    // Astra M3 + M4: defineQueue rejects revColumn collisions and nullable/non-integer leaseEpochColumn
    await expectInvariant(
      () =>
        defineQueue({
          table: "public.q",
          mode: "coalescing",
          revColumn: "attempts",
          primaryKey: ["id"],
          columns: {
            id: codecs.uuid,
            status: codecs.text,
            available_at: codecs.timestamptz,
            attempts: codecs.integer,
            lease_epoch: codecs.bigint,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );
    await expectInvariant(
      () =>
        defineQueue({
          table: "public.q",
          mode: "coalescing",
          revColumn: "lease_epoch",
          primaryKey: ["id"],
          columns: {
            id: codecs.uuid,
            status: codecs.text,
            available_at: codecs.timestamptz,
            lease_epoch: codecs.bigint,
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
            lease_epoch: nullableField(codecs.bigint),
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
            lease_epoch: codecs.text,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    // Astra M7: codecs.jsonArray, shape.object, shape.array decode via itemCodec.fromWire
    const taggedCodec = defineCodec<number, string>({
      name: "tagged_num",
      pgType: "integer",
      encode: (v) => String(v),
      decode: (raw) => Number.parseInt(String(raw), 10),
      toWire: (v) => `v${v}`,
      fromWire: (w) => {
        if (typeof w !== "string" || !w.startsWith("v")) {
          throw new Error(`Expected tagged wire string, got ${String(w)}`);
        }
        return Number.parseInt(w.slice(1), 10);
      },
      sqlExpr: (colSql) => colSql,
      sqlJsonExpr: (colSql) => colSql,
      decodeJson: (raw) => Number.parseInt(String(raw), 10),
    });
    const jsonArrCodec = codecs.jsonArray(taggedCodec);
    expect(jsonArrCodec.decode(String(jsonArrCodec.encode([7, 42])))).toEqual([7, 42]);
    expect(jsonArrCodec.fromWire(jsonArrCodec.toWire([7, 42]))).toEqual([7, 42]);

    const objCodec = shape.object({ a: taggedCodec, list: shape.array(taggedCodec) });
    const objEncoded = String(objCodec.encode({ a: 3, list: [4, 5] }));
    expect(objCodec.decode(objEncoded)).toEqual({ a: 3, list: [4, 5] });
    expect(objCodec.fromWire(objCodec.toWire({ a: 3, list: [4, 5] }))).toEqual({
      a: 3,
      list: [4, 5],
    });

    // Astra M8: codecs.array(codecs.jsonArray(codecs.bigint)) encodes PG jsonb[] literal and decodes JSON 1D array
    const arrOfJsonArr = codecs.array(codecs.jsonArray(codecs.bigint));
    expect(arrOfJsonArr.encode([[1n, 2n], []])).toBe('{"[\\"1\\",\\"2\\"]","[]"}');
    expect(arrOfJsonArr.decode(JSON.stringify([["1", "2"], []]))).toEqual([[1n, 2n], []]);
    expect(arrOfJsonArr.decodeJson([["10", "20"], []])).toEqual([[10n, 20n], []]);
    expect(arrOfJsonArr.fromWire(arrOfJsonArr.toWire([[99n]]))).toEqual([[99n]]);
    await expectInvariant(
      () => arrOfJsonArr.decodeJson({ __pgcanon_multidim_array__: true }),
      "PGCANON_MULTIDIM_ARRAY",
    );
    await expectInvariant(
      () => arrOfJsonArr.decode(JSON.stringify({ __pgcanon_multidim_array__: true })),
      "PGCANON_MULTIDIM_ARRAY",
    );

    // Astra M9: planOverlayLockOrder encodes keys via declared codecs (Date codec & jsonb $pgcanon_bigint)
    const dateCodec = defineCodec<Date, string>({
      name: "custom_date",
      pgType: "date",
      encode: (d) => d.toISOString().slice(0, 10),
      decode: (raw) => new Date(`${String(raw)}T00:00:00Z`),
      toWire: (d) => d.toISOString().slice(0, 10),
      fromWire: (w) => new Date(`${String(w)}T00:00:00Z`),
      sqlExpr: (colSql) => colSql,
      sqlJsonExpr: (colSql) => colSql,
      decodeJson: (raw) => new Date(`${String(raw)}T00:00:00Z`),
    });
    const overlay = defineOverlay({
      tables: {
        "public.events": { scope: { kind: "global", public: true } },
        "public.meta": { scope: { kind: "global", public: true } },
      },
    });
    const planned = planOverlayLockOrder(
      [
        {
          kind: "rows",
          table: "public.events",
          keys: [{ day: new Date("2026-12-21T00:00:00Z") }],
          keyCodecs: { day: dateCodec },
          returning: { day: dateCodec },
        },
        {
          kind: "rows",
          table: "public.meta",
          keys: [{ payload: { $pgcanon_bigint: "not-a-wrapper" } }],
          keyCodecs: { payload: codecs.jsonb },
          returning: { payload: codecs.jsonb },
        },
      ],
      overlay,
    );
    expect(planned).toHaveLength(2);

    // Astra M12: UTF-8 identifier boundary (`πend`) does not close BEGIN ATOMIC early
    const atomicSql =
      "CREATE FUNCTION public.f_utf8() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 42 AS πend; END; SELECT 1;";
    const stmts = splitTopLevelSqlStatements(atomicSql);
    expect(stmts).toHaveLength(2);
    expect(stmts[0]).toContain("πend");

    // Astra L3: REINDEX (CONCURRENTLY FALSE|OFF|0|'false') is transactional
    expect(requiresNonTransactionalExecution("REINDEX (CONCURRENTLY FALSE) INDEX public.ix")).toBe(
      false,
    );
    expect(requiresNonTransactionalExecution("REINDEX (CONCURRENTLY OFF) TABLE public.t")).toBe(
      false,
    );
    expect(requiresNonTransactionalExecution("REINDEX (CONCURRENTLY 0) INDEX public.ix")).toBe(
      false,
    );
    expect(
      requiresNonTransactionalExecution("REINDEX (CONCURRENTLY 'false') INDEX public.ix"),
    ).toBe(false);
    expect(requiresNonTransactionalExecution("REINDEX (CONCURRENTLY) INDEX public.ix")).toBe(true);
    expect(requiresNonTransactionalExecution("REINDEX (CONCURRENTLY TRUE) INDEX public.ix")).toBe(
      true,
    );
    expect(requiresNonTransactionalExecution("REINDEX SCHEMA public")).toBe(true);

    // Astra L1: verifyOverlay still checks column existence when snapshot.columns is empty
    const emptyColSnap: CatalogSnapshot = {
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "public",
          name: "items",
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
      columns: [],
      policies: [],
      constraints: [],
      indexes: [],
      triggers: [],
      roles: [],
      runtimeMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    };
    const itemsOverlay = defineOverlay({
      tables: {
        "public.items": {
          scope: { kind: "tenant" },
          lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
        },
      },
    });
    const ovRep = verifyOverlay(emptyColSnap, itemsOverlay);
    expect(ovRep.errors.map((d) => d.code)).toContain("MISSING_OVERLAY_COLUMN");

    // Astra L2: 63-char tenantsTable generates distinct <= 63-byte policy names
    const longTable = `public.${"t".repeat(63)}`;
    const entrySql = emitTenantEntrySql({ tenantsTable: longTable });
    const policyMatches = [...entrySql.matchAll(/CREATE POLICY\s+([a-z0-9_"]+)\s+ON/gi)].map(
      (m) => m[1]?.replaceAll('"', "") ?? "",
    );
    expect(policyMatches).toHaveLength(2);
    expect(new Set(policyMatches).size).toBe(2);
    for (const name of policyMatches) {
      expect(Buffer.byteLength(name, "utf8")).toBeLessThanOrEqual(63);
    }

    // Astra L5: 200-char operation label works through assertOperationLabel + opComment with suffixes
    const maxOp = "a".repeat(200);
    expect(assertOperationLabel(maxOp)).toBe(maxOp);
    expect(opComment(`${maxOp}.enter_tenant_user`)).toContain(maxOp);

    // Astra L6: scripts/release.mjs dynamically enumerates all private workspace roots (incl. rosetta/*)
    const releaseScript = readFileSync(resolve(process.cwd(), "scripts/release.mjs"), "utf8");
    expect(releaseScript).toContain('["packages", "examples", "rosetta"]');
    const discoveredPrivate: string[] = [];
    for (const root of ["packages", "examples", "rosetta"]) {
      for (const entry of readdirSync(resolve(process.cwd(), root), { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const rel = `${root}/${entry.name}`;
        if (["packages/core", "packages/pgtest", "packages/tx", "packages/verify"].includes(rel)) {
          continue;
        }
        const manifestPath = join(process.cwd(), rel, "package.json");
        if (existsSync(manifestPath)) {
          const pkg = JSON.parse(readFileSync(manifestPath, "utf8")) as { private?: unknown };
          expect(pkg.private, `${rel}/package.json must stay private`).toBe(true);
          discoveredPrivate.push(rel);
        }
      }
    }
    expect(discoveredPrivate).toEqual(
      expect.arrayContaining([
        "packages/kernel",
        "rosetta/drizzle-triggers",
        "rosetta/raw-pg",
        "rosetta/classic-orm",
        "rosetta/pgcanon",
        "rosetta/suite",
      ]),
    );

    // Opus L3 + Astra L4: asPgClient synchronously rejects callbacks and callable Submittable
    const dummyConn: PgConnection = {
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return { rows: [], rowCount: 0 };
      },
      async pipeline() {
        return [];
      },
    };
    const pgClient = asPgClient(dummyConn);
    let syncCallbackErr: unknown;
    try {
      (pgClient.query as unknown as (sql: string, cb: () => void) => unknown)("SELECT 1", () => {});
    } catch (err) {
      syncCallbackErr = err;
    }
    expect(
      isPgCanonInvariantError(syncCallbackErr) &&
        syncCallbackErr.code === "PGCANON_RAW_QUERY_UNSUPPORTED",
    ).toBe(true);

    let syncSubmittableErr: unknown;
    try {
      (pgClient.query as unknown as (q: unknown) => unknown)(new pg.Query("SELECT 1"));
    } catch (err) {
      syncSubmittableErr = err;
    }
    expect(
      isPgCanonInvariantError(syncSubmittableErr) &&
        syncSubmittableErr.code === "PGCANON_RAW_QUERY_UNSUPPORTED",
    ).toBe(true);
  });

  itOnPg(17, "MAINTAIN privilege")(
    "Live PG 18.7: Opus M1/M2/L1/L4 + Astra H2/M10 — untracked grants, managed --allow-member, ceiling neutralization under --ignore-schema public, matview MAINTAIN, compatible NULLIF default, dotted inherits/collation",
    async () => {
      if (tpl === undefined) throw new Error("template missing");
      const liveClone = await cloneTemplateDatabase(tpl, "pgcanon_r6_verify_live");
      const refClone = await cloneTemplateDatabase(tpl, "pgcanon_r6_verify_ref");
      const liveDbUrl = buildConnectionUrl(adminUrl, { database: liveClone.dbName });
      const refDbUrl = buildConnectionUrl(adminUrl, { database: refClone.dbName });
      const liveDriver = createPgDriver({ connectionString: liveDbUrl, max: 1 });
      const refDriver = createPgDriver({ connectionString: refDbUrl, max: 1 });

      try {
        // 1. Opus M1: untracked role grants on secret table, domain table, function, and secret-owner membership.
        //    Run inside a rolled-back transaction so cluster-global pg_auth_members never leaks to parallel test files.
        const ovM1 = defineOverlay({
          tables: {
            "public.tenants": { scope: { kind: "global", public: true } },
            "public.users": { scope: { kind: "global", public: true } },
            "public.tenant_members": { scope: { kind: "global", public: true } },
            "public.wallets": { scope: { kind: "tenant" } },
          },
          receipts: {},
        });
        const m1Conn = await liveDriver.connect();
        try {
          await m1Conn.query("BEGIN");
          await m1Conn.query(`
          CREATE ROLE r6_reporting NOLOGIN NOBYPASSRLS;
          GRANT SELECT ON TABLE app._scope_secret TO r6_reporting;
          GRANT SELECT ON TABLE public.wallets TO r6_reporting;
          GRANT EXECUTE ON FUNCTION public.r6_helper(integer) TO r6_reporting;
          GRANT invariant_owner TO r6_reporting;
        `);

          const contractM1 = await verifyRuntimeContract(m1Conn, {
            allowNonRepeatableSnapshot: true,
          });
          expect(contractM1.ok).toBe(false);
          expect(contractM1.diagnostics.map((d) => d.code)).toEqual(
            expect.arrayContaining([
              "KERNEL_SECRET_TABLE_EXPOSED",
              "KERNEL_SECRET_OWNER_MEMBERSHIP",
            ]),
          );

          const diffM1 = await verifyAgainstReference(
            m1Conn,
            { kind: "driver", driver: refDriver },
            { overlay: ovM1, checkRuntimeContract: "auto", allowNonRepeatableSnapshot: true },
          );
          expect(diffM1.ok).toBe(false);
          expect(diffM1.catalogDiagnostics.map((d) => d.code)).toEqual(
            expect.arrayContaining([
              "UNTRACKED_TABLE_GRANT",
              "FUNCTION_EXECUTE_DRIFT",
              "KERNEL_SECRET_TABLE_EXPOSED",
              "KERNEL_SECRET_OWNER_MEMBERSHIP",
            ]),
          );
          expect(diffM1.overlayDiagnostics.map((d) => d.code)).toContain(
            "SECRET_TABLE_UNTRACKED_GRANT",
          );
          await m1Conn.query("ROLLBACK");
        } finally {
          m1Conn.release();
        }

        // 2. Opus M2: managed-host admin role membership fails without --allow-member and passes with it;
        //    allowlisting runtime role `app_web` STILL fails closed!
        //    Run transactional assertions on liveConn (rolled back) and CLI `--allow-member` on an isolated cluster.
        const m2Conn = await liveDriver.connect();
        try {
          await m2Conn.query("BEGIN");
          await m2Conn.query(`
          CREATE ROLE r6_mgadmin NOLOGIN NOBYPASSRLS;
          GRANT migrator, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner TO r6_mgadmin;
        `);
          const diffNoAllow = await verifyAgainstReference(
            m2Conn,
            { kind: "driver", driver: refDriver },
            { checkRuntimeContract: "auto", allowNonRepeatableSnapshot: true },
          );
          expect(diffNoAllow.ok).toBe(false);
          expect(diffNoAllow.errors.map((d) => d.code)).toEqual(
            expect.arrayContaining(["KERNEL_SECRET_OWNER_MEMBERSHIP"]),
          );

          const liveSnapM2 = await introspectCatalogRaw(m2Conn, {
            allowNonRepeatableSnapshot: true,
          });
          const refSnapM2 = {
            ...liveSnapM2,
            trackedMemberships: (liveSnapM2.trackedMemberships ?? []).filter(
              (m) => m.member !== "r6_mgadmin",
            ),
          };
          const diffWithoutAllowSnap = diffCatalogSnapshots(liveSnapM2, refSnapM2);
          expect(diffWithoutAllowSnap.errors.map((d) => d.code)).toContain("EXTRA_ROLE_MEMBERSHIP");
          const diffWithAllowSnap = diffCatalogSnapshots(liveSnapM2, refSnapM2, {
            allowedRoleMembers: ["r6_mgadmin"],
          });
          expect(diffWithAllowSnap.ok, JSON.stringify(diffWithAllowSnap.errors)).toBe(true);

          await m2Conn.query("GRANT invariant_owner TO app_web");
          const contractRuntimeAllow = await verifyRuntimeContract(m2Conn, {
            allowedRoleMembers: ["r6_mgadmin", "app_web"],
            allowNonRepeatableSnapshot: true,
          });
          expect(contractRuntimeAllow.ok).toBe(false);
          expect(contractRuntimeAllow.diagnostics.map((d) => d.code)).toEqual(
            expect.arrayContaining([
              "KERNEL_RUNTIME_ROLE_MEMBERSHIP",
              "KERNEL_SECRET_OWNER_MEMBERSHIP",
            ]),
          );
          await m2Conn.query("ROLLBACK");
        } finally {
          m2Conn.release();
        }

        // Run CLI `--allow-member` against an isolated ephemeral PG 18 cluster so committed role memberships
        // can never collide with concurrent test files sharing the global cluster.
        const prevExternalUrl = process.env["PGCANON_TEST_ADMIN_URL"];
        delete process.env["PGCANON_TEST_ADMIN_URL"];
        const isoCluster = await ensurePgCluster();
        if (prevExternalUrl !== undefined) {
          process.env["PGCANON_TEST_ADMIN_URL"] = prevExternalUrl;
        }
        try {
          const isoBoot = emitBootstrapSql({
            includeSystemTables: false,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          });
          const isoTpl = await prepareTemplateDatabase({
            adminUrl: isoCluster.adminUrl,
            templateName: "pgcanon_r6_iso_tpl",
            migrations: [{ name: "0001_boot.sql", sql: isoBoot }],
            replaceExisting: true,
          });
          const isoLive = await cloneTemplateDatabase(isoTpl, "pgcanon_r6_iso_live");
          const isoRef = await cloneTemplateDatabase(isoTpl, "pgcanon_r6_iso_ref");
          const isoLiveDrv = createPgDriver({
            connectionString: isoLive.urlFor("postgres"),
            max: 1,
          });
          try {
            await isoLiveDrv.execScript?.(`
            CREATE ROLE r6_mgadmin NOLOGIN NOBYPASSRLS;
            GRANT migrator, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner TO r6_mgadmin;
          `);
            let cliOut = "";
            let cliErr = "";
            const exitOk = await runVerifyCli(
              [
                "diff",
                "--url",
                isoLive.urlFor("postgres"),
                "--ref-url",
                isoRef.urlFor("postgres"),
                "--allow-same-cluster",
                "--allow-member",
                "r6_mgadmin",
              ],
              {
                stdout: (s) => {
                  cliOut += s;
                },
                stderr: (s) => {
                  cliErr += s;
                },
              },
            );
            expect(exitOk, `${cliOut}\n${cliErr}`).toBe(0);
          } finally {
            await isoLiveDrv.close();
            await isoLive.drop();
            await isoRef.drop();
            await isoTpl.drop();
          }
        } finally {
          await isoCluster.stop();
        }

        // 3. Opus L1: neutralizing command_receipts_web_scope_ceiling to USING (true) WITH CHECK (true)
        //    cannot be hidden by --ignore-schema public and fails verifyRuntimeContract!
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING (true) WITH CHECK (true);
        RESET ROLE;
      `);
        const contractNeutralized = await verifyRuntimeContract(liveDriver);
        expect(contractNeutralized.ok).toBe(false);
        expect(contractNeutralized.diagnostics.map((d) => d.code)).toContain(
          "KERNEL_SYSTEM_TABLE_RLS",
        );

        const diffIgnorePublic = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { ignoreSchemas: ["public"], checkRuntimeContract: "never" },
        );
        expect(diffIgnorePublic.ok).toBe(false);
        expect(diffIgnorePublic.errors.map((d) => d.code)).toContain("POLICY_DRIFT");

        // 4. Opus L4: MAINTAIN on materialized view caught by diffCatalogSnapshots & verifyOverlay
        await liveDriver.execScript?.(
          "SET ROLE migrator; GRANT MAINTAIN ON public.wallet_summary_mv TO app_web; RESET ROLE;",
        );
        const mvSnapLive = await introspectCatalogRaw(liveDriver);
        const mvSnapRef = await introspectCatalogRaw(refDriver);
        const mvDiff = diffCatalogSnapshots(mvSnapLive, mvSnapRef);
        expect(
          mvDiff.errors.some(
            (d) =>
              d.code === "MATVIEW_PRIVILEGE_DRIFT" &&
              d.object === "matview:public.wallet_summary_mv:app_web" &&
              d.message.includes("MAINTAIN"),
          ),
          JSON.stringify(mvDiff.errors),
        ).toBe(true);
        const mvOv = verifyOverlay(mvSnapLive, ovM1);
        expect(
          mvOv.errors.some(
            (d) =>
              d.code === "FORBIDDEN_RUNTIME_PRIVILEGE" &&
              d.object === "matview:public.wallet_summary_mv:app_web",
          ),
          JSON.stringify(mvOv.errors),
        ).toBe(true);

        // 5. Astra H2: compatible mode rejects NOT NULL DEFAULT NULLIF(1, 1) and accepts provably non-null defaults
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.wallets ADD COLUMN bad_default text NOT NULL DEFAULT NULLIF('a', 'a');
        ALTER TABLE public.wallets ADD COLUMN good_int integer NOT NULL DEFAULT 0;
        ALTER TABLE public.wallets ADD COLUMN good_str text NOT NULL DEFAULT 'ok';
        ALTER TABLE public.wallets ADD COLUMN good_ts timestamptz NOT NULL DEFAULT now();
        ALTER TABLE public.wallets ADD COLUMN good_uuid uuid NOT NULL DEFAULT gen_random_uuid();
        ALTER TABLE public.wallets ADD COLUMN good_ident bigint GENERATED ALWAYS AS IDENTITY;
        RESET ROLE;
      `);
        const compatSnapLive = await introspectCatalogRaw(liveDriver);
        const compatDiff = diffCatalogSnapshots(compatSnapLive, mvSnapRef, { mode: "compatible" });
        expect(
          compatDiff.errors.some(
            (d) =>
              d.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
              d.object === "column:public.wallets.bad_default",
          ),
          JSON.stringify(compatDiff.errors),
        ).toBe(true);
        for (const goodCol of ["good_int", "good_str", "good_ts", "good_uuid", "good_ident"]) {
          expect(
            compatDiff.errors.some((d) => d.object === `column:public.wallets.${goodCol}`),
            `Expected ${goodCol} to be compatible; errors: ${JSON.stringify(compatDiff.errors)}`,
          ).toBe(false);
        }

        // 6. Astra M10: dotted schema/object names in inherits & collation never collide
        await refDriver.execScript?.(`
        CREATE SCHEMA "r6.a" AUTHORIZATION migrator;
        CREATE SCHEMA r6 AUTHORIZATION migrator;
        SET ROLE migrator;
        CREATE TABLE "r6.a".b (id int);
        CREATE COLLATION "r6.a".c_dot (provider = icu, locale = 'und');
        CREATE TABLE public.r6_child (label text COLLATE "r6.a".c_dot) INHERITS ("r6.a".b);
        RESET ROLE;
      `);
        await liveDriver.execScript?.(`
        CREATE SCHEMA "r6.a" AUTHORIZATION migrator;
        CREATE SCHEMA r6 AUTHORIZATION migrator;
        SET ROLE migrator;
        CREATE TABLE r6."a.b" (id int);
        CREATE COLLATION r6."a.c_dot" (provider = icu, locale = 'und');
        CREATE TABLE public.r6_child (label text COLLATE r6."a.c_dot") INHERITS (r6."a.b");
        RESET ROLE;
      `);
        const dotLive = await introspectCatalogRaw(liveDriver);
        const dotRef = await introspectCatalogRaw(refDriver);
        const dotDiff = diffCatalogSnapshots(dotLive, dotRef);
        expect(dotDiff.errors.map((d) => d.code)).toEqual(
          expect.arrayContaining(["TABLE_INHERITANCE_DRIFT", "COLUMN_COLLATION_DRIFT"]),
        );
      } finally {
        await liveDriver.close();
        await refDriver.close();
        await liveClone.drop();
        await refClone.drop();
      }
    },
    60_000,
  );

  it("Live PG 18.7: Opus L2 + Astra M5/M6/M8/M9/M11/M1-M2 — ParameterStatus SCS tainting, SERIALIZABLE introspectCatalogRaw, 1D jsonb[] vs 2D, custom queue status codec, mixed-case tenant entry, Date lock key, concurrent prepareTemplateDatabase", async () => {
    if (tpl === undefined) throw new Error("template missing");
    const clone = await cloneTemplateDatabase(tpl, "pgcanon_r6_runtime");
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const webUrl = clone.urlFor("app_web", "pgcanon_app_web");
    const workerUrl = clone.urlFor("app_worker", "pgcanon_app_worker");
    // max: 1 ensures connection reuse would immediately expose any leaked session GUC!
    const webPool = createPgDriver({ connectionString: webUrl, max: 1 });
    const workerPool = createPgDriver({ connectionString: workerUrl, max: 2 });

    try {
      await admin.execScript?.(`
        SET ROLE migrator;
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.users (id) VALUES ('${USER_A}');
        INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ('${TENANT_A}', '${USER_A}', 'admin');
        INSERT INTO public.wallets (tenant_id, id, balance, created_day)
        VALUES ('${TENANT_A}', '${JOB_1}', 100, DATE '2026-12-21');

        CREATE TABLE public.r6_jsonb_arrays (
          id integer PRIMARY KEY,
          batches jsonb[] NOT NULL
        );
        INSERT INTO public.r6_jsonb_arrays VALUES (1, ARRAY['["1","2"]'::jsonb, '[]'::jsonb]);

        CREATE TABLE public.r6_jobs (
          id uuid PRIMARY KEY,
          status text NOT NULL,
          available_at timestamptz NOT NULL,
          attempts integer NOT NULL DEFAULT 0,
          lease_epoch bigint NOT NULL DEFAULT 0,
          rev bigint NOT NULL DEFAULT 0,
          delivered_at timestamptz,
          updated_at timestamptz
        );
        ALTER TABLE public.r6_jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.r6_jobs FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.r6_jobs FROM PUBLIC;
        GRANT SELECT, INSERT, UPDATE ON TABLE public.r6_jobs TO app_worker;
        CREATE POLICY r6_jobs_worker_all ON public.r6_jobs AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);
        INSERT INTO public.r6_jobs (id, status, available_at, attempts, lease_epoch, rev)
        VALUES
          ('${JOB_1}', 'QUEUED', now() - interval '1 minute', 0, 0, 1),
          ('${JOB_2}', 'QUEUED', now() - interval '1 minute', 0, 0, 1);

        CREATE TABLE public.r6_mc_users ("UserId" uuid PRIMARY KEY);
        CREATE TABLE public.r6_mc_members (
          "tenantId" uuid NOT NULL,
          "userId" uuid NOT NULL,
          "memberRole" text NOT NULL,
          PRIMARY KEY ("tenantId", "userId")
        );
        ALTER TABLE public.r6_mc_users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.r6_mc_users FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.r6_mc_members ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.r6_mc_members FORCE ROW LEVEL SECURITY;
        INSERT INTO public.r6_mc_users ("UserId") VALUES ('${USER_A}');
        INSERT INTO public.r6_mc_members ("tenantId", "userId", "memberRole") VALUES ('${TENANT_A}', '${USER_A}', 'owner');
        RESET ROLE;
      `);

      // PostgreSQL 19 refuses to turn the setting off, so the hazard only exists before it.
      if (inject("pgTestConfig").serverVersionNum < 190_000) {
        // 1. Opus L2: session-scoped set_config('standard_conforming_strings','off',false) inside
        //    withScope destroys the pooled connection on release so next checkout has a new PID + 'on'!
        const firstRun = await withScope(
          webPool,
          asTenant(TENANT_A, USER_A),
          { operation: "r6.scs_poison" },
          async (tx) => {
            const pidRes = await tx.conn.query<{ readonly pid: number }>(
              "SELECT pg_backend_pid()::int AS pid",
            );
            await tx.conn.query("SELECT set_config('standard_conforming_strings', 'off', false)");
            const afterRes = await tx.conn.query<{ readonly scs: string }>(
              "SELECT current_setting('standard_conforming_strings') AS scs",
            );
            return { pid: pidRes.rows[0]?.pid ?? 0, scsInside: afterRes.rows[0]?.scs };
          },
        );
        expect(firstRun.status).toBe("applied");
        if (firstRun.status === "applied") {
          expect(firstRun.value.scsInside).toBe("off");
        }

        const secondRun = await withScope(
          webPool,
          asTenant(TENANT_A, USER_A),
          { operation: "r6.scs_fresh" },
          async (tx) => {
            const r = await tx.conn.query<{ readonly pid: number; readonly scs: string }>(
              "SELECT pg_backend_pid()::int AS pid, current_setting('standard_conforming_strings') AS scs",
            );
            return { pid: r.rows[0]?.pid ?? 0, scs: r.rows[0]?.scs };
          },
        );
        expect(secondRun.status).toBe("applied");
        if (firstRun.status === "applied" && secondRun.status === "applied") {
          expect(secondRun.value.scs).toBe("on");
          expect(secondRun.value.pid).not.toBe(firstRun.value.pid);
        }
      }

      // 2. Astra M6: introspectCatalogRaw(tx.conn) succeeds inside SERIALIZABLE withScope!
      const webIntrospect = await withScope(
        webPool,
        asTenant(TENANT_A, USER_A),
        { operation: "r6.introspect_in_web_serializable", isolation: "SERIALIZABLE" },
        async (tx) => {
          const snap = await introspectCatalogRaw(tx.conn);
          return snap.tables.some((t) => t.schema === "public" && t.name === "wallets");
        },
      );
      expect(webIntrospect.status).toBe("applied");
      if (webIntrospect.status === "applied") {
        expect(webIntrospect.value).toBe(true);
      }

      // 3. Astra M8: live PG 18.7 1D jsonb[] round-trip + 2D jsonb[][] rejection via sqlExpr
      const arrOfJsonArr = codecs.array(codecs.jsonArray(codecs.bigint));
      const oneDimRes = await admin.query<{ readonly batches: unknown }>(
        `SELECT ${arrOfJsonArr.sqlExpr("batches")} AS batches FROM public.r6_jsonb_arrays WHERE id = 1`,
      );
      expect(arrOfJsonArr.decode(oneDimRes.rows[0]?.batches as string)).toEqual([[1n, 2n], []]);
      const twoDimRes = await admin.query<{ readonly batches: unknown }>(
        `SELECT ${arrOfJsonArr.sqlExpr("ARRAY[ARRAY['[1]'::jsonb]]")} AS batches`,
      );
      await expectInvariant(
        () => arrOfJsonArr.decode(twoDimRes.rows[0]?.batches as string),
        "PGCANON_MULTIDIM_ARRAY",
      );

      // 4. Astra M5: custom status codec (JS lowercase <-> SQL uppercase) in queue claim/complete/coalesce
      const upperStatusCodec = defineCodec<string, string>({
        name: "upper_status",
        pgType: "text",
        encode: (v) => v.toUpperCase(),
        decode: (raw) => String(raw).toLowerCase(),
        toWire: (v) => v.toUpperCase(),
        fromWire: (w) => String(w).toLowerCase(),
        sqlExpr: (colSql) => colSql,
        sqlJsonExpr: (colSql) => colSql,
        decodeJson: (raw) => String(raw).toLowerCase(),
      });
      const r6Queue = defineQueue({
        table: "public.r6_jobs",
        mode: "coalescing",
        revColumn: "rev",
        primaryKey: ["id"],
        statuses: { pending: "queued", processing: "running", done: "done" },
        columns: {
          id: codecs.uuid,
          status: upperStatusCodec,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          rev: codecs.bigint,
          delivered_at: nullableField(codecs.timestamptz),
          updated_at: nullableField(codecs.timestamptz),
        },
      });
      const claimed = await claimQueueBatch(workerPool, r6Queue, {
        scope: asSystem("worker:r6", TENANT_A, "r6 claim"),
        limit: 2,
        leaseSeconds: 60,
      });
      expect(claimed.items).toHaveLength(2);
      expect(claimed.items.map((r) => r.row.status)).toEqual(["running", "running"]);
      const item1 = claimed.items.find((r) => r.row.id === JOB_1);
      const item2 = claimed.items.find((r) => r.row.id === JOB_2);
      expect(item1).toBeDefined();
      expect(item2).toBeDefined();

      const r6StdQueue = defineQueue({
        table: "public.r6_jobs",
        primaryKey: ["id"],
        statuses: { pending: "queued", processing: "running", done: "done" },
        columns: {
          id: codecs.uuid,
          status: upperStatusCodec,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          delivered_at: nullableField(codecs.timestamptz),
          updated_at: nullableField(codecs.timestamptz),
        },
      });
      const comp1 = await completeQueueItem(workerPool, r6StdQueue, {
        scope: asSystem("worker:r6", TENANT_A, "r6 complete 1"),
        key: { id: JOB_1 },
        outcome: "delivered",
        expectedLeaseEpoch: item1?.row.lease_epoch ?? 1n,
      });
      expect(comp1.updated).toBe(true);
      if (comp1.updated) {
        expect(comp1.statusAfter).toBe("done");
      }

      // Bump JOB_2 rev concurrently before coalescing completion -> must requeue with statusAfter="queued" and requeued=true!
      await admin.query(`UPDATE public.r6_jobs SET rev = rev + 1 WHERE id = $1::uuid`, [JOB_2]);
      const comp2 = await completeQueueItem(workerPool, r6Queue, {
        scope: asSystem("worker:r6", TENANT_A, "r6 coalesce 2"),
        key: { id: JOB_2 },
        claimedRev: item2?.row.rev ?? 1n,
        expectedLeaseEpoch: item2?.row.lease_epoch ?? 1n,
      });
      expect(comp2.updated).toBe(true);
      expect(comp2.requeued).toBe(true);
      if (comp2.updated) {
        expect(comp2.statusAfter).toBe("queued");
      }

      // Re-claim JOB_2 and complete without concurrent rev bump -> requeued=false, statusAfter="done"!
      const reclaimed = await claimQueueBatch(workerPool, r6Queue, {
        scope: asSystem("worker:r6", TENANT_A, "r6 reclaim 2"),
        limit: 2,
        leaseSeconds: 60,
      });
      expect(reclaimed.items).toHaveLength(1);
      const comp2Done = await completeQueueItem(workerPool, r6Queue, {
        scope: asSystem("worker:r6", TENANT_A, "r6 coalesce 2 done"),
        key: { id: JOB_2 },
        claimedRev: reclaimed.items[0]?.row.rev ?? 2n,
        expectedLeaseEpoch: reclaimed.items[0]?.row.lease_epoch ?? 2n,
      });
      expect(comp2Done.updated).toBe(true);
      expect(comp2Done.requeued).toBe(false);
      if (comp2Done.updated) {
        expect(comp2Done.statusAfter).toBe("done");
      }

      // 5. Astra M9: live acquireLocks with custom Date codec key
      const dateCodec = defineCodec<Date, string>({
        name: "custom_date",
        pgType: "date",
        encode: (d) => d.toISOString().slice(0, 10),
        decode: (raw) => new Date(`${String(raw)}T00:00:00Z`),
        toWire: (d) => d.toISOString().slice(0, 10),
        fromWire: (w) => new Date(`${String(w)}T00:00:00Z`),
        sqlExpr: (colSql) => colSql,
        sqlJsonExpr: (colSql) => colSql,
        decodeJson: (raw) => new Date(`${String(raw)}T00:00:00Z`),
      });
      const lockOverlay = defineOverlay({
        tables: { "public.wallets": { scope: { kind: "tenant" } } },
      });
      const lockRes = await withScope(
        webPool,
        asTenant(TENANT_A, USER_A),
        { operation: "r6.lock_date_key" },
        async (tx) => {
          const [locked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "public.wallets",
                keys: [{ tenant_id: TENANT_A, created_day: new Date("2026-12-21T00:00:00Z") }],
                keyCodecs: { tenant_id: codecs.uuid, created_day: dateCodec },
                returning: { id: codecs.uuid, balance: codecs.integer },
              },
            ],
            lockOverlay,
          );
          return locked.rows;
        },
      );
      expect(lockRes.status).toBe("applied");
      if (lockRes.status === "applied") {
        expect(lockRes.value[0]?.balance).toBe(100);
      }

      // 6. Astra M11: mixed-case emitTenantEntrySql executes and authenticates on live PG 18.7
      const mcSql = emitTenantEntrySql({
        usersTable: "public.r6_mc_users",
        userIdColumn: "UserId",
        membersTable: "public.r6_mc_members",
        memberTenantIdColumn: "tenantId",
        memberUserIdColumn: "userId",
        memberRoleColumn: "memberRole",
      });
      await admin.execScript?.(mcSql);
      const mcRes = await withScope(
        webPool,
        asTenant(TENANT_A, USER_A),
        { operation: "r6.mc_entry" },
        async (tx) => tx.actorRole,
      );
      expect(mcRes.status).toBe("applied");
      if (mcRes.status === "applied") {
        expect(mcRes.value).toBe("owner");
      }

      // 7. Astra M1 + M2: concurrent prepareTemplateDatabase({ replaceExisting: true }) serializes cleanly
      const concurrentTplName = "pgcanon_tpl_r6_concurrent";
      const [h1, h2] = await Promise.all([
        prepareTemplateDatabase({
          adminUrl,
          templateName: concurrentTplName,
          migrations: [
            { name: "0001.sql", sql: "CREATE TABLE public.c_test (id int PRIMARY KEY);" },
          ],
          replaceExisting: true,
        }),
        prepareTemplateDatabase({
          adminUrl,
          templateName: concurrentTplName,
          migrations: [
            { name: "0001.sql", sql: "CREATE TABLE public.c_test (id int PRIMARY KEY);" },
          ],
          replaceExisting: true,
        }),
      ]);
      try {
        expect(h1.templateName).toBe(concurrentTplName);
        expect(h2.templateName).toBe(concurrentTplName);
      } finally {
        await h1.drop();
        await h2.drop();
      }
    } finally {
      await webPool.close();
      await workerPool.close();
      await admin.close();
      await clone.drop();
    }
  }, 60_000);
});
