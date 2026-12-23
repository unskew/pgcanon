/**
 * Core invariant: End-to-end live PostgreSQL 18 + unit verification of all
 * `0.1.0` P0 publishability & security hardening invariants:
 * - `fromPgPool` borrowed pool lifecycle, per-query raw-text decoding vs standard
 *   `tx.pgClient.query("SELECT false AS b, 42::int4 AS n, '{\"a\":1}'::jsonb AS j")`
 * - Simple Query protocol preservation on multi-statement SQL
 * - DB-enforced SUPERUSER / BYPASSRLS runtime scope entry rejection (`PGC02`)
 * - `emitTenantEntrySql` end-to-end `asUser` + `asTenant` with `FORCE RLS` & `app.actor_id` reset
 * - Stable idempotency identity across `CommitUnknown` retries
 * - Monotonic `lease_epoch` coalescing fence + unfenced rejection + `retryDelaySeconds` validation
 * - `acquireLocks` same-table coalescing & split-table rejection (`PGCANON_SPLIT_TABLE_LOCK`)
 * - `@pgcanon/pgtest` safe template lifecycle (`PGCANON_TEMPLATE_EXISTS`, cleanup on failed migration,
 *   standalone zero-role usage)
 * - 3-state fail-closed cluster identity (`PGCANON_UNVERIFIED_CLUSTER_ISOLATION`), write-breaking
 *   `INCOMPATIBLE_EXTRA_COLUMN` in compatible mode, secret-table visibility through `overlay.ignoreTables`,
 *   `verifyRuntimeContract` savepoint safety inside active caller tx, `loadSqlMigrationsFromDir`
 *   tool-layout fail-closed guards, and `pgcanon bootstrap` credential-emission safety.
 */

import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  createPgDriver,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  asGuest,
  asTenant,
  asUser,
  asWorker,
  claimQueueBatch,
  codecs,
  compileOverlayLock,
  completeQueueItem,
  defineQueue,
  fromPgPool,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  loadSqlMigrationsFromDir,
  verifyAgainstReference,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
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

const TENANT_1 = "01980000-0000-7000-8000-000000000001";
const USER_1 = "01980000-0000-7000-8000-000000000011";
const PASSWORDS = {
  migrator: "pgcanon_migrator",
  appWeb: "pgcanon_app_web",
  appWorker: "pgcanon_app_worker",
} as const;

async function expectInvariantCode(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("0.1.0 P0 publishability, driver, custody, concurrency, pgtest & verify hardening", () => {
  const createdTemplates: TemplateDatabaseHandle[] = [];

  afterAll(async () => {
    for (const tpl of createdTemplates) {
      await tpl.drop().catch(() => {});
    }
  });

  it("fromPgPool + per-query RAW_TEXT_PG_TYPES: preserves borrowed pool, Simple Query multi-statement SQL, and real JS types on tx.pgClient.query(string)", async () => {
    const cfg = inject("pgTestConfig");
    const tplName = `pgc_p0_drv_${process.pid}`;
    // Standalone zero-buy-in prepareTemplateDatabase (no migratorPassword, connectRoles, or runAs!).
    const tpl = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: tplName,
      migrations: [
        {
          name: "0001_bootstrap.sql",
          sql: emitBootstrapSql({ passwords: PASSWORDS }),
        },
        {
          name: "0002_domain.sql",
          sql: `
            SET ROLE migrator;
            CREATE TABLE public.users (id uuid PRIMARY KEY);
            CREATE TABLE public.tenants (id uuid PRIMARY KEY);
            CREATE TABLE public.tenant_members (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              user_id uuid NOT NULL REFERENCES public.users(id),
              role text NOT NULL,
              PRIMARY KEY (tenant_id, user_id)
            );
            ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.users FORCE ROW LEVEL SECURITY;
            ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
            ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.users, public.tenants, public.tenant_members FROM PUBLIC;
            RESET ROLE;
          `,
        },
        {
          name: "0003_entries.sql",
          sql: emitTenantEntrySql({
            tenantsTable: "public.tenants",
            usersTable: "public.users",
            membersTable: "public.tenant_members",
          }),
        },
      ],
    });
    createdTemplates.push(tpl);

    // C1: Re-preparing with the same templateName fails closed without dropping the existing DB.
    await expectInvariantCode(
      () =>
        prepareTemplateDatabase({
          adminUrl: cfg.adminUrl,
          templateName: tplName,
          migrations: [{ name: "0001.sql", sql: "SELECT 1;" }],
        }),
      "PGCANON_TEMPLATE_EXISTS",
    );

    // Failed migration cleans up newly created template DB automatically.
    const failingTplName = `pgc_p0_fail_${process.pid}`;
    await expectInvariantCode(
      () =>
        prepareTemplateDatabase({
          adminUrl: cfg.adminUrl,
          templateName: failingTplName,
          migrations: [{ name: "0001_bad.sql", sql: "INVALID SQL SYNTAX HERE;" }],
        }),
      "PGCANON_MIGRATION_FAILED",
    );
    // A migration whose session ends before it answers did not just fail: its outcome is unknown.
    await expect(
      prepareTemplateDatabase({
        adminUrl: cfg.adminUrl,
        templateName: `${failingTplName}_lost`,
        migrations: [
          {
            name: "0001_lost.sql",
            sql: "SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid());",
          },
        ],
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) &&
        err.code === "PGCANON_MIGRATION_FAILED" &&
        isPgCanonCommitUnknownError(err.cause) &&
        err.message.startsWith(
          "Migration 0001_lost.sql (as admin) got no conclusive answer [57P01]",
        ),
    );
    // A partial application names the server's SQLSTATE too.
    await expect(
      prepareTemplateDatabase({
        adminUrl: cfg.adminUrl,
        templateName: `${failingTplName}_partial`,
        migrations: [
          {
            name: "0001_partial.sql",
            sql: "-- pgcanon: non-transactional\nCREATE TABLE public.p0_partial (x int);\nSELECT 1 / 0;",
          },
        ],
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) &&
        err.code === "PGCANON_MIGRATION_FAILED" &&
        err.message.startsWith("Migration 0001_partial.sql (as admin) failed [22012]") &&
        err.message.includes("after 1 prior statement(s) already committed"),
    );
    const adminCheck = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    try {
      const leftover = await adminCheck.query(
        "SELECT 1 FROM pg_catalog.pg_database WHERE datname = ANY($1::text[])",
        [[failingTplName, `${failingTplName}_lost`, `${failingTplName}_partial`]],
      );
      expect(leftover.rows).toHaveLength(0);
    } finally {
      await adminCheck.close();
    }

    const clone = await cloneTemplateDatabase(tpl, `pgc_p0_drv_run_${process.pid}`);
    const borrowedPool = new pg.Pool({
      connectionString: clone.urlFor("app_web", PASSWORDS.appWeb),
      max: 2,
    });
    const superPool = new pg.Pool({
      connectionString: buildConnectionUrl(cfg.adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const migratorDriver = createPgDriver({
      connectionString: clone.urlFor("migrator", PASSWORDS.migrator),
      max: 2,
    });

    try {
      await migratorDriver.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_1]);
      await migratorDriver.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_1]);
      await migratorDriver.query(
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [TENANT_1, USER_1],
      );

      // Borrowed pool keeps its own error listener count (fromPgPool does not attach a silent no-op).
      const listenersBefore = borrowedPool.listenerCount("error");
      const webDriver = fromPgPool(borrowedPool);
      expect(borrowedPool.listenerCount("error")).toBe(listenersBefore);

      // emitTenantEntrySql works end-to-end under FORCE RLS for BOTH asUser and asTenant,
      // and tx.pgClient.query(string) parses real JS booleans/numbers/jsonb while tx.query stays raw text!
      const userRes = await withScope(
        webDriver,
        asUser(USER_1),
        { operation: "p0.user_check", accessMode: "READ ONLY" },
        async (tx) => {
          const parsed = await tx.pgClient.query(
            `SELECT false AS b, 42::int4 AS n, '{"a":1}'::jsonb AS j, app.current_actor_id() AS aid`,
          );
          const raw = await tx.query<{ readonly b: string; readonly n: string }>(
            "SELECT false AS b, 42::int4 AS n",
          );
          return {
            parsedRow: parsed.rows[0],
            parsedFieldsCount: parsed.fields.length,
            rawRow: raw.rows[0],
          };
        },
      );
      expect(userRes.status).toBe("applied");
      if (userRes.status === "applied") {
        expect(userRes.value.parsedRow).toEqual({ b: false, n: 42, j: { a: 1 }, aid: null });
        expect(typeof userRes.value.parsedRow?.["b"]).toBe("boolean");
        expect(userRes.value.parsedFieldsCount).toBe(4);
        expect(userRes.value.rawRow).toEqual({ b: "f", n: "42" });
      }

      // Verify standard pg parsing on tx.pgClient.query(string) on BOTH borrowed (fromPgPool) and owned (createPgDriver) pools!
      const ownedWebDriver = createPgDriver({
        connectionString: clone.urlFor("app_web", PASSWORDS.appWeb),
        max: 2,
      });
      try {
        for (const driver of [webDriver, ownedWebDriver]) {
          const tenantRes = await withScope(
            driver,
            asTenant(TENANT_1, USER_1),
            { operation: "p0.tenant_check", requiredRoles: ["owner"], accessMode: "READ ONLY" },
            async (tx) => {
              const parsed = await tx.pgClient.query(
                `SELECT false AS b, 42::int4 AS n, '{"k":true}'::jsonb AS j`,
              );
              return { actorRole: tx.actorRole, row: parsed.rows[0] };
            },
          );
          expect(tenantRes.status).toBe("applied");
          if (tenantRes.status === "applied") {
            expect(tenantRes.value.actorRole).toBe("owner");
            expect(tenantRes.value.row).toEqual({ b: false, n: 42, j: { k: true } });
            expect(typeof tenantRes.value.row?.["b"]).toBe("boolean");
          }
        }
      } finally {
        await ownedWebDriver.close();
      }

      // driver.close() on borrowed pool (closePool: false default) leaves borrowedPool usable!
      await webDriver.close();
      const stillAlive = await borrowedPool.query("SELECT 1 AS ok");
      expect(stillAlive.rows[0]).toEqual({ ok: 1 });

      // Opus H3: Superuser & BYPASSRLS (migrator) pools are rejected on runtime scope entry!
      // Layer 1: superuser bypasses GRANT EXECUTE and hits the PGC02 guard inside app.enter_tenant_user().
      const superDriver = fromPgPool(superPool);
      await expectInvariantCode(
        () =>
          withScope(
            superDriver,
            asTenant(TENANT_1, USER_1),
            { operation: "p0.super_blocked" },
            async () => "unreachable",
          ),
        "PGC02",
      );
      // Layer 2: migrator (BYPASSRLS) lacks EXECUTE by default (42501), AND even if granted EXECUTE
      // on app.enter_guest(), the PGC02 runtime role guard STILL rejects it!
      await expectInvariantCode(
        () =>
          withScope(
            migratorDriver,
            asGuest(),
            { operation: "p0.migrator_no_exec" },
            async () => "unreachable",
          ),
        "PGCANON_PRIVILEGE_MISCONFIG",
      );
      await superDriver.query("GRANT EXECUTE ON FUNCTION app.enter_guest() TO migrator");
      try {
        await expectInvariantCode(
          () =>
            withScope(
              migratorDriver,
              asGuest(),
              { operation: "p0.migrator_bypassrls_blocked" },
              async () => "unreachable",
            ),
          "PGC02",
        );
      } finally {
        await superDriver.query("REVOKE EXECUTE ON FUNCTION app.enter_guest() FROM migrator");
      }

      // H2: verifyRuntimeContract is safe inside an already-active caller PgConnection transaction!
      const callerConn = await migratorDriver.connect();
      try {
        await callerConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await callerConn.query("CREATE TEMP TABLE caller_sentinel (n integer)");
        await callerConn.query("INSERT INTO caller_sentinel VALUES (99)");
        const contractRes = await verifyRuntimeContract(callerConn);
        expect(contractRes.ok).toBe(true);
        // Caller's transaction and temp table MUST still be alive!
        const afterCheck = await callerConn.query<{ readonly n: string }>(
          "SELECT n::text AS n FROM caller_sentinel",
        );
        expect(afterCheck.rows).toEqual([{ n: "99" }]);
        await callerConn.query("COMMIT");
      } finally {
        callerConn.release();
      }
    } finally {
      await Promise.allSettled([
        borrowedPool.end(),
        superPool.end(),
        migratorDriver.close(),
        clone.drop(),
      ]);
    }
  });

  it("C3: locks idempotency key + canonical fingerprint on attempt 0 across CommitUnknown retries", async () => {
    let idemCalls = 0;
    const seenAdvisoryKeys: string[] = [];
    const seenFingerprints: string[] = [];
    let attempt = 0;

    const fakeDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        const curAttempt = attempt;
        attempt += 1;
        return {
          async query(sql: string, params?: readonly unknown[]) {
            if (sql.includes("BEGIN"))
              return { rows: [], rowCount: null, command: "BEGIN" } as never;
            if (sql.includes("app.enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("pg_advisory_xact_lock")) {
              seenAdvisoryKeys.push(String(params?.[0] ?? ""));
              return { rows: [], rowCount: 1, command: "SELECT" } as never;
            }
            if (sql.includes("FROM public.command_receipts")) {
              if (curAttempt === 0) {
                return { rows: [], rowCount: 0, command: "SELECT" } as never;
              }
              return {
                rows: [
                  {
                    id: "01980000-0000-7000-8000-000000000999",
                    command_fingerprint: seenFingerprints[0],
                    fingerprint_version: "1",
                    outcome_schema_version: "1",
                    outcome_json: JSON.stringify({ n: 42 }),
                  },
                ],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("INSERT INTO public.command_receipts")) {
              seenFingerprints.push(String(params?.[5] ?? ""));
              return {
                rows: [{ id: "01980000-0000-7000-8000-000000000999" }],
                rowCount: 1,
                command: "INSERT",
              } as never;
            }
            if (sql === "COMMIT") {
              if (curAttempt === 0) {
                const drop = new Error("Connection terminated unexpectedly") as Error & {
                  code?: string;
                };
                drop.code = "ECONNRESET";
                throw drop;
              }
              return { rows: [], rowCount: null, command: "COMMIT" } as never;
            }
            if (sql === "ROLLBACK")
              return { rows: [], rowCount: null, command: "ROLLBACK" } as never;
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

    const res = await withScope(
      fakeDriver,
      asTenant(TENANT_1, USER_1),
      {
        operation: "p0.stable_idem",
        maxRetries: 1,
        output: outputShape({ n: codecs.integer }),
        idempotency: () => {
          idemCalls += 1;
          // Attempt to mutate key/return undefined on retry — must NEVER be called again!
          if (idemCalls > 1) return undefined;
          return { key: "k-stable-1", canonicalInput: { amount: 100 } };
        },
      },
      async () => ({ n: 42 }),
    );

    expect(idemCalls).toBe(1);
    expect(res.status).toBe("applied");
    if (res.status === "applied") {
      expect(res.replayed).toBe(true);
      expect(res.value).toEqual({ n: 42 });
    }
    expect(seenAdvisoryKeys).toHaveLength(2);
    expect(seenAdvisoryKeys[0]).toBe(seenAdvisoryKeys[1]);
  });

  it("H7 & H8: coalescing lease_epoch fence, unfenced/retryDelay validation, and same-table lock coalescing + total orderBy", async () => {
    // Queue without attempts or lease_epoch must reject upfront in defineQueue unless unsafeAllowUnfenced: true (Wave 2 A3).
    const unusedDriver: PgDriver = {
      async connect() {
        throw new Error("should not connect");
      },
      async query() {
        throw new Error("should not query");
      },
      async close() {},
    };
    await expectInvariantCode(
      async () =>
        defineQueue({
          table: "bare_jobs",
          primaryKey: ["id"],
          columns: { id: codecs.uuid, status: codecs.text },
        }),
      "PGCANON_MISSING_LEASE_FENCE",
    );

    // Invalid retryDelaySeconds fails closed.
    const fencedQueue = defineQueue({
      table: "fenced_jobs",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        attempts: codecs.integer,
        available_at: codecs.timestamptz,
      },
    });
    await expectInvariantCode(
      () =>
        completeQueueItem(unusedDriver, fencedQueue, {
          scope: asWorker("w"),
          key: { id: USER_1 },
          outcome: "retry",
          expectedAttempts: 1,
          retryDelaySeconds: -5,
        }),
      "PGCANON_INVALID_RETRY_DELAY",
    );

    // Coalescing queue with lease_epoch requires expectedLeaseEpoch and increments lease_epoch on claim.
    const executedSql: string[] = [];
    const epochQueue = defineQueue({
      table: "tile_dirty",
      primaryKey: ["rx", "ry"],
      mode: "coalescing",
      revColumn: "dirty_rev",
      columns: {
        rx: codecs.integer,
        ry: codecs.integer,
        status: codecs.text,
        dirty_rev: codecs.bigint,
        attempts: codecs.integer,
        lease_epoch: codecs.bigint,
        available_at: codecs.timestamptz,
      },
    });
    const captureDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query(sql: string) {
            executedSql.push(sql);
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-20T03:00:00.000000Z" }],
                rowCount: 1,
                command: "SELECT",
              } as never;
            }
            if (sql.includes("BEGIN"))
              return { rows: [], rowCount: null, command: "BEGIN" } as never;
            if (sql === "COMMIT") return { rows: [], rowCount: null, command: "COMMIT" } as never;
            if (sql === "ROLLBACK")
              return { rows: [], rowCount: null, command: "ROLLBACK" } as never;
            if (sql.includes('UPDATE "public"."tile_dirty"\n')) {
              return {
                rows: [{ status_after: "done", rev_after: "1" }],
                rowCount: 1,
                command: "UPDATE",
              } as never;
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
    await claimQueueBatch(captureDriver, epochQueue, {
      scope: asWorker("w"),
      limit: 5,
      leaseSeconds: 30,
    });
    expect(executedSql.some((s) => s.includes('"lease_epoch" = "lease_epoch" + 1'))).toBe(true);

    await expectInvariantCode(
      () =>
        completeQueueItem(captureDriver, epochQueue, {
          scope: asWorker("w"),
          key: { rx: 1, ry: 0 },
          claimedRev: 1n,
          expectedAttempts: 1,
        }),
      "PGCANON_MISSING_LEASE_FENCE",
    );

    const epochDone = await completeQueueItem(captureDriver, epochQueue, {
      scope: asWorker("w"),
      key: { rx: 1, ry: 0 },
      claimedRev: 1n,
      expectedLeaseEpoch: 7n,
    });
    expect(epochDone.updated).toBe(true);
    const completeSql =
      executedSql.find(
        (s) => s.includes("queue.complete_coalescing.tile_dirty") && s.includes("UPDATE "),
      ) ?? "";
    expect(completeSql).toContain('"lease_epoch" = $');
    expect(completeSql).not.toContain('"lease_epoch" = 0');

    // H8: compileOverlayLock appends remaining keyCols to orderBy for total ordering.
    const compiledTotal = compileOverlayLock({
      kind: "rows",
      table: "items",
      keys: [{ a: 1, b: "z" }],
      keyCodecs: { a: codecs.integer, b: codecs.text },
      orderBy: ["a"],
    });
    expect(compiledTotal.sql).toContain('ORDER BY t."a" ASC, t."b" COLLATE "C" ASC');

    // H8: acquireLocks coalesces compatible same-table requests `[1,3]` + `[2]` into ONE sorted query
    // and rejects incompatible same-table splits with PGCANON_SPLIT_TABLE_LOCK.
    const lockSqls: { sql: string; params: readonly unknown[] | undefined }[] = [];
    const fakeTx = {
      conn: {
        async query(sql: string, params?: readonly unknown[]) {
          lockSqls.push({ sql, params });
          return {
            rows: [
              { id: "1", __pgcanon_req_idxs: "{0}" },
              { id: "2", __pgcanon_req_idxs: "{1}" },
              { id: "3", __pgcanon_req_idxs: "{0}" },
            ],
            rowCount: 3,
            command: "SELECT",
          } as never;
        },
      },
      pgClient: {} as never,
      async query() {
        throw new Error("acquireLocks should call tx.conn.query directly");
      },
      scope: asTenant(TENANT_1, USER_1),
      nowUtc: "2026-12-20T03:00:00.000000Z" as never,
      runtime: { tenantId: TENANT_1, userId: USER_1 },
      preview: false,
      acquireLocks() {
        throw new Error("unreachable");
      },
      savepoint() {
        throw new Error("unreachable");
      },
      reject() {
        throw new Error("unreachable");
      },
    };
    const mergedResults = await acquireLocks(
      fakeTx,
      [
        {
          kind: "rows",
          table: "items",
          keys: [{ id: 1 }, { id: 3 }],
          keyCodecs: { id: codecs.integer },
        },
        { kind: "rows", table: "items", keys: [{ id: 2 }], keyCodecs: { id: codecs.integer } },
      ],
      null,
    );
    expect(lockSqls).toHaveLength(1);
    expect(mergedResults[0]).toEqual({
      kind: "rows",
      table: "items",
      rows: [{ id: 1 }, { id: 3 }],
    });
    expect(mergedResults[1]).toEqual({ kind: "rows", table: "items", rows: [{ id: 2 }] });

    await expectInvariantCode(
      () =>
        acquireLocks(
          fakeTx,
          [
            {
              kind: "rows",
              table: "items",
              keys: [{ id: 1 }],
              keyCodecs: { id: codecs.integer },
              strength: "FOR SHARE",
            },
            {
              kind: "rows",
              table: "items",
              keys: [{ id: 2 }],
              keyCodecs: { id: codecs.integer },
              strength: "FOR NO KEY UPDATE",
            },
          ],
          null,
        ),
      "PGCANON_SPLIT_TABLE_LOCK",
    );
  });

  it("H3/H4/H5/H9/Opus-H5: compatible write-breaking column error, secret-table visibility, migration-layout fail-closed, and CLI bootstrap password safety", async () => {
    // H3: compatible mode fails on extra NOT NULL column with no DEFAULT.
    const baseSnap: CatalogSnapshot = {
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "public",
          name: "wallets",
          owner: "migrator",
          isPartitioned: false,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
        },
      ],
      partitions: [],
      views: [],
      matviews: [],
      columns: [
        {
          schema: "public",
          table: "wallets",
          name: "id",
          pgType: "uuid",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
      ],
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
    const liveWithNotNullExtra: CatalogSnapshot = {
      ...baseSnap,
      columns: [
        ...baseSnap.columns,
        {
          schema: "public",
          table: "wallets",
          name: "required_tag",
          pgType: "text",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
      ],
    };
    const compatReport = diffCatalogSnapshots(liveWithNotNullExtra, baseSnap, {
      mode: "compatible",
    });
    expect(compatReport.ok).toBe(false);
    expect(compatReport.errors.some((e) => e.code === "INCOMPATIBLE_EXTRA_COLUMN")).toBe(true);

    // Negative control: nullable or defaulted extra columns remain safe warnings in compatible mode.
    const liveWithSafeExtras: CatalogSnapshot = {
      ...baseSnap,
      columns: [
        ...baseSnap.columns,
        {
          schema: "public",
          table: "wallets",
          name: "optional_note",
          pgType: "text",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "wallets",
          name: "defaulted_tag",
          pgType: "text",
          notNull: true,
          hasDefault: true,
          generated: false,
          defaultExpr: "'v1'::text",
        },
      ],
    };
    const safeCompatReport = diffCatalogSnapshots(liveWithSafeExtras, baseSnap, {
      mode: "compatible",
    });
    expect(safeCompatReport.ok).toBe(true);
    expect(safeCompatReport.errors).toHaveLength(0);
    expect(safeCompatReport.warnings.filter((w) => w.code === "EXTRA_COLUMN")).toHaveLength(2);

    // H5: verifyOverlay enforces global { public: false } FORCE RLS, sink SELECT ban, and visibleTo role exposure.
    const ov = defineOverlay({
      tables: {
        internal_cfg: { scope: { kind: "global", public: false } },
        outbox: { scope: { kind: "sink" }, lifecycle: { kind: "queue", mode: "standard" } },
        secrets: {
          scope: { kind: "world", readPolicy: "custom" },
          visibleTo: { api_key: ["system"], label: ["tenant"] },
        },
      },
    });
    const badSnap: CatalogSnapshot = {
      ...baseSnap,
      tables: [
        {
          schema: "public",
          name: "internal_cfg",
          owner: "migrator",
          isPartitioned: false,
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: false,
          comment: null,
        },
        {
          schema: "public",
          name: "outbox",
          owner: "migrator",
          isPartitioned: false,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
        },
        {
          schema: "public",
          name: "secrets",
          owner: "migrator",
          isPartitioned: false,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
        },
      ],
      policies: [
        {
          schema: "public",
          table: "outbox",
          name: "p_ins",
          permissive: true,
          command: "INSERT",
          roles: ["app_web"],
          qual: null,
          withCheck: "true",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.outbox": {
            app_web: {
              SELECT: true,
              INSERT: true,
              UPDATE: false,
              DELETE: false,
              TRUNCATE: false,
              REFERENCES: false,
              TRIGGER: false,
            },
          },
          "public.secrets": {
            app_web: {
              SELECT: true,
              INSERT: false,
              UPDATE: false,
              DELETE: false,
              TRUNCATE: false,
              REFERENCES: false,
              TRIGGER: false,
            },
          },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    };
    const ovReport = verifyOverlay(badSnap, ov);
    expect(
      ovReport.errors.some(
        (e) => e.code === "MISSING_FORCE_RLS" && e.object === "table:public.internal_cfg",
      ),
    ).toBe(true);
    expect(ovReport.errors.some((e) => e.code === "SINK_SELECT_GRANT")).toBe(true);
    expect(ovReport.errors.some((e) => e.code === "VISIBLE_TO_ROLE_EXPOSURE")).toBe(true);
    expect(ovReport.warnings.some((w) => w.code === "OVERLAY_FIELD_UNVERIFIED")).toBe(true);

    // Opus H5: loadSqlMigrationsFromDir rejects .down.sql, Flyway V<n>__, Prisma nested dirs, and dbmate -- migrate:down.
    const tmpRoot = await mkdtemp(join(tmpdir(), "pgc-mig-layouts-"));
    try {
      const gmDir = join(tmpRoot, "golang-migrate");
      await mkdir(gmDir);
      await writeFile(join(gmDir, "0001_init.up.sql"), "SELECT 1;");
      await writeFile(join(gmDir, "0001_init.down.sql"), "DROP TABLE x;");
      await expectInvariantCode(
        () => loadSqlMigrationsFromDir(gmDir),
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
      );

      const flywayDir = join(tmpRoot, "flyway");
      await mkdir(flywayDir);
      await writeFile(join(flywayDir, "V2__init.sql"), "SELECT 1;");
      await expectInvariantCode(
        () => loadSqlMigrationsFromDir(flywayDir),
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
      );

      const prismaDir = join(tmpRoot, "prisma");
      await mkdir(join(prismaDir, "20260101_init"), { recursive: true });
      await writeFile(join(prismaDir, "20260101_init", "migration.sql"), "SELECT 1;");
      await expectInvariantCode(
        () => loadSqlMigrationsFromDir(prismaDir),
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
      );

      const dbmateDir = join(tmpRoot, "dbmate");
      await mkdir(dbmateDir);
      await writeFile(
        join(dbmateDir, "0001.sql"),
        "-- migrate:up\nSELECT 1;\n-- migrate:down\nSELECT 2;\n",
      );
      await expectInvariantCode(
        () => loadSqlMigrationsFromDir(dbmateDir),
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
      );

      // H9: pgcanon bootstrap never silently embeds ambient password env vars without --emit-passwords / --rotate-passwords,
      // and rejects contradictory --rotate-passwords --no-create-roles!
      const outPath = join(tmpRoot, "boot.sql");
      let out = "";
      let errOut = "";
      const code1 = await runVerifyCli(["bootstrap", "--out", outPath], {
        env: { PGCANON_APP_WEB_PASSWORD: "AmbientSecretPassword99!" },
        stdout: (c) => {
          out += c;
        },
        stderr: (c) => {
          errOut += c;
        },
      });
      expect(code1).toBe(0);
      const writtenSql = await import("node:fs/promises").then((fs) =>
        fs.readFile(outPath, "utf8"),
      );
      expect(writtenSql).not.toContain("AmbientSecretPassword99!");
      expect(writtenSql).not.toContain("PASSWORD '");

      errOut = "";
      const code2 = await runVerifyCli(["bootstrap", "--rotate-passwords", "--no-create-roles"], {
        env: { PGCANON_APP_WEB_PASSWORD: "AmbientSecretPassword99!" },
        stdout: () => {},
        stderr: (c) => {
          errOut += c;
        },
      });
      expect(code2).toBe(2);
      expect(errOut).toContain("--no-create-roles");
      expect(errOut).not.toContain("AmbientSecretPassword99!");
      void out;
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("H4/Opus-H2 & C2: secret table grants are caught even when ignored in overlay, and unknown cluster identity fails closed", async () => {
    const cfg = inject("pgTestConfig");
    const baseMigrations = [
      { name: "0001_bootstrap.sql", sql: emitBootstrapSql({ passwords: PASSWORDS }) },
    ];
    const tpl = await prepareTemplateDatabase({
      adminUrl: cfg.adminUrl,
      templateName: `pgc_p0_sec_${process.pid}`,
      migrations: baseMigrations,
    });
    createdTemplates.push(tpl);

    const liveClone = await cloneTemplateDatabase(tpl, `pgc_p0_sec_live_${process.pid}`);
    const refClone = await cloneTemplateDatabase(tpl, `pgc_p0_sec_ref_${process.pid}`);
    const liveAdmin = createPgDriver({
      connectionString: buildConnectionUrl(cfg.adminUrl, { database: liveClone.dbName }),
      max: 2,
    });
    const refAdmin = createPgDriver({
      connectionString: buildConnectionUrl(cfg.adminUrl, { database: refClone.dbName }),
      max: 2,
    });

    try {
      // Plant a catastrophic secret leak on app._scope_secret!
      await liveAdmin.query("GRANT SELECT ON TABLE app._scope_secret TO app_web");

      // Even when overlay lists app._scope_secret in ignoreTables, catalog diff MUST STILL catch it!
      const ov = defineOverlay({
        tables: {
          "public.system_access_log": {
            scope: { kind: "tenant" },
            lifecycle: { kind: "appendOnlyWithRetention" },
          },
          "public.command_receipts": {
            scope: { kind: "tenant" },
            lifecycle: { kind: "appendOnlyWithRetention" },
          },
        },
        ignoreTables: ["app._scope_secret", "app._system_audit_secret"],
      });
      const report = await verifyAgainstReference(
        liveAdmin,
        { kind: "driver", driver: refAdmin },
        { overlay: ov, checkRuntimeContract: "auto" },
      );
      expect(report.ok).toBe(false);
      expect(
        report.errors.some((e) => e.object.includes("_scope_secret")),
        `Expected _scope_secret error, got: ${report.errors.map((e) => `${e.code}:${e.object}`).join(", ")}`,
      ).toBe(true);

      // C2: Unknown cluster identity fails closed with PGCANON_UNVERIFIED_CLUSTER_ISOLATION.
      const blindLiveConn = {
        async query(sql: string) {
          if (sql.includes("server_version_num")) {
            return {
              rows: [{ server_version: "18.7", server_version_num: "180007" }],
              rowCount: 1,
              command: "SELECT",
            } as never;
          }
          if (sql.includes("pg_control_system") || sql.includes("inet_server_addr")) {
            throw new Error("permission denied for pg_control_system");
          }
          return { rows: [], rowCount: 0, command: "SELECT" } as never;
        },
      };
      await expectInvariantCode(
        () =>
          verifyAgainstReference(blindLiveConn, {
            kind: "migrations",
            adminUrl: cfg.adminUrl,
            migrations: [{ name: "0001.sql", sql: "SELECT 1;" }],
          }),
        "PGCANON_UNVERIFIED_CLUSTER_ISOLATION",
      );
    } finally {
      await Promise.allSettled([
        liveAdmin.close(),
        refAdmin.close(),
        liveClone.drop(),
        refClone.drop(),
      ]);
    }
  });
});
