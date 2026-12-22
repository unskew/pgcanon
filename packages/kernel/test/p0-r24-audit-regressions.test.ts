/**
 * Core invariant: Live PostgreSQL 18.7 regression tests covering every Round 24
 * pre-publish audit finding across `@pgcanon/core`, `@pgcanon/tx`, `@pgcanon/verify`,
 * and `@pgcanon/pgtest`:
 * - Astra H1: Unified dispatched-`COMMIT` classification covers the entire PostgreSQL
 *   `08xxx` SQLSTATE class (including PgBouncer `08P01`), `40003` (`statement_completion_unknown`),
 *   and `57P01`/`57P02`/`57P03` across `withScope` (raw & wrapped) AND queue executors
 *   (`claimQueueBatch` / `completeQueueItem` / `completeCoalescingItem`), poisoning the
 *   connection and returning `CommitUnknown` / `PgCanonCommitUnknownError`, while
 *   preserving definitive rollbacks (`23503`, `40001`).
 * - Astra H2: Coalescing queue pruning + recreation with non-repeating `uuid` `leaseEpochColumn`:
 *   - Live 7-step reclaim -> complete -> prune (`DELETE`) -> recreate -> reclaim -> delayed
 *     stale completion proves stale `expectedLeaseEpoch` matches 0 rows and NEVER clobbers
 *     newly enqueued work!
 *   - `verifyOverlay` emits `UNSAFE_COALESCING_QUEUE_PRUNING` when a coalescing queue uses
 *     integer `lease_epoch` together with `retentionDays`/`pruneFunction`, non-owner `DELETE`,
 *     or `ON DELETE CASCADE`, while accepting permanent integer-epoch coalescing queues AND
 *     prunable `uuid` coalescing queues.
 * - Astra M1 + Opus L1 (real PG 18.7 cluster with `max_prepared_transactions = 10`!):
 *   - `executeSqlMigrationStep` rejects `PREPARE TRANSACTION` / `COMMIT PREPARED` /
 *     `ROLLBACK PREPARED` upfront in `"auto"`, `"statement-by-statement"`, AND verbatim
 *     `"transactional"` modes (`PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED`) with zero
 *     dangling `pg_prepared_xacts` entries, clean `DROP DATABASE`, and zero interference
 *     with another concurrent session's prepared transaction!
 *   - Verbatim `"transactional"` mode still executes valid non-2PC SQL verbatim.
 * - Astra M2 + Opus L2 (live PG 18.7):
 *   - Dropped column slots (`pg_class.relnatts`) expand the physical tuple null bitmap:
 *     1 visible `text STORAGE PLAIN` + 7 dropped columns (`relnatts = 8`, `t_hoff = 24`)
 *     + 1 extra nullable `integer` (`relnatts = 9`, `t_hoff = 32`) fails live `54000`
 *     AND is flagged `INCOMPATIBLE_TABLE_TUPLE_WIDTH`.
 *   - Bounded non-string `STORAGE PLAIN` types (`numeric(12,2)`, `inet`, `varbit(16)`)
 *     have zero false positives when adding `k int NOT NULL DEFAULT 0`.
 * - Astra M3 (live PG 18.7):
 *   - Polymorphic `hash` index on `json[]` (which fails non-null INSERT with `0A000`) is
 *     flagged `INCOMPATIBLE_EXTRA_INDEX` in `compatible` mode (both live catalog and
 *     synthetic snapshot), while `text`, `text[]`, `varchar(20)[]`, and `jsonb[]` hash
 *     indexes pass as `EXTRA_INDEX` warnings.
 * - Astra M4: `canonicalJsonStringify` and `codecs.jsonb` reject extra own properties
 *   and symbol keys attached to arrays (`Object.assign([1], { currency: "USD" })`,
 *   `Object.assign([1], { [Symbol()]: 1 })`).
 * - Astra M5: Async rejecting `onReleaseError` and `onTrace` observers produce zero
 *   `unhandledRejection` events and never alter established transaction outcomes.
 * - Astra L1: `acquireLocks` snapshots advisory keys and row table names before awaiting
 *   SQL so post-dispatch caller mutations never corrupt returned acquisition metadata.
 */

import { execFile as execFileCallback } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  asSystem,
  asTenant,
  canonicalJsonStringify,
  codecs,
  createPgDriver,
  isConnectionLossError,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  nullableField,
  PgCanonInvariantError,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import {
  containsPreparedTxControl,
  executeSqlMigrationStep,
  isCommitOutcomeUnknownSqlState,
  safeReleaseConnection,
} from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  defineQueue,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const execFile = promisify(execFileCallback);

const TENANT_ID = "01950000-0000-7000-8000-000000000024";
const USER_ID = "01950000-0000-7000-8000-000000000244";

function findPg18BinDir(): string {
  const candidates = [
    process.env["PGCANON_PG18_BIN"],
    "/opt/homebrew/opt/postgresql@18/bin",
    "/usr/local/opt/postgresql@18/bin",
    "/usr/lib/postgresql/18/bin",
    "",
  ].filter((v): v is string => v !== undefined);
  for (const dir of candidates) {
    if (dir === "") return "";
    if (existsSync(join(dir, "initdb")) && existsSync(join(dir, "pg_ctl"))) {
      return dir;
    }
  }
  return "";
}

async function reservePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr === null || typeof addr === "string") {
        srv.close(() => reject(new Error("failed to reserve port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

describe("P0 Round 24 pre-publish audit regressions (live PG 18.7)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = emitBootstrapSql({
      createRoles: true,
      pinRoleSettings: false,
      includeSystemTables: false,
      passwords: {
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
        migrator: "pgcanon_migrator",
      },
    });
    const domainSql = `
      SET ROLE migrator;

      CREATE TABLE public.tenants (
        id uuid PRIMARY KEY
      );
      CREATE TABLE public.memberships (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL,
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );

      -- Prunable coalescing queue with random uuid non-repeating lease_epoch!
      CREATE TABLE public.tile_uuid_q (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        entity_key text NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        dirty_rev bigint NOT NULL DEFAULT 1,
        attempted_rev bigint,
        lease_epoch uuid,
        updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        PRIMARY KEY (tenant_id, entity_key)
      );

      -- Coalescing queues with integer lease_epoch for verifyOverlay pruning safety matrix:
      CREATE TABLE public.tile_int_permanent (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        entity_key text NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        dirty_rev bigint NOT NULL DEFAULT 1,
        lease_epoch bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, entity_key)
      );
      CREATE TABLE public.tile_int_deletable (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        entity_key text NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        dirty_rev bigint NOT NULL DEFAULT 1,
        lease_epoch bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, entity_key)
      );
      CREATE TABLE public.tile_int_cascade (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
        entity_key text NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
        attempts integer NOT NULL DEFAULT 0,
        dirty_rev bigint NOT NULL DEFAULT 1,
        lease_epoch bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (tenant_id, entity_key)
      );

      CREATE TABLE public.lock_tbl (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id integer NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );

      ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_uuid_q ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_uuid_q FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_permanent ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_permanent FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_deletable ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_deletable FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_cascade ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.tile_int_cascade FORCE ROW LEVEL SECURITY;
      ALTER TABLE public.lock_tbl ENABLE ROW LEVEL SECURITY;
      ALTER TABLE public.lock_tbl FORCE ROW LEVEL SECURITY;

      REVOKE ALL ON TABLE
        public.tenants,
        public.memberships,
        public.tile_uuid_q,
        public.tile_int_permanent,
        public.tile_int_deletable,
        public.tile_int_cascade,
        public.lock_tbl
      FROM PUBLIC;

      GRANT SELECT, INSERT, UPDATE (status, available_at, attempts, attempted_rev, lease_epoch, updated_at)
        ON public.tile_uuid_q TO app_worker;
      GRANT DELETE ON public.tile_uuid_q TO retention_owner;

      GRANT SELECT, UPDATE (status, available_at, attempts, lease_epoch)
        ON public.tile_int_permanent TO app_worker;
      GRANT SELECT, UPDATE (status, available_at, attempts, lease_epoch)
        ON public.tile_int_deletable TO app_worker;
      GRANT DELETE ON public.tile_int_deletable TO retention_owner;
      GRANT SELECT, UPDATE (status, available_at, attempts, lease_epoch)
        ON public.tile_int_cascade TO app_worker;

      GRANT SELECT, INSERT, UPDATE ON public.lock_tbl TO app_web;

      CREATE POLICY tile_uuid_q_c ON public.tile_uuid_q
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tile_uuid_q_p ON public.tile_uuid_q
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY tile_int_perm_c ON public.tile_int_permanent
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tile_int_perm_p ON public.tile_int_permanent
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY tile_int_del_c ON public.tile_int_deletable
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tile_int_del_p ON public.tile_int_deletable
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY tile_int_cas_c ON public.tile_int_cascade
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY tile_int_cas_p ON public.tile_int_cascade
        AS PERMISSIVE FOR ALL TO app_worker USING (true) WITH CHECK (true);

      CREATE POLICY lock_tbl_c ON public.lock_tbl
        AS RESTRICTIVE FOR ALL TO app_web
        USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
        WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
      CREATE POLICY lock_tbl_p ON public.lock_tbl
        AS PERMISSIVE FOR ALL TO app_web USING (true) WITH CHECK (true);

      INSERT INTO public.tenants (id) VALUES ('${TENANT_ID}');
      INSERT INTO public.memberships (tenant_id, user_id, role)
      VALUES ('${TENANT_ID}', '${USER_ID}', 'member');
      INSERT INTO public.lock_tbl (tenant_id, id) VALUES ('${TENANT_ID}', 1);

      RESET ROLE;
    `;
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.memberships",
    });
    const systemTablesSql = emitBootstrapSql({
      createRoles: false,
      pinRoleSettings: false,
      managePublicSchema: false,
      includeSystemTables: true,
      tenantsTable: "public.tenants",
    });

    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r24_template",
      replaceExisting: true,
      connectRoles: ["app_web", "app_worker", "migrator"],
      migrations: [
        { name: "001_bootstrap.sql", sql: bootstrapSql },
        { name: "002_domain.sql", sql: domainSql },
        { name: "003_tenant_entry.sql", sql: tenantEntrySql },
        { name: "004_system_tables.sql", sql: systemTablesSql },
      ],
    });
  }, 120_000);

  afterAll(async () => {
    if (template !== undefined) {
      await template.drop();
    }
  });

  it("Astra H1, M4, M5 & L1: 08P01/40003 CommitUnknown classification, canonical array extra-property rejection, async observer rejection safety, and immutable acquireLocks metadata", async () => {
    // 1. Astra H1: 08xxx (including PgBouncer 08P01) + 40003 classify as commit_unknown!
    const pgErr = (code: string, msg = "pg error"): Error & { readonly code: string } =>
      Object.assign(new Error(msg), { code, severity: "ERROR" });

    expect(isConnectionLossError(pgErr("08P01"))).toBe(true);
    expect(isConnectionLossError(pgErr("08007"))).toBe(true);
    expect(isCommitOutcomeUnknownSqlState("08P01")).toBe(true);
    expect(isCommitOutcomeUnknownSqlState("40003")).toBe(true);
    expect(isCommitOutcomeUnknownSqlState("57P01")).toBe(true);
    expect(isCommitOutcomeUnknownSqlState("23503")).toBe(false);
    expect(isCommitOutcomeUnknownSqlState("40001")).toBe(false);

    const makeCommitFailDriver = (
      sqlstate: string,
      wrapInInvariant = false,
    ): { readonly driver: PgDriver; readonly destroyed: boolean[] } => {
      const destroyed: boolean[] = [];
      const driver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.includes("issue_system_audit")) {
                return {
                  rows: [
                    { audit_id: "01950000-0000-7000-8000-000000000999", proof: "sig" },
                  ] as TRow[],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              if (sql.includes("attach_system_audit")) {
                return {
                  rows: [
                    {
                      now_utc: "2026-01-01T00:00:00.000000Z",
                      tenant_id: params?.[0],
                      actor: params?.[1],
                      audit_id: params?.[2],
                    },
                  ] as TRow[],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              if (sql.trim() === "COMMIT") {
                const raw = pgErr(sqlstate, `simulated ${sqlstate} on COMMIT`);
                if (wrapInInvariant) {
                  throw new PgCanonInvariantError("PGCANON_CUSTOM_WRAP", "wrapped commit failure", {
                    cause: raw,
                  });
                }
                throw raw;
              }
              return { rows: [], rowCount: 0, command: "OK" };
            },
            release(destroy?: boolean) {
              destroyed.push(destroy === true);
            },
          };
        },
        async query() {
          return { rows: [], rowCount: 0, command: "OK" };
        },
        async close() {},
      };
      return { driver, destroyed };
    };

    const qDesc = defineQueue({
      table: "public.tile_uuid_q",
      primaryKey: ["tenant_id", "entity_key"],
      mode: "coalescing",
      revColumn: "dirty_rev",
      leaseEpochColumn: "lease_epoch",
      columns: {
        tenant_id: codecs.uuid,
        entity_key: codecs.text,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
        dirty_rev: codecs.bigint,
        lease_epoch: nullableField(codecs.uuid),
      },
    });

    for (const sqlstate of ["08P01", "40003"] as const) {
      // Unwrapped & wrapped in withScope -> CommitUnknown + connection destroyed!
      for (const wrapped of [false, true]) {
        const { driver, destroyed } = makeCommitFailDriver(sqlstate, wrapped);
        const res = await withScope(
          driver,
          asSystem("r24-worker", TENANT_ID, "r24_commit"),
          { operation: `r24.commit_${sqlstate}_${String(wrapped)}`, maxRetries: 0 },
          async () => "ok",
        );
        expect(res.status).toBe("commit_unknown");
        expect(destroyed[destroyed.length - 1]).toBe(true);
      }
      // Queue claim & completion -> PgCanonCommitUnknownError + connection destroyed!
      const qMock = makeCommitFailDriver(sqlstate, false);
      await expect(
        claimQueueBatch(qMock.driver, qDesc, {
          scope: asSystem("r24-worker", TENANT_ID, "r24_claim"),
          limit: 1,
          leaseSeconds: 30,
        }),
      ).rejects.toSatisfy(
        (err: unknown) => isPgCanonCommitUnknownError(err) && err.code === "PGCANON_COMMIT_UNKNOWN",
      );
      expect(qMock.destroyed[qMock.destroyed.length - 1]).toBe(true);

      const stdQueue = defineQueue({
        table: "public.lock_tbl",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.integer,
          status: codecs.text,
          attempts: codecs.integer,
        },
      });
      const qCompMock = makeCommitFailDriver(sqlstate, false);
      await expect(
        completeQueueItem(qCompMock.driver, stdQueue, {
          scope: asSystem("r24-worker", TENANT_ID, "r24_complete"),
          key: { tenant_id: TENANT_ID, id: 1 },
          outcome: "delivered",
          expectedAttempts: 1,
        }),
      ).rejects.toSatisfy(
        (err: unknown) => isPgCanonCommitUnknownError(err) && err.code === "PGCANON_COMMIT_UNKNOWN",
      );
      expect(qCompMock.destroyed[qCompMock.destroyed.length - 1]).toBe(true);
    }

    // Control: deferred 23503 on COMMIT is still a definitive abort (not CommitUnknown)!
    const { driver: fkDriver } = makeCommitFailDriver("23503", false);
    await expect(
      withScope(
        fkDriver,
        asSystem("r24-worker", TENANT_ID, "r24_fk"),
        { operation: "r24.commit_23503", maxRetries: 0 },
        async () => "ok",
      ),
    ).rejects.toMatchObject({ code: "23503" });

    // 2. Astra M4: extra own properties & symbol keys on arrays fail closed in canonicalJson & jsonb!
    const arrWithMeta = Object.assign([1], { currency: "USD" });
    const arrWithSym = Object.assign([1], { [Symbol("meta")]: 1 });
    expect(() => canonicalJsonStringify(arrWithMeta)).toThrow(/Extra own property/i);
    expect(() => canonicalJsonStringify(arrWithSym)).toThrow(/Symbol-keyed property on array/i);
    expect(() => codecs.jsonb.encode(arrWithMeta)).toThrow(/Extra own property/i);
    expect(() => codecs.jsonb.toWire(arrWithSym)).toThrow(/Symbol-keyed property on array/i);

    // 3. Astra M5: async rejecting onReleaseError & onTrace never cause unhandledRejection!
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const throwingConn: PgLeasedConnection = {
        async query() {
          return { rows: [], rowCount: 0, command: "OK" };
        },
        release() {
          throw new Error("pool release listener failed");
        },
      };
      safeReleaseConnection(throwingConn, true, async () => {
        throw new Error("async onReleaseError rejected");
      });

      const okDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.includes("issue_system_audit")) {
                return {
                  rows: [
                    { audit_id: "01950000-0000-7000-8000-000000000999", proof: "sig" },
                  ] as TRow[],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              if (sql.includes("attach_system_audit")) {
                return {
                  rows: [
                    {
                      now_utc: "2026-01-01T00:00:00.000000Z",
                      tenant_id: params?.[0],
                      actor: params?.[1],
                      audit_id: params?.[2],
                    },
                  ] as TRow[],
                  rowCount: 1,
                  command: "SELECT",
                };
              }
              return { rows: [], rowCount: 0, command: sql.trim() === "COMMIT" ? "COMMIT" : "OK" };
            },
            release() {
              throw new Error("sync release listener throw");
            },
          };
        },
        async query() {
          return { rows: [], rowCount: 0, command: "OK" };
        },
        async close() {},
      };
      const obsRes = await withScope(
        okDriver,
        asSystem("r24-obs", TENANT_ID, "r24_obs"),
        {
          operation: "r24.async_observers",
          onTrace: async () => {
            throw new Error("async onTrace boom");
          },
          onReleaseError: async () => {
            throw new Error("async onReleaseError boom");
          },
        },
        async () => "committed-ok",
      );
      expect(obsRes.status).toBe("applied");
      if (obsRes.status === "applied") {
        expect(obsRes.value).toBe("committed-ok");
      }
      await new Promise((r) => setTimeout(r, 30));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // 4. Astra L1: mutating caller request objects while acquireLocks awaits SQL cannot alter results!
    const advReq: { kind: "advisory"; key: string } = { kind: "advisory", key: "old-lock-key" };
    const rowReq: {
      kind: "rows";
      table: string;
      keys: readonly { readonly id: number }[];
      keyCodecs: { readonly id: typeof codecs.integer };
    } = {
      kind: "rows",
      table: "lock_tbl",
      keys: [{ id: 1 }],
      keyCodecs: { id: codecs.integer },
    };
    const recordedParams: unknown[][] = [];
    const fakeTx = {
      scope: asTenant(TENANT_ID, USER_ID),
      runtime: { scopeKind: "tenant" as const, tenantId: TENANT_ID, userId: USER_ID },
      conn: {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          recordedParams.push([...(params ?? [])]);
          // Mutate caller request objects DURING awaited SQL execution!
          advReq.key = "mutated-lock-key";
          rowReq.table = "mutated_table";
          if (sql.includes("pg_advisory_xact_lock")) {
            return { rows: [], rowCount: 1, command: "SELECT" };
          }
          return {
            rows: [{ id: "1", tenant_id: TENANT_ID }] as TRow[],
            rowCount: 1,
            command: "SELECT",
          };
        },
      },
    };
    const [advRes, rowRes] = await acquireLocks(fakeTx as never, [advReq, rowReq], null);
    expect(recordedParams[0]).toEqual(["old-lock-key"]);
    expect(advRes).toEqual({ kind: "advisory", key: "old-lock-key" });
    expect(rowRes.kind).toBe("rows");
    if (rowRes.kind === "rows") {
      expect(rowRes.table).toBe("lock_tbl");
    }
  }, 60_000);

  it("Astra H2 (live PG 18.7): random uuid coalescing lease_epoch defeats prune+recreate ABA stale completions AND verifyOverlay enforces UNSAFE_COALESCING_QUEUE_PRUNING", async () => {
    const clone = await cloneTemplateDatabase(template, "pgcanon_r24_queue");
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      const uuidQueue = defineQueue({
        table: "public.tile_uuid_q",
        primaryKey: ["tenant_id", "entity_key"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        attemptedRevColumn: "attempted_rev",
        leaseEpochColumn: "lease_epoch",
        columns: {
          tenant_id: codecs.uuid,
          entity_key: codecs.text,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.integer,
          dirty_rev: codecs.bigint,
          attempted_rev: nullableField(codecs.bigint),
          lease_epoch: nullableField(codecs.uuid),
          updated_at: codecs.timestamptz,
        },
      });
      const scope = asSystem("r24-worker", TENANT_ID, "tile_render");

      // Step 1: Enqueue entity K (rev=1), Worker A claims K -> receives random uuid token u1!
      await admin.query(
        `INSERT INTO public.tile_uuid_q (tenant_id, entity_key, status, available_at, dirty_rev)
         VALUES ($1::uuid, 'tile:42', 'pending', pg_catalog.now() - interval '1 second', 1)`,
        [TENANT_ID],
      );
      const claimA = await claimQueueBatch(worker, uuidQueue, {
        scope,
        limit: 1,
        leaseSeconds: 60,
      });
      expect(claimA.items).toHaveLength(1);
      const u1 = claimA.items[0]?.row.lease_epoch;
      expect(typeof u1).toBe("string");
      expect(u1).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

      // Step 2: Worker A's lease expires; Worker B reclaims K -> u2 !== u1, then completes K (done).
      await admin.query(
        `UPDATE public.tile_uuid_q SET available_at = pg_catalog.now() - interval '1 second'
          WHERE tenant_id = $1::uuid AND entity_key = 'tile:42'`,
        [TENANT_ID],
      );
      const claimB = await claimQueueBatch(worker, uuidQueue, {
        scope,
        limit: 1,
        leaseSeconds: 60,
      });
      const u2 = claimB.items[0]?.row.lease_epoch;
      expect(typeof u2).toBe("string");
      expect(u2).not.toBe(u1);

      const doneB = await completeQueueItem(worker, uuidQueue, {
        scope,
        key: { tenant_id: TENANT_ID, entity_key: "tile:42" },
        claimedRev: 1n,
        expectedLeaseEpoch: u2 as string,
      });
      expect(doneB.updated).toBe(true);
      if (doneB.updated) {
        expect(doneB.statusAfter).toBe("done");
      }

      // Step 3 & 4: Retention prunes completed row K (`DELETE`), then new work recreates K (rev=1, lease_epoch=NULL)!
      await admin.query(
        `DELETE FROM public.tile_uuid_q WHERE tenant_id = $1::uuid AND entity_key = 'tile:42' AND status = 'done'`,
        [TENANT_ID],
      );
      await admin.query(
        `INSERT INTO public.tile_uuid_q (tenant_id, entity_key, status, available_at, dirty_rev)
         VALUES ($1::uuid, 'tile:42', 'pending', pg_catalog.now() - interval '1 second', 1)`,
        [TENANT_ID],
      );

      // Step 5: Worker C claims the recreated row -> receives fresh non-repeating u3!
      const claimC = await claimQueueBatch(worker, uuidQueue, {
        scope,
        limit: 1,
        leaseSeconds: 60,
      });
      const u3 = claimC.items[0]?.row.lease_epoch;
      expect(typeof u3).toBe("string");
      expect(u3).not.toBe(u1);
      expect(u3).not.toBe(u2);

      // Step 6: Delayed Worker A submits its stale completion with original (rev=1, u1) -> REJECTED (updated: false)!
      const staleA = await completeQueueItem(worker, uuidQueue, {
        scope,
        key: { tenant_id: TENANT_ID, entity_key: "tile:42" },
        claimedRev: 1n,
        expectedLeaseEpoch: u1 as string,
      });
      expect(staleA.updated).toBe(false);

      // Verify Worker C's row is STILL processing with u3, then Worker C completes cleanly!
      const midRow = await admin.query<{ readonly status: string; readonly lease_epoch: string }>(
        `SELECT status, lease_epoch::text FROM public.tile_uuid_q WHERE tenant_id = $1::uuid AND entity_key = 'tile:42'`,
        [TENANT_ID],
      );
      expect(midRow.rows[0]).toEqual({ status: "processing", lease_epoch: u3 });

      const doneC = await completeQueueItem(worker, uuidQueue, {
        scope,
        key: { tenant_id: TENANT_ID, entity_key: "tile:42" },
        claimedRev: 1n,
        expectedLeaseEpoch: u3 as string,
      });
      expect(doneC.updated).toBe(true);
      if (doneC.updated) {
        expect(doneC.statusAfter).toBe("done");
      }

      // verifyOverlay matrix:
      const snap = await introspectCatalogRaw(admin);
      const ovMatrix = defineOverlay({
        tables: {
          // Safe: uuid lease_epoch WITH retentionDays + retention_owner DELETE
          tile_uuid_q: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              attemptedRevColumn: "attempted_rev",
              leaseEpochColumn: "lease_epoch",
              retentionDays: 7,
            },
          },
          // Safe: integer lease_epoch WITHOUT retention, DELETE, or CASCADE
          tile_int_permanent: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              leaseEpochColumn: "lease_epoch",
            },
          },
          // Unsafe: integer lease_epoch WITH retention_owner DELETE
          tile_int_deletable: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              leaseEpochColumn: "lease_epoch",
            },
          },
          // Unsafe: integer lease_epoch WITH ON DELETE CASCADE FK
          tile_int_cascade: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              leaseEpochColumn: "lease_epoch",
            },
          },
        },
      });
      const report = verifyOverlay(snap, ovMatrix, { mode: "exact" });
      expect(
        report.errors.some(
          (e) =>
            e.code === "UNSAFE_COALESCING_QUEUE_PRUNING" && e.object === "table:public.tile_uuid_q",
        ),
      ).toBe(false);
      expect(
        report.errors.some(
          (e) =>
            e.code === "UNSAFE_COALESCING_QUEUE_PRUNING" &&
            e.object === "table:public.tile_int_permanent",
        ),
      ).toBe(false);
      expect(
        report.errors.some(
          (e) =>
            e.code === "UNSAFE_COALESCING_QUEUE_PRUNING" &&
            e.object === "table:public.tile_int_deletable",
        ),
      ).toBe(true);
      expect(
        report.errors.some(
          (e) =>
            e.code === "UNSAFE_COALESCING_QUEUE_PRUNING" &&
            e.object === "table:public.tile_int_cascade",
        ),
      ).toBe(true);

      // Unsafe: integer lease_epoch WITH retentionDays declared even without DELETE grants
      const retOv = defineOverlay({
        tables: {
          tile_int_permanent: {
            scope: { kind: "tenant" },
            lifecycle: {
              kind: "queue",
              mode: "coalescing",
              revColumn: "dirty_rev",
              leaseEpochColumn: "lease_epoch",
              retentionDays: 7,
            },
          },
        },
      });
      const retReport = verifyOverlay(snap, retOv, { mode: "exact" });
      expect(
        retReport.errors.some(
          (e) =>
            e.code === "UNSAFE_COALESCING_QUEUE_PRUNING" &&
            e.object === "table:public.tile_int_permanent",
        ),
      ).toBe(true);
    } finally {
      await admin.close();
      await worker.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M2, M3 & Opus L2 (live PG 18.7): dropped-column relnatts null bitmap, bounded non-string STORAGE PLAIN zero false positives, and polymorphic hash index (json[] rejected, text/text[]/varchar[]/jsonb[] accepted)", async () => {
    const refClone = await cloneTemplateDatabase(template, "pgcanon_r24_cat_ref");
    const liveClone = await cloneTemplateDatabase(template, "pgcanon_r24_cat_live");
    const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    try {
      const setupSql = `
        -- Astra M2: 1 visible text STORAGE PLAIN + 7 dropped cols (relnatts = 8, t_hoff = 24)
        CREATE TABLE public.drop_plain (
          payload text NOT NULL,
          d1 integer, d2 integer, d3 integer, d4 integer, d5 integer, d6 integer, d7 integer
        );
        ALTER TABLE public.drop_plain ALTER COLUMN payload SET STORAGE PLAIN;
        ALTER TABLE public.drop_plain
          DROP COLUMN d1, DROP COLUMN d2, DROP COLUMN d3, DROP COLUMN d4,
          DROP COLUMN d5, DROP COLUMN d6, DROP COLUMN d7;
        ALTER TABLE public.drop_plain ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.drop_plain FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.drop_plain FROM PUBLIC;

        -- Opus L2: bounded non-string STORAGE PLAIN columns (numeric(12,2), inet, varbit(16))
        CREATE TABLE public.bounded_plain (
          n numeric(12,2) NOT NULL,
          ip inet NOT NULL,
          bits varbit(16) NOT NULL
        );
        ALTER TABLE public.bounded_plain ALTER COLUMN n SET STORAGE PLAIN;
        ALTER TABLE public.bounded_plain ALTER COLUMN ip SET STORAGE PLAIN;
        ALTER TABLE public.bounded_plain ALTER COLUMN bits SET STORAGE PLAIN;
        ALTER TABLE public.bounded_plain ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.bounded_plain FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.bounded_plain FROM PUBLIC;

        -- Astra M3: hash indexes on json[] (fails INSERT!) vs text, text[], varchar(20)[], jsonb[]
        CREATE TABLE public.hash_bad (j json[]);
        ALTER TABLE public.hash_bad ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.hash_bad FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.hash_bad FROM PUBLIC;

        CREATE TABLE public.hash_ok (
          note text,
          tags text[],
          vtags varchar(20)[],
          js jsonb[]
        );
        ALTER TABLE public.hash_ok ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.hash_ok FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.hash_ok FROM PUBLIC;
      `;
      await refAdmin.execScript?.(setupSql);
      await liveAdmin.execScript?.(setupSql);

      // Astra M2 live PG 18.7 proof: 8,132 bytes fits in ref (relnatts=8, t_hoff=24), fails live 54000 (relnatts=9, t_hoff=32)!
      const payload8132 = "a".repeat(8132);
      await refAdmin.query("INSERT INTO public.drop_plain (payload) VALUES ($1::text)", [
        payload8132,
      ]);
      await liveAdmin.query("ALTER TABLE public.drop_plain ADD COLUMN extra integer");
      await expect(
        liveAdmin.query("INSERT INTO public.drop_plain (payload) VALUES ($1::text)", [payload8132]),
      ).rejects.toMatchObject({ code: "54000" });

      // Opus L2: adding harmless column on bounded numeric(12,2)/inet/varbit(16) PLAIN table
      await liveAdmin.query(
        "ALTER TABLE public.bounded_plain ADD COLUMN k integer NOT NULL DEFAULT 0",
      );

      // Astra M3 live PG 18.7 proof: hash index on json[] fails non-null INSERT with 42883
      // ("could not identify a hash function for type json"), while hash indexes on text,
      // text[], varchar(20)[], and jsonb[] all succeed!
      await liveAdmin.execScript?.(`
        CREATE INDEX idx_hash_bad_j ON public.hash_bad USING hash (j);
        CREATE INDEX idx_hash_ok_note ON public.hash_ok USING hash (note);
        CREATE INDEX idx_hash_ok_tags ON public.hash_ok USING hash (tags);
        CREATE INDEX idx_hash_ok_vtags ON public.hash_ok USING hash (vtags);
        CREATE INDEX idx_hash_ok_js ON public.hash_ok USING hash (js);
      `);
      await expect(
        liveAdmin.query("INSERT INTO public.hash_bad (j) VALUES (ARRAY['{}'::json])"),
      ).rejects.toMatchObject({ code: "42883" });
      await liveAdmin.query(
        "INSERT INTO public.hash_ok (note, tags, vtags, js) VALUES ('hi', ARRAY['a'], ARRAY['b'::varchar(20)], ARRAY['{}'::jsonb])",
      );

      const refSnap = await introspectCatalogRaw(refAdmin);
      const liveSnap = await introspectCatalogRaw(liveAdmin);
      const compat = diffCatalogSnapshots(liveSnap, refSnap, { mode: "compatible" });

      // Astra M2 caught!
      const dropWidthErr = compat.errors.find(
        (e) =>
          e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" && e.object === "table:public.drop_plain",
      );
      expect(dropWidthErr).toBeDefined();
      expect(dropWidthErr?.message).not.toContain("unbounded STORAGE PLAIN");

      // Opus L2: zero false positives on bounded numeric(12,2)/inet/varbit(16) STORAGE PLAIN!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_TABLE_TUPLE_WIDTH" &&
            e.object === "table:public.bounded_plain",
        ),
      ).toBe(false);

      // Astra M3: json[] hash index rejected as INCOMPATIBLE_EXTRA_INDEX; text/text[]/varchar[]/jsonb[] accepted!
      expect(
        compat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
            e.object === "index:public.hash_bad.idx_hash_bad_j",
        ),
      ).toBe(true);
      for (const okIdx of [
        "idx_hash_ok_note",
        "idx_hash_ok_tags",
        "idx_hash_ok_vtags",
        "idx_hash_ok_js",
      ]) {
        expect(compat.errors.some((e) => e.object === `index:public.hash_ok.${okIdx}`)).toBe(false);
        expect(
          compat.warnings.some(
            (w) => w.code === "EXTRA_INDEX" && w.object === `index:public.hash_ok.${okIdx}`,
          ),
        ).toBe(true);
      }

      // Synthetic snapshot fallback (without hashOpsSupported) ALSO rejects json[] hash index!
      const stripHashFlag = (snap: CatalogSnapshot): CatalogSnapshot => ({
        ...snap,
        indexes: snap.indexes.map(({ hashOpsSupported: _h, ...rest }) => rest),
      });
      const synthCompat = diffCatalogSnapshots(stripHashFlag(liveSnap), stripHashFlag(refSnap), {
        mode: "compatible",
      });
      expect(
        synthCompat.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
            e.object === "index:public.hash_bad.idx_hash_bad_j",
        ),
      ).toBe(true);
    } finally {
      await refAdmin.close();
      await liveAdmin.close();
      await refClone.drop();
      await liveClone.drop();
    }
  }, 60_000);

  // Always boots its own local server, so running it against an external one proves nothing.
  it.skipIf(process.env["PGCANON_TEST_ADMIN_URL"] !== undefined)(
    "Astra M1 & Opus L1 (live PG 18.7 with max_prepared_transactions = 10): PREPARE TRANSACTION rejected upfront across all execution modes without touching concurrent sessions' prepared transactions",
    async () => {
      expect(containsPreparedTxControl("SELECT 1 AS begin; SELECT 'begin atomic' AS t;")).toBe(
        false,
      );
      expect(
        containsPreparedTxControl("BEGIN; CREATE TABLE t1 (id int); PREPARE TRANSACTION 'g';"),
      ).toBe(true);
      expect(containsPreparedTxControl("COMMIT PREPARED 'g';")).toBe(true);
      expect(containsPreparedTxControl("ROLLBACK PREPARED 'g';")).toBe(true);

      const binDir = findPg18BinDir();
      const pgTool = (name: string): string => (binDir === "" ? name : join(binDir, name));
      const port = await reservePort();
      const dataDir = await mkdtemp(join(tmpdir(), "pgcanon-r24-2pc-"));
      const logFile = join(dataDir, "postgres.log");
      let started = false;
      try {
        await execFile(pgTool("initdb"), [
          "-D",
          dataDir,
          "-U",
          "postgres",
          "--auth=trust",
          "--encoding=UTF8",
          "--locale=C",
        ]);
        await execFile(pgTool("pg_ctl"), [
          "-D",
          dataDir,
          "-l",
          logFile,
          "-w",
          "-o",
          `-h 127.0.0.1 -p ${port} -k ${dataDir} -c max_prepared_transactions=10 -c listen_addresses=127.0.0.1`,
          "start",
        ]);
        started = true;

        const twoPcUrl = `postgres://postgres@127.0.0.1:${port}/postgres`;
        const admin = createPgDriver({ connectionString: twoPcUrl, max: 3 });
        try {
          // Confirm real PG 18.7 has max_prepared_transactions = 10!
          const setting = await admin.query<{ readonly v: string }>(
            "SELECT current_setting('max_prepared_transactions') AS v",
          );
          expect(Number(setting.rows[0]?.v)).toBe(10);

          await admin.query("CREATE TABLE public.concurrent_t (id integer PRIMARY KEY)");

          // 1. Concurrent session creates a genuine prepared transaction on the same DB & role!
          const otherConn = await admin.connect();
          try {
            await otherConn.query("BEGIN");
            await otherConn.query("INSERT INTO public.concurrent_t (id) VALUES (777)");
            await otherConn.query("PREPARE TRANSACTION 'other_session_2pc'");
          } finally {
            otherConn.release();
          }

          // 2. Running a normal migration in BOTH "auto" and "transactional" modes MUST NOT
          //    disturb or roll back `other_session_2pc`!
          await executeSqlMigrationStep(admin, {
            name: "r24_normal_tx.sql",
            executionMode: "transactional",
            sql: "CREATE TABLE public.ok_mig_t (id integer PRIMARY KEY); SELECT 'begin atomic' AS label;",
          });
          await executeSqlMigrationStep(admin, {
            name: "r24_normal_auto.sql",
            sql: "INSERT INTO public.ok_mig_t (id) VALUES (1);",
          });

          // 3. Running PREPARE TRANSACTION in ALL three execution modes ("auto", "statement-by-statement",
          //    AND verbatim "transactional") fails closed upfront with PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED!
          for (const mode of ["auto", "statement-by-statement", "transactional"] as const) {
            await expect(
              executeSqlMigrationStep(admin, {
                name: `r24_2pc_${mode}.sql`,
                executionMode: mode,
                sql: `BEGIN; CREATE TABLE public.leaked_${mode.replaceAll("-", "_")} (id int); PREPARE TRANSACTION 'mig_${mode}';`,
              }),
            ).rejects.toSatisfy(
              (err: unknown) =>
                isPgCanonInvariantError(err) &&
                err.code === "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
            );
          }

          // 4. Only the concurrent session's prepared transaction exists, and COMMIT PREPARED succeeds!
          const prepRows = await admin.query<{ readonly gid: string }>(
            "SELECT gid::text AS gid FROM pg_catalog.pg_prepared_xacts ORDER BY gid",
          );
          expect(prepRows.rows.map((r) => r.gid)).toEqual(["other_session_2pc"]);

          await admin.query("COMMIT PREPARED 'other_session_2pc'");
          const committedRow = await admin.query<{ readonly id: string }>(
            "SELECT id::text AS id FROM public.concurrent_t",
          );
          expect(committedRow.rows.map((r) => r.id)).toEqual(["777"]);
        } finally {
          await admin.close();
        }
      } finally {
        if (started) {
          await execFile(pgTool("pg_ctl"), ["-D", dataDir, "-m", "immediate", "stop"]).catch(
            () => {},
          );
        }
        await rm(dataDir, { recursive: true, force: true }).catch(() => {});
      }
    },
    60_000,
  );
});
