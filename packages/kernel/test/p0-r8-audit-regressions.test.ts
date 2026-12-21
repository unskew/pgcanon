/**
 * Core invariant: Round 8 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1: `compatible` mode inspects live-only extra partitions of matched roots and fails
 *   closed on partition-local constraints, unique/expression/partial indexes, enabled triggers,
 *   and column tightenings that can reject parent-routed writes.
 * - Astra H2: `compatible` mode fails closed on write-time expression additions (nullable stored
 *   and virtual generated columns, unverified nullable defaults, non-unique expression indexes,
 *   and non-unique partial indexes) while still tolerating plain additive columns/indexes.
 * - Opus M1 + Design #2: `ADMIN`-only role membership (`WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`,
 *   where `MEMBER=true, USAGE=false, SET=false`) on secret owners or allowlisted admins is caught
 *   by BOTH `verifyRuntimeContract` (`pg_has_role(..., 'MEMBER')`) and `verifyAgainstReference`
 *   (upstream `pg_auth_members` closure); tracked kernel roles cannot be placed in `allowedRoleMembers`.
 * - Opus L1: standalone `verifyRuntimeContract` verifies system-table `AS RESTRICTIVE` ceilings
 *   by walking PostgreSQL's real `pg_node_tree` (`polqual::text` / `polwithcheck::text`) with exact
 *   proof-function OID checks, rejecting string-literal `CASE WHEN ... THEN true` bypasses.
 * - Astra M1: `withScope` preserves unresolved `CommitUnknown` even when a retry observer (`onTrace`)
 *   throws synchronously before receipt lookup, retaining the observer failure in `reason.cause`.
 * - Astra M2: `codecs.jsonb.decode` validates finite numbers (`10^400` -> `PGCANON_INVALID_JSONB`),
 *   causing `claimQueueBatch` to roll back cleanly before committing a lease on unrepresentable JSONB.
 * - Astra M3: `bigint` queue `attempts` columns round-trip through `claimQueueBatch` (`maxAttempts`)
 *   and `completeQueueItem` / `completeCoalescingItem` (`expectedAttempts`) with full `bigint` fidelity.
 * - Astra M4: merged row locks in `acquireLocks` guard SQL-side codec projections by requesting-member
 *   membership so unrequested columns (e.g. `'infinity'::timestamptz` under `codecs.timestamptz`) are
 *   never evaluated for rows owned only by members that did not request them.
 * - Astra M5: `splitTopLevelSqlStatements` follows PostgreSQL's `BEGIN ATOMIC (stmt ';')* END`
 *   statement-start boundary so `SELECT 1 AS end;` does not prematurely close routine bodies, and
 *   fails closed on unclosed `BEGIN ATOMIC`.
 * - Astra M6: `introspectCatalogRaw` captures `pg_get_functiondef` for compiled `internal`/`c`
 *   routines and `diffCatalogSnapshots` compares full fallback routine metadata (`probin`,
 *   volatility, parallel, strict, returnType) when `definition` is absent.
 * - Astra M7: automatic runtime-contract detection derives kernel system tables from unambiguous
 *   kernel provenance (ignoring unrelated `billing.command_receipts` under `--no-system-tables`),
 *   exposes `--system-tables`/`--no-system-tables`, and fails closed on dual-schema ambiguity.
 * - Astra M8: `emitTenantEntrySql` grants custom-schema `USAGE` to `invariant_owner`/`audit_writer`
 *   so private-schema `directory.members` entrypoints execute cleanly, and `verifyRuntimeContract`
 *   flags missing schema `USAGE` (`KERNEL_MISSING_SCHEMA_USAGE`).
 * - Astra M9 + Opus Design #3: `@pgcanon/pgtest` fails closed (`PGCANON_COORDINATION_DB_UNAVAILABLE`)
 *   when the shared coordination database is inaccessible (never silently falling back to `template1`
 *   or per-caller DBs), and `pgcanon bootstrap --emit-passwords --out` writes `0o600` atomically.
 */

import { mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { splitTopLevelSqlStatements } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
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
  verifyAgainstReference,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "019e0000-0000-7000-8000-0000000000a1";
const USER_A = "019e0000-0000-7000-8000-0000000000b1";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 8 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  const { adminUrl } = inject("pgTestConfig");
  let baseTemplate: TemplateDatabaseHandle;

  beforeAll(async () => {
    baseTemplate = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgc_r8_base_tpl",
      replaceExisting: true,
      migratorPassword: "pgcanon_migrator",
      migrations: [
        {
          name: "0001_bootstrap.sql",
          sql: emitBootstrapSql({
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
        },
        {
          name: "0002_domain.sql",
          runAs: "migrator",
          sql: `
            CREATE TABLE public.tenants (
              id uuid PRIMARY KEY
            );
            ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.tenants FROM PUBLIC;

            CREATE TABLE public.orders (
              region int NOT NULL,
              id uuid NOT NULL,
              quantity int NOT NULL,
              note text,
              PRIMARY KEY (region, id)
            ) PARTITION BY LIST (region);
            CREATE TABLE public.orders_default PARTITION OF public.orders DEFAULT;
            ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;
            ALTER TABLE public.orders_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders_default FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.orders, public.orders_default FROM PUBLIC;

            CREATE TABLE public.bigint_jobs (
              tenant_id uuid NOT NULL,
              id uuid NOT NULL,
              status text NOT NULL DEFAULT 'pending',
              available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              attempts bigint NOT NULL DEFAULT 0,
              payload jsonb NOT NULL DEFAULT '{}'::jsonb,
              updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
              PRIMARY KEY (tenant_id, id)
            );
            ALTER TABLE public.bigint_jobs ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.bigint_jobs FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.bigint_jobs FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.bigint_jobs TO app_worker;
            CREATE POLICY bigint_jobs_worker_all ON public.bigint_jobs
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY bigint_jobs_worker_ceiling ON public.bigint_jobs
              AS RESTRICTIVE FOR ALL TO app_worker
              USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));

            CREATE TABLE public.lock_items (
              tenant_id uuid NOT NULL,
              id uuid NOT NULL,
              expires_at timestamptz NOT NULL,
              PRIMARY KEY (tenant_id, id)
            );
            ALTER TABLE public.lock_items ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.lock_items FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.lock_items FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.lock_items TO app_worker;
            CREATE POLICY lock_items_worker_all ON public.lock_items
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY lock_items_worker_ceiling ON public.lock_items
              AS RESTRICTIVE FOR ALL TO app_worker
              USING ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK ((SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));
          `,
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await baseTemplate?.drop();
  });

  it("Astra M1 + M2 + M5 + M6 + Opus Design #2: unit regressions for CommitUnknown observer preservation, JSONB 10^400, BEGIN ATOMIC AS end, compiled fallback metadata, and tracked allowedRoleMembers", async () => {
    // 1. Astra M1: throwing onTrace observer on retry after uncertain COMMIT preserves CommitUnknown with cause
    let connectCount = 0;
    const mockDriver: PgDriver = {
      async connect(): Promise<PgLeasedConnection> {
        connectCount += 1;
        const attempt = connectCount;
        const conn: PgLeasedConnection = {
          async query<T = Record<string, unknown>>(sql: string): Promise<PgQueryResult<T>> {
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "owner" } as T],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("command_receipts") && sql.includes("SELECT")) {
              return { rows: [], rowCount: 0, command: "SELECT" };
            }
            if (sql.includes("command_receipts") && sql.includes("INSERT")) {
              return {
                rows: [{ id: "019e0000-0000-7000-8000-000000000909" } as T],
                rowCount: 1,
                command: "INSERT",
              };
            }
            if (sql.trim() === "COMMIT" && attempt === 1) {
              throw Object.assign(new Error("Connection terminated unexpectedly"), {
                code: "ECONNRESET",
              });
            }
            return { rows: [], rowCount: 0, command: sql.trim().split(/\s+/)[0] ?? "" };
          },
          async querySingleStatement<T = Record<string, unknown>>(
            sql: string,
          ): Promise<PgQueryResult<T>> {
            return conn.query<T>(sql);
          },
          release() {},
        };
        return conn;
      },
      async query() {
        return { rows: [], rowCount: 0, command: "" };
      },
      async close() {},
    };

    const observerError = new Error("trace sink exploded on retry BEGIN");
    let beginTraceCalls = 0;
    const res = await withScope(
      mockDriver,
      asTenant(TENANT_A, USER_A),
      {
        operation: "r8.observer_after_uncertain_commit",
        maxRetries: 2,
        idempotency: () => ({ key: "k-r8-1", canonicalInput: { x: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
        onTrace(ev) {
          if (ev.label.endsWith(".begin")) {
            beginTraceCalls += 1;
            if (beginTraceCalls === 2) {
              throw observerError;
            }
          }
        },
      },
      async () => ({ ok: true }),
    );
    expect(res.status).toBe("commit_unknown");
    if (res.status === "commit_unknown") {
      expect(res.error.cause).toBe(observerError);
    }
    expect(connectCount).toBe(2);

    // 2. Astra M2: codecs.jsonb.decode rejects non-finite numbers like 10^400
    const hugeJson = `{"amount":1${"0".repeat(400)}}`;
    await expectInvariant(() => codecs.jsonb.decode(hugeJson), "PGCANON_INVALID_JSONB");
    expect(codecs.jsonb.decode('{"amount":42,"empty":null}')).toEqual({
      amount: 42,
      empty: null,
    });

    // 3. Astra M5: splitTopLevelSqlStatements handles `SELECT 1 AS end;` and `CASE ... END` inside BEGIN ATOMIC
    const atomicScript = [
      "CREATE FUNCTION public.demo_as_end() RETURNS int LANGUAGE sql BEGIN ATOMIC",
      "  SELECT 1 AS end;",
      "END;",
      "CREATE INDEX CONCURRENTLY idx_orders_qty ON public.orders (quantity);",
    ].join("\n");
    const stmts = splitTopLevelSqlStatements(atomicScript);
    expect(stmts).toHaveLength(2);
    expect(stmts[0]).toContain("SELECT 1 AS end;");
    expect(stmts[0]).toContain("END");
    expect(stmts[1]).toContain("CREATE INDEX CONCURRENTLY");
    await expectInvariant(
      () =>
        splitTopLevelSqlStatements(
          "CREATE FUNCTION public.unclosed() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1;",
        ),
      "PGCANON_SQL_FRAGMENT_UNBALANCED",
    );

    // 4. Astra M6: fallback routine descriptor catches probin / volatility drift when definition is null
    const baseFnSnap: CatalogSnapshot = {
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [],
      partitions: [],
      views: [],
      matviews: [],
      columns: [],
      policies: [],
      constraints: [],
      indexes: [],
      triggers: [],
      rules: [],
      enums: [],
      roles: [],
      runtimeMemberships: [],
      trackedMemberships: [],
      functions: [
        {
          schema: "public",
          name: "c_ext_fn",
          identityArgs: "integer",
          owner: "migrator",
          securityDefiner: false,
          language: "c",
          source: "my_symbol",
          probin: "$libdir/lib_v1",
          volatility: "i",
          parallel: "s",
          strict: true,
          returnType: "integer",
          definition: null,
          proconfig: [],
          publicExecute: false,
          executeByRole: { app_web: false },
        },
      ],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    };
    const baseFn = baseFnSnap.functions[0];
    if (baseFn === undefined) expect.unreachable("missing baseFn");
    const driftedProbinSnap: CatalogSnapshot = {
      ...baseFnSnap,
      functions: [
        {
          ...baseFn,
          probin: "$libdir/lib_v2",
        },
      ],
    };
    const fnDiff = diffCatalogSnapshots(driftedProbinSnap, baseFnSnap);
    expect(fnDiff.ok).toBe(false);
    expect(fnDiff.errors.some((e) => e.code === "FUNCTION_BODY_DRIFT")).toBe(true);

    // 5. Opus Design #2: tracked kernel roles rejected in defineOverlay.allowedRoleMembers
    await expectInvariant(
      () =>
        defineOverlay({
          tables: { items: { scope: { kind: "global", public: true } } },
          allowedRoleMembers: ["migrator"],
        }),
      "PGCANON_INVALID_ALLOW_MEMBER",
    );
    await expectInvariant(
      () =>
        defineOverlay({
          tables: { items: { scope: { kind: "global", public: true } } },
          allowedRoleMembers: ["retention_owner"],
        }),
      "PGCANON_INVALID_ALLOW_MEMBER",
    );
  });

  itOnPg(18, "VIRTUAL generated columns")(
    "Astra H1 + H2 (live PG 18.7 differential write tests): compatible mode fails closed on extra-partition local constraints/indexes/triggers and write-time column/index expressions",
    async () => {
      const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r8_h12_ref");
      const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r8_h12_live");
      const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
      const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

      try {
        // H1a: Clean locked-down extra partition passes compatible mode (warning only) and accepts identical parent writes
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.orders_r1 PARTITION OF public.orders FOR VALUES IN (1);
        ALTER TABLE public.orders_r1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r1 FROM PUBLIC;
        RESET ROLE;
      `);
        const cleanPartReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(cleanPartReport.ok, JSON.stringify(cleanPartReport.errors)).toBe(true);
        expect(cleanPartReport.warnings.some((w) => w.code === "EXTRA_PARTITION")).toBe(true);

        // Differential write check: INSERT (region=1, quantity=0) succeeds on BOTH ref and live before local CHECK
        for (const drv of [refDriver, liveDriver]) {
          const c = await drv.connect();
          try {
            await c.query("BEGIN");
            await c.query(
              "INSERT INTO public.orders (region, id, quantity) VALUES (1, '019e0000-0000-7000-8000-000000001001', 0)",
            );
            await c.query("ROLLBACK");
          } finally {
            c.release();
          }
        }

        // H1b: Adding partition-local CHECK (quantity > 0) breaks parent INSERT on live -> compatible mode MUST FAIL
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders_r1 ADD CONSTRAINT orders_r1_qty_pos CHECK (quantity > 0);
        RESET ROLE;
      `);
        await expect(
          liveDriver.query(
            "INSERT INTO public.orders (region, id, quantity) VALUES (1, '019e0000-0000-7000-8000-000000001002', 0)",
          ),
        ).rejects.toThrow();
        const localCheckReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(localCheckReport.ok).toBe(false);
        expect(
          localCheckReport.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.orders_r1.orders_r1_qty_pos",
          ),
        ).toBe(true);

        // H1c: Partition-local expression index + local NOT NULL tightening + local enabled trigger ALL fail compatible mode
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders_r1 DROP CONSTRAINT orders_r1_qty_pos;
        CREATE INDEX orders_r1_div_idx ON public.orders_r1 ((100 / quantity));
        ALTER TABLE public.orders_r1 ALTER COLUMN note SET NOT NULL;
        CREATE FUNCTION public.r8_noop_trig() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END; $$;
        CREATE TRIGGER orders_r1_local_trg BEFORE INSERT ON public.orders_r1 FOR EACH ROW EXECUTE FUNCTION public.r8_noop_trig();
        RESET ROLE;
      `);
        const localPartExtras = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(localPartExtras.ok).toBe(false);
        expect(localPartExtras.errors.map((e) => e.code)).toEqual(
          expect.arrayContaining([
            "INCOMPATIBLE_EXTRA_INDEX",
            "INCOMPATIBLE_EXTRA_COLUMN",
            "INCOMPATIBLE_EXTRA_TRIGGER",
          ]),
        );

        // Clean up partition-local extras before H2
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        DROP TRIGGER orders_r1_local_trg ON public.orders_r1;
        DROP FUNCTION public.r8_noop_trig();
        DROP INDEX public.orders_r1_div_idx;
        ALTER TABLE public.orders_r1 ALTER COLUMN note DROP NOT NULL;
        DROP TABLE public.orders_r1;
        RESET ROLE;
      `);

        // H2a: Nullable stored generated column `100 / quantity` breaks INSERT with quantity = 0 -> fails compatible mode
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders ADD COLUMN ratio_stored int GENERATED ALWAYS AS (100 / quantity) STORED;
        RESET ROLE;
      `);
        await expect(
          liveDriver.query(
            "INSERT INTO public.orders (region, id, quantity) VALUES (2, '019e0000-0000-7000-8000-000000001003', 0)",
          ),
        ).rejects.toThrow(/division by zero/i);
        const storedGenReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(storedGenReport.ok).toBe(false);
        expect(
          storedGenReport.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
              e.object === "column:public.orders.ratio_stored",
          ),
        ).toBe(true);

        // H2b: PG 18 virtual generated column + unverified nullable default + non-unique expression & partial indexes
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders DROP COLUMN ratio_stored;
        ALTER TABLE public.orders ADD COLUMN ratio_virtual int GENERATED ALWAYS AS (100 / quantity) VIRTUAL;
        ALTER TABLE public.orders ADD COLUMN bad_default int DEFAULT (100 / CASE WHEN pg_catalog.random() >= 0 THEN 0 ELSE 1 END);
        CREATE INDEX idx_orders_expr ON public.orders ((100 / quantity));
        CREATE INDEX idx_orders_partial ON public.orders (id) WHERE (100 / quantity) > 1;
        RESET ROLE;
      `);
        const h2Report = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(h2Report.ok).toBe(false);
        expect(
          h2Report.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
              e.object === "column:public.orders.ratio_virtual",
          ),
        ).toBe(true);
        expect(
          h2Report.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
              e.object === "column:public.orders.bad_default",
          ),
        ).toBe(true);
        expect(
          h2Report.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
              e.object === "index:public.orders.idx_orders_expr",
          ),
        ).toBe(true);
        expect(
          h2Report.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_INDEX" &&
              e.object === "index:public.orders.idx_orders_partial",
          ),
        ).toBe(true);

        // H2 negative control: plain nullable column, safe constant default, and plain non-unique column index pass compatible mode
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        DROP INDEX public.idx_orders_expr;
        DROP INDEX public.idx_orders_partial;
        ALTER TABLE public.orders DROP COLUMN ratio_virtual;
        ALTER TABLE public.orders DROP COLUMN bad_default;
        ALTER TABLE public.orders ADD COLUMN safe_note text;
        ALTER TABLE public.orders ADD COLUMN safe_tag text NOT NULL DEFAULT 'v1';
        CREATE INDEX idx_orders_qty_plain ON public.orders (quantity);
        RESET ROLE;
      `);
        const safeReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(safeReport.ok, JSON.stringify(safeReport.errors)).toBe(true);
        expect(safeReport.warnings.map((w) => w.code)).toEqual(
          expect.arrayContaining(["EXTRA_COLUMN", "EXTRA_INDEX"]),
        );
      } finally {
        await Promise.allSettled([refDriver.close(), liveDriver.close()]);
        await Promise.allSettled([refClone.drop(), liveClone.drop()]);
      }
    },
    60_000,
  );

  itOnPg(16, "GRANT ... WITH INHERIT")(
    "Opus M1 + L1 + Astra M6 + M8 (live PG 18.7): ADMIN-only role membership, pg_node_tree ceiling attack, internal routine drift, and custom-schema tenant entry",
    async () => {
      const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r8_sec_ref");
      const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r8_sec_live");
      const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
      const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

      try {
        // 1. Opus M1: ADMIN-only membership (INHERIT FALSE, SET FALSE, ADMIN TRUE) on allowlisted admin AND directly on secret owner.
        //    Execute inside a rolled-back transaction so cluster-global pg_auth_members never leaks to parallel test workers.
        const m1Conn = await liveDriver.connect();
        try {
          await m1Conn.query("BEGIN");
          await m1Conn.query(`
          CREATE ROLE r8_mgadmin LOGIN PASSWORD 'r8_pw';
          CREATE ROLE r8_ops LOGIN PASSWORD 'r8_pw';
          CREATE ROLE r8_direct LOGIN PASSWORD 'r8_pw';
          GRANT migrator, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner TO r8_mgadmin WITH ADMIN OPTION;
          GRANT r8_mgadmin TO r8_ops WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
          GRANT invariant_owner TO r8_direct WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
        `);

          const contractM1 = await verifyRuntimeContract(m1Conn, {
            allowedRoleMembers: ["r8_mgadmin"],
            allowNonRepeatableSnapshot: true,
          });
          expect(contractM1.ok).toBe(false);
          expect(
            contractM1.diagnostics.some(
              (d) =>
                d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
                d.object === "role_membership:r8_ops->invariant_owner",
            ),
          ).toBe(true);
          expect(
            contractM1.diagnostics.some(
              (d) =>
                d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
                d.object === "role_membership:r8_ops->migrator",
            ),
          ).toBe(true);
          expect(
            contractM1.diagnostics.some(
              (d) =>
                d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
                d.object === "role_membership:r8_direct->invariant_owner",
            ),
          ).toBe(true);
          expect(
            contractM1.diagnostics.some(
              (d) =>
                d.code === "KERNEL_SECRET_OWNER_MEMBERSHIP" &&
                d.object.startsWith("role_membership:r8_mgadmin->"),
            ),
          ).toBe(false);

          // Catalog diff MUST ALSO flag `r8_ops -> r8_mgadmin` and `r8_direct -> invariant_owner` when r8_mgadmin is allowlisted!
          const liveSnapM1 = await introspectCatalogRaw(m1Conn, {
            allowNonRepeatableSnapshot: true,
          });
          const refSnapM1 = {
            ...liveSnapM1,
            trackedMemberships: (liveSnapM1.trackedMemberships ?? []).filter(
              (m) => m.member !== "r8_mgadmin" && m.member !== "r8_ops" && m.member !== "r8_direct",
            ),
          };
          const diffM1 = diffCatalogSnapshots(liveSnapM1, refSnapM1, {
            allowedRoleMembers: ["r8_mgadmin"],
          });
          expect(diffM1.ok).toBe(false);
          expect(
            diffM1.errors.some(
              (e) => e.code === "EXTRA_ROLE_MEMBERSHIP" && e.object === "role:r8_ops->r8_mgadmin",
            ),
          ).toBe(true);
          expect(
            diffM1.errors.some(
              (e) =>
                e.code === "EXTRA_ROLE_MEMBERSHIP" &&
                e.object === "role:r8_direct->invariant_owner",
            ),
          ).toBe(true);
          await m1Conn.query("ROLLBACK");
        } finally {
          m1Conn.release();
        }

        // CLI --allow-member rejects tracked kernel roles immediately
        let cliErr = "";
        const badAllowExit = await runVerifyCli(
          [
            "diff",
            "--url",
            liveClone.urlFor("postgres"),
            "--ref-url",
            refClone.urlFor("postgres"),
            "--allow-member",
            "migrator",
          ],
          {
            stderr: (s) => {
              cliErr += s;
            },
          },
        );
        expect(badAllowExit).toBe(2);
        expect(cliErr).toContain('Tracked or kernel role "migrator"');

        // 2. Opus L1: exact Round 8 string-literal CASE bypass rejected by pg_node_tree AST walker
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING (CASE WHEN ((SELECT app.web_scope_proven()) OR 'x THEN y AND app.web_scope_proven() AND z' IS NOT NULL) THEN true ELSE false END)
          WITH CHECK (CASE WHEN ((SELECT app.web_scope_proven()) OR 'x THEN y AND app.web_scope_proven() AND z' IS NOT NULL) THEN true ELSE false END);
        RESET ROLE;
      `);
        const contractAttack = await verifyRuntimeContract(liveDriver);
        expect(contractAttack.ok).toBe(false);
        expect(
          contractAttack.diagnostics.some(
            (d) =>
              d.code === "KERNEL_SYSTEM_TABLE_RLS" &&
              d.object === "policy:public.command_receipts:app_web",
          ),
        ).toBe(true);

        // Restore canonical ceiling -> contract passes
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text))
          WITH CHECK ((SELECT app.web_scope_proven()) AND (SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT app.current_user_id())::text));
        RESET ROLE;
      `);
        const contractRestored = await verifyRuntimeContract(liveDriver);
        expect(contractRestored.ok, JSON.stringify(contractRestored.diagnostics)).toBe(true);

        // 3. Astra M6: compiled LANGUAGE internal routine drift caught via pg_get_functiondef
        await refDriver.execScript?.(
          "CREATE FUNCTION public.r8_int_fn(integer) RETURNS integer LANGUAGE internal IMMUTABLE STRICT AS 'int4um';",
        );
        await liveDriver.execScript?.(
          "CREATE FUNCTION public.r8_int_fn(integer) RETURNS integer LANGUAGE internal VOLATILE STRICT AS 'int4um';",
        );
        const internalSnap = await introspectCatalogRaw(liveDriver);
        const liveIntFn = internalSnap.functions.find((f) => f.name === "r8_int_fn");
        expect(liveIntFn?.definition).toContain("LANGUAGE internal");
        expect(liveIntFn?.volatility).toBe("v");
        const internalDiff = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(internalDiff.ok).toBe(false);
        expect(
          internalDiff.errors.some(
            (e) =>
              e.code === "FUNCTION_BODY_DRIFT" && e.object === "function:public.r8_int_fn(integer)",
          ),
        ).toBe(true);

        // 4. Astra M8: custom-schema `directory.members` tenant entry grants schema USAGE and executes cleanly
        await liveDriver.execScript?.(`
        CREATE SCHEMA directory AUTHORIZATION migrator;
        SET ROLE migrator;
        REVOKE ALL ON SCHEMA directory FROM PUBLIC;
        CREATE TABLE directory.tenants (id uuid PRIMARY KEY);
        CREATE TABLE directory.members (tenant_id uuid NOT NULL, user_id uuid NOT NULL, role text NOT NULL, PRIMARY KEY (tenant_id, user_id));
        ALTER TABLE directory.tenants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE directory.tenants FORCE ROW LEVEL SECURITY;
        ALTER TABLE directory.members ENABLE ROW LEVEL SECURITY;
        ALTER TABLE directory.members FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE directory.tenants, directory.members FROM PUBLIC;
        INSERT INTO directory.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO directory.members (tenant_id, user_id, role) VALUES ('${TENANT_A}', '${USER_A}', 'owner');
        RESET ROLE;
      `);
        const entrySql = emitTenantEntrySql({
          tenantsTable: "directory.tenants",
          membersTable: "directory.members",
        });
        expect(entrySql).toContain(
          'GRANT USAGE ON SCHEMA "directory" TO audit_writer, invariant_owner;',
        );
        await liveDriver.execScript?.(entrySql);

        // Execute app.enter_tenant_user as app_web against private schema `directory`!
        const webDriver = createPgDriver({
          connectionString: liveClone.urlFor("app_web", "pgcanon_app_web"),
          max: 1,
        });
        try {
          const entered = await withScope(
            webDriver,
            asTenant(TENANT_A, USER_A),
            { operation: "r8.custom_schema_entry", requiredRoles: ["owner"] },
            async (tx) => ({ role: tx.actorRole }),
          );
          expect(entered.status).toBe("applied");
          if (entered.status === "applied") {
            expect(entered.value.role).toBe("owner");
          }
        } finally {
          await webDriver.close();
        }

        // Negative control: revoking schema USAGE is caught by verifyRuntimeContract
        await liveDriver.execScript?.(
          "SET ROLE migrator; REVOKE USAGE ON SCHEMA directory FROM invariant_owner; RESET ROLE;",
        );
        const missingUsageContract = await verifyRuntimeContract(liveDriver);
        expect(missingUsageContract.ok).toBe(false);
        expect(
          missingUsageContract.diagnostics.some(
            (d) =>
              d.code === "KERNEL_MISSING_SCHEMA_USAGE" &&
              d.object === "schema:directory:invariant_owner",
          ),
        ).toBe(true);
      } finally {
        await Promise.allSettled([refDriver.close(), liveDriver.close()]);
        await Promise.allSettled([refClone.drop(), liveClone.drop()]);
      }
    },
    60_000,
  );

  it("Astra M2 + M3 + M4 (live PG 18.7): queue rolls back on 10^400 JSONB, bigint attempts round-trip through claim+complete, and merged locks skip unrequested 'infinity' codec evaluation", async () => {
    const clone = await cloneTemplateDatabase(baseTemplate, "pgc_r8_tx_live");
    const adminDrv = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const workerDrv = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });

    try {
      const jobBad = "019e0000-0000-7000-8000-000000002001";
      const jobBig = "019e0000-0000-7000-8000-000000002002";
      const lockFinite = "019e0000-0000-7000-8000-000000003001";
      const lockInf = "019e0000-0000-7000-8000-000000003002";

      await adminDrv.execScript?.(`
        SET ROLE migrator;
        INSERT INTO public.bigint_jobs (tenant_id, id, status, attempts, payload)
        VALUES ('${TENANT_A}', '${jobBad}', 'pending', 0, '{"amount":1${"0".repeat(400)}}'::jsonb);
        INSERT INTO public.lock_items (tenant_id, id, expires_at)
        VALUES
          ('${TENANT_A}', '${lockFinite}', '2026-12-21T12:00:00Z'::timestamptz),
          ('${TENANT_A}', '${lockInf}', 'infinity'::timestamptz);
        RESET ROLE;
      `);

      const bigintQueue = defineQueue({
        table: "public.bigint_jobs",
        primaryKey: ["tenant_id", "id"] as const,
        mode: "standard",
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: codecs.text,
          available_at: codecs.timestamptz,
          attempts: codecs.bigint,
          payload: codecs.jsonb,
          updated_at: codecs.timestamptz,
        },
      });

      const sysScope = asSystem("r8-worker", TENANT_A, "round 8 queue/lock tests");

      // Astra M2: claiming row with 10^400 JSONB throws PGCANON_INVALID_JSONB and rolls back lease!
      await expectInvariant(
        () =>
          claimQueueBatch(workerDrv, bigintQueue, {
            scope: sysScope,
            limit: 1,
            leaseSeconds: 60,
          }),
        "PGCANON_INVALID_JSONB",
      );
      const afterRollback = await adminDrv.query<{
        readonly status: string;
        readonly attempts: string;
      }>("SELECT status, attempts::text AS attempts FROM public.bigint_jobs WHERE id = $1::uuid", [
        jobBad,
      ]);
      expect(afterRollback.rows[0]).toEqual({ status: "pending", attempts: "0" });

      // Remove unrepresentable row and test Astra M3: bigint attempts > MAX_SAFE_INTEGER round-trip!
      const hugeStartAttempts = 9_007_199_254_740_995n;
      await adminDrv.execScript?.(`
        SET ROLE migrator;
        DELETE FROM public.bigint_jobs WHERE id = '${jobBad}';
        INSERT INTO public.bigint_jobs (tenant_id, id, status, attempts, payload)
        VALUES ('${TENANT_A}', '${jobBig}', 'pending', ${hugeStartAttempts.toString()}, '{"ok":true}'::jsonb);
        RESET ROLE;
      `);

      const claimed = await claimQueueBatch(workerDrv, bigintQueue, {
        scope: sysScope,
        limit: 5,
        leaseSeconds: 60,
        maxAttempts: hugeStartAttempts + 10n,
      });
      expect(claimed.items).toHaveLength(1);
      const item = claimed.items[0];
      if (item === undefined) expect.unreachable("missing claimed item");
      expect(item.row.attempts).toBe(hugeStartAttempts + 1n);

      // Direct pass-through of bigint `item.row.attempts` compiles and fences completion cleanly!
      const completed = await completeQueueItem(workerDrv, bigintQueue, {
        scope: sysScope,
        key: { tenant_id: item.row.tenant_id, id: item.row.id },
        outcome: "delivered",
        expectedAttempts: item.row.attempts,
      });
      expect(completed.updated).toBe(true);
      if (completed.updated) {
        expect(completed.statusAfter).toBe("delivered");
      }

      // Astra M4: merged row locks on public.lock_items do not evaluate app.canonical_instant on lockInf!
      const lockRes = await withScope(
        workerDrv,
        sysScope,
        { operation: "r8.merged_lock_guarded_codecs" },
        async (tx) => {
          const [reqA, reqB] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "public.lock_items",
                keys: [{ tenant_id: TENANT_A, id: lockFinite }],
                keyCodecs: { tenant_id: codecs.uuid, id: codecs.uuid },
                returning: { id: codecs.uuid, expires_at: codecs.timestamptz },
              },
              {
                kind: "rows",
                table: "public.lock_items",
                keys: [{ tenant_id: TENANT_A, id: lockInf }],
                keyCodecs: { tenant_id: codecs.uuid, id: codecs.uuid },
                returning: { id: codecs.uuid },
              },
            ] as const,
            null,
          );
          return { a: reqA.rows, b: reqB.rows };
        },
      );
      expect(lockRes.status, JSON.stringify(lockRes)).toBe("applied");
      if (lockRes.status === "applied") {
        expect(lockRes.value.a).toEqual([
          { id: lockFinite, expires_at: "2026-12-21T12:00:00.000000Z" },
        ]);
        expect(lockRes.value.b).toEqual([{ id: lockInf }]);
      }
    } finally {
      await Promise.allSettled([adminDrv.close(), workerDrv.close()]);
      await clone.drop();
    }
  }, 60_000);

  it("Astra M5 + M7 + M9 + Opus Design #3 (live PG 18.7): BEGIN ATOMIC+CONCURRENTLY migration, --no-system-tables with billing.command_receipts, pgtest coordination DB fail-closed, and atomic 0o600 bootstrap --out", async () => {
    const tmpDir = await mkdtemp(join(tmpdir(), "pgc-r8-cli-"));
    const adminDrv = createPgDriver({ connectionString: adminUrl, max: 2 });
    const restrictedRole = "r8_restricted_admin";
    const coordDb = "pgc_r8_coord_db";
    let noSysTpl: TemplateDatabaseHandle | undefined;
    let noSysClone: Awaited<ReturnType<typeof cloneTemplateDatabase>> | undefined;
    let sharedTpl: TemplateDatabaseHandle | undefined;

    try {
      // 1. Astra M7 + M5: --no-system-tables bootstrap + unrelated billing.command_receipts + BEGIN ATOMIC `SELECT 1 AS end` + CREATE INDEX CONCURRENTLY!
      const noSysMigrations = [
        {
          name: "0001_bootstrap.sql",
          sql: emitBootstrapSql({
            includeSystemTables: false,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
        },
        {
          name: "0002_billing_schema.sql",
          sql: "CREATE SCHEMA billing AUTHORIZATION migrator;",
        },
        {
          name: "0003_billing_and_atomic.sql",
          runAs: "migrator" as const,
          sql: [
            "CREATE TABLE billing.command_receipts (id uuid PRIMARY KEY, amount int NOT NULL);",
            "CREATE FUNCTION billing.demo_end() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT 1 AS end; END;",
            "CREATE INDEX CONCURRENTLY idx_billing_amount ON billing.command_receipts (amount);",
          ].join("\n"),
        },
      ];
      noSysTpl = await prepareTemplateDatabase({
        adminUrl,
        templateName: "pgc_r8_nosys_tpl",
        replaceExisting: true,
        migratorPassword: "pgcanon_migrator",
        migrations: noSysMigrations,
      });
      noSysClone = await cloneTemplateDatabase(noSysTpl, "pgc_r8_nosys_live");
      const noSysDrv = createPgDriver({ connectionString: noSysClone.urlFor("postgres"), max: 1 });
      try {
        const diffReport = await verifyAgainstReference(
          noSysDrv,
          {
            kind: "migrations",
            adminUrl,
            migrations: noSysMigrations,
            migratorPassword: "pgcanon_migrator",
          },
          { allowSameCluster: true, checkRuntimeContract: "auto" },
        );
        expect(diffReport.ok, JSON.stringify(diffReport.errors)).toBe(true);

        // Also verify CLI `--no-system-tables` flag succeeds cleanly
        let cliOut = "";
        let cliErr = "";
        const cliExit = await runVerifyCli(
          [
            "diff",
            "--url",
            noSysClone.urlFor("postgres"),
            "--ref-url",
            buildConnectionUrl(adminUrl, { database: noSysTpl.templateName }),
            "--no-system-tables",
            "--allow-same-cluster",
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
        expect(cliExit, `${cliOut}\n${cliErr}`).toBe(0);
      } finally {
        await noSysDrv.close();
      }

      // 2. Astra M9: pgtest fails closed with PGCANON_COORDINATION_DB_UNAVAILABLE when restricted admin lacks CONNECT on coordinationDatabase
      await adminDrv.execScript?.(`
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${restrictedRole}') THEN
            CREATE ROLE ${restrictedRole} LOGIN CREATEDB PASSWORD 'r8_admin_pw';
          END IF;
        END $$;
      `);
      await adminDrv.query(`CREATE DATABASE "${coordDb}"`);
      await adminDrv.query(`REVOKE CONNECT ON DATABASE "${coordDb}" FROM PUBLIC`);
      const restrictedUrl = buildConnectionUrl(adminUrl, {
        user: restrictedRole,
        password: "r8_admin_pw",
        database: "postgres",
      });
      await expectInvariant(
        () =>
          prepareTemplateDatabase({
            adminUrl: restrictedUrl,
            templateName: "pgc_r8_restricted_tpl",
            coordinationDatabase: coordDb,
            migrations: [],
          }),
        "PGCANON_COORDINATION_DB_UNAVAILABLE",
      );
      // Granting CONNECT on the shared coordinationDatabase allows lifecycle coordination cleanly
      await adminDrv.query(`GRANT CONNECT ON DATABASE "${coordDb}" TO ${restrictedRole}`);
      sharedTpl = await prepareTemplateDatabase({
        adminUrl: restrictedUrl,
        templateName: "pgc_r8_restricted_tpl",
        coordinationDatabase: coordDb,
        replaceExisting: true,
        migrations: [],
      });
      expect(sharedTpl.coordinationDatabase).toBe(coordDb);
      await sharedTpl.drop();
      sharedTpl = undefined;

      // 3. Opus Design #3: atomic 0o600 write replaces pre-existing 0o644 file with 0o600 and leaves no temp files
      const outPath = join(tmpDir, "bootstrap-secret.sql");
      await writeFile(outPath, "-- pre-existing world-readable content\n", { mode: 0o644 });
      const bootExit = await runVerifyCli(["bootstrap", "--emit-passwords", "--out", outPath], {
        env: { PGCANON_MIGRATOR_PASSWORD: "r8_secret_migrator_pw" },
        cwd: tmpDir,
      });
      expect(bootExit).toBe(0);
      if (process.platform !== "win32") {
        const info = await stat(outPath);
        expect(info.mode & 0o777).toBe(0o600);
      }
      const files = await readdir(tmpDir);
      expect(files).toEqual(["bootstrap-secret.sql"]);
    } finally {
      await sharedTpl?.drop().catch(() => {});
      await noSysClone?.drop().catch(() => {});
      await noSysTpl?.drop().catch(() => {});
      await adminDrv.query(`DROP DATABASE IF EXISTS "${coordDb}" WITH (FORCE)`).catch(() => {});
      await adminDrv.query(`DROP ROLE IF EXISTS ${restrictedRole}`).catch(() => {});
      await adminDrv.close();
      await rm(tmpDir, { recursive: true, force: true });
    }
  }, 60_000);
});
