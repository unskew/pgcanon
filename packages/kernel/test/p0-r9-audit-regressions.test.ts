/**
 * Core invariant: Round 9 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1: `withScope` preserves unresolved `CommitUnknown` (with `cause`) even when a
 *   subsequent retry observer or receipt decode throws a `PgCanonInvariantError`.
 * - Astra H2: `compatible` mode compares generation kind & canonical expression on live-only
 *   extra partitions of matched roots (catching `v * 2` vs `v * 3` silent data divergence).
 * - Astra H3: shared `executeSqlMigrationStep` verifies PostgreSQL idle transaction status
 *   (`SAVEPOINT` -> `25P01`) after every migration in both `@pgcanon/verify` and `@pgcanon/pgtest`,
 *   failing closed (`PGCANON_MIGRATION_UNCOMMITTED_TX`) on omitted `COMMIT`.
 * - Astra M1: `compatible` mode fails closed (`INCOMPATIBLE_EXTRA_SUBPARTITION`) on live-only
 *   sub-partitioned children lacking a complete leaf `DEFAULT` partition.
 * - Astra M2: `outputShape` / `shape.object` / `shape.array` fail closed
 *   (`PGCANON_WIRE_NULL_ENCODING`) when non-`jsonb` custom codecs return `null`/`undefined` from
 *   `toWire()`, preventing unreplayable or silently mutated receipts.
 * - Astra M3: `verifyOverlay` verifies `states.column` and `counterOnAnchor` tables/columns exist.
 * - Astra M4: shared `validateQueueColumnRoleDisjointness` keeps `defineOverlay`, `verifyOverlay`,
 *   and `queueFromOverlay` / `defineQueue` in exact agreement on queue column-role collisions.
 * - Astra M5: function fallback comparison preserves significant literal whitespace in `prosrc`.
 * - Astra M6 + Opus L3: `splitTopLevelSqlStatements` tracks parenthesis depth so multi-action
 *   `CREATE RULE ... DO ALSO (...; ...)` stays intact when replayed with `CREATE INDEX CONCURRENTLY`.
 * - Opus L1: `--no-system-tables` + `--ignore-schema public` can never hide tampered kernel
 *   `command_receipts`/`system_access_log` tables, and conflicting `--no-system-tables` fails closed
 *   with `KERNEL_SYSTEM_TABLES_PRESENT_CONFLICT`.
 * - Opus L2: foreign-table partitions (`relkind = 'f'`) are introspected and rejected with
 *   `FOREIGN_PARTITION` in both `exact` and `compatible` modes.
 * - Astra L1: array-valued bulk and merged lock keys bind in O(K) parameters via `unnest(...)::text[]`
 *   reconstruction (32,768 rows = 2 parameters) instead of exceeding PostgreSQL's 65,535 bind limit.
 * - Astra L2: `emitBootstrapSql({ createRoles: false, rotatePasswords: true })` fails closed
 *   with `PGCANON_CONFLICTING_BOOTSTRAP_OPTIONS`.
 */

import {
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  PgCanonInvariantError,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  shape,
} from "@pgcanon/core";
import { splitTopLevelSqlStatements } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { acquireLocks, compileOverlayLock, withScope } from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "019e0000-0000-7000-8000-0000000009a1";
const USER_A = "019e0000-0000-7000-8000-0000000009b1";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 9 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  const { adminUrl } = inject("pgTestConfig");
  let baseTemplate: TemplateDatabaseHandle;

  beforeAll(async () => {
    baseTemplate = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgc_r9_base_tpl",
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
            CREATE TABLE public.gen_orders (
              region int NOT NULL,
              id uuid NOT NULL,
              v int NOT NULL,
              doubled int GENERATED ALWAYS AS (v * 2) STORED,
              PRIMARY KEY (region, id)
            ) PARTITION BY LIST (region);
            CREATE TABLE public.gen_orders_default PARTITION OF public.gen_orders DEFAULT;
            ALTER TABLE public.gen_orders ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.gen_orders FORCE ROW LEVEL SECURITY;
            ALTER TABLE public.gen_orders_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.gen_orders_default FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.gen_orders, public.gen_orders_default FROM PUBLIC;

            CREATE TABLE public.tag_anchors (
              tenant_id uuid NOT NULL,
              tags text[] NOT NULL,
              label text NOT NULL,
              PRIMARY KEY (tenant_id, tags)
            );
            ALTER TABLE public.tag_anchors ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.tag_anchors FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.tag_anchors FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.tag_anchors TO app_worker;
            CREATE POLICY tag_anchors_worker_all ON public.tag_anchors
              AS PERMISSIVE FOR ALL TO app_worker
              USING (tenant_id = (SELECT app.current_tenant_id()))
              WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));
            CREATE POLICY tag_anchors_worker_ceiling ON public.tag_anchors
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

  it("Astra H1 + M2 + M3 + M4 + M5 + M6 + L1 + L2 + Opus L2/L3: pure unit regressions", async () => {
    // 1. Astra H1: retry observer throwing PgCanonInvariantError after uncertain COMMIT preserves CommitUnknown + cause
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
                rows: [{ id: "019e0000-0000-7000-8000-000000000999" } as T],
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

    const invariantErr = new PgCanonInvariantError(
      "PGCANON_CUSTOM_OBSERVER_INVARIANT",
      "observer invariant exploded on retry BEGIN",
    );
    let beginCount = 0;
    const h1Res = await withScope(
      mockDriver,
      asTenant(TENANT_A, USER_A),
      {
        operation: "r9.invariant_after_uncertain_commit",
        maxRetries: 2,
        idempotency: () => ({ key: "k-r9-h1", canonicalInput: { v: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
        onTrace(ev) {
          if (ev.label.endsWith(".begin")) {
            beginCount += 1;
            if (beginCount === 2) throw invariantErr;
          }
        },
      },
      async () => ({ ok: true }),
    );
    expect(h1Res.status).toBe("commit_unknown");
    if (h1Res.status === "commit_unknown") {
      expect(h1Res.error.cause).toBe(invariantErr);
    }
    expect(connectCount).toBe(2);

    // 2. Astra M2: custom codec returning null from toWire() fails closed across outputShape / shape.object / shape.array
    const nullWireCodec = defineCodec<"absent" | "present", string | null>({
      name: "r9_null_wire",
      pgType: "text",
      sqlExpr: (c) => `${c}::text`,
      sqlJsonExpr: (c) => c,
      decode: (raw) => (raw === "" ? "absent" : "present"),
      decodeJson: (raw) => (raw === null ? "absent" : "present"),
      encode: (v) => (v === "absent" ? "" : "present"),
      toWire: (v) => (v === "absent" ? null : "present"),
      fromWire: (w) => (w === null ? "absent" : "present"),
    });
    const reqShape = outputShape({ status: nullWireCodec });
    const nullShape = outputShape({ status: nullableField(nullWireCodec) });
    const nestedObj = shape.object({ status: nullWireCodec });
    const nestedArr = shape.array(nullWireCodec);
    await expectInvariant(
      () => reqShape.toWire({ status: "absent" }),
      "PGCANON_WIRE_NULL_ENCODING",
    );
    await expectInvariant(
      () => nullShape.toWire({ status: "absent" }),
      "PGCANON_WIRE_NULL_ENCODING",
    );
    await expectInvariant(
      () => nestedObj.toWire({ status: "absent" }),
      "PGCANON_WIRE_NULL_ENCODING",
    );
    await expectInvariant(() => nestedArr.toWire(["absent"]), "PGCANON_WIRE_NULL_ENCODING");
    // Negative control: nullableField SQL null & codecs.jsonb JSON null still round-trip cleanly
    expect(nullShape.fromWire(nullShape.toWire({ status: null }))).toEqual({ status: null });
    const jsonbShape = outputShape({ data: codecs.jsonb });
    expect(jsonbShape.fromWire(jsonbShape.toWire({ data: null }))).toEqual({ data: null });

    // 3. Astra M3 + M4: verifyOverlay catches nonexistent state/counter invariant columns & colliding queue roles
    await expectInvariant(
      () =>
        defineOverlay({
          tables: {
            dirty_q: {
              scope: { kind: "sink" },
              lifecycle: {
                kind: "queue",
                mode: "coalescing",
                revColumn: "gen",
                leaseEpochColumn: "gen",
              },
            },
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    const m34Overlay = defineOverlay({
      tables: {
        orders: { scope: { kind: "global", public: true } },
        queue_t: {
          scope: { kind: "sink" },
          lifecycle: {
            kind: "queue",
            mode: "coalescing",
            revColumn: "status",
          },
        },
      },
      invariants: [
        {
          kind: "states",
          table: "orders",
          column: "stauts",
          initial: ["open"],
          transitions: { open: ["closed"] },
          constraintName: "orders_status_chk",
          triggerName: "orders_status_trg",
        },
        {
          kind: "counterOnAnchor",
          name: "bad_counter",
          anchorTable: "orders",
          counterColumn: "nonexistent_cnt",
          sourceTable: "orders",
          ownerRole: "invariant_owner",
          triggerName: "orders_status_trg",
          constraintName: "orders_status_chk",
        },
      ],
    });
    const m34Snap: CatalogSnapshot = {
      serverVersionNum: 180_007,
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "public",
          name: "orders",
          owner: "migrator",
          isPartitioned: false,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
        },
        {
          schema: "public",
          name: "queue_t",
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
          table: "orders",
          name: "status",
          pgType: "text",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "queue_t",
          name: "status",
          pgType: "bigint",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
      ],
      policies: [],
      constraints: [
        {
          schema: "public",
          table: "orders",
          name: "orders_status_chk",
          type: "c",
          validated: true,
          enforced: true,
          deferrable: false,
          initDeferred: false,
          deleteAction: " ",
          columns: ["status"],
          refSchema: null,
          refTable: null,
          refColumns: [],
          definition: "CHECK (status IN ('open', 'closed'))",
        },
      ],
      indexes: [],
      triggers: [
        {
          schema: "public",
          table: "orders",
          name: "orders_status_trg",
          enabled: "O",
          deferrable: false,
          initDeferred: false,
          isConstraintTrigger: false,
          timing: "BEFORE",
          level: "ROW",
          events: ["UPDATE"],
          newTable: null,
          oldTable: null,
          functionName: "app.check_status",
        },
      ],
      rules: [],
      enums: [],
      roles: [],
      runtimeMemberships: [],
      trackedMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    };
    const ovReport = verifyOverlay(m34Snap, m34Overlay);
    expect(ovReport.ok).toBe(false);
    expect(
      ovReport.errors.some(
        (e) => e.code === "MISSING_OVERLAY_COLUMN" && e.object === "column:public.orders.stauts",
      ),
    ).toBe(true);
    expect(
      ovReport.errors.some(
        (e) =>
          e.code === "MISSING_OVERLAY_COLUMN" &&
          e.object === "column:public.orders.nonexistent_cnt",
      ),
    ).toBe(true);
    expect(
      ovReport.errors.some(
        (e) => e.code === "INVALID_QUEUE_COLUMN" && e.object === "table:public.queue_t",
      ),
    ).toBe(true);

    // 4. Astra M5: fallback function comparison preserves significant literal whitespace
    const fnRef: CatalogSnapshot = {
      ...m34Snap,
      tables: [],
      columns: [],
      constraints: [],
      triggers: [],
      functions: [
        {
          schema: "public",
          name: "greeting",
          identityArgs: "",
          owner: "migrator",
          securityDefiner: false,
          language: "sql",
          source: "SELECT 'hello world';",
          definition: null,
          proconfig: [],
          publicExecute: false,
          executeByRole: { app_web: false },
        },
      ],
    };
    const baseFnRef = fnRef.functions[0];
    if (baseFnRef === undefined) expect.unreachable("missing baseFnRef");
    const fnLive: CatalogSnapshot = {
      ...fnRef,
      functions: [
        {
          ...baseFnRef,
          source: "SELECT 'hello  world';",
        },
      ],
    };
    const fnSpaceDiff = diffCatalogSnapshots(fnLive, fnRef);
    expect(fnSpaceDiff.ok).toBe(false);
    expect(fnSpaceDiff.errors.some((e) => e.code === "FUNCTION_BODY_DRIFT")).toBe(true);

    // 5. Astra M6 + Opus L3: splitTopLevelSqlStatements keeps multi-action CREATE RULE intact
    const ruleSql = [
      "CREATE RULE audit_both AS ON INSERT TO public.orders DO ALSO (",
      "  INSERT INTO public.a VALUES (NEW.id);",
      "  INSERT INTO public.b VALUES (NEW.id)",
      ");",
      "CREATE INDEX CONCURRENTLY idx_orders_id ON public.orders (id);",
    ].join("\n");
    const splitRule = splitTopLevelSqlStatements(ruleSql);
    expect(splitRule).toHaveLength(2);
    expect(splitRule[0]).toContain("INSERT INTO public.a");
    expect(splitRule[0]).toContain("INSERT INTO public.b");
    expect(splitRule[1]).toContain("CREATE INDEX CONCURRENTLY");
    await expectInvariant(
      () => splitTopLevelSqlStatements("SELECT (1 + 2;"),
      "PGCANON_SQL_FRAGMENT_UNBALANCED",
    );
    await expectInvariant(
      () => splitTopLevelSqlStatements("SELECT 1);"),
      "PGCANON_SQL_FRAGMENT_UNBALANCED",
    );

    // 6. Opus L2 (synthetic snapshot): foreign partition rejected in BOTH exact and compatible mode
    const foreignLive: CatalogSnapshot = {
      ...m34Snap,
      tables: [
        {
          schema: "public",
          name: "orders",
          owner: "migrator",
          isPartitioned: true,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
        },
      ],
      partitions: [
        {
          schema: "public",
          name: "orders_exfil",
          owner: "migrator",
          parentSchema: "public",
          parentName: "orders",
          rlsEnabled: true,
          rlsForced: true,
          directAppGrants: [],
          hasPublicGrants: false,
          isForeign: true,
        },
      ],
    };
    const foreignRef: CatalogSnapshot = { ...foreignLive, partitions: [] };
    for (const mode of ["exact", "compatible"] as const) {
      const fDiff = diffCatalogSnapshots(foreignLive, foreignRef, { mode });
      expect(fDiff.ok).toBe(false);
      expect(fDiff.errors.some((e) => e.code === "FOREIGN_PARTITION")).toBe(true);
    }

    // 7. Astra L1: 32,768 array-valued composite lock keys compile with only 2 parameters (not 65,536!)
    const bigKeys = Array.from({ length: 32_768 }, (_, idx) => ({
      id: idx + 1,
      tags: [`t${idx}`],
    }));
    const compiled = compileOverlayLock({
      kind: "rows",
      table: "public.tag_anchors",
      keys: bigKeys,
      keyCodecs: { id: codecs.integer, tags: codecs.textArray },
      returning: { id: codecs.integer },
    });
    expect(compiled.params).toHaveLength(2);
    expect(compiled.sql).toContain("unnest($1::integer[], $2::text[])");
    expect(compiled.sql).toContain('t."tags" = _u."tags"::text[]');

    // 8. Astra L2: emitBootstrapSql rejects rotatePasswords: true with createRoles: false
    await expectInvariant(
      () =>
        emitBootstrapSql({
          createRoles: false,
          rotatePasswords: true,
          passwords: { migrator: "new_secret_pw" },
        }),
      "PGCANON_CONFLICTING_BOOTSTRAP_OPTIONS",
    );
  });

  itOnPg(16, "partition-local generated expressions")(
    "Astra H2 + M1 + L1 (live PG 18.7): extra-partition generated expression drift, incomplete sub-partition routing, and array-valued bulk/merged lock execution",
    async () => {
      const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r9_part_ref");
      const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r9_part_live");
      const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
      const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
      const workerDriver = createPgDriver({
        connectionString: liveClone.urlFor("app_worker", "pgcanon_app_worker"),
        max: 2,
      });

      try {
        // H2: live extra partition overrides stored generated expression from `v * 2` to `v * 3`
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.gen_orders_r1 (
          region int NOT NULL,
          id uuid NOT NULL,
          v int NOT NULL,
          doubled int GENERATED ALWAYS AS (v * 3) STORED,
          PRIMARY KEY (region, id)
        );
        ALTER TABLE public.gen_orders ATTACH PARTITION public.gen_orders_r1 FOR VALUES IN (1);
        ALTER TABLE public.gen_orders_r1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.gen_orders_r1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.gen_orders_r1 FROM PUBLIC;
        RESET ROLE;
      `);

        // Confirm live PG 18.7 actually writes 20 on ref vs 30 on live for identical INSERT!
        const refVal = await refDriver.query<{ readonly doubled: string }>(
          "INSERT INTO public.gen_orders (region, id, v) VALUES (1, '019e0000-0000-7000-8000-000000009001', 10) RETURNING doubled::text",
        );
        const liveVal = await liveDriver.query<{ readonly doubled: string }>(
          "INSERT INTO public.gen_orders (region, id, v) VALUES (1, '019e0000-0000-7000-8000-000000009001', 10) RETURNING doubled::text",
        );
        expect(refVal.rows[0]?.doubled).toBe("20");
        expect(liveVal.rows[0]?.doubled).toBe("30");

        const h2Diff = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(h2Diff.ok).toBe(false);
        expect(
          h2Diff.errors.some(
            (e) =>
              e.code === "COLUMN_DEFAULT_DRIFT" &&
              e.object === "column:public.gen_orders_r1.doubled",
          ),
        ).toBe(true);

        // M1: replace gen_orders_r1 with an empty sub-partitioned intermediate node -> compatible mode MUST FAIL
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.gen_orders_r1;
        CREATE TABLE public.gen_orders_r2 PARTITION OF public.gen_orders FOR VALUES IN (2) PARTITION BY RANGE (id);
        ALTER TABLE public.gen_orders_r2 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.gen_orders_r2 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.gen_orders_r2 FROM PUBLIC;
        RESET ROLE;
      `);
        const m1EmptyDiff = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(m1EmptyDiff.ok).toBe(false);
        expect(
          m1EmptyDiff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_SUBPARTITION" &&
              e.object === "partition:public.gen_orders_r2",
          ),
        ).toBe(true);

        // Adding a locked-down leaf DEFAULT child under gen_orders_r2 restores complete routing -> compatible passes!
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.gen_orders_r2_def PARTITION OF public.gen_orders_r2 DEFAULT;
        ALTER TABLE public.gen_orders_r2_def ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.gen_orders_r2_def FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.gen_orders_r2_def FROM PUBLIC;
        RESET ROLE;
      `);
        const m1CompleteDiff = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible", allowSameCluster: true, checkRuntimeContract: "never" },
        );
        expect(m1CompleteDiff.ok, JSON.stringify(m1CompleteDiff.errors)).toBe(true);

        // L1 live PG 18.7: execute bulk + merged acquireLocks with array-valued composite keys (`text[]`)
        await liveDriver.execScript?.(`
        SET ROLE migrator;
        INSERT INTO public.tag_anchors (tenant_id, tags, label) VALUES
          ('${TENANT_A}', ARRAY['alpha', 'beta'], 'row-ab'),
          ('${TENANT_A}', ARRAY['gamma'], 'row-g'),
          ('${TENANT_A}', ARRAY[]::text[], 'row-empty');
        RESET ROLE;
      `);
        const sysScope = asSystem("r9-worker", TENANT_A, "array key lock test");
        const locked = await withScope(
          workerDriver,
          sysScope,
          { operation: "r9.array_key_locks" },
          async (tx) => {
            const [a, b] = await acquireLocks(
              tx,
              [
                {
                  kind: "rows",
                  table: "public.tag_anchors",
                  keys: [
                    { tenant_id: TENANT_A, tags: ["alpha", "beta"] },
                    { tenant_id: TENANT_A, tags: [] },
                  ],
                  keyCodecs: { tenant_id: codecs.uuid, tags: codecs.textArray },
                  returning: { label: codecs.text },
                },
                {
                  kind: "rows",
                  table: "public.tag_anchors",
                  keys: [{ tenant_id: TENANT_A, tags: ["gamma"] }],
                  keyCodecs: { tenant_id: codecs.uuid, tags: codecs.textArray },
                  returning: { label: codecs.text },
                },
              ] as const,
              null,
            );
            return { a: a.rows, b: b.rows };
          },
        );
        expect(locked.status, JSON.stringify(locked)).toBe("applied");
        if (locked.status === "applied") {
          expect(locked.value.a.map((r) => r.label).sort()).toEqual(["row-ab", "row-empty"]);
          expect(locked.value.b.map((r) => r.label)).toEqual(["row-g"]);
        }
      } finally {
        await Promise.allSettled([refDriver.close(), liveDriver.close(), workerDriver.close()]);
        await Promise.allSettled([refClone.drop(), liveClone.drop()]);
      }
    },
    60_000,
  );

  it("Astra H3 + M6 + Opus L1 (live PG 18.7): uncommitted BEGIN fails both runners, multi-action RULE+CONCURRENTLY replays cleanly, and --no-system-tables cannot hide tampered command_receipts", async () => {
    const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r9_mig_ref");
    const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r9_mig_live");
    const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    let ruleTpl: TemplateDatabaseHandle | undefined;

    try {
      // 1. Astra H3: uncommitted BEGIN rejected by BOTH prepareTemplateDatabase and verifyAgainstReference
      const uncommittedMigrations = [
        {
          name: "0001_forgot_commit.sql",
          sql: "BEGIN; CREATE TABLE public.lost_on_disconnect (id int PRIMARY KEY);",
        },
      ];
      await expectInvariant(
        () =>
          prepareTemplateDatabase({
            adminUrl,
            templateName: "pgc_r9_uncommitted_tpl",
            replaceExisting: true,
            migrations: uncommittedMigrations,
          }),
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
      );
      await expectInvariant(
        () =>
          verifyAgainstReference(
            liveDriver,
            {
              kind: "migrations",
              adminUrl,
              migrations: uncommittedMigrations,
            },
            { allowSameCluster: true, checkRuntimeContract: "never" },
          ),
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
      );
      // Also rejected in statement-by-statement mode
      await expectInvariant(
        () =>
          prepareTemplateDatabase({
            adminUrl,
            templateName: "pgc_r9_uncommitted_stmt_tpl",
            replaceExisting: true,
            migrations: [
              {
                name: "0001_forgot_commit_stmt.sql",
                executionMode: "statement-by-statement",
                sql: "BEGIN; CREATE TABLE public.lost_stmt (id int PRIMARY KEY);",
              },
            ],
          }),
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
      );

      // 2. Astra M6 + Opus L3: multi-action CREATE RULE + CREATE INDEX CONCURRENTLY replays cleanly on live PG 18.7
      ruleTpl = await prepareTemplateDatabase({
        adminUrl,
        templateName: "pgc_r9_rule_tpl",
        replaceExisting: true,
        migrations: [
          {
            name: "0001_rule_and_concurrent.sql",
            sql: `
              CREATE TABLE public.r9_src (id int PRIMARY KEY);
              CREATE TABLE public.r9_a (id int);
              CREATE TABLE public.r9_b (id int);
              CREATE RULE r9_fanout AS ON INSERT TO public.r9_src DO ALSO (
                INSERT INTO public.r9_a VALUES (NEW.id);
                INSERT INTO public.r9_b VALUES (NEW.id)
              );
              CREATE INDEX CONCURRENTLY idx_r9_a_id ON public.r9_a (id);
            `,
          },
        ],
      });
      await ruleTpl.drop();
      ruleTpl = undefined;

      // 3. Opus L1: tampering with command_receipts CANNOT be hidden by `--no-system-tables --ignore-schema public`!
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        GRANT SELECT ON TABLE public.command_receipts TO PUBLIC;
        ALTER POLICY command_receipts_web_scope_ceiling ON public.command_receipts
          USING (true) WITH CHECK (true);
        RESET ROLE;
      `);
      let cliOut = "";
      let cliErr = "";
      const exitCode = await runVerifyCli(
        [
          "diff",
          "--url",
          liveClone.urlFor("postgres"),
          "--ref-url",
          refClone.urlFor("postgres"),
          "--no-system-tables",
          "--ignore-schema",
          "public",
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
      expect(exitCode, `${cliOut}\n${cliErr}`).toBe(1);
      expect(cliOut).toContain("POLICY_DRIFT");
      expect(cliOut).toContain("PUBLIC_TABLE_GRANT");
      expect(cliOut).toContain("KERNEL_SYSTEM_TABLES_PRESENT_CONFLICT");
    } finally {
      await ruleTpl?.drop().catch(() => {});
      await liveDriver.close();
      await Promise.allSettled([refClone.drop(), liveClone.drop()]);
    }
  }, 60_000);
});
