/**
 * Core invariant: Round 10 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit tests and live PG 18.7:
 * - Astra H1 + Opus Design #3: `withScope` preserves unresolved `CommitUnknown` (with `cause`)
 *   and destroys the connection even when a subsequent retry hits a database `PGC01`/`PGC02`
 *   security breach before receipt reconciliation.
 * - Astra H2: `compatible` mode compares inherited ROW trigger `tgenabled` states on live-only
 *   extra partitions and nested sub-partitions against their matched ancestor (`TRIGGER_ENABLED_DRIFT`).
 * - Astra M1: single shared `resolveOverlayTableKey` unifies table identity across `defineOverlay`,
 *   `verifyOverlay`, `validateOverlayLockOrder`, `planOverlayLockOrder`, `compileOverlayLock`, and
 *   `queueFromOverlay` (rejecting multi-schema ambiguity with `PGCANON_AMBIGUOUS_TABLE_REF`).
 * - Astra M2: `codecs.array(...)` separates PostgreSQL 1D dimensionality checks (`array_ndims > 1`)
 *   from custom `defineCodec` scalar wire representations so tuple/array-shaped custom wire values
 *   round-trip cleanly through arrays and receipts while built-in scalar arrays still reject 2D input.
 * - Astra M3 + Opus L2: `compareExtraPartitionsOfMatchedRoots` rejects expression-keyed sub-partitions
 *   (`pg_partitioned_table.partexprs IS NOT NULL`) even with a `DEFAULT` leaf, while accepting complete
 *   `HASH` modulus/remainder sub-partitions and rejecting incomplete `HASH` coverage.
 * - Astra M4: standalone `nextval(...)` defaults are no longer accepted as provably safe in
 *   `compatible` mode (`INCOMPATIBLE_EXTRA_COLUMN`), while `IDENTITY` columns remain accepted.
 * - Astra M5: shared `normalizeQueueMode` exhaustively rejects misspelled queue modes such as
 *   `"coalesing"` across `defineOverlay`, `verifyOverlay`, `defineQueue`, and `queueFromOverlay`.
 * - Astra M6: `CATALOG_SESSION_PIN_SQL` pins `quote_all_identifiers = 'off'` (and
 *   `standard_conforming_strings = 'on'`) so view/expression deparsing is session-independent.
 * - Astra M7: `pg_class.relispopulated` is introspected and unpopulated materialized views fail
 *   against populated references with `MATVIEW_NOT_POPULATED`.
 * - Opus L1 + Design #1: foreign tables (`relkind = 'f'`) and live-only local tables attached via
 *   `INHERITS` to a verified table (even from an ignored schema) fail closed with
 *   `FOREIGN_INHERITANCE_CHILD` / `INCOMPATIBLE_EXTRA_INHERITANCE_CHILD`.
 * - Astra L1: `ensurePg18Cluster` installs process exit/signal cleanup hooks before dispatching
 *   `pg_ctl start`.
 */

import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  asTenant,
  codecs,
  createPgDriver,
  defineCodec,
  isPgCanonInvariantError,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import { resolveOverlayTableKey } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { defineQueue, planOverlayLockOrder, queueFromOverlay, withScope } from "@pgcanon/tx";
import {
  defineOverlay,
  diffCatalogSnapshots,
  emitKernelBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const TENANT_A = "019e0000-0000-7000-8000-0000000010a1";
const USER_A = "019e0000-0000-7000-8000-0000000010b1";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 10 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  const { adminUrl } = inject("pgTestConfig");
  let baseTemplate: TemplateDatabaseHandle;

  beforeAll(async () => {
    baseTemplate = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgc_r10_base_tpl",
      replaceExisting: true,
      migratorPassword: "pgcanon_migrator",
      migrations: [
        {
          name: "0001_bootstrap_no_sys.sql",
          sql: emitKernelBootstrapSql({
            includeSystemTables: false,
            passwords: {
              migrator: "pgcanon_migrator",
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
            },
          }),
        },
        {
          name: "0002_domain.sql",
          sql: `
            SET ROLE migrator;

            CREATE TABLE public.tenants (
              id uuid PRIMARY KEY
            );
            CREATE TABLE public.users (
              id uuid PRIMARY KEY
            );
            CREATE TABLE public.tenant_members (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              user_id uuid NOT NULL REFERENCES public.users(id),
              role text NOT NULL,
              PRIMARY KEY (tenant_id, user_id)
            );

            CREATE TABLE public.accounts (
              tenant_id uuid NOT NULL REFERENCES public.tenants(id),
              id integer NOT NULL,
              balance integer NOT NULL DEFAULT 0,
              PRIMARY KEY (tenant_id, id)
            );
            ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.accounts FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON TABLE public.accounts TO app_web;
            CREATE POLICY accounts_web_ceiling ON public.accounts AS RESTRICTIVE FOR ALL TO app_web
              USING (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven())
              WITH CHECK (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id() AND app.web_scope_proven());
            CREATE POLICY accounts_web_access ON public.accounts AS PERMISSIVE FOR ALL TO app_web
              USING (true) WITH CHECK (true);

            -- Partitioned table with inherited BEFORE INSERT FOR EACH ROW trigger
            CREATE FUNCTION app.tag_order_row()
            RETURNS trigger
            LANGUAGE plpgsql
            SET search_path = pg_catalog, app, pg_temp
            AS $$
            BEGIN
              NEW.tag := COALESCE(NEW.tag, 'tagged');
              RETURN NEW;
            END;
            $$;
            REVOKE ALL ON FUNCTION app.tag_order_row() FROM PUBLIC;

            CREATE TABLE public.orders (
              region integer NOT NULL,
              id integer NOT NULL,
              amount integer NOT NULL DEFAULT 1,
              tag text,
              PRIMARY KEY (region, id, amount)
            ) PARTITION BY LIST (region);
            ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.orders FROM PUBLIC;
            CREATE TRIGGER trg_orders_tag
              BEFORE INSERT ON public.orders
              FOR EACH ROW EXECUTE FUNCTION app.tag_order_row();

            CREATE TABLE public.orders_default PARTITION OF public.orders DEFAULT;
            ALTER TABLE public.orders_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.orders_default FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.orders_default FROM PUBLIC;

            -- Partitioned table without PK so expression sub-partition keys can be tested live on PG 18.7
            CREATE TABLE public.events_log (
              region integer NOT NULL,
              amount integer NOT NULL DEFAULT 1
            ) PARTITION BY LIST (region);
            ALTER TABLE public.events_log ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.events_log FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.events_log FROM PUBLIC;
            CREATE TABLE public.events_log_default PARTITION OF public.events_log DEFAULT;
            ALTER TABLE public.events_log_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.events_log_default FORCE ROW LEVEL SECURITY;
            REVOKE ALL ON TABLE public.events_log_default FROM PUBLIC;

            -- View + materialized view for M6 and M7
            CREATE VIEW public.account_summary WITH (security_invoker = true) AS
              SELECT tenant_id, id, balance FROM public.accounts WHERE balance >= 0;
            REVOKE ALL ON TABLE public.account_summary FROM PUBLIC;

            CREATE MATERIALIZED VIEW public.account_rollup AS
              SELECT tenant_id, count(*)::bigint AS total_accounts
                FROM public.accounts
               GROUP BY tenant_id
            WITH DATA;
            REVOKE ALL ON TABLE public.account_rollup FROM PUBLIC;

            CREATE SEQUENCE public.job_seq;

            RESET ROLE;
          `,
        },
        {
          name: "0003_system_and_entry.sql",
          sql: [
            emitKernelBootstrapSql({
              createRoles: false,
              pinRoleSettings: false,
              managePublicSchema: false,
              includeSystemTables: true,
              tenantsTable: "public.tenants",
            }),
            emitTenantEntrySql({
              usersTable: "public.users",
              membersTable: "public.tenant_members",
            }),
          ].join("\n"),
        },
      ],
    });
  });

  afterAll(async () => {
    await baseTemplate.drop();
  });

  it("Astra M1 + M5 (unit): unifies strict defaultSchema overlay table-identity resolution and exhaustive queue-mode validation across @pgcanon/core, @pgcanon/tx, and @pgcanon/verify", async () => {
    // M1: Unqualified counterOnAnchor invariant targeting non-public schema tables WITHOUT
    // defaultSchema MUST fail closed (never silently fuzzy-match in verifyOverlay while
    // resolving to public.* in planOverlayLockOrder).
    await expectInvariant(
      () =>
        defineOverlay({
          tables: {
            "billing.totals": { scope: { kind: "tenant" } },
            "billing.events": { scope: { kind: "tenant" } },
          },
          invariants: [
            {
              kind: "counterOnAnchor",
              name: "billing_event_count",
              anchorTable: "totals",
              counterColumn: "event_count",
              sourceTable: "events",
              ownerRole: "invariant_owner",
              constraintName: "totals_count_nonneg",
              triggerName: "trg_billing_event_count",
              readPredicateSql: "event_count >= 0",
              recomputeSql: "SELECT 0",
            },
          ],
        }),
      "PGCANON_UNKNOWN_TABLE",
    );

    // Explicitly schema-qualified invariants (or matching defaultSchema: "billing") resolve identically
    // across defineOverlay, verifyOverlay, planOverlayLockOrder, and queueFromOverlay.
    const billingOverlay = defineOverlay({
      defaultSchema: "billing",
      tables: {
        totals: { scope: { kind: "tenant" } },
        events: { scope: { kind: "tenant" } },
        jobs: {
          scope: { kind: "tenant" },
          lifecycle: { kind: "queue", mode: "appendOnly", claimable: true },
        },
      },
      invariants: [
        {
          kind: "counterOnAnchor",
          name: "billing_event_count",
          anchorTable: "totals",
          counterColumn: "event_count",
          sourceTable: "events",
          ownerRole: "invariant_owner",
          constraintName: "totals_count_nonneg",
          triggerName: "trg_billing_event_count",
          readPredicateSql: "event_count >= 0",
          recomputeSql: "SELECT 0",
        },
      ],
    });

    expect(resolveOverlayTableKey("totals", "billing")).toBe("billing.totals");
    expect(resolveOverlayTableKey("totals", "public")).toBe("public.totals");

    // planOverlayLockOrder MUST place billing.totals (anchor) before billing.events (source)
    // whether requests are schema-qualified or unqualified under defaultSchema: "billing"
    const plannedQualified = planOverlayLockOrder(
      [
        {
          kind: "rows",
          table: "billing.events",
          keys: [{ id: 1 }],
          keyCodecs: { id: codecs.integer },
        },
        {
          kind: "rows",
          table: "billing.totals",
          keys: [{ id: 1 }],
          keyCodecs: { id: codecs.integer },
        },
      ],
      billingOverlay,
    );
    expect(
      plannedQualified.map((p) => (p.lock.kind === "rows" ? p.lock.table : p.lock.key)),
    ).toEqual(["billing.totals", "billing.events"]);

    const plannedUnqualified = planOverlayLockOrder(
      [
        { kind: "rows", table: "events", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
        { kind: "rows", table: "totals", keys: [{ id: 1 }], keyCodecs: { id: codecs.integer } },
      ],
      billingOverlay,
    );
    expect(
      plannedUnqualified.map((p) => (p.lock.kind === "rows" ? p.lock.table : p.lock.key)),
    ).toEqual(["totals", "events"]);

    // Contradictory explicit lockOrder MUST be rejected at defineOverlay AND planOverlayLockOrder
    await expectInvariant(
      () =>
        defineOverlay({
          defaultSchema: "billing",
          tables: {
            totals: { scope: { kind: "tenant" } },
            events: { scope: { kind: "tenant" } },
          },
          lockOrder: [["billing.events", "billing.totals"]],
          invariants: [
            {
              kind: "counterOnAnchor",
              name: "billing_event_count",
              anchorTable: "totals",
              counterColumn: "event_count",
              sourceTable: "events",
              ownerRole: "invariant_owner",
              constraintName: "totals_count_nonneg",
              triggerName: "trg_billing_event_count",
              readPredicateSql: "event_count >= 0",
              recomputeSql: "SELECT 0",
            },
          ],
        }),
      "PGCANON_LOCK_ORDER_CONFLICT",
    );

    // Even a hand-crafted overlay with unqualified non-public invariant names fails in BOTH
    // planOverlayLockOrder (PGCANON_UNKNOWN_TABLE) and verifyOverlay (MISSING_INVARIANT_TABLE)
    const mismatchedHandcraftedOverlay = {
      spec: {
        tables: {
          "billing.totals": { scope: { kind: "tenant" as const } },
          "billing.events": { scope: { kind: "tenant" as const } },
        },
        invariants: [
          {
            kind: "counterOnAnchor" as const,
            name: "billing_event_count",
            anchorTable: "totals",
            counterColumn: "event_count",
            sourceTable: "events",
            ownerRole: "invariant_owner" as const,
            constraintName: "totals_count_nonneg",
            triggerName: "trg_billing_event_count",
            readPredicateSql: "event_count >= 0",
            recomputeSql: "SELECT 0",
          },
        ],
      },
      tables: new Map([
        ["billing.totals", { scope: { kind: "tenant" as const } }],
        ["billing.events", { scope: { kind: "tenant" as const } }],
      ]),
      ignoreTables: new Set<string>(),
      ignoreOverlayTables: new Set<string>(),
      ignoreSchemas: new Set<string>(),
    };
    await expectInvariant(
      () => planOverlayLockOrder([], mismatchedHandcraftedOverlay),
      "PGCANON_UNKNOWN_TABLE",
    );
    const billingSnap = {
      schemas: ["billing"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "billing",
          name: "totals",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
        {
          schema: "billing",
          name: "events",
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
    const mismatchVerify = verifyOverlay(billingSnap, mismatchedHandcraftedOverlay);
    expect(mismatchVerify.ok).toBe(false);
    expect(mismatchVerify.errors.some((e) => e.code === "MISSING_INVARIANT_TABLE")).toBe(true);

    // queueFromOverlay resolves unqualified queue strictly against defaultSchema ("billing") + normalizes legacy "appendOnly"
    const derivedQueue = queueFromOverlay(billingOverlay, "jobs", {
      primaryKey: ["id"],
      columns: { id: codecs.uuid, status: codecs.text },
    });
    expect(derivedQueue.schema).toBe("billing");
    expect(derivedQueue.name).toBe("jobs");
    expect(derivedQueue.lifecycle.mode).toBe("standard");

    // M5: Misspelled queue mode "coalesing" MUST fail closed everywhere
    await expectInvariant(
      () =>
        defineOverlay({
          tables: {
            outbox: {
              scope: { kind: "tenant" },
              lifecycle: { kind: "queue", mode: "coalesing" } as never,
            },
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    await expectInvariant(
      () =>
        defineQueue({
          table: "outbox",
          primaryKey: ["id"],
          columns: { id: codecs.uuid, status: codecs.text },
          mode: "coalesing" as never,
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    // Even a hand-crafted overlay object bypassing defineOverlay must fail closed in queueFromOverlay
    const forgedOverlay = {
      spec: {
        tables: {
          "public.outbox": {
            scope: { kind: "tenant" as const },
            lifecycle: { kind: "queue" as const, mode: "coalesing" as never },
          },
        },
      },
      tables: new Map([
        [
          "public.outbox",
          {
            scope: { kind: "tenant" as const },
            lifecycle: { kind: "queue" as const, mode: "coalesing" as never },
          },
        ],
      ]),
      ignoreTables: new Set<string>(),
      ignoreOverlayTables: new Set<string>(),
      ignoreSchemas: new Set<string>(),
    };
    await expectInvariant(
      () =>
        queueFromOverlay(forgedOverlay, "outbox", {
          primaryKey: ["id"],
          columns: { id: codecs.uuid, status: codecs.text },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    // And verifyOverlay emits INVALID_QUEUE_MODE for a hand-crafted overlay
    const minimalSnap = {
      schemas: ["public"],
      runtimeRoles: ["app_web"],
      tables: [
        {
          schema: "public",
          name: "outbox",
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
      columns: [
        {
          schema: "public",
          table: "outbox",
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
    const overlayReport = verifyOverlay(minimalSnap, forgedOverlay);
    expect(overlayReport.ok).toBe(false);
    expect(overlayReport.errors.some((e) => e.code === "INVALID_QUEUE_MODE")).toBe(true);
  });

  it("Astra M2 (unit + live PG 18.7): codecs.array supports custom scalar codecs with tuple/array wire representations while still rejecting SQL 2D arrays and built-in nested arrays", async () => {
    const tupleTextCodec = defineCodec<string, readonly [string]>({
      name: "tuple_text",
      pgType: "text",
      sqlExpr: (c) => c,
      sqlJsonExpr: (c) => `pg_catalog.json_build_array(${c})`,
      decode: (raw) => raw,
      decodeJson: (raw) => {
        if (!Array.isArray(raw) || raw.length !== 1 || typeof raw[0] !== "string") {
          throw new Error(`Invalid tuple_text JSON: ${JSON.stringify(raw)}`);
        }
        return raw[0];
      },
      encode: (v) => v,
      toWire: (v) => [v] as const,
      fromWire: (w) => {
        if (!Array.isArray(w) || w.length !== 1 || typeof w[0] !== "string") {
          throw new Error(`Invalid tuple_text wire: ${JSON.stringify(w)}`);
        }
        return w[0];
      },
    });

    const arrCodec = codecs.array(tupleTextCodec);
    const shapeSpec = outputShape({ items: arrCodec });
    const wire = shapeSpec.toWire({ items: ["alpha", "beta"] });
    expect(wire).toEqual({ items: [["alpha"], ["beta"]] });
    const roundTripped = shapeSpec.fromWire(JSON.parse(JSON.stringify(wire)));
    expect(roundTripped).toEqual({ items: ["alpha", "beta"] });
    expect(arrCodec.encode(["alpha", "beta"])).toBe('{"alpha","beta"}');

    // Built-in scalar arrays MUST still reject 2D arrays
    await expectInvariant(
      () => codecs.array(codecs.text).fromWire([["a"]]),
      "PGCANON_MULTIDIM_ARRAY",
    );
    await expectInvariant(
      () => codecs.array(codecs.bigint).fromWire([["1"]]),
      "PGCANON_MULTIDIM_ARRAY",
    );

    // Live PG 18.7 verification: 1D text[] decodes cleanly, 2D text[][] fails with PGCANON_MULTIDIM_ARRAY
    const clone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_m2");
    const driver = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    try {
      const okRes = await driver.query<{ readonly v: string }>(
        `SELECT ${arrCodec.sqlExpr("ARRAY['alpha','beta']::text[]")} AS v`,
      );
      expect(arrCodec.decode(okRes.rows[0]?.v ?? "")).toEqual(["alpha", "beta"]);

      const badRes = await driver.query<{ readonly v: string }>(
        `SELECT ${arrCodec.sqlExpr("ARRAY[['a'],['b']]::text[][]")} AS v`,
      );
      await expectInvariant(
        () => arrCodec.decode(badRes.rows[0]?.v ?? ""),
        "PGCANON_MULTIDIM_ARRAY",
      );
    } finally {
      await driver.close();
      await clone.drop();
    }
  });

  it("Astra H1 (live PG 18.7): preserves CommitUnknown (with cause) and destroys connection when retry after uncertain COMMIT hits a DB-originated PGC01 security breach", async () => {
    const clone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_h1");
    const adminDriver = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const realWebDriver = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 2,
    });

    try {
      await adminDriver.execScript?.(`
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.users (id) VALUES ('${USER_A}');
        INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ('${TENANT_A}', '${USER_A}', 'admin');
      `);

      let connectCount = 0;
      const destroyedFlags: boolean[] = [];

      const faultDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const lease = await realWebDriver.connect();
          const attemptIdx = connectCount;
          connectCount += 1;
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              // Attempt 0: execute COMMIT on real PG 18.7, then simulate socket drop after COMMIT.
              if (attemptIdx === 0 && sql.trim() === "COMMIT") {
                await lease.query(sql, params);
                const dropErr = Object.assign(new Error("Connection terminated unexpectedly"), {
                  code: "ECONNRESET",
                });
                throw dropErr;
              }
              // Attempt 1: after scope entry succeeds, trigger a real PostgreSQL PGC01 breach
              // (re-entering web scope in the same transaction) before receipt reconciliation.
              if (attemptIdx === 1 && sql.includes("command_receipts")) {
                await lease.query("SELECT app.enter_tenant_user($1::uuid, $2::uuid)", [
                  TENANT_A,
                  USER_A,
                ]);
              }
              return lease.query<TRow>(sql, params);
            },
            release(destroy?: boolean): void {
              destroyedFlags.push(destroy === true);
              lease.release(destroy);
            },
          };
        },
        query: realWebDriver.query.bind(realWebDriver),
        close: async () => {},
      };

      const res = await withScope(
        faultDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r10_h1_commit_then_breach",
          maxRetries: 2,
          output: outputShape({ id: codecs.integer }),
          idempotency: () => ({ key: "idem-r10-h1", canonicalInput: { id: 42 } }),
        },
        async (tx) => {
          await tx.query(
            "INSERT INTO public.accounts (tenant_id, id, balance) VALUES ($1::uuid, 42, 500)",
            [TENANT_A],
          );
          return { id: 42 };
        },
      );

      expect(res.status).toBe("rejected");
      if (res.status === "rejected") {
        expect(res.reason.kind).toBe("CommitUnknown");
        if (res.reason.kind === "CommitUnknown") {
          expect(isPgCanonInvariantError(res.reason.cause)).toBe(true);
          if (isPgCanonInvariantError(res.reason.cause)) {
            expect(res.reason.cause.code).toBe("PGC01");
          }
        }
      }
      // Both the dropped-COMMIT connection AND the PGC01-breached retry connection MUST be destroyed
      expect(destroyedFlags).toEqual([true, true]);

      // Confirm attempt 0 really DID commit on PostgreSQL 18.7 (proving why throwing would lose truth!)
      const checkRow = await adminDriver.query<{ readonly balance: string }>(
        "SELECT balance::text FROM public.accounts WHERE id = 42",
      );
      expect(checkRow.rows[0]?.balance).toBe("500");

      // Negative control: PGC01 breach WITHOUT prior uncertain commit MUST still throw PGCANON_SECURITY_BREACH
      await expectInvariant(
        () =>
          withScope(
            realWebDriver,
            asTenant(TENANT_A, USER_A),
            { operation: "r10_h1_direct_breach" },
            async (tx) => {
              await tx.query("SELECT app.enter_tenant_user($1::uuid, $2::uuid)", [
                TENANT_A,
                USER_A,
              ]);
              return true;
            },
          ),
        "PGC01",
      );
    } finally {
      await realWebDriver.close();
      await adminDriver.close();
      await clone.drop();
    }
  });

  it("Astra H2 + M3 + Opus L2 (live PG 18.7): verifies inherited partition triggers, complete vs incomplete HASH sub-partitions, and expression-keyed sub-partitions", async () => {
    const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_part_ref");
    const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_part_live");
    const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

    try {
      // 1. Positive control: locked-down direct partition + complete HASH sub-partition pass compatible mode
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.orders_r1 PARTITION OF public.orders FOR VALUES IN (1);
        ALTER TABLE public.orders_r1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r1 FROM PUBLIC;

        CREATE TABLE public.orders_r2 PARTITION OF public.orders FOR VALUES IN (2) PARTITION BY HASH (id);
        ALTER TABLE public.orders_r2 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r2 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r2 FROM PUBLIC;

        CREATE TABLE public.orders_r2_h0 PARTITION OF public.orders_r2 FOR VALUES WITH (modulus 2, remainder 0);
        ALTER TABLE public.orders_r2_h0 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r2_h0 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r2_h0 FROM PUBLIC;

        CREATE TABLE public.orders_r2_h1 PARTITION OF public.orders_r2 FOR VALUES WITH (modulus 2, remainder 1);
        ALTER TABLE public.orders_r2_h1 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_r2_h1 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_r2_h1 FROM PUBLIC;
        RESET ROLE;
      `);

      const okHashReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(okHashReport.ok, JSON.stringify(okHashReport.errors)).toBe(true);
      expect(okHashReport.warnings.some((w) => w.code === "EXTRA_PARTITION")).toBe(true);

      // 2. Astra H2 (direct partition): disabling inherited ROW trigger on orders_r1 MUST fail compatible mode
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders_r1 DISABLE TRIGGER trg_orders_tag;
        RESET ROLE;
      `);
      const disabledDirect = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(disabledDirect.ok).toBe(false);
      expect(
        disabledDirect.errors.some(
          (e) =>
            e.code === "TRIGGER_ENABLED_DRIFT" &&
            e.object === "trigger:public.orders_r1.trg_orders_tag",
        ),
      ).toBe(true);

      // Re-enable on orders_r1, disable on nested grandchild orders_r2_h1 -> MUST fail too
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.orders_r1 ENABLE TRIGGER trg_orders_tag;
        ALTER TABLE public.orders_r2_h1 DISABLE TRIGGER trg_orders_tag;
        RESET ROLE;
      `);
      const disabledNested = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(disabledNested.ok).toBe(false);
      expect(
        disabledNested.errors.some(
          (e) =>
            e.code === "TRIGGER_ENABLED_DRIFT" &&
            e.object === "trigger:public.orders_r2_h1.trg_orders_tag",
        ),
      ).toBe(true);

      // 3. Opus L2 negative control: dropping remainder 1 leaf makes HASH sub-partition incomplete
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.orders_r2_h1;
        RESET ROLE;
      `);
      const incompleteHash = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(incompleteHash.ok).toBe(false);
      const hashErr = incompleteHash.errors.find(
        (e) =>
          e.code === "INCOMPATIBLE_EXTRA_SUBPARTITION" && e.object === "partition:public.orders_r2",
      );
      expect(hashErr).toBeDefined();
      expect(hashErr?.remediationSql).not.toContain("DEFAULT leaf");

      // 4. Astra M3: expression-keyed sub-partition WITH a DEFAULT leaf MUST fail compatible mode
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.orders_r2;
        CREATE TABLE public.events_log_r3 PARTITION OF public.events_log FOR VALUES IN (3)
          PARTITION BY LIST ((10 / amount));
        ALTER TABLE public.events_log_r3 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_log_r3 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.events_log_r3 FROM PUBLIC;

        CREATE TABLE public.events_log_r3_def PARTITION OF public.events_log_r3 DEFAULT;
        ALTER TABLE public.events_log_r3_def ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.events_log_r3_def FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.events_log_r3_def FROM PUBLIC;
        RESET ROLE;
      `);
      const exprSubpart = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(exprSubpart.ok).toBe(false);
      expect(
        exprSubpart.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_SUBPARTITION" &&
            e.object === "partition:public.events_log_r3",
        ),
      ).toBe(true);
    } finally {
      await liveDriver.close();
      await refDriver.close();
      await liveClone.drop();
      await refClone.drop();
    }
  });

  it("Astra M4 + M6 + M7 + Opus L1 + Design #1 (live PG 18.7): rejects nextval defaults, pins quote_all_identifiers, checks matview relispopulated, and rejects foreign & local INHERITS children", async () => {
    const refClone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_cat_ref");
    const liveClone = await cloneTemplateDatabase(baseTemplate, "pgc_r10_cat_live");
    const refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
    const liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

    try {
      // M6: Opposing session quote_all_identifiers settings MUST produce identical snapshots
      const cRef = await refDriver.connect();
      const cLive = await liveDriver.connect();
      try {
        await cRef.query("SET quote_all_identifiers = off");
        await cLive.query("SET quote_all_identifiers = on");
        const snapRef = await introspectCatalogRaw(cRef);
        const snapLive = await introspectCatalogRaw(cLive);
        const m6Diff = diffCatalogSnapshots(snapLive, snapRef, { mode: "exact" });
        expect(m6Diff.ok, JSON.stringify(m6Diff.errors)).toBe(true);
        expect(m6Diff.diagnostics).toHaveLength(0);
      } finally {
        cRef.release(true);
        cLive.release(true);
      }

      // M4: IDENTITY passes compatible mode, whereas DEFAULT nextval(...) fails closed
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.accounts ADD COLUMN ident_no bigint GENERATED BY DEFAULT AS IDENTITY;
        RESET ROLE;
      `);
      const identityReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(identityReport.ok, JSON.stringify(identityReport.errors)).toBe(true);

      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.accounts ADD COLUMN seq_no bigint DEFAULT pg_catalog.nextval('public.job_seq'::regclass);
        RESET ROLE;
      `);
      const nextvalReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "compatible", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(nextvalReport.ok).toBe(false);
      expect(
        nextvalReport.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.accounts.seq_no",
        ),
      ).toBe(true);
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.accounts DROP COLUMN seq_no, DROP COLUMN ident_no;
        RESET ROLE;
      `);

      // M7: Unpopulated materialized view (WITH NO DATA) fails against populated reference
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        REFRESH MATERIALIZED VIEW public.account_rollup WITH NO DATA;
        RESET ROLE;
      `);
      const unpopReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(unpopReport.ok).toBe(false);
      expect(
        unpopReport.errors.some(
          (e) => e.code === "MATVIEW_NOT_POPULATED" && e.object === "matview:public.account_rollup",
        ),
      ).toBe(true);
      await liveDriver.execScript?.(`
        SET ROLE migrator;
        REFRESH MATERIALIZED VIEW public.account_rollup WITH DATA;
        RESET ROLE;
      `);

      // Positive control for M7: populated live vs WITH NO DATA reference passes (live is scannable)
      await refDriver.execScript?.(`
        SET ROLE migrator;
        REFRESH MATERIALIZED VIEW public.account_rollup WITH NO DATA;
        RESET ROLE;
      `);
      const popOverUnpopRef = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: false },
      );
      expect(popOverUnpopRef.ok, JSON.stringify(popOverUnpopRef.errors)).toBe(true);
      await refDriver.execScript?.(`
        SET ROLE migrator;
        REFRESH MATERIALIZED VIEW public.account_rollup WITH DATA;
        RESET ROLE;
      `);

      // Opus Design #1: locked-down extra local INHERITS child (even in ignored schema) fails closed
      await liveDriver.execScript?.(`
        CREATE SCHEMA staging AUTHORIZATION migrator;
        SET ROLE migrator;
        CREATE TABLE staging.accounts_shadow () INHERITS (public.accounts);
        ALTER TABLE staging.accounts_shadow ENABLE ROW LEVEL SECURITY;
        ALTER TABLE staging.accounts_shadow FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE staging.accounts_shadow FROM PUBLIC;
        RESET ROLE;
      `);
      const localInheritReport = await verifyAgainstReference(
        liveDriver,
        { kind: "driver", driver: refDriver },
        {
          mode: "compatible",
          ignoreSchemas: ["staging"],
          allowSameCluster: true,
          checkRuntimeContract: false,
        },
      );
      expect(localInheritReport.ok).toBe(false);
      expect(
        localInheritReport.errors.some(
          (e) =>
            e.code === "INCOMPATIBLE_EXTRA_INHERITANCE_CHILD" &&
            e.object === "table:staging.accounts_shadow",
        ),
      ).toBe(true);
      await liveDriver.execScript?.(`DROP SCHEMA staging CASCADE;`);

      // Opus L1: foreign table attached via plain INHERITS fails closed in BOTH exact and compatible modes
      await liveDriver.execScript?.(`
        CREATE FOREIGN DATA WRAPPER r10_dummy_fdw;
        CREATE SERVER r10_dummy_srv FOREIGN DATA WRAPPER r10_dummy_fdw;
        CREATE FOREIGN TABLE public.accounts_ext () INHERITS (public.accounts) SERVER r10_dummy_srv;
      `);
      for (const mode of ["exact", "compatible"] as const) {
        const foreignInheritReport = await verifyAgainstReference(
          liveDriver,
          { kind: "driver", driver: refDriver },
          { mode, allowSameCluster: true, checkRuntimeContract: false },
        );
        expect(foreignInheritReport.ok).toBe(false);
        expect(
          foreignInheritReport.errors.some(
            (e) =>
              e.code === "FOREIGN_INHERITANCE_CHILD" && e.object === "table:public.accounts_ext",
          ),
        ).toBe(true);
      }
    } finally {
      await liveDriver.close();
      await refDriver.close();
      await liveClone.drop();
      await refClone.drop();
    }
  });

  it("Astra L1 (structural): ensurePg18Cluster installs exit and signal cleanup hooks before dispatching pg_ctl start", async () => {
    const clusterSrc = await readFile(
      resolve(process.cwd(), "packages/pgtest/src/cluster.ts"),
      "utf8",
    );
    const exitHookIdx = clusterSrc.indexOf('process.once("exit", onExit)');
    const sigIntIdx = clusterSrc.indexOf('process.once("SIGINT", onSigInt)');
    const sigTermIdx = clusterSrc.indexOf('process.once("SIGTERM", onSigTerm)');
    const pgCtlStartIdx = clusterSrc.indexOf('"-w", "start"');
    expect(exitHookIdx).toBeGreaterThan(-1);
    expect(sigIntIdx).toBeGreaterThan(-1);
    expect(sigTermIdx).toBeGreaterThan(-1);
    expect(pgCtlStartIdx).toBeGreaterThan(-1);
    expect(exitHookIdx).toBeLessThan(pgCtlStartIdx);
    expect(sigIntIdx).toBeLessThan(pgCtlStartIdx);
    expect(sigTermIdx).toBeLessThan(pgCtlStartIdx);
  });
});
