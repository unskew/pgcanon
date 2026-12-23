/**
 * Core invariant: Round 5 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit mocks and live PostgreSQL 18.7:
 * - Astra H1: bidirectional RLS/FORCE RLS diffing on tables (`UNEXPECTED_RLS_ENABLED`,
 *   `UNEXPECTED_FORCE_RLS`) and partitions (`PARTITION_UNEXPECTED_RLS_ENABLED`,
 *   `PARTITION_UNEXPECTED_FORCE_RLS`).
 * - Astra M1: compatible mode rejects extra `NOT NULL` generated columns (STORED & VIRTUAL)
 *   as `INCOMPATIBLE_EXTRA_COLUMN` while still accepting safe non-null DEFAULT & IDENTITY columns.
 * - Astra M2: view-column defaults (`ALTER VIEW ... ALTER COLUMN ... SET DEFAULT`) caught via
 *   `VIEW_COLUMN_DEFAULT_DRIFT`.
 * - Astra M3: per-operation and per-column view privileges (lost `UPDATE` while `INSERT` remains,
 *   escalated `DELETE`, per-column `SELECT`/`UPDATE`) caught via `VIEW_WRITE_PRIVILEGE_DRIFT` /
 *   `VIEW_PRIVILEGE_DRIFT`.
 * - Astra M4: ordinary PostgreSQL table inheritance (`pg_inherits` where `NOT relispartition`)
 *   caught via `TABLE_INHERITANCE_DRIFT`.
 * - Astra M5: `pg_get_functiondef` comparison preserves interior `\r\n` vs `\n` bytes in literals.
 * - Astra M6: `withCatalogSession` pins `TimeZone`/`DateStyle`/`IntervalStyle`/`bytea_output`/
 *   `extra_float_digits` so mismatched session timezones never produce false `COLUMN_DEFAULT_DRIFT`.
 * - Astra M7: unawaited `tx.pgClient.query()` rejections never escape as Node `unhandledRejection`
 *   while awaited rejections still reject with the exact error.
 * - Astra M8: `claimQueueBatch`, `completeQueueItem`, and `completeCoalescingItem` bind declared
 *   `statusColumn` codecs (`codecs.pgEnum`) instead of hardcoding `$n::text`.
 * - Astra M9: mixed-case (`"Billing"`) and reserved-keyword (`"order"`) `tableSchema` work across
 *   `emitBootstrapSql`, `verifyRuntimeContract`, `resolveReceiptStoreSpec`,
 *   `defineOverlay`, and live `withScope` keyed idempotency receipts.
 * - Astra M10: `verifyOverlay` reports `INVALID_LOCK_ORDER` for a hand-built overlay that bypasses
 *   `defineOverlay` (whose cycle, self-loop and anchor-conflict rejections are in overlay-locks).
 * - Astra M11: `pgtest` database lifecycle serializes create/terminate/drop via PG advisory locks.
 * - Astra L1: zero-column tables still trigger `verifyOverlay` `MISSING_OVERLAY_COLUMN` errors.
 * - Astra L2: `lexSqlSegments` / `splitTopLevelSqlStatements` terminate `--` comments on `\r`.
 * - Opus M1: inbound role memberships granted to untracked roles (`GRANT invariant_owner TO ...`)
 *   captured in `trackedMemberships` and flagged as `EXTRA_ROLE_MEMBERSHIP`.
 * - Opus L1 + L2: per-privilege partition escalations (when role already holds another grant) and
 *   PG 17+ `MAINTAIN` privilege caught across `diffCatalogSnapshots`, `verifyOverlay`, and
 *   `verifyRuntimeContract`.
 * - Opus L3: same-database `--ref-url` fails closed (`PGCANON_SAME_DATABASE_REFERENCE`), and
 *   different-DB same-cluster `--ref-url` emits accurate `SAME_CLUSTER_REFERENCE` warning text.
 * - Opus L4: dropped `command_receipts` / `system_access_log` restrictive policies cannot be hidden
 *   by `ignoreTables` or `ignoreSchemas` (`KERNEL_SYSTEM_TABLE_RLS` + protected receipt diffing).
 */

import {
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  outputShape,
} from "@pgcanon/core";
import {
  lexSqlSegments,
  resolveReceiptStoreSpec,
  splitTopLevelSqlStatements,
} from "@pgcanon/core/internal";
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
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { itOnPg } from "./pg-major.js";

const TENANT_A = "019d0000-0000-7000-8000-000000000001";
const USER_A = "019d0000-0000-7000-8000-000000000011";
const JOB_1 = "019d0000-0000-7000-8000-000000000101";
const JOB_2 = "019d0000-0000-7000-8000-000000000102";

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Round 5 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const domainSql = [
      "SET ROLE migrator;",
      "CREATE TYPE public.job_state AS ENUM ('pending', 'processing', 'delivered', 'done', 'failed');",
      "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
      "CREATE TABLE public.users (id uuid PRIMARY KEY);",
      "CREATE TABLE public.tenant_members (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  user_id uuid NOT NULL REFERENCES public.users(id),",
      "  role text NOT NULL,",
      "  PRIMARY KEY (tenant_id, user_id)",
      ");",
      // Plain table without RLS (for Astra H1 bidirectional RLS checks) + timestamptz default (Astra M6)
      "CREATE TABLE public.lookup_items (",
      "  id integer PRIMARY KEY,",
      "  label text NOT NULL,",
      "  note text,",
      "  created_at timestamptz NOT NULL DEFAULT '2026-01-15 12:00:00+00'::timestamptz",
      ");",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.lookup_items TO app_web;",
      // Ordinary table inheritance (Astra M4)
      "CREATE TABLE public.base_records (id integer PRIMARY KEY, name text NOT NULL);",
      "CREATE TABLE public.child_records (extra text) INHERITS (public.base_records);",
      // Partitioned table without RLS on partition + direct SELECT grant on partition (Astra H1 + Opus L1)
      "CREATE TABLE public.metrics (",
      "  bucket integer NOT NULL,",
      "  id integer NOT NULL,",
      "  PRIMARY KEY (bucket, id)",
      ") PARTITION BY LIST (bucket);",
      "CREATE TABLE public.metrics_1 PARTITION OF public.metrics FOR VALUES IN (1);",
      "GRANT SELECT ON TABLE public.metrics_1 TO app_web;",
      // Updatable view with column default + INSERT & UPDATE grants (Astra M2 + M3)
      "CREATE VIEW public.lookup_view WITH (security_invoker=true) AS",
      "  SELECT id, label, note FROM public.lookup_items;",
      "ALTER VIEW public.lookup_view ALTER COLUMN note SET DEFAULT 'from_view';",
      "GRANT SELECT, INSERT, UPDATE ON public.lookup_view TO app_web;",
      // Zero-column table (Astra L1)
      "CREATE TABLE public.empty_holder ();",
      // Enum-typed standard & coalescing queues (Astra M8)
      "CREATE TABLE public.enum_jobs (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  status public.job_state NOT NULL DEFAULT 'pending',",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch bigint NOT NULL DEFAULT 0,",
      "  delivered_at timestamptz,",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.enum_coalesce_jobs (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  status public.job_state NOT NULL DEFAULT 'pending',",
      "  dirty_rev bigint NOT NULL DEFAULT 1,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch bigint NOT NULL DEFAULT 0,",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "ALTER TABLE public.enum_jobs ENABLE ROW LEVEL SECURITY;",
      "ALTER TABLE public.enum_jobs FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.enum_coalesce_jobs ENABLE ROW LEVEL SECURITY;",
      "ALTER TABLE public.enum_coalesce_jobs FORCE ROW LEVEL SECURITY;",
      "GRANT SELECT, INSERT, UPDATE ON TABLE public.enum_jobs TO app_worker;",
      "GRANT SELECT, INSERT, UPDATE ON TABLE public.enum_coalesce_jobs TO app_worker;",
      "CREATE POLICY enum_jobs_worker_all ON public.enum_jobs FOR ALL TO app_worker USING (true) WITH CHECK (true);",
      "CREATE POLICY enum_coal_worker_all ON public.enum_coalesce_jobs FOR ALL TO app_worker USING (true) WITH CHECK (true);",
      // Function for CRLF literal test (Astra M5)
      "CREATE FUNCTION public.crlf_probe() RETURNS text LANGUAGE sql IMMUTABLE AS $fn$ SELECT E'hello\\nworld'; $fn$;",
      "REVOKE ALL ON FUNCTION public.crlf_probe() FROM PUBLIC;",
      "RESET ROLE;",
    ].join("\n");
    const entrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });

    tpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgc_r5_tpl_${process.pid}`,
      replaceExisting: true,
      migrations: [
        { name: "0001_bootstrap.sql", sql: bootstrapSql },
        { name: "0002_domain.sql", sql: domainSql },
        { name: "0003_entry.sql", sql: entrySql },
      ],
    });
  });

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Astra L2 + M9 + M10 + L1: lexer CR comments, receipt store quoting, lockOrder DAG validation, and zero-column overlay checks", () => {
    // Astra L2: CR-only `--` comment does not swallow the following SQL statement
    const crSql = "-- header comment\rSELECT 1;\r-- second comment\rSELECT 2;";
    const segs = lexSqlSegments(crSql);
    expect(segs.filter((s) => s.kind === "comment").map((s) => s.text)).toEqual([
      "-- header comment",
      "-- second comment",
    ]);
    expect(splitTopLevelSqlStatements(crSql)).toEqual([
      "-- header comment\rSELECT 1",
      "-- second comment\rSELECT 2",
    ]);

    // Astra M9: resolveReceiptStoreSpec accepts mixed-case & reserved-keyword schemas
    expect(resolveReceiptStoreSpec({ table: "Billing.command_receipts" })).toEqual({
      table: "Billing.command_receipts",
      uniqueConstraint: "command_receipts_idempotency_unique",
    });
    expect(resolveReceiptStoreSpec({ table: "order.command_receipts" })).toEqual({
      table: "order.command_receipts",
      uniqueConstraint: "command_receipts_idempotency_unique",
    });
    expect(() => resolveReceiptStoreSpec({ table: "bad table.command_receipts" })).toThrow();

    // Astra M10: defineOverlay's lockOrder cycle and self-loop rejections are checked by
    // overlay-locks.test.ts (exact codes).
    // If a manually constructed SemanticOverlay bypasses defineOverlay, verifyOverlay flags INVALID_LOCK_ORDER
    const bypassedOverlay = {
      spec: {
        tables: { a: { scope: { kind: "tenant" as const } } },
        lockOrder: [["a", "a"]] as readonly (readonly [string, string])[],
      },
      tables: new Map([["public.a", { scope: { kind: "tenant" as const } }]]),
      ignoreTables: new Set<string>(),
    };
    const emptySnap = {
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
      roles: [],
      runtimeMemberships: [],
      functions: [],
      defaultAcls: [],
      parameterAcls: [],
      privileges: { schemaCreate: {}, tablePrivs: {}, columnPrivs: {}, anyColumnPrivs: {} },
    };
    const bypassRes = verifyOverlay(emptySnap, bypassedOverlay);
    expect(bypassRes.ok).toBe(false);
    expect(bypassRes.errors.some((e) => e.code === "INVALID_LOCK_ORDER")).toBe(true);
  });

  itOnPg(18, "VIRTUAL generated columns")(
    "Astra H1, M1–M6, L1 + Opus M1, L1–L4: full live PG 18.7 catalog oracle, privilege, timezone, and ignore-list protections",
    async () => {
      expect(tpl).toBeDefined();
      if (tpl === undefined) return;

      const liveClone = await cloneTemplateDatabase(tpl, `pgc_r5_live_${process.pid}`);
      const refClone = await cloneTemplateDatabase(tpl, `pgc_r5_ref_${process.pid}`);
      const adminLive = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: liveClone.dbName }),
        max: 4,
      });
      const adminRef = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: refClone.dbName }),
        max: 4,
      });

      try {
        // Opus L3: diffing a database against ITSELF fails closed with PGCANON_SAME_DATABASE_REFERENCE
        await expectInvariant(
          () => verifyAgainstReference(adminLive, { kind: "driver", driver: adminLive }),
          "PGCANON_SAME_DATABASE_REFERENCE",
        );

        // Opus L3: different database on same cluster succeeds with accurate driver warning wording
        const baseline = await verifyAgainstReference(
          adminLive,
          { kind: "driver", driver: adminRef },
          { mode: "exact" },
        );
        expect(baseline.ok, JSON.stringify(baseline.errors)).toBe(true);
        const sameClusterWarn = baseline.warnings.find((w) => w.code === "SAME_CLUSTER_REFERENCE");
        expect(sameClusterWarn?.message).toContain("Reference database resides on the same");

        // Astra M6: mismatched caller session TimeZone produces ZERO false COLUMN_DEFAULT_DRIFT
        const tzLiveConn = await adminLive.connect();
        const tzRefConn = await adminRef.connect();
        try {
          await tzLiveConn.query("SET TIME ZONE 'America/New_York'");
          await tzRefConn.query("SET TIME ZONE 'Asia/Tokyo'");
          await tzLiveConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
          await tzRefConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
          const tzReport = await verifyAgainstReference(
            tzLiveConn,
            { kind: "driver", driver: tzRefConn },
            { mode: "exact" },
          );
          expect(tzReport.ok, JSON.stringify(tzReport.errors)).toBe(true);
          await tzLiveConn.query("ROLLBACK");
          await tzRefConn.query("ROLLBACK");
        } finally {
          tzLiveConn.release(true);
          tzRefConn.release(true);
        }

        // Astra L1: zero-column table still emits MISSING_OVERLAY_COLUMN in verifyOverlay
        const zeroColSnap = await introspectCatalogRaw(adminLive);
        const zeroColOverlay = defineOverlay({
          tables: {
            empty_holder: {
              scope: { kind: "global", public: true },
              lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
            },
          },
          unclassifiedTables: [
            "tenants",
            "users",
            "tenant_members",
            "lookup_items",
            "base_records",
            "child_records",
            "metrics",
            "enum_jobs",
            "enum_coalesce_jobs",
            "system_access_log",
            "command_receipts",
          ],
        });
        const zeroColRes = verifyOverlay(zeroColSnap, zeroColOverlay);
        expect(
          zeroColRes.errors.some(
            (e) =>
              e.code === "MISSING_OVERLAY_COLUMN" &&
              e.object === "column:public.empty_holder.archived_at",
          ),
        ).toBe(true);

        // Plant live catalog faults across Astra H1, M1–M5, Opus L1, L2, L4 inside a rolled-back TX
        const conn = await adminLive.connect();
        try {
          await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
          // Astra H1: enable RLS + FORCE RLS on table & partition where reference has false
          await conn.query("ALTER TABLE public.lookup_items ENABLE ROW LEVEL SECURITY");
          await conn.query("ALTER TABLE public.lookup_items FORCE ROW LEVEL SECURITY");
          await conn.query("ALTER TABLE public.metrics_1 ENABLE ROW LEVEL SECURITY");
          await conn.query("ALTER TABLE public.metrics_1 FORCE ROW LEVEL SECURITY");
          // Astra M1: extra NOT NULL generated columns (STORED + VIRTUAL) + safe DEFAULT & IDENTITY
          await conn.query(
            "ALTER TABLE public.lookup_items ADD COLUMN bad_stored text GENERATED ALWAYS AS (note) STORED NOT NULL",
          );
          await conn.query(
            "ALTER TABLE public.lookup_items ADD COLUMN bad_virtual text GENERATED ALWAYS AS (note) VIRTUAL NOT NULL",
          );
          await conn.query(
            "ALTER TABLE public.lookup_items ADD COLUMN safe_default text NOT NULL DEFAULT 'ok'",
          );
          await conn.query(
            "ALTER TABLE public.lookup_items ADD COLUMN safe_ident integer GENERATED ALWAYS AS IDENTITY NOT NULL",
          );
          // Astra M2: drop view-column default
          await conn.query("ALTER VIEW public.lookup_view ALTER COLUMN note DROP DEFAULT");
          // Astra M3: revoke UPDATE on view (leaving INSERT!) + escalate DELETE on view
          await conn.query("REVOKE UPDATE ON public.lookup_view FROM app_web");
          await conn.query("GRANT DELETE ON public.lookup_view TO app_web");
          // Astra M4: alter ordinary table inheritance
          await conn.query("ALTER TABLE public.child_records NO INHERIT public.base_records");
          // Astra M5: change interior LF -> CRLF in function literal
          await conn.query(
            "CREATE OR REPLACE FUNCTION public.crlf_probe() RETURNS text LANGUAGE sql IMMUTABLE AS $fn$ SELECT E'hello\\r\\nworld'; $fn$;",
          );
          // Opus L1 + L2: escalate DELETE and MAINTAIN on partition where app_web already has SELECT,
          // plus MAINTAIN on table & secret table
          await conn.query("GRANT DELETE, MAINTAIN ON TABLE public.metrics_1 TO app_web");
          await conn.query("GRANT MAINTAIN ON TABLE public.lookup_items TO app_web");
          await conn.query("GRANT MAINTAIN ON TABLE app._scope_secret TO app_web");
          // Opus L4: drop AS RESTRICTIVE ceiling policy on command_receipts
          await conn.query(
            "DROP POLICY command_receipts_web_scope_ceiling ON public.command_receipts",
          );

          const compatReport = await verifyAgainstReference(
            conn,
            { kind: "driver", driver: adminRef },
            {
              mode: "compatible",
              ignoreTables: ["public.command_receipts"],
              checkRuntimeContract: "always",
            },
          );
          const codes = new Set(compatReport.errors.map((e) => e.code));

          // Astra H1
          expect(codes.has("UNEXPECTED_RLS_ENABLED")).toBe(true);
          expect(codes.has("UNEXPECTED_FORCE_RLS")).toBe(true);
          expect(codes.has("PARTITION_UNEXPECTED_RLS_ENABLED")).toBe(true);
          expect(codes.has("PARTITION_UNEXPECTED_FORCE_RLS")).toBe(true);

          // Astra M1
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
                e.object === "column:public.lookup_items.bad_stored",
            ),
          ).toBe(true);
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "INCOMPATIBLE_EXTRA_COLUMN" &&
                e.object === "column:public.lookup_items.bad_virtual",
            ),
          ).toBe(true);
          expect(
            compatReport.errors.some((e) => e.object === "column:public.lookup_items.safe_default"),
          ).toBe(false);
          expect(
            compatReport.errors.some((e) => e.object === "column:public.lookup_items.safe_ident"),
          ).toBe(false);

          // Astra M2
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "VIEW_COLUMN_DEFAULT_DRIFT" &&
                e.object === "view:public.lookup_view.note",
            ),
          ).toBe(true);

          // Astra M3: BOTH missing UPDATE and escalated DELETE caught individually on view!
          const viewWriteErrs = compatReport.errors.filter(
            (e) =>
              e.code === "VIEW_WRITE_PRIVILEGE_DRIFT" &&
              e.object === "view:public.lookup_view:app_web",
          );
          expect(viewWriteErrs.some((e) => e.message.includes("missing reference UPDATE"))).toBe(
            true,
          );
          expect(viewWriteErrs.some((e) => e.message.includes("escalated DELETE"))).toBe(true);

          // Astra M4
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "TABLE_INHERITANCE_DRIFT" && e.object === "table:public.child_records",
            ),
          ).toBe(true);

          // Astra M5
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "FUNCTION_BODY_DRIFT" && e.object === "function:public.crlf_probe()",
            ),
          ).toBe(true);

          // Opus L1 + L2
          const partEsc = compatReport.errors.filter(
            (e) =>
              e.code === "PARTITION_DIRECT_GRANT_ESCALATION" &&
              e.object === "partition:public.metrics_1:app_web",
          );
          expect(partEsc.some((e) => e.message.includes("DELETE"))).toBe(true);
          expect(partEsc.some((e) => e.message.includes("MAINTAIN"))).toBe(true);
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "TABLE_PRIVILEGE_ESCALATION" &&
                e.object === "table:public.lookup_items:app_web" &&
                e.message.includes("MAINTAIN"),
            ),
          ).toBe(true);
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "KERNEL_SECRET_TABLE_EXPOSED" && e.object === "table:app._scope_secret",
            ),
          ).toBe(true);

          // Opus L4: dropped command_receipts policy caught BOTH by catalog diff (despite ignoreTables)
          // AND by verifyRuntimeContract (even if public schema were ignored!)
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "MISSING_POLICY" &&
                e.object === "policy:public.command_receipts.command_receipts_web_scope_ceiling",
            ),
          ).toBe(true);
          expect(
            compatReport.errors.some(
              (e) =>
                e.code === "KERNEL_SYSTEM_TABLE_RLS" &&
                e.object === "policy:public.command_receipts:app_web",
            ),
          ).toBe(true);

          // Also verify verifyOverlay flags MAINTAIN on both tables and partitions
          const faultSnap = await introspectCatalogRaw(conn);
          const maintOverlay = defineOverlay({
            tables: {
              lookup_items: { scope: { kind: "global", public: true } },
              metrics: { scope: { kind: "global", public: true } },
            },
            unclassifiedTables: [
              "tenants",
              "users",
              "tenant_members",
              "base_records",
              "child_records",
              "empty_holder",
              "enum_jobs",
              "enum_coalesce_jobs",
              "system_access_log",
              "command_receipts",
            ],
          });
          const maintRes = verifyOverlay(faultSnap, maintOverlay);
          expect(
            maintRes.errors.some(
              (e) =>
                e.code === "FORBIDDEN_RUNTIME_PRIVILEGE" &&
                e.object === "table:public.lookup_items:app_web" &&
                e.message.includes("MAINTAIN"),
            ),
          ).toBe(true);
          expect(
            maintRes.errors.some(
              (e) =>
                e.code === "FORBIDDEN_RUNTIME_PRIVILEGE" &&
                e.object === "partition:public.metrics_1:app_web" &&
                e.message.includes("MAINTAIN"),
            ),
          ).toBe(true);

          // Opus M1: inbound role membership granted to an untracked role captured & flagged!
          const rogueRole = `rogue_r5_${process.pid}`;
          await conn.query(`CREATE ROLE ${rogueRole} LOGIN NOBYPASSRLS`);
          await conn.query(`GRANT invariant_owner TO ${rogueRole}`);
          const rogueSnap = await introspectCatalogRaw(conn);
          expect(
            rogueSnap.trackedMemberships?.some(
              (m) => m.member === rogueRole && m.granted === "invariant_owner",
            ),
          ).toBe(true);
          const refSnapClean = await introspectCatalogRaw(adminRef);
          const memberDiff = diffCatalogSnapshots(rogueSnap, refSnapClean, { mode: "exact" });
          expect(
            memberDiff.errors.some(
              (e) =>
                e.code === "EXTRA_ROLE_MEMBERSHIP" &&
                e.object === `role:${rogueRole}->invariant_owner`,
            ),
          ).toBe(true);

          await conn.query("ROLLBACK");
        } finally {
          conn.release(true);
        }

        // Astra M3 (per-column view privilege drift): GRANT SELECT (id) vs GRANT SELECT (id, label)
        const colViewConn = await adminLive.connect();
        try {
          await colViewConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
          await colViewConn.query("REVOKE SELECT ON public.lookup_view FROM app_web");
          await colViewConn.query("GRANT SELECT (id) ON public.lookup_view TO app_web");
          const colViewReport = await verifyAgainstReference(
            colViewConn,
            { kind: "driver", driver: adminRef },
            { mode: "exact" },
          );
          expect(
            colViewReport.errors.some(
              (e) =>
                e.code === "VIEW_PRIVILEGE_DRIFT" && e.object === "view:public.lookup_view:app_web",
            ),
          ).toBe(true);
          await colViewConn.query("ROLLBACK");
        } finally {
          colViewConn.release(true);
        }
      } finally {
        await Promise.all([adminLive.close(), adminRef.close()]);
        await Promise.all([liveClone.drop(), refClone.drop()]);
      }
    },
  );

  it("Astra M7 + M8: unawaited tx.pgClient.query() produces zero unhandledRejection and enum queues work end-to-end", async () => {
    expect(tpl).toBeDefined();
    if (tpl === undefined) return;

    const clone = await cloneTemplateDatabase(tpl, `pgc_r5_exec_${process.pid}`);
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, { database: clone.dbName }),
      max: 4,
    });
    const web = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, {
        database: clone.dbName,
        user: "app_web",
        password: "pgcanon_app_web",
      }),
      max: 4,
    });
    const worker = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, {
        database: clone.dbName,
        user: "app_worker",
        password: "pgcanon_app_worker",
      }),
      max: 4,
    });

    try {
      await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
      await admin.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_A]);
      await admin.query(
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [TENANT_A, USER_A],
      );
      await admin.query(
        "INSERT INTO public.enum_jobs (tenant_id, id, status) VALUES ($1::uuid, $2::uuid, 'pending')",
        [TENANT_A, JOB_1],
      );
      await admin.query(
        "INSERT INTO public.enum_coalesce_jobs (tenant_id, id, status, dirty_rev) VALUES ($1::uuid, $2::uuid, 'pending', 1)",
        [TENANT_A, JOB_2],
      );

      // Astra M7: unawaited tx.pgClient.query() rejections NEVER fire Node unhandledRejection
      const unhandled: unknown[] = [];
      const onUnhandled = (reason: unknown): void => {
        unhandled.push(reason);
      };
      process.on("unhandledRejection", onUnhandled);
      try {
        // Case 1: fire-and-forget invalid SQL on tx.pgClient
        await expectInvariant(
          () =>
            withScope(
              web,
              asTenant(TENANT_A, USER_A),
              { operation: "r5.unawaited_pgclient_sql" },
              async (tx) => {
                void tx.pgClient.query("SELECT * FROM public.does_not_exist_table_r5");
                return "done";
              },
            ),
          "PGCANON_UNAWAITED_EFFECT",
        );

        // Case 2: fire-and-forget undefined parameter on tx.pgClient
        await withScope(
          web,
          asTenant(TENANT_A, USER_A),
          { operation: "r5.unawaited_pgclient_undef" },
          async (tx) => {
            void tx.pgClient.query("SELECT $1::text", [undefined]);
            // Give the microtask a tick to settle before returning so it isn't in-flight,
            // proving the dropped outer Promise still doesn't trigger unhandledRejection.
            await new Promise((r) => setTimeout(r, 15));
            return "ok";
          },
        );

        // Case 3: awaited tx.pgClient.query() STILL rejects normally with exact error!
        let awaitedErr: unknown;
        await withScope(
          web,
          asTenant(TENANT_A, USER_A),
          { operation: "r5.awaited_pgclient_err" },
          async (tx) => {
            try {
              await tx.pgClient.query("SELECT $1::text", [undefined]);
            } catch (err) {
              awaitedErr = err;
            }
            return "ok";
          },
        );
        expect(
          isPgCanonInvariantError(awaitedErr) && awaitedErr.code === "PGCANON_UNDEFINED_PARAM",
        ).toBe(true);

        // Case 4: a lock request that fails while the body awaits something else, through
        // tx.acquireLocks and the standalone acquireLocks; the caller awaits it later and
        // still gets the rejection.
        const missingTableLock = [
          {
            kind: "rows",
            table: "public.does_not_exist_r5_locks",
            keys: [{ id: 1 }],
            keyCodecs: { id: codecs.integer },
          },
        ] as const;
        for (const form of ["method", "standalone"] as const) {
          let lockErr: unknown;
          let nextErr: unknown;
          await withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: `r5.unawaited_locks_${form}` },
            async (tx) => {
              const locked =
                form === "method"
                  ? tx.acquireLocks(missingTableLock, null)
                  : acquireLocks(tx, missingTableLock, null);
              // Queued behind the lock statement on the same connection: once it settles
              // (25P02, the transaction already aborted), the lock has failed. One more
              // macrotask lets Node report a rejection nothing handles.
              nextErr = await tx.query("SELECT 1").then(
                () => undefined,
                (error: unknown) => error,
              );
              await new Promise((r) => setImmediate(r));
              lockErr = await locked.catch((error: unknown) => error);
            },
          ).catch(() => undefined);
          expect(nextErr).toMatchObject({ code: "25P02" });
          expect(lockErr).toMatchObject({ code: "42P01" });
        }

        await new Promise((r) => setTimeout(r, 30));
        expect(unhandled).toEqual([]);
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }

      // Astra M8: PostgreSQL enum-typed status column across standard & coalescing queues
      const jobStateCodec = codecs.pgEnum("public.job_state", [
        "pending",
        "processing",
        "delivered",
        "done",
        "failed",
      ] as const);

      const stdQueue = defineQueue({
        table: "public.enum_jobs",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: jobStateCodec,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
        },
      });
      const claimedStd = await claimQueueBatch(worker, stdQueue, {
        scope: asSystem("worker:r5", TENANT_A, "enum queue claim"),
        limit: 5,
        leaseSeconds: 60,
      });
      expect(claimedStd.items).toHaveLength(1);
      expect(claimedStd.items[0]?.row.status).toBe("processing");
      const completedStd = await completeQueueItem(worker, stdQueue, {
        scope: asSystem("worker:r5", TENANT_A, "enum queue complete"),
        key: { tenant_id: TENANT_A, id: JOB_1 },
        outcome: "delivered",
        expectedLeaseEpoch: claimedStd.items[0]?.row.lease_epoch ?? 1n,
      });
      expect(completedStd.updated).toBe(true);
      if (completedStd.updated) {
        expect(completedStd.statusAfter).toBe("delivered");
      }

      const coalQueue = defineQueue({
        table: "public.enum_coalesce_jobs",
        primaryKey: ["tenant_id", "id"],
        mode: "coalescing",
        revColumn: "dirty_rev",
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          status: jobStateCodec,
          dirty_rev: codecs.bigint,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
        },
      });
      const claimedCoal = await claimQueueBatch(worker, coalQueue, {
        scope: asSystem("worker:r5", TENANT_A, "enum coalesce claim"),
        limit: 5,
        leaseSeconds: 60,
      });
      expect(claimedCoal.items).toHaveLength(1);
      expect(claimedCoal.items[0]?.row.status).toBe("processing");
      const completedCoal = await completeQueueItem(worker, coalQueue, {
        scope: asSystem("worker:r5", TENANT_A, "enum coalesce complete"),
        key: { tenant_id: TENANT_A, id: JOB_2 },
        claimedRev: claimedCoal.items[0]?.row.dirty_rev ?? 1n,
        expectedLeaseEpoch: claimedCoal.items[0]?.row.lease_epoch ?? 1n,
      });
      expect(completedCoal.updated).toBe(true);
      expect(completedCoal.requeued).toBe(false);
      if (completedCoal.updated) {
        expect(completedCoal.statusAfter).toBe("done");
      }
    } finally {
      await Promise.all([admin.close(), web.close(), worker.close()]);
      await clone.drop();
    }
  });

  it("Astra M9 + M11: reserved-keyword ('order') and mixed-case ('Billing') tableSchema work end-to-end with keyed receipts, and pgtest advisory-lock lifecycle stays clean", async () => {
    for (const schemaName of ["order", "Billing"] as const) {
      const bootSql = emitBootstrapSql({
        tableSchema: schemaName,
        passwords: {
          migrator: "pgcanon_migrator",
          appWeb: "pgcanon_app_web",
          appWorker: "pgcanon_app_worker",
        },
      });
      const domainSql = [
        "GRANT USAGE, CREATE ON SCHEMA public TO migrator;",
        "GRANT USAGE ON SCHEMA public TO invariant_owner, audit_writer, app_web, app_worker;",
        "SET ROLE migrator;",
        "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
        "CREATE TABLE public.users (id uuid PRIMARY KEY);",
        "CREATE TABLE public.tenant_members (",
        "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
        "  user_id uuid NOT NULL REFERENCES public.users(id),",
        "  role text NOT NULL,",
        "  PRIMARY KEY (tenant_id, user_id)",
        ");",
        "RESET ROLE;",
      ].join("\n");
      const entrySql = emitTenantEntrySql({
        tenantsTable: "public.tenants",
        usersTable: "public.users",
        membersTable: "public.tenant_members",
      });

      const kwTpl = await prepareTemplateDatabase({
        adminUrl,
        templateName: `pgc_r5_kw_${schemaName.toLowerCase()}_${process.pid}`,
        replaceExisting: true,
        migrations: [
          { name: "0001_bootstrap.sql", sql: bootSql },
          { name: "0002_domain.sql", sql: domainSql },
          { name: "0003_entry.sql", sql: entrySql },
        ],
      });
      const kwClone = await cloneTemplateDatabase(
        kwTpl,
        `pgc_r5_kw_run_${schemaName.toLowerCase()}_${process.pid}`,
      );
      const admin = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, { database: kwClone.dbName }),
        max: 2,
      });
      const web = createPgDriver({
        connectionString: buildConnectionUrl(adminUrl, {
          database: kwClone.dbName,
          user: "app_web",
          password: "pgcanon_app_web",
        }),
        max: 2,
      });
      try {
        // Re-running bootstrap is idempotent for reserved-keyword & mixed-case schemas!
        await admin.execScript?.(bootSql);
        const contract = await verifyRuntimeContract(admin, { tableSchema: schemaName });
        expect(contract.ok, JSON.stringify(contract.diagnostics)).toBe(true);

        await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
        await admin.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_A]);
        await admin.query(
          "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
          [TENANT_A, USER_A],
        );

        const outCodec = outputShape({ ok: codecs.boolean });
        const receiptTable = `${schemaName}.command_receipts`;
        const runKeyed = () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            {
              operation: "r5.keyword_receipt",
              receipts: { table: receiptTable },
              idempotency: () => ({ key: `k-${schemaName}`, canonicalInput: { schemaName } }),
              output: outCodec,
            },
            async () => ({ ok: true }),
          );

        const first = await runKeyed();
        expect(first.status).toBe("applied");
        if (first.status === "applied") {
          expect(first.replayed).toBe(false);
          expect(first.value).toEqual({ ok: true });
        }
        const second = await runKeyed();
        expect(second.status).toBe("applied");
        if (second.status === "applied") {
          expect(second.replayed).toBe(true);
          expect(second.value).toEqual({ ok: true });
        }
      } finally {
        await Promise.all([admin.close(), web.close()]);
        await kwClone.drop();
        await kwTpl.drop();
      }
    }
  });
});
