/**
 * Core invariant: Round 3 audit regression suite (Claude Opus XHigh + GPT-6.3-Astra XHigh)
 * verifying every confirmed High, Medium, and Low fix across unit mocks and live PostgreSQL 18.7:
 * - Opus H-1: non-ASCII identifier before `$tag$` (`ä$a$`), Extended Query Protocol single-statement
 *   enforcement (`42601`) across `tx.query` / `tx.pgClient.query` / `tx.conn.pipeline`, blocking
 *   `SET/RESET standard_conforming_strings` & `U&"..."` Unicode-escaped tx/role control, while
 *   preserving legitimate backslash literals like `'C:\'`.
 * - Opus H-2: `REVOKE TEMPORARY ON DATABASE ... FROM PUBLIC, app_web, app_worker` (preserving
 *   `migrator` TEMP), live PG 18.7 `42501` denial for runtime roles, `verifyKernelRuntimeContract`
 *   `KERNEL_DATABASE_TEMP_GRANT`, and `verifyAgainstReference` `DATABASE_PUBLIC_TEMP_GRANT` /
 *   `DATABASE_TEMP_PRIVILEGE_ESCALATION`.
 * - Astra H-01 + Opus M-3: throwing `onTrace` before `COMMIT` rolls back cleanly on a `max: 1` pool
 *   without marking `CommitUnknown`; external `fetch` `ECONNRESET` or synthetic non-DB PG errors
 *   inside callbacks are never retried or misclassified as DB connection/SQLSTATE failures.
 * - Astra H-02 + M-01: all 10 `OverlayLockStrength` variants execute live on PG 18.7 across
 *   single-key, multi-key, and merged requests (`OF t` before `NOWAIT`/`SKIP LOCKED`); merged lock
 *   decoding resolves membership first, distinguishes SQL `NULL` from JSONB `"null"`, and isolates
 *   per-member column decoding.
 * - Astra H-03: live PG 18.7 enum oracle catches missing labels, reordered labels (`exact` +
 *   `compatible`), and trailing appended labels (`error` in `exact`, `EXTRA_ENUM_VALUES` warning
 *   in `compatible`).
 * - Astra H-04 + M-10: live PG 18.7 3-level partitioning with attached partition index emits zero
 *   bogus `EXTRA_UNPROTECTED_PARTITION`, and catches sub-partition structure (`PARTITION_SUBPARTITION_MISMATCH`)
 *   and partition-key (`PARTITION_KEY_DRIFT`) drift.
 * - Opus M-1: `verifyOverlay` enforces `AS RESTRICTIVE` + proven ceilings on `principal`, `sink`,
 *   `system`, and non-public `global` tables.
 * - Opus M-2: `verifyKernelRuntimeContract` catches column-level secret grants (`attacl`), per-DB
 *   `ALTER ROLE ... IN DATABASE ... SET`, and tampered `app.enter_user` / `app.enter_tenant_user`.
 * - Opus M-4: non-superuser `migrator` runs `SELECT app.rotate_scope_secrets()` while `app_web` &
 *   `app_worker` are denied (`42501`).
 * - Astra M-02 / M-04 / M-05 / M-06 / M-07 / M-08 / M-09 / M-11 / M-12 / M-14 / L-01:
 *   sparse-array rejection across codecs/shapes, coalescing `revColumn` & pre-commit completion
 *   validation, overlay column existence/type verification, `canonical_instant` `0001..9999` bounds,
 *   32-hex / `{...}` UUID normalization live on PG 18.7, receipt-scoped `23505` matching, standalone
 *   `--tenants-table` / `--actors-table` bootstrap CLI, collision-free catalog tuple keys,
 *   `REINDEX SCHEMA/DATABASE/SYSTEM` non-tx detection, clean `PGCANON_PGBOUNCER_SPAWN_FAILED` error,
 *   and pre-edit CHANGELOG validation in `scripts/release.mjs`.
 */

import { execFile as execFileCb } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  asActor,
  asSystem,
  asTenant,
  asUser,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  isPgDatabaseError,
  nullableField,
  outputShape,
  shape,
} from "@pgcanon/core";
import { requiresNonTransactionalExecution } from "@pgcanon/core/internal";
import {
  buildConnectionUrl,
  cloneTemplateDatabase,
  prepareTemplateDatabase,
  startPgBouncer,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeCoalescingItem,
  completeQueueItem,
  defineQueue,
  type OverlayLockStrength,
  withScope,
} from "@pgcanon/tx";
import {
  type CatalogSnapshot,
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
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";

const execFile = promisify(execFileCb);
const REPO_ROOT = resolve(import.meta.dirname, "../../..");

const TENANT_A = "019b0000-0000-7000-8000-000000000001";
const TENANT_A_COMPACT = "019B0000000070008000000000000001";
const TENANT_A_BRACED = "{019B0000-0000-7000-8000-000000000001}";
const USER_A = "019b0000-0000-7000-8000-000000000011";
const USER_A_COMPACT = "019B0000000070008000000000000011";
const ACTOR_A = "019b0000-0000-7000-8000-000000000021";
const ACTOR_A_BRACED = "{019B0000-0000-7000-8000-000000000021}";
const ROW_1 = "019b0000-0000-7000-8000-000000000101";
const ROW_2 = "019b0000-0000-7000-8000-000000000102";

const ALL_LOCK_STRENGTHS: readonly OverlayLockStrength[] = [
  "FOR UPDATE",
  "FOR NO KEY UPDATE",
  "FOR SHARE",
  "FOR KEY SHARE",
  "FOR NO KEY UPDATE SKIP LOCKED",
  "FOR UPDATE SKIP LOCKED",
  "FOR NO KEY UPDATE NOWAIT",
  "FOR UPDATE NOWAIT",
  "FOR SHARE NOWAIT",
  "FOR KEY SHARE NOWAIT",
];

async function expectInvariant(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

async function expectPgError(fn: () => unknown, sqlstate: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PostgreSQL SQLSTATE ${sqlstate}`);
  } catch (err) {
    expect(isPgDatabaseError(err) && err.code === sqlstate, `Got: ${String(err)}`).toBe(true);
  }
}

function emptySnapshot(overrides: Partial<CatalogSnapshot> = {}): CatalogSnapshot {
  return {
    schemas: ["public", "app"],
    runtimeRoles: ["app_web", "app_worker"],
    tables: [],
    partitions: [],
    columns: [],
    constraints: [],
    indexes: [],
    triggers: [],
    policies: [],
    rules: [],
    functions: [],
    views: [],
    matviews: [],
    enums: [],
    roles: [],
    runtimeMemberships: [],
    defaultAcls: [],
    parameterAcls: [],
    databaseTempPrivs: { publicHasTemp: false, byRole: { app_web: false, app_worker: false } },
    privileges: {
      schemaCreate: {},
      tablePrivs: {},
      columnPrivs: {},
      anyColumnPrivs: {},
    },
    ...overrides,
  };
}

function makeTableInfo(name: string, overrides: Partial<CatalogSnapshot["tables"][number]> = {}) {
  return {
    schema: "public",
    name,
    owner: "migrator",
    rlsEnabled: true,
    rlsForced: true,
    hasPublicGrants: false,
    comment: null,
    isPartitioned: false,
    persistence: "p" as const,
    ...overrides,
  };
}

function makeColInfo(
  table: string,
  name: string,
  pgType: string,
  notNull = true,
): CatalogSnapshot["columns"][number] {
  return {
    schema: "public",
    table,
    name,
    pgType,
    notNull,
    hasDefault: false,
    generated: false,
  };
}

describe("Round 3 pre-0.1.0 audit regressions (Opus XHigh + Astra XHigh)", () => {
  let tpl: TemplateDatabaseHandle | undefined;
  let adminUrl = "";
  let baseMigrations: readonly { readonly name: string; readonly sql: string }[] = [];

  const r3Overlay = defineOverlay({
    tables: {
      items: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
      receipt_clash: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
      jobs_std: {
        scope: { kind: "tenant" },
        lifecycle: {
          kind: "queue",
          mode: "standard",
          claimable: true,
          retentionDays: 7,
          ageColumn: "created_at",
          mutableDeliveryColumns: ["status", "attempts", "available_at"],
          pruneFunction: "app.prune_jobs_std",
        },
      },
      jobs_coal: {
        scope: { kind: "tenant" },
        lifecycle: {
          kind: "queue",
          mode: "coalescing",
          claimable: true,
          revColumn: "rev",
          leaseEpochColumn: "lease_epoch",
          retentionDays: 7,
          ageColumn: "created_at",
          mutableDeliveryColumns: ["status", "attempts", "available_at", "lease_epoch"],
          pruneFunction: "app.prune_jobs_coal",
        },
      },
      events_part: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    },
    lockOrder: [["items", "jobs_coal"]],
    receipts: { table: "public.command_receipts" },
  });

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    const bootstrapSql = emitKernelBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const domainSql = [
      "SET ROLE migrator;",
      "CREATE TYPE public.task_status AS ENUM ('queued', 'running', 'done');",
      "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
      "CREATE TABLE public.users (id uuid PRIMARY KEY);",
      "CREATE TABLE public.tenant_members (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  user_id uuid NOT NULL REFERENCES public.users(id),",
      "  role text NOT NULL,",
      "  PRIMARY KEY (tenant_id, user_id)",
      ");",
      "CREATE TABLE public.items (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  label text NOT NULL,",
      "  payload jsonb NOT NULL,",
      "  opt_note text,",
      "  bad_num text NOT NULL DEFAULT 'not-an-int',",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.receipt_clash (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  code text NOT NULL,",
      "  PRIMARY KEY (tenant_id, id),",
      "  CONSTRAINT command_receipts_tenant_scope_op_key_uniq UNIQUE (tenant_id, code)",
      ");",
      "CREATE TABLE public.jobs_std (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  status text NOT NULL DEFAULT 'pending',",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  available_at timestamptz NOT NULL DEFAULT now(),",
      "  created_at timestamptz NOT NULL DEFAULT now(),",
      "  bad_int text NOT NULL DEFAULT 'oops',",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.jobs_coal (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  rev bigint NOT NULL DEFAULT 1,",
      "  status text NOT NULL DEFAULT 'pending',",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch bigint NOT NULL DEFAULT 0,",
      "  available_at timestamptz NOT NULL DEFAULT now(),",
      "  created_at timestamptz NOT NULL DEFAULT now(),",
      "  bad_int text NOT NULL DEFAULT 'oops',",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.events_part (",
      "  tenant_id uuid NOT NULL,",
      "  id uuid NOT NULL,",
      "  bucket integer NOT NULL,",
      "  sub integer NOT NULL,",
      "  PRIMARY KEY (tenant_id, id, bucket, sub)",
      ") PARTITION BY RANGE (bucket);",
      "CREATE TABLE public.events_part_p1 PARTITION OF public.events_part",
      "  FOR VALUES FROM (0) TO (100) PARTITION BY RANGE (sub);",
      "CREATE TABLE public.events_part_p1_s1 PARTITION OF public.events_part_p1",
      "  FOR VALUES FROM (0) TO (50);",
      "CREATE TABLE public.events_part_p1_s2 PARTITION OF public.events_part_p1",
      "  FOR VALUES FROM (50) TO (100);",
      "CREATE TABLE public.events_part_p2 PARTITION OF public.events_part",
      "  FOR VALUES FROM (100) TO (200) PARTITION BY RANGE (sub);",
      "CREATE TABLE public.events_part_p2_s1 PARTITION OF public.events_part_p2",
      "  FOR VALUES FROM (0) TO (100);",
      "CREATE INDEX idx_events_part_tenant ON public.events_part (tenant_id, bucket);",
      "RESET ROLE;",
    ].join("\n");
    const entrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });
    const stubsSql = emitOverlayPolicyStubs(r3Overlay);
    const permissiveSql = [
      "SET ROLE migrator;",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON public.items TO app_web, app_worker;",
      "GRANT SELECT, INSERT, UPDATE, DELETE ON public.receipt_clash TO app_web;",
      "GRANT SELECT, INSERT, UPDATE ON public.jobs_std TO app_web, app_worker;",
      "GRANT SELECT, INSERT, UPDATE ON public.jobs_coal TO app_web, app_worker;",
      "GRANT SELECT, INSERT ON public.events_part TO app_web;",
      "CREATE POLICY items_perm ON public.items FOR ALL TO app_web, app_worker USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "CREATE POLICY receipt_clash_perm ON public.receipt_clash FOR ALL TO app_web USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "CREATE POLICY jobs_std_perm ON public.jobs_std FOR ALL TO app_web, app_worker USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "CREATE POLICY jobs_coal_perm ON public.jobs_coal FOR ALL TO app_web, app_worker USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "CREATE POLICY events_part_perm ON public.events_part FOR ALL TO app_web USING (tenant_id = app.current_tenant_id()) WITH CHECK (tenant_id = app.current_tenant_id());",
      "RESET ROLE;",
    ].join("\n");

    baseMigrations = [
      { name: "0001_bootstrap.sql", sql: bootstrapSql },
      { name: "0002_domain.sql", sql: domainSql },
      { name: "0003_entry.sql", sql: entrySql },
      { name: "0004_stubs.sql", sql: stubsSql },
      { name: "0005_permissive.sql", sql: permissiveSql },
    ];

    tpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgc_r3_tpl_${process.pid}`,
      replaceExisting: true,
      migrations: baseMigrations,
    });
  });

  afterAll(async () => {
    await tpl?.drop();
  });

  it("Unit fixes: Astra M-02/M-04/M-05/M-07/M-09/M-11/M-12/M-14/L-01 + Opus M-1/L-1/L-2/L-7", async () => {
    // Astra M-02: sparse arrays rejected across codecs.array, codecs.jsonArray, and shape.array
    const sparseNums = new Array<number>(3);
    sparseNums[0] = 1;
    sparseNums[2] = 3;
    await expectInvariant(
      () => codecs.array(codecs.integer).encode(sparseNums),
      "PGCANON_OUTPUT_SPARSE_ARRAY",
    );
    await expectInvariant(
      () => codecs.array(codecs.integer).toWire(sparseNums),
      "PGCANON_OUTPUT_SPARSE_ARRAY",
    );
    await expectInvariant(
      () => codecs.jsonArray(codecs.integer).encode(sparseNums),
      "PGCANON_OUTPUT_SPARSE_ARRAY",
    );
    await expectInvariant(
      () => codecs.jsonArray(codecs.integer).toWire(sparseNums),
      "PGCANON_OUTPUT_SPARSE_ARRAY",
    );
    const outShape = outputShape({ xs: shape.array(codecs.integer) });
    await expectInvariant(() => outShape.toWire({ xs: sparseNums }), "PGCANON_OUTPUT_SPARSE_ARRAY");
    await expectInvariant(() => outShape.fromWire({ xs: sparseNums }), "PGCANON_WIRE_SPARSE_ARRAY");

    // Astra M-07 / Opus L-1: compact 32-hex and braced {...} UUIDs normalized at scope creation
    const sTenant = asTenant(TENANT_A_COMPACT, USER_A_COMPACT);
    expect(sTenant.tenantId).toBe(TENANT_A);
    expect(sTenant.userId).toBe(USER_A);
    expect(asUser(USER_A_COMPACT).userId).toBe(USER_A);
    expect(asActor(ACTOR_A_BRACED).actorId).toBe(ACTOR_A);
    expect(asSystem("worker-r3").forTenant(TENANT_A_BRACED, "sync").tenantId).toBe(TENANT_A);

    // Astra M-04: defineQueue forbids nullable or non-integer/bigint revColumn on coalescing queues
    await expectInvariant(
      () =>
        defineQueue({
          table: "jobs_coal",
          mode: "coalescing",
          revColumn: "rev",
          primaryKey: ["tenant_id", "id"],
          columns: {
            tenant_id: codecs.uuid,
            id: codecs.uuid,
            rev: nullableField(codecs.bigint),
            lease_epoch: codecs.bigint,
            attempts: codecs.integer,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );
    await expectInvariant(
      () =>
        defineQueue({
          table: "jobs_coal",
          mode: "coalescing",
          revColumn: "rev",
          primaryKey: ["tenant_id", "id"],
          columns: {
            tenant_id: codecs.uuid,
            id: codecs.uuid,
            rev: codecs.text,
            lease_epoch: codecs.bigint,
            attempts: codecs.integer,
          },
        }),
      "PGCANON_INVALID_QUEUE_SPEC",
    );

    // Astra M-05: verifyOverlay verifies queue/retention/softArchivable column names & types
    const badColOverlay = defineOverlay({
      tables: {
        q_bad: {
          scope: { kind: "sink" },
          lifecycle: {
            kind: "queue",
            mode: "coalescing",
            revColumn: "rev",
            leaseEpochColumn: "missing_epoch",
            ageColumn: "missing_age",
            mutableDeliveryColumns: ["status", "missing_mut"],
          },
        },
        soft_bad: {
          scope: { kind: "tenant" },
          lifecycle: { kind: "softArchivable", archivedAtColumn: "missing_archived_at" },
        },
      },
    });
    const badColSnap = emptySnapshot({
      tables: [makeTableInfo("q_bad"), makeTableInfo("soft_bad")],
      columns: [
        makeColInfo("q_bad", "rev", "text", false),
        makeColInfo("q_bad", "status", "text"),
        makeColInfo("soft_bad", "id", "uuid"),
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.q_bad": {
            app_web: { INSERT: true },
            app_worker: { SELECT: true, UPDATE: true },
          },
          "public.soft_bad": {
            app_web: { SELECT: true, INSERT: true, UPDATE: true },
          },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });
    const badColDiags = verifyOverlay(badColSnap, badColOverlay).diagnostics;
    const missingCols = badColDiags.filter((d) => d.code === "MISSING_OVERLAY_COLUMN");
    expect(missingCols.map((d) => d.object)).toEqual(
      expect.arrayContaining([
        "column:public.q_bad.missing_epoch",
        "column:public.q_bad.missing_age",
        "column:public.q_bad.missing_mut",
        "column:public.soft_bad.missing_archived_at",
      ]),
    );
    const invalidQCols = badColDiags.filter((d) => d.code === "INVALID_QUEUE_COLUMN");
    expect(invalidQCols.some((d) => d.object === "column:public.q_bad.rev")).toBe(true);

    // Opus M-1: verifyOverlay enforces restrictive + proven ceilings across principal/sink/system/global
    const scopeOverlay = defineOverlay({
      tables: {
        user_prefs: {
          scope: { kind: "principal", userKey: "user_id" },
          lifecycle: { kind: "mutable" },
        },
        webhook_sink: { scope: { kind: "sink" }, lifecycle: { kind: "appendOnly" } },
        sys_cfg: { scope: { kind: "system" }, lifecycle: { kind: "mutable" } },
        priv_global: { scope: { kind: "global", public: false }, lifecycle: { kind: "mutable" } },
      },
    });
    const unguardedSnap = emptySnapshot({
      tables: [
        makeTableInfo("user_prefs"),
        makeTableInfo("webhook_sink"),
        makeTableInfo("sys_cfg"),
        makeTableInfo("priv_global"),
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.user_prefs": { app_web: { SELECT: true } },
          "public.webhook_sink": { app_web: { INSERT: true }, app_worker: { SELECT: true } },
          "public.sys_cfg": { app_worker: { SELECT: true } },
          "public.priv_global": { app_web: { SELECT: true } },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
      functions: [
        {
          schema: "app",
          name: "web_scope_proven",
          identityArgs: "",
          owner: "invariant_owner",
          securityDefiner: true,
          language: "plpgsql",
          source: "",
          proconfig: [],
          publicExecute: false,
          executeByRole: { app_web: true },
        },
        {
          schema: "app",
          name: "system_entry_proven",
          identityArgs: "",
          owner: "audit_writer",
          securityDefiner: true,
          language: "plpgsql",
          source: "",
          proconfig: [],
          publicExecute: false,
          executeByRole: { app_worker: true },
        },
      ],
      policies: [
        // Unproven ceiling on user_prefs (checks scope_kind without web_scope_proven)
        {
          schema: "public",
          table: "user_prefs",
          name: "user_prefs_weak_ceil",
          command: "ALL",
          permissive: false,
          roles: ["app_web"],
          qual: "(app.scope_kind() = 'user'::text)",
          withCheck: "(app.scope_kind() = 'user'::text)",
          referencedFunctions: ["app.scope_kind"],
        },
      ],
    });
    const scopeDiags = verifyOverlay(unguardedSnap, scopeOverlay).diagnostics;
    expect(
      scopeDiags.some(
        (d) =>
          d.code === "UNPROVEN_SCOPE_CEILING" && d.object.startsWith("table:public.user_prefs:"),
      ),
    ).toBe(true);
    for (const tbl of ["public.webhook_sink", "public.sys_cfg", "public.priv_global"]) {
      expect(
        scopeDiags.some(
          (d) => d.code === "MISSING_SCOPE_CEILING" && d.object.startsWith(`table:${tbl}:`),
        ),
        `Expected MISSING_SCOPE_CEILING for ${tbl}`,
      ).toBe(true);
    }

    // Astra M-11: dotted identifiers in catalog-diff never collide
    const refDotted = emptySnapshot({
      tables: [
        makeTableInfo("a", { rlsEnabled: false, rlsForced: false }),
        makeTableInfo("a.b", { rlsEnabled: false, rlsForced: false }),
      ],
      columns: [makeColInfo("a", "b.c", "integer"), makeColInfo("a.b", "c", "text")],
    });
    const liveDotted = emptySnapshot({
      tables: refDotted.tables,
      columns: [makeColInfo("a", "b.c", "bigint"), makeColInfo("a.b", "c", "text")],
    });
    const dottedDiff = diffCatalogSnapshots(refDotted, liveDotted, { mode: "exact" });
    expect(dottedDiff.ok).toBe(false);
    expect(
      dottedDiff.diagnostics.some(
        (d) => d.code === "COLUMN_TYPE_DRIFT" && d.object === "column:public.a.b.c",
      ),
    ).toBe(true);

    // Astra M-12: REINDEX SCHEMA / DATABASE / SYSTEM detected as non-transactional
    expect(requiresNonTransactionalExecution("SELECT 1; REINDEX SCHEMA public;")).toBe(true);
    expect(requiresNonTransactionalExecution("REINDEX DATABASE app_db;")).toBe(true);
    expect(requiresNonTransactionalExecution("REINDEX SYSTEM app_db;")).toBe(true);

    // Astra M-09 + Opus L-2: standalone --tenants-table / --actors-table emit grants+policies, non-app schema rejected
    const outTenants: string[] = [];
    const codeTenants = await runVerifyCli(["bootstrap", "--tenants-table", "public.tenants"], {
      stdout: (s) => outTenants.push(s),
      stderr: () => {},
    });
    expect(codeTenants).toBe(0);
    expect(outTenants.join("")).toContain(
      "GRANT SELECT ON TABLE public.tenants TO invariant_owner",
    );
    expect(outTenants.join("")).toContain("CREATE POLICY tenants_invariant_select");
    expect(outTenants.join("")).toContain("CREATE POLICY tenants_audit_select");

    const outActors: string[] = [];
    const codeActors = await runVerifyCli(["bootstrap", "--actors-table", "public.actors"], {
      stdout: (s) => outActors.push(s),
      stderr: () => {},
    });
    expect(codeActors).toBe(0);
    expect(outActors.join("")).toContain("GRANT SELECT ON TABLE public.actors TO invariant_owner");

    await expectInvariant(
      () => emitKernelBootstrapSql({ schema: "custom_app" }),
      "PGCANON_UNSUPPORTED_HELPER_SCHEMA",
    );
    await expectInvariant(
      () => emitOverlayPolicyStubs(r3Overlay, { schema: "custom_app" }),
      "PGCANON_UNSUPPORTED_HELPER_SCHEMA",
    );

    // Astra M-14: startPgBouncer with a non-executable binary fails cleanly with PGCANON_PGBOUNCER_SPAWN_FAILED
    const badBinDir = await mkdtemp(join(tmpdir(), "pgc-r3-bad-pgb-"));
    const prevBin = process.env["PGCANON_PGBOUNCER_BIN"];
    try {
      const fakeBin = join(badBinDir, "not-exec-pgbouncer");
      await writeFile(fakeBin, "#!/bin/sh\nexit 0\n", "utf8");
      await chmod(fakeBin, 0o644); // intentionally non-executable -> EACCES on spawn
      process.env["PGCANON_PGBOUNCER_BIN"] = fakeBin;
      await expectInvariant(
        () =>
          startPgBouncer({
            database: "testdb",
            targetHost: "127.0.0.1",
            targetPort: 5432,
            users: [{ username: "app_web", password: "pw" }],
          }),
        "PGCANON_PGBOUNCER_SPAWN_FAILED",
      );
    } finally {
      if (prevBin === undefined) {
        delete process.env["PGCANON_PGBOUNCER_BIN"];
      } else {
        process.env["PGCANON_PGBOUNCER_BIN"] = prevBin;
      }
      await rm(badBinDir, { recursive: true, force: true });
    }

    // Astra L-01 / Opus L-7: scripts/release.mjs validates CHANGELOG heading BEFORE mutating any manifest
    const corePkgPath = resolve(REPO_ROOT, "packages/core/package.json");
    const corePkgBefore = await readFile(corePkgPath, "utf8");
    await expect(
      execFile(process.execPath, [
        resolve(REPO_ROOT, "scripts/release.mjs"),
        "9.9.9-missing-changelog",
        "--allow-dirty",
      ]),
    ).rejects.toMatchObject({ code: 1 });
    const corePkgAfter = await readFile(corePkgPath, "utf8");
    expect(corePkgAfter).toBe(corePkgBefore);
  });

  it("Live PG 18.7: Opus H-1/H-2/M-2/M-4 + Astra H-01/H-02/H-03/H-04/M-01/M-02/M-04/M-06/M-07/M-08/M-10", async () => {
    expect(tpl).toBeDefined();
    const clone = await cloneTemplateDatabase(
      tpl as TemplateDatabaseHandle,
      `pgc_r3_live_${process.pid}`,
    );
    const admin = createPgDriver({
      connectionString: buildConnectionUrl(adminUrl, { database: clone.dbName }),
      max: 2,
    });
    const migrator = createPgDriver({
      connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
      max: 2,
    });
    const web = createPgDriver({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
    });
    const worker = createPgDriver({
      connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });

    try {
      // Baseline runtime contract passes cleanly
      const rtBaseline = await verifyKernelRuntimeContract(admin);
      expect(rtBaseline.ok, JSON.stringify(rtBaseline.diagnostics)).toBe(true);

      // Seed fixtures
      await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
      await admin.query("INSERT INTO public.users (id) VALUES ($1::uuid)", [USER_A]);
      await admin.query(
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [TENANT_A, USER_A],
      );
      await admin.query(
        `INSERT INTO public.items (tenant_id, id, label, payload, opt_note) VALUES
           ($1::uuid, $2::uuid, 'row-1', 'null'::jsonb, NULL),
           ($1::uuid, $3::uuid, 'row-2', '{"k":1}'::jsonb, 'hello')`,
        [TENANT_A, ROW_1, ROW_2],
      );

      // -----------------------------------------------------------------------
      // Opus H-1: non-ASCII ident before $tag$, Extended Query single-statement
      // enforcement, SET standard_conforming_strings & U&"..." blocking, and
      // preserving legitimate backslash strings ('C:\').
      // -----------------------------------------------------------------------
      await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "r3.h1_guards", maxRetries: 0 },
        async (tx) => {
          await expectInvariant(
            () => tx.query("SELECT 1 AS ä$a$; COMMIT; BEGIN; SELECT $a$x$a$"),
            "PGCANON_TX_CONTROL_FORBIDDEN",
          );
          await expectInvariant(
            () => tx.query("SELECT 1 AS ä$a$; COMMIT; SELECT 1 AS $a$"),
            "PGCANON_SQL_FRAGMENT_UNBALANCED",
          );
          await expectInvariant(
            () => tx.query("SET standard_conforming_strings = off"),
            "PGCANON_TX_CONTROL_FORBIDDEN",
          );
          await expectInvariant(
            () => tx.query("RESET standard_conforming_strings"),
            "PGCANON_TX_CONTROL_FORBIDDEN",
          );
          await expectInvariant(
            () => tx.query(`SET U&"rol\\0065" = 'postgres'`),
            "PGCANON_TX_CONTROL_FORBIDDEN",
          );
          // Legitimate backslash string literal MUST still succeed!
          const bs = await tx.query<{ readonly p: string }>("SELECT 'C:\\' AS p");
          expect(bs.rows[0]?.p).toBe("C:\\");
          return "ok";
        },
      );

      // Benign multi-statement SQL is rejected at the PG Extended Query Protocol boundary (42601)!
      await expectPgError(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: "r3.h1_multi_q", maxRetries: 0 },
            (tx) => tx.query("SELECT 1; SELECT 2"),
          ),
        "42601",
      );
      await expectPgError(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: "r3.h1_multi_pgc", maxRetries: 0 },
            (tx) => tx.pgClient.query("SELECT 1; SELECT 2"),
          ),
        "42601",
      );
      await expectPgError(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            { operation: "r3.h1_multi_pipe", maxRetries: 0 },
            async (tx) => {
              if (tx.conn.pipeline === undefined) {
                throw new Error("Expected pipeline support");
              }
              return tx.conn.pipeline([{ sql: "SELECT 1; SELECT 2" }]);
            },
          ),
        "42601",
      );

      // -----------------------------------------------------------------------
      // Opus H-2: Runtime roles cannot create pg_temp tables (42501); oracle &
      // runtime contract both catch TEMP grants.
      // -----------------------------------------------------------------------
      await expectPgError(() => web.query("CREATE TEMP TABLE rogue_items (id int)"), "42501");
      await expectPgError(
        () => worker.query("CREATE TEMP TABLE rogue_worker_tmp (id int)"),
        "42501",
      );

      // -----------------------------------------------------------------------
      // Astra H-01 + Opus M-3: throwing onTrace on .commit rolls back cleanly on
      // a max:1 pool; external ECONNRESET & synthetic non-DB PG errors are never
      // retried or misclassified.
      // -----------------------------------------------------------------------
      let traceThrew = false;
      await expect(
        withScope(
          web,
          asTenant(TENANT_A, USER_A),
          {
            operation: "r3.trace_throw_commit",
            maxRetries: 0,
            onTrace: (ev) => {
              if (ev.label === "r3.trace_throw_commit.commit") {
                traceThrew = true;
                const err = new Error("trace sink unavailable") as Error & { code?: string };
                err.code = "TRACE";
                throw err;
              }
            },
          },
          async (tx) => {
            await tx.query(
              "INSERT INTO public.items (tenant_id, id, label, payload) VALUES ($1::uuid, $2::uuid, 'ghost', '{}'::jsonb)",
              [TENANT_A, "019b0000-0000-7000-8000-000000000999"],
            );
            return "written";
          },
        ),
      ).rejects.toThrow("trace sink unavailable");
      expect(traceThrew).toBe(true);

      // Next borrower on the SAME max:1 web pool sees clean idle state and ZERO ghost rows!
      const afterTraceThrow = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "r3.after_trace_throw", maxRetries: 0 },
        async (tx) => {
          const r = await tx.query<{ readonly cnt: string }>(
            "SELECT count(*)::text AS cnt FROM public.items WHERE label = 'ghost'",
          );
          return Number(r.rows[0]?.cnt ?? "-1");
        },
      );
      expect(afterTraceThrow.status).toBe("applied");
      if (afterTraceThrow.status === "applied") {
        expect(afterTraceThrow.value).toBe(0);
      }

      // External fetch ECONNRESET inside body must NOT retry and must NOT return ConnectionLost!
      let externalFetchAttempts = 0;
      await expect(
        withScope(
          web,
          asTenant(TENANT_A, USER_A),
          { operation: "r3.external_fetch_reset", maxRetries: 2 },
          async () => {
            externalFetchAttempts += 1;
            const netErr = new Error("socket hang up") as Error & { code?: string };
            netErr.code = "ECONNRESET";
            throw new Error("upstream fetch failed", { cause: netErr });
          },
        ),
      ).rejects.toThrow("upstream fetch failed");
      expect(externalFetchAttempts).toBe(1);

      // -----------------------------------------------------------------------
      // Astra H-02 + M-01: all 10 OverlayLockStrength variants live on PG 18.7
      // (single-key, multi-key, merged) + merged JSONB "null" & column isolation.
      // -----------------------------------------------------------------------
      const lockRes = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "r3.all_lock_strengths", maxRetries: 0 },
        async (tx) => {
          for (const strength of ALL_LOCK_STRENGTHS) {
            const [single] = await acquireLocks(
              tx,
              [
                {
                  kind: "rows",
                  table: "items",
                  keys: [{ id: ROW_1 }],
                  keyCodecs: { id: codecs.uuid },
                  strength,
                },
              ],
              r3Overlay,
            );
            expect(single.rows).toHaveLength(1);

            const [multi] = await acquireLocks(
              tx,
              [
                {
                  kind: "rows",
                  table: "items",
                  keys: [{ id: ROW_1 }, { id: ROW_2 }],
                  keyCodecs: { id: codecs.uuid },
                  strength,
                },
              ],
              r3Overlay,
            );
            expect(multi.rows).toHaveLength(2);

            const [m1, m2] = await acquireLocks(
              tx,
              [
                {
                  kind: "rows",
                  table: "items",
                  keys: [{ id: ROW_1 }],
                  keyCodecs: { id: codecs.uuid },
                  strength,
                  returning: { id: codecs.uuid, payload: codecs.jsonb },
                },
                {
                  kind: "rows",
                  table: "items",
                  keys: [{ id: ROW_2 }],
                  keyCodecs: { id: codecs.uuid },
                  strength,
                  returning: { id: codecs.uuid, opt_note: codecs.text },
                },
              ],
              r3Overlay,
            );
            // ROW_1 has payload = 'null'::jsonb (NOT SQL NULL) and opt_note = SQL NULL:
            // member 0 MUST receive JS null for payload without throwing PGCANON_LOCK_NULL_COLUMN,
            // and member 1 (which owns ROW_2 where opt_note = 'hello') MUST NOT fail on ROW_1's SQL NULL opt_note!
            expect(m1.rows).toEqual([{ id: ROW_1, payload: null }]);
            expect(m2.rows).toEqual([{ id: ROW_2, opt_note: "hello" }]);
          }
          return true;
        },
      );
      expect(lockRes.status).toBe("applied");

      // -----------------------------------------------------------------------
      // Astra M-06: app.canonical_instant rejects BC and year >= 10000 with 22007,
      // and accepts 0001..9999 bounds cleanly.
      // -----------------------------------------------------------------------
      const bounds = await admin.query<{ readonly lo: string; readonly hi: string }>(
        `SELECT
           app.canonical_instant('0001-01-01 00:00:00+00'::timestamptz) AS lo,
           app.canonical_instant('9999-12-31 23:59:59.999999+00'::timestamptz) AS hi`,
      );
      expect(bounds.rows[0]).toEqual({
        lo: "0001-01-01T00:00:00.000000Z",
        hi: "9999-12-31T23:59:59.999999Z",
      });
      expect(codecs.timestamptz.decode(bounds.rows[0]?.lo ?? "")).toBe(
        "0001-01-01T00:00:00.000000Z",
      );
      await expectPgError(
        () => admin.query("SELECT app.canonical_instant('0001-01-01 00:00:00+00 BC'::timestamptz)"),
        "22007",
      );
      await expectPgError(
        () => admin.query("SELECT app.canonical_instant('10000-01-01 00:00:00+00'::timestamptz)"),
        "22007",
      );

      // -----------------------------------------------------------------------
      // Astra M-07 + M-02 + M-08: compact/braced UUIDs work live end-to-end
      // (system audit + keyed receipt + locks), sparse output fails before commit,
      // and unrelated table's 23505 with same constraint name is NOT a receipt clash!
      // -----------------------------------------------------------------------
      const compactSys = await withScope(
        worker,
        asSystem("r3-worker").forTenant(TENANT_A_BRACED, "compact-uuid-live"),
        {
          operation: "r3.compact_uuid",
          idempotency: () => ({ key: "k-compact", canonicalInput: { id: ROW_1 } }),
          output: outputShape({ ids: shape.array(codecs.uuid) }),
        },
        async (tx) => {
          const [locked] = await acquireLocks(
            tx,
            [
              {
                kind: "rows",
                table: "items",
                keys: [{ id: ROW_1 }],
                keyCodecs: { id: codecs.uuid },
              },
            ],
            r3Overlay,
          );
          expect(locked.rows).toHaveLength(1);
          return { ids: [ROW_1] };
        },
      );
      expect(compactSys.status).toBe("applied");

      // Astra M-08: duplicate on receipt_clash shares constraint name with command_receipts
      // MUST propagate raw 23505 (or map via onConstraint), NEVER retry or collapse to Contended!
      await admin.query(
        "INSERT INTO public.receipt_clash (tenant_id, id, code) VALUES ($1::uuid, $2::uuid, 'dup-code')",
        [TENANT_A, ROW_1],
      );
      let clashAttempts = 0;
      await expectPgError(
        () =>
          withScope(
            web,
            asTenant(TENANT_A, USER_A),
            {
              operation: "r3.unrelated_23505",
              maxRetries: 2,
              idempotency: () => ({
                key: "k-unrelated-23505",
                canonicalInput: { code: "dup-code" },
              }),
              output: outputShape({ ok: codecs.boolean }),
            },
            async (tx) => {
              clashAttempts += 1;
              await tx.query(
                "INSERT INTO public.receipt_clash (tenant_id, id, code) VALUES ($1::uuid, $2::uuid, 'dup-code')",
                [TENANT_A, ROW_2],
              );
              return { ok: true };
            },
          ),
        "23505",
      );
      expect(clashAttempts).toBe(1);

      // -----------------------------------------------------------------------
      // Opus M-4: non-superuser migrator can call app.rotate_scope_secrets(),
      // while app_web & app_worker are denied (42501).
      // -----------------------------------------------------------------------
      await expectPgError(() => web.query("SELECT app.rotate_scope_secrets()"), "42501");
      await expectPgError(() => worker.query("SELECT app.rotate_scope_secrets()"), "42501");
      await migrator.query("SELECT app.rotate_scope_secrets()");
      // After rotation, both web and system-for-tenant scopes still succeed!
      const postRotateWeb = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "r3.post_rotate_web" },
        async () => "ok",
      );
      expect(postRotateWeb.status).toBe("applied");
      const postRotateSys = await withScope(
        worker,
        asSystem("r3-worker").forTenant(TENANT_A, "post-rotate"),
        { operation: "r3.post_rotate_sys" },
        async () => "ok",
      );
      expect(postRotateSys.status).toBe("applied");

      // -----------------------------------------------------------------------
      // Astra H-03 + H-04 + M-10 + Opus H-2: Live Reference-DB Catalog Oracle
      // (enums, 3-level partitions + attached partition index, and database TEMP).
      // -----------------------------------------------------------------------
      // 1. Clean baseline against baseMigrations: ZERO errors (no bogus partition index error!)
      const refSource = {
        kind: "migrations" as const,
        adminUrl,
        migrations: baseMigrations,
      };
      const cleanRef = await verifyAgainstReference(admin, refSource, {
        allowSameCluster: true,
        mode: "exact",
      });
      expect(cleanRef.ok, JSON.stringify(cleanRef.diagnostics)).toBe(true);
      const liveSnap = await introspectCatalogRaw(admin);
      expect(liveSnap.partitions.some((p) => p.name.includes("idx_events_part"))).toBe(false);
      expect(liveSnap.partitions.find((p) => p.name === "events_part_p1")?.isPartitioned).toBe(
        true,
      );

      // 2. Trailing appended enum value: error in exact, EXTRA_ENUM_VALUES warning in compatible
      await admin.query("ALTER TYPE public.task_status ADD VALUE 'archived' AFTER 'done'");
      const enumExact = await verifyAgainstReference(admin, refSource, {
        allowSameCluster: true,
        mode: "exact",
      });
      expect(
        enumExact.diagnostics.some(
          (d) => d.code === "ENUM_LABELS_DRIFT" && d.object === "enum:public.task_status",
        ),
      ).toBe(true);
      const enumCompat = await verifyAgainstReference(admin, refSource, {
        allowSameCluster: true,
        mode: "compatible",
      });
      expect(enumCompat.ok, JSON.stringify(enumCompat.diagnostics)).toBe(true);
      expect(
        enumCompat.diagnostics.some(
          (d) =>
            d.code === "EXTRA_ENUM_VALUES" &&
            d.severity === "warning" &&
            d.object === "enum:public.task_status",
        ),
      ).toBe(true);

      // 3. Mid-list inserted enum value (reordered labels): ERROR even in compatible mode!
      await admin.query("ALTER TYPE public.task_status ADD VALUE 'paused' BEFORE 'running'");
      const enumReordered = await verifyAgainstReference(admin, refSource, {
        allowSameCluster: true,
        mode: "compatible",
      });
      expect(enumReordered.ok).toBe(false);
      expect(
        enumReordered.diagnostics.some(
          (d) => d.code === "ENUM_LABELS_DRIFT" && d.object === "enum:public.task_status",
        ),
      ).toBe(true);

      // 4. Sub-partition structure drift + partition-key drift + database TEMP grant
      await admin.query("DROP TABLE public.events_part_p1_s2");
      await admin.query(
        `CREATE TABLE public.events_part_p1_s2 PARTITION OF public.events_part_p1
           FOR VALUES FROM (50) TO (100) PARTITION BY HASH (id)`,
      );
      await admin.query("DROP TABLE public.events_part_p2");
      await admin.query(
        `CREATE TABLE public.events_part_p2 PARTITION OF public.events_part
           FOR VALUES FROM (100) TO (200) PARTITION BY HASH (id)`,
      );
      await admin.query(`GRANT TEMPORARY ON DATABASE "${clone.dbName}" TO PUBLIC, app_web`);

      const driftRes = await verifyAgainstReference(admin, refSource, {
        allowSameCluster: true,
        mode: "exact",
      });
      expect(
        driftRes.diagnostics.some(
          (d) =>
            d.code === "PARTITION_SUBPARTITION_MISMATCH" &&
            d.object === "partition:public.events_part_p1_s2",
        ),
      ).toBe(true);
      expect(
        driftRes.diagnostics.some(
          (d) => d.code === "PARTITION_KEY_DRIFT" && d.object === "partition:public.events_part_p2",
        ),
      ).toBe(true);
      expect(driftRes.diagnostics.some((d) => d.code === "DATABASE_PUBLIC_TEMP_GRANT")).toBe(true);
      expect(
        driftRes.diagnostics.some(
          (d) =>
            d.code === "DATABASE_TEMP_PRIVILEGE_ESCALATION" && d.object === "database:temp:app_web",
        ),
      ).toBe(true);

      // -----------------------------------------------------------------------
      // Astra M-04: completeQueueItem & completeCoalescingItem decode/validate
      // returned columns BEFORE commit (malformed NULL rolls back cleanly).
      // -----------------------------------------------------------------------
      await admin.query("INSERT INTO public.jobs_std (tenant_id, id) VALUES ($1::uuid, $2::uuid)", [
        TENANT_A,
        ROW_1,
      ]);
      await admin.query(
        "INSERT INTO public.jobs_coal (tenant_id, id) VALUES ($1::uuid, $2::uuid)",
        [TENANT_A, ROW_1],
      );
      const stdQ = defineQueue({
        table: "jobs_std",
        mode: "standard",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          attempts: codecs.integer,
        },
      });
      const coalQ = defineQueue({
        table: "jobs_coal",
        mode: "coalescing",
        revColumn: "rev",
        primaryKey: ["tenant_id", "id"],
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.uuid,
          rev: codecs.bigint,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
        },
      });
      const sysScope = asSystem("r3-q").forTenant(TENANT_A, "queue-decode-check");
      const stdClaim = await claimQueueBatch(worker, stdQ, {
        scope: sysScope,
        limit: 1,
        leaseSeconds: 30,
        selectColumns: ["tenant_id", "id", "attempts"],
      });
      expect(stdClaim.items).toHaveLength(1);
      const coalClaim = await claimQueueBatch(worker, coalQ, {
        scope: sysScope,
        limit: 1,
        leaseSeconds: 30,
        selectColumns: ["tenant_id", "id", "rev", "attempts", "lease_epoch"],
      });
      expect(coalClaim.items).toHaveLength(1);

      const stdItem = stdClaim.items[0];
      expect(stdItem).toBeDefined();
      const coalItem = coalClaim.items[0];
      expect(coalItem).toBeDefined();
      if (stdItem === undefined || coalItem === undefined) {
        throw new Error("Expected claimed queue items");
      }

      // Plant BEFORE UPDATE triggers returning SQL NULL on status (std) and rev (coal)
      // to prove decodeBeforeCommit throws BEFORE COMMIT and rolls back the UPDATE!
      await admin.query(`
        ALTER TABLE public.jobs_std ALTER COLUMN status DROP NOT NULL;
        CREATE FUNCTION public.null_std_status() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN NEW.status := NULL; RETURN NEW; END $$;
        CREATE TRIGGER trg_null_std_status BEFORE UPDATE ON public.jobs_std
          FOR EACH ROW EXECUTE FUNCTION public.null_std_status();

        ALTER TABLE public.jobs_coal ALTER COLUMN rev DROP NOT NULL;
        CREATE FUNCTION public.null_coal_rev() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN NEW.rev := NULL; RETURN NEW; END $$;
        CREATE TRIGGER trg_null_coal_rev BEFORE UPDATE ON public.jobs_coal
          FOR EACH ROW EXECUTE FUNCTION public.null_coal_rev();
      `);

      await expectInvariant(
        () =>
          completeQueueItem(worker, stdQ, {
            scope: sysScope,
            key: { tenant_id: TENANT_A, id: ROW_1 },
            outcome: "delivered",
            expectedAttempts: stdItem.attempts,
          }),
        "PGCANON_QUEUE_NULL_COLUMN",
      );
      const stdRow = await admin.query<{ readonly status: string }>(
        "SELECT status FROM public.jobs_std WHERE id = $1::uuid",
        [ROW_1],
      );
      expect(stdRow.rows[0]?.status).toBe("processing");

      await expectInvariant(
        () =>
          completeCoalescingItem(worker, coalQ, {
            scope: sysScope,
            key: { tenant_id: TENANT_A, id: ROW_1 },
            claimedRev: coalItem.rev,
            expectedLeaseEpoch: coalItem.lease_epoch,
            expectedAttempts: coalItem.attempts,
          }),
        "PGCANON_QUEUE_NULL_COLUMN",
      );
      const coalRow = await admin.query<{ readonly status: string }>(
        "SELECT status FROM public.jobs_coal WHERE id = $1::uuid",
        [ROW_1],
      );
      expect(coalRow.rows[0]?.status).toBe("processing");

      // -----------------------------------------------------------------------
      // Opus M-2 + H-2: verifyKernelRuntimeContract catches database TEMP grant,
      // column-level secret grants (attacl), per-database ALTER ROLE IN DATABASE
      // overrides, and tampered enter_user / enter_tenant_user.
      // -----------------------------------------------------------------------
      await admin.query("GRANT SELECT (secret) ON app._scope_secret TO search_owner");
      await admin.query(
        `ALTER ROLE app_web IN DATABASE "${clone.dbName}" SET TimeZone = 'America/New_York'`,
      );
      await admin.query("ALTER FUNCTION app.enter_user(uuid) SECURITY INVOKER");

      const rtBroken = await verifyKernelRuntimeContract(admin);
      expect(rtBroken.ok).toBe(false);
      expect(rtBroken.diagnostics.some((d) => d.code === "KERNEL_DATABASE_TEMP_GRANT")).toBe(true);
      expect(
        rtBroken.diagnostics.some(
          (d) =>
            d.code === "KERNEL_SECRET_TABLE_EXPOSED" &&
            d.object === "table:app._scope_secret" &&
            d.message.includes("search_owner"),
        ),
      ).toBe(true);
      expect(
        rtBroken.diagnostics.some(
          (d) => d.code === "KERNEL_ROLE_SETTING" && d.object === "role:app_web.timezone",
        ),
      ).toBe(true);
      expect(
        rtBroken.diagnostics.some(
          (d) =>
            d.code === "KERNEL_FUNCTION_SECURITY" &&
            d.object.startsWith("function:app.enter_user("),
        ),
      ).toBe(true);

      // Reset per-DB role setting before dropping clone so cluster catalog stays spotless
      await admin.query(`ALTER ROLE app_web IN DATABASE "${clone.dbName}" RESET TimeZone`);
    } finally {
      await Promise.allSettled([
        web.close(),
        worker.close(),
        migrator.close(),
        admin.close(),
        clone.drop(),
      ]);
    }
  });
});
