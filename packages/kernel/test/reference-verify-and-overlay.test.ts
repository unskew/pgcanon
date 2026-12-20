/**
 * Core invariant: Unit + live PostgreSQL 18.7 proof for the Reference-DB
 * Catalog Oracle (`introspectCatalogRaw`, `diffCatalogSnapshots`,
 * `verifyAgainstReference`, `loadSqlMigrationsFromDir`), Compact Semantic
 * Overlay (`defineOverlay`, `verifyOverlay`), and `pgcanon diff` CLI — catching
 * planted faults F1–F5, a Turing-complete neutered RLS helper body, and dropped
 * column defaults against Anti-Todo's real SQL migrations with zero 1,900-LOC TS Graph.
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { diffCatalogSnapshots } from "../src/catalog-diff.js";
import type { CatalogSnapshot } from "../src/catalog-types.js";
import { runCli } from "../src/cli.js";
import { createPgDriver, type PgDriver } from "../src/driver.js";
import { PgCanonInvariantError } from "../src/errors.js";
import { defineOverlay, verifyOverlay } from "../src/overlay.js";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "../src/testing/index.js";
import { loadSqlMigrationsFromDir, verifyAgainstReference } from "../src/verify-reference.js";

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

const ANTI_TODO_SQL_DIR = resolve("examples/anti-todo/sql");

const antiTodoOverlay = defineOverlay({
  tables: {
    currencies: { scope: { kind: "global", public: true }, lifecycle: { kind: "mutable" } },
    users: { scope: { kind: "principal", userKey: "id" }, lifecycle: { kind: "mutable" } },
    tenants: { scope: { kind: "tenant", tenantKey: "id" }, lifecycle: { kind: "mutable" } },
    tenant_members: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    tenant_invitations: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    system_access_log: {
      scope: { kind: "tenant" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 365,
        actor: "retention_owner",
        ageColumn: "entered_at",
        pruneFunction: "app.prune_system_access_log",
      },
    },
    outbox_messages: { scope: { kind: "sink" }, lifecycle: { kind: "mutable" } },
    webhook_events: {
      scope: { kind: "system" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 90,
        actor: "retention_owner",
        ageColumn: "received_at",
        pruneFunction: "app.prune_webhook_events",
      },
    },
    ledger_accounts: {
      scope: { kind: "tenant" },
      lifecycle: { kind: "softArchivable", archivedAtColumn: "archived_at" },
    },
    ledger_transactions: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    ledger_entries: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    command_receipts: {
      scope: { kind: "tenant" },
      lifecycle: {
        kind: "appendOnlyWithRetention",
        minAgeDays: 90,
        actor: "retention_owner",
        ageColumn: "created_at",
        pruneFunction: "app.prune_command_receipts",
      },
    },
    proposals: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    proposal_lines: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    export_batches: { scope: { kind: "tenant" }, lifecycle: { kind: "mutable" } },
    credit_adjustments: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
    export_batch_items: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
  },
  invariants: [
    {
      kind: "counterOnAnchor",
      name: "tenants_last_owner",
      anchorTable: "tenants",
      counterColumn: "owner_count",
      sourceTable: "tenant_members",
      ownerRole: "invariant_owner",
      triggerName: "tenant_members_sync_owner_count",
      constraintName: "tenants_last_owner",
      readPredicateSql: "owner_count - 1 >= 1",
      recomputeSql: "SELECT 1",
    },
    {
      kind: "states",
      table: "tenant_invitations",
      column: "status",
      initial: ["pending"],
      transitions: { pending: ["accepted", "revoked"], accepted: [], revoked: [] },
      constraintName: "tenant_invitations_state_machine",
      triggerName: "tenant_invitations_state_machine",
    },
    {
      kind: "setInvariant",
      name: "ledger_double_entry_balance",
      table: "ledger_entries",
      triggerName: "ledger_entries_zero_sum_and_seal",
      constraintNames: [
        "ledger_entries_min_legs",
        "ledger_entries_zero_sum",
        "ledger_entries_tx_sealed",
      ],
      deferred: false,
    },
    {
      kind: "setInvariant",
      name: "ledger_header_entry_count_seal",
      table: "ledger_transactions",
      triggerName: "ledger_transactions_entry_count_seal",
      constraintNames: ["ledger_transactions_entry_count_seal"],
      deferred: true,
    },
    {
      kind: "states",
      table: "proposals",
      column: "status",
      initial: ["draft"],
      transitions: { draft: ["sent"], sent: ["approved"], approved: [] },
      constraintName: "proposals_state_machine",
      triggerName: "proposals_state_machine",
    },
    {
      kind: "counterOnAnchor",
      name: "proposals_credit_cap",
      anchorTable: "proposals",
      counterColumn: "credited_minor",
      sourceTable: "credit_adjustments",
      ownerRole: "invariant_owner",
      triggerName: "credit_adjustments_sync_credited_minor",
      constraintName: "proposals_credited_le_total",
      readPredicateSql: "credited_minor + $amount <= total_minor",
      recomputeSql: "SELECT 0",
    },
  ],
  receipts: { table: "public.command_receipts" },
  ignoreTables: ["app._scope_secret", "app._system_audit_secret"],
});

function makeBaseSnapshot(): CatalogSnapshot {
  return {
    schemas: ["app", "public"],
    runtimeRoles: ["app_web", "app_worker"],
    tables: [
      {
        schema: "public",
        name: "tenants",
        owner: "migrator",
        rlsEnabled: true,
        rlsForced: true,
        hasPublicGrants: false,
        comment: "pgcanon:scope=tenant",
        isPartitioned: false,
      },
    ],
    partitions: [
      {
        schema: "public",
        name: "tenants_p1",
        parentSchema: "public",
        parentName: "tenants",
        rlsEnabled: true,
        rlsForced: true,
        directAppGrants: [],
      },
    ],
    views: [
      {
        schema: "public",
        name: "summary_v",
        owner: "migrator",
        reloptions: ["security_invoker=true"],
      },
    ],
    matviews: [],
    columns: [
      {
        schema: "public",
        table: "tenants",
        name: "id",
        pgType: "uuid",
        notNull: true,
        hasDefault: true,
        generated: false,
      },
      {
        schema: "public",
        table: "tenants",
        name: "owner_count",
        pgType: "integer",
        notNull: true,
        hasDefault: true,
        generated: false,
      },
    ],
    policies: [
      {
        schema: "public",
        table: "tenants",
        name: "tenants_web_select",
        permissive: true,
        command: "SELECT",
        roles: ["app_web"],
        qual: "true",
        withCheck: null,
      },
      {
        schema: "public",
        table: "tenants",
        name: "tenants_web_ceiling",
        permissive: false,
        command: "ALL",
        roles: ["app_web"],
        qual: "(app.scope_kind() = 'tenant'::text)",
        withCheck: "(app.scope_kind() = 'tenant'::text)",
      },
    ],
    constraints: [
      {
        schema: "public",
        table: "tenants",
        name: "tenants_pkey",
        type: "p",
        validated: true,
        enforced: true,
        deferrable: false,
        initDeferred: false,
        deleteAction: " ",
        columns: ["id"],
        refSchema: null,
        refTable: null,
        refColumns: [],
        definition: "PRIMARY KEY (id)",
      },
      {
        schema: "public",
        table: "tenants",
        name: "tenants_owner_nonneg",
        type: "c",
        validated: true,
        enforced: true,
        deferrable: false,
        initDeferred: false,
        deleteAction: " ",
        columns: ["owner_count"],
        refSchema: null,
        refTable: null,
        refColumns: [],
        definition: "CHECK ((owner_count >= 0))",
      },
    ],
    indexes: [
      {
        schema: "public",
        table: "tenants",
        name: "tenants_pkey",
        valid: true,
        ready: true,
        unique: true,
        method: "btree",
        columns: ["id"],
        predicate: null,
        definition: "CREATE UNIQUE INDEX tenants_pkey ON public.tenants USING btree (id)",
      },
      {
        schema: "public",
        table: "tenants",
        name: "idx_tenants_owner_count",
        valid: true,
        ready: true,
        unique: false,
        method: "btree",
        columns: ["owner_count"],
        predicate: null,
        definition:
          "CREATE INDEX idx_tenants_owner_count ON public.tenants USING btree (owner_count)",
      },
    ],
    triggers: [
      {
        schema: "public",
        table: "tenants",
        name: "tenants_guard",
        enabled: "O",
        deferrable: false,
        initDeferred: false,
        isConstraintTrigger: false,
        timing: "BEFORE",
        level: "ROW",
        events: ["UPDATE"],
        newTable: null,
        oldTable: null,
        functionName: "app.guard_tenants",
      },
    ],
    roles: [
      {
        name: "app_web",
        login: true,
        bypassRls: false,
        superuser: false,
        createRole: false,
        createDb: false,
        replication: false,
        settings: { TimeZone: "UTC" },
      },
    ],
    runtimeMemberships: [],
    functions: [
      {
        schema: "app",
        name: "web_scope_proven",
        identityArgs: "",
        owner: "invariant_owner",
        securityDefiner: true,
        language: "sql",
        source: "SELECT current_setting('app.web_scope_proof', true) = app._web_scope_mac();",
        proconfig: ["search_path=pg_catalog, app, pg_temp"],
        publicExecute: false,
        executeByRole: { app_web: true },
      },
    ],
    defaultAcls: [
      { role: "migrator", objType: "f", acl: "{migrator=X/migrator}", grantsPublicExecute: false },
    ],
    parameterAcls: [],
    privileges: {
      schemaCreate: { app_web: { public: false, app: false } },
      tablePrivs: {
        "public.tenants": {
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
      columnPrivs: {
        "public.tenants": {
          app_web: {
            SELECT: ["id", "owner_count"],
            INSERT: [],
            UPDATE: [],
          },
        },
      },
      anyColumnPrivs: {
        "public.tenants": {
          app_web: { SELECT: true, INSERT: false, UPDATE: false },
        },
      },
    },
  };
}

async function execCli(
  argv: readonly string[],
  opts?: { readonly env?: Readonly<Record<string, string | undefined>>; readonly cwd?: string },
): Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await runCli(argv, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
    env: opts?.env ?? {},
    ...(opts?.cwd !== undefined ? { cwd: opts.cwd } : {}),
  });
  return { code, stdout, stderr };
}

describe("diffCatalogSnapshots & SemanticOverlay — pure unit tests", () => {
  it("reports ok=true on identical snapshots and distinguishes exact vs compatible for expand-phase drift", () => {
    const ref = makeBaseSnapshot();
    expect(diffCatalogSnapshots(ref, ref)).toMatchObject({ ok: true, errors: [], warnings: [] });

    const [baseTable] = ref.tables;
    const [pkIndex, nonUniqueIndex] = ref.indexes;
    if (baseTable === undefined || pkIndex === undefined || nonUniqueIndex === undefined) {
      throw new Error("base fixture missing expected table/indexes");
    }

    const live: CatalogSnapshot = {
      ...ref,
      tables: [
        { ...baseTable, comment: "pgcanon:scope=tenant v2" },
        {
          schema: "public",
          name: "extra_tbl",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
      ],
      columns: [
        ...ref.columns,
        {
          schema: "public",
          table: "tenants",
          name: "extra_col",
          pgType: "text",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
      ],
      indexes: [pkIndex, { ...nonUniqueIndex, valid: false, ready: false }],
      privileges: {
        ...ref.privileges,
        columnPrivs: {
          "public.tenants": {
            app_web: {
              SELECT: ["id", "owner_count", "extra_col"],
              INSERT: [],
              UPDATE: [],
            },
          },
        },
      },
    };

    const exactReport = diffCatalogSnapshots(live, ref, { mode: "exact" });
    expect(exactReport.ok).toBe(false);
    expect(exactReport.errors.map((d) => d.code)).toEqual(
      expect.arrayContaining([
        "EXTRA_TABLE",
        "EXTRA_COLUMN",
        "TABLE_COMMENT_DRIFT",
        "INVALID_INDEX",
      ]),
    );

    const compatReport = diffCatalogSnapshots(live, ref, { mode: "compatible" });
    expect(compatReport.ok).toBe(true);
    expect(compatReport.errors).toEqual([]);
    expect(compatReport.warnings.map((d) => d.code)).toEqual(
      expect.arrayContaining([
        "EXTRA_TABLE",
        "EXTRA_COLUMN",
        "TABLE_COMMENT_DRIFT",
        "INVALID_INDEX",
      ]),
    );

    // ignoreTables supports both bare names (defaulting to public) and qualified names
    const ignoredReport = diffCatalogSnapshots(live, ref, {
      mode: "exact",
      ignoreTables: ["extra_tbl"],
      checkComments: false,
    });
    expect(ignoredReport.errors.some((d) => d.code === "EXTRA_TABLE")).toBe(false);
    expect(ignoredReport.errors.some((d) => d.code === "TABLE_COMMENT_DRIFT")).toBe(false);
  });

  it("fails closed even in compatible mode on function body drift, privilege escalation, invalid unique index, NOT VALID / NOT ENFORCED constraint, and disabled trigger", () => {
    const ref = makeBaseSnapshot();
    const [baseFn] = ref.functions;
    const [pkIndex, nonUniqueIndex] = ref.indexes;
    const [pkCon, checkCon] = ref.constraints;
    const [baseTrig] = ref.triggers;
    const [baseView] = ref.views;
    const [basePart] = ref.partitions;
    if (
      baseFn === undefined ||
      pkIndex === undefined ||
      nonUniqueIndex === undefined ||
      pkCon === undefined ||
      checkCon === undefined ||
      baseTrig === undefined ||
      baseView === undefined ||
      basePart === undefined
    ) {
      throw new Error("base fixture missing expected objects");
    }

    const live: CatalogSnapshot = {
      ...ref,
      functions: [
        {
          ...baseFn,
          source:
            "BEGIN IF false THEN PERFORM current_setting('app._web_scope_mac', true); END IF; RETURN true; END;",
        },
      ],
      indexes: [{ ...pkIndex, valid: false, ready: true }, nonUniqueIndex],
      constraints: [pkCon, { ...checkCon, validated: false, enforced: false }],
      triggers: [{ ...baseTrig, enabled: "D" }],
      privileges: {
        ...ref.privileges,
        columnPrivs: {
          "public.tenants": {
            app_web: {
              SELECT: ["id", "owner_count"],
              INSERT: [],
              UPDATE: ["owner_count"],
            },
          },
        },
      },
      views: [{ ...baseView, reloptions: [] }],
      partitions: [{ ...basePart, rlsForced: false, directAppGrants: ["app_web"] }],
    };

    const report = diffCatalogSnapshots(live, ref, { mode: "compatible" });
    expect(report.ok).toBe(false);
    const codes = new Set(report.errors.map((d) => d.code));
    expect(codes).toContain("FUNCTION_BODY_DRIFT");
    expect(codes).toContain("COLUMN_PRIVILEGE_ESCALATION");
    expect(codes).toContain("INVALID_INDEX");
    expect(codes).toContain("CONSTRAINT_NOT_VALID");
    expect(codes).toContain("CONSTRAINT_NOT_ENFORCED");
    expect(codes).toContain("TRIGGER_ENABLED_DRIFT");
    expect(codes).toContain("VIEW_OPTIONS_DRIFT");
    expect(codes).toContain("PARTITION_RLS_REGRESSION");
    expect(codes).toContain("PARTITION_DIRECT_GRANT_ESCALATION");

    const noBodyCheck = diffCatalogSnapshots(live, ref, {
      mode: "compatible",
      checkFunctionBodies: false,
    });
    expect(noBodyCheck.errors.some((d) => d.code === "FUNCTION_BODY_DRIFT")).toBe(false);
  });

  it("validates defineOverlay identifiers and enforces verifyOverlay security rules", () => {
    expect(() => defineOverlay({ tables: {} })).toThrow(PgCanonInvariantError);
    expect(() =>
      defineOverlay({
        tables: { items: { scope: { kind: "tenant" } } },
        receipts: { table: "bad table" },
      }),
    ).toThrow(PgCanonInvariantError);
    expect(() =>
      defineOverlay({
        tables: { items: { scope: { kind: "tenant" } } },
        receipts: { uniqueConstraint: "Bad-Name" },
      }),
    ).toThrow(PgCanonInvariantError);
    expect(() =>
      defineOverlay({
        tables: {
          secrets: { scope: { kind: "tenant" }, companionOf: "missing_parent" },
        },
      }),
    ).toThrow(PgCanonInvariantError);

    const overlay = defineOverlay({
      tables: {
        items: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
        item_secrets: { scope: { kind: "tenant" }, companionOf: "items" },
        events: { scope: { kind: "sink" } },
      },
      invariants: [
        {
          kind: "states",
          table: "items",
          column: "status",
          initial: ["open"],
          transitions: { open: [] },
          constraintName: "items_sm",
          triggerName: "items_sm_trg",
        },
      ],
    });

    const snap: CatalogSnapshot = {
      ...makeBaseSnapshot(),
      tables: [
        {
          schema: "public",
          name: "items",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: true,
          comment: null,
          isPartitioned: false,
        },
        {
          schema: "public",
          name: "item_secrets",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
        {
          schema: "public",
          name: "events",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
        {
          schema: "public",
          name: "unclassified_tbl",
          owner: "migrator",
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
      ],
      policies: [
        // Restrictive-only on items
        {
          schema: "public",
          table: "items",
          name: "items_ceiling",
          permissive: false,
          command: "ALL",
          roles: ["app_web"],
          qual: "true",
          withCheck: "true",
        },
        // Permissive-only (missing ceiling) on item_secrets
        {
          schema: "public",
          table: "item_secrets",
          name: "secrets_allow",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "true",
          withCheck: null,
        },
        {
          schema: "public",
          table: "events",
          name: "events_insert",
          permissive: true,
          command: "INSERT",
          roles: ["app_web"],
          qual: null,
          withCheck: "true",
        },
      ],
      constraints: [
        {
          schema: "public",
          table: "items",
          name: "items_pkey",
          type: "p",
          validated: true,
          enforced: true,
          deferrable: false,
          initDeferred: false,
          deleteAction: " ",
          columns: ["id"],
          refSchema: null,
          refTable: null,
          refColumns: [],
          definition: "PRIMARY KEY (id)",
        },
      ],
      triggers: [
        {
          schema: "public",
          table: "items",
          name: "items_sm_trg",
          enabled: "D",
          deferrable: false,
          initDeferred: false,
          isConstraintTrigger: false,
          timing: "BEFORE",
          level: "ROW",
          events: ["UPDATE"],
          newTable: null,
          oldTable: null,
          functionName: "app.items_sm",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.item_secrets": { app_web: { SELECT: true } },
          "public.events": { app_web: { INSERT: true, DELETE: true } },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    };

    const report = verifyOverlay(snap, overlay, { mode: "exact" });
    expect(report.ok).toBe(false);
    const codes = new Set(report.errors.map((d) => d.code));
    expect(codes).toContain("PUBLIC_TABLE_GRANT");
    expect(codes).toContain("UNCLASSIFIED_TABLE");
    expect(codes).toContain("RESTRICTIVE_ONLY_RLS");
    expect(codes).toContain("MISSING_SCOPE_CEILING");
    expect(codes).toContain("TENANT_PK_MISSING_TENANT_KEY");
    expect(codes).toContain("COMPANION_SECRET_LEAK");
    expect(codes).toContain("SINK_MUTATION_GRANT");
    expect(codes).toContain("MISSING_APPEND_ONLY_TRIGGER");
    expect(codes).toContain("DISABLED_TRIGGER");

    const compat = verifyOverlay(snap, overlay, { mode: "compatible" });
    expect(compat.warnings.some((d) => d.code === "UNCLASSIFIED_TABLE")).toBe(true);
    expect(compat.errors.some((d) => d.code === "UNCLASSIFIED_TABLE")).toBe(false);
  });

  it("throws PGCANON_EMPTY_MIGRATIONS_DIR when loading an empty directory", async () => {
    const emptyDir = await mkdtemp(join(tmpdir(), "pgcanon-empty-mig-"));
    try {
      await expect(loadSqlMigrationsFromDir(emptyDir)).rejects.toMatchObject({
        code: "PGCANON_EMPTY_MIGRATIONS_DIR",
      });
    } finally {
      await rm(emptyDir, { recursive: true, force: true });
    }
  });

  it("pgcanon diff CLI validates flags and redacts URLs and passwords", async () => {
    const help = await execCli(["diff", "--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("--ref-url");
    expect(help.stdout).toContain("--migrations");

    const cases: readonly (readonly string[])[] = [
      ["diff"],
      ["diff", "--url", "postgres://u:TopSecret1@127.0.0.1:1/live"],
      [
        "diff",
        "--url",
        "postgres://u:TopSecret1@127.0.0.1:1/live",
        "--ref-url",
        "postgres://u:TopSecret2@127.0.0.1:1/ref",
        "--migrations",
        ANTI_TODO_SQL_DIR,
        "--admin-url",
        "postgres://u:TopSecret3@127.0.0.1:1/postgres",
      ],
      [
        "diff",
        "--url",
        "postgres://u:TopSecret1@127.0.0.1:1/live",
        "--migrations",
        ANTI_TODO_SQL_DIR,
      ],
    ];
    for (const argv of cases) {
      const res = await execCli(argv);
      expect(res.code, `argv=${JSON.stringify(argv)}`).toBe(2);
      expect(res.stderr).not.toContain("TopSecret1");
      expect(res.stderr).not.toContain("TopSecret2");
      expect(res.stderr).not.toContain("TopSecret3");
    }

    const connErr = await execCli([
      "diff",
      "--url",
      "postgres://u:LivePw999@127.0.0.1:1/live",
      "--ref-url",
      "postgres://u:RefPw888@127.0.0.1:1/ref",
      "--migrator-password",
      "MigPw777",
    ]);
    expect(connErr.code).toBe(2);
    expect(connErr.stderr).not.toContain("LivePw999");
    expect(connErr.stderr).not.toContain("RefPw888");
    expect(connErr.stderr).not.toContain("MigPw777");
  });
});

describe("Reference-DB catalog oracle & SemanticOverlay — live PG 18.7 proof (Anti-Todo 0001..0004)", () => {
  let adminUrl: string;
  let adminBase: PgDriver;
  let liveClone: ClonedDatabaseHandle;
  let refClone: ClonedDatabaseHandle;
  let liveDriver: PgDriver;
  let refDriver: PgDriver;
  let tempDir: string;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;
    adminBase = createPgDriver({ connectionString: adminUrl, max: 2 });
    tempDir = await mkdtemp(join(tmpdir(), "pgcanon-diff-live-"));

    const template = {
      adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    };
    liveClone = await cloneTemplateDatabase(template, `pgc_diff_live_${process.pid}`);
    refClone = await cloneTemplateDatabase(template, `pgc_diff_ref_${process.pid}`);
    liveDriver = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });
    refDriver = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
  });

  afterAll(async () => {
    await Promise.allSettled([
      liveDriver?.close(),
      refDriver?.close(),
      liveClone?.drop(),
      refClone?.drop(),
      adminBase?.close(),
      rm(tempDir, { recursive: true, force: true }),
    ]);
  });

  it("clean live Anti-Todo clone matches ephemeral migration reference DB + compact SemanticOverlay with 0 errors", async () => {
    const migrations = await loadSqlMigrationsFromDir(ANTI_TODO_SQL_DIR);
    expect(migrations.map((m) => m.name)).toEqual([
      "0001_roles_and_helpers.sql",
      "0002_tenancy_and_system.sql",
      "0003_ledger_and_receipts.sql",
      "0004_proposals_and_credits.sql",
    ]);

    const report = await verifyAgainstReference(
      liveDriver,
      { kind: "migrations", adminUrl, migrations },
      { mode: "exact", overlay: antiTodoOverlay },
    );
    expect(report.diagnostics).toEqual([]);
    expect(report.ok).toBe(true);
    expect(report.errors).toEqual([]);
    expect(report.warnings).toEqual([]);

    const leftovers = await adminBase.query<{ readonly datname: string }>(
      `SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE 'pgc_ref_%'`,
    );
    expect(leftovers.rows).toEqual([]);
  });

  it("catches planted Faults F1–F5, Turing-complete neutered RLS helper body, and dropped column default", async () => {
    async function probeFault(
      sql: string,
      check: (report: Awaited<ReturnType<typeof verifyAgainstReference>>) => void,
    ): Promise<void> {
      const conn = await liveDriver.connect();
      try {
        await conn.query("BEGIN");
        await conn.query(sql);
        const report = await verifyAgainstReference(
          conn,
          { kind: "driver", driver: refDriver },
          { mode: "exact", overlay: antiTodoOverlay },
        );
        expect(report.ok, `SQL fault should fail: ${sql}`).toBe(false);
        check(report);
      } finally {
        await conn.query("ROLLBACK").catch(() => {});
        conn.release();
      }
    }

    // F1: NO FORCE ROW LEVEL SECURITY
    await probeFault("ALTER TABLE public.tenants NO FORCE ROW LEVEL SECURITY;", (r) => {
      expect(r.catalogDiagnostics.some((d) => d.code === "MISSING_FORCE_RLS")).toBe(true);
      expect(r.overlayDiagnostics.some((d) => d.code === "MISSING_FORCE_RLS")).toBe(true);
    });

    // F2: RENAME CONSTRAINT
    await probeFault(
      "ALTER TABLE public.proposals RENAME CONSTRAINT proposals_credited_le_total TO proposals_credited_le_total_renamed;",
      (r) => {
        expect(r.catalogDiagnostics.some((d) => d.code === "MISSING_CONSTRAINT")).toBe(true);
        expect(r.overlayDiagnostics.some((d) => d.code === "MISSING_OR_RENAMED_CONSTRAINT")).toBe(
          true,
        );
      },
    );

    // F3: DISABLE TRIGGER
    await probeFault(
      "ALTER TABLE public.ledger_entries DISABLE TRIGGER ledger_entries_forbid_mutation;",
      (r) => {
        expect(r.catalogDiagnostics.some((d) => d.code === "TRIGGER_ENABLED_DRIFT")).toBe(true);
        expect(r.overlayDiagnostics.some((d) => d.code === "MISSING_APPEND_ONLY_TRIGGER")).toBe(
          true,
        );
      },
    );

    // F4: GRANT EXECUTE TO PUBLIC
    await probeFault("GRANT EXECUTE ON FUNCTION app.enter_user(uuid) TO PUBLIC;", (r) => {
      expect(r.catalogDiagnostics.some((d) => d.code === "FUNCTION_PUBLIC_EXECUTE_DRIFT")).toBe(
        true,
      );
    });

    // F5: GRANT UPDATE (owner_count) ON public.tenants TO app_web
    await probeFault("GRANT UPDATE (owner_count) ON TABLE public.tenants TO app_web;", (r) => {
      expect(r.catalogDiagnostics.some((d) => d.code === "COLUMN_PRIVILEGE_ESCALATION")).toBe(true);
    });

    // Turing-complete neutered RLS helper proof (passes naive regex scans referencing current_setting + _web_scope_mac)
    await probeFault(
      `CREATE OR REPLACE FUNCTION app.web_scope_proven()
       RETURNS boolean
       LANGUAGE plpgsql
       STABLE
       SECURITY DEFINER
       SET search_path = pg_catalog, app, pg_temp
       AS $$
       BEGIN
         IF false THEN
           PERFORM current_setting('app._web_scope_mac', true);
         END IF;
         RETURN true;
       END;
       $$;`,
      (r) => {
        const bodyDrift = r.catalogDiagnostics.find(
          (d) => d.code === "FUNCTION_BODY_DRIFT" && d.object === "function:app.web_scope_proven()",
        );
        expect(bodyDrift).toBeDefined();
        expect(bodyDrift?.category).toBe("security");
        expect(bodyDrift?.severity).toBe("error");
      },
    );

    // Column default drop
    await probeFault("ALTER TABLE public.proposals ALTER COLUMN version DROP DEFAULT;", (r) => {
      expect(
        r.catalogDiagnostics.some(
          (d) =>
            d.code === "COLUMN_DEFAULT_DRIFT" && d.object === "column:public.proposals.version",
        ),
      ).toBe(true);
    });
  });

  it("runCli diff exits 0 on clean DB, exits 1 on drifted DB (with --json & --overlay), and leaves zero pgc_ref_* databases", async () => {
    const overlayFile = join(tempDir, "anti-todo-overlay.mjs");
    await writeFile(
      overlayFile,
      `export const overlay = {
        spec: ${JSON.stringify(antiTodoOverlay.spec)},
        tables: new Map(${JSON.stringify([...antiTodoOverlay.tables.entries()])}),
        ignoreTables: new Set(${JSON.stringify([...antiTodoOverlay.ignoreTables])}),
      };\n`,
      "utf8",
    );

    const cleanRes = await execCli([
      "diff",
      "--url",
      liveClone.urlFor("postgres"),
      "--migrations",
      ANTI_TODO_SQL_DIR,
      "--admin-url",
      adminUrl,
      "--overlay",
      overlayFile,
    ]);
    expect(cleanRes.stderr).toBe("");
    expect(cleanRes.code).toBe(0);
    expect(cleanRes.stdout).toContain("pgcanon diff (exact): OK (0 errors, 0 warnings)");

    await liveDriver.query("ALTER TABLE public.tenants NO FORCE ROW LEVEL SECURITY;");
    const driftRes = await execCli([
      "diff",
      "--url",
      liveClone.urlFor("postgres"),
      "--migrations",
      ANTI_TODO_SQL_DIR,
      "--admin-url",
      adminUrl,
      "--overlay",
      overlayFile,
      "--json",
    ]);
    expect(driftRes.stderr).toBe("");
    expect(driftRes.code).toBe(1);
    const parsed = JSON.parse(driftRes.stdout) as {
      readonly ok: boolean;
      readonly errorCount: number;
      readonly diagnostics: readonly { readonly code: string }[];
    };
    expect(parsed.ok).toBe(false);
    expect(parsed.errorCount).toBeGreaterThan(0);
    expect(parsed.diagnostics.some((d) => d.code === "MISSING_FORCE_RLS")).toBe(true);

    const leftovers = await adminBase.query<{ readonly datname: string }>(
      `SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE 'pgc_ref_%'`,
    );
    expect(leftovers.rows).toEqual([]);
  });
});
