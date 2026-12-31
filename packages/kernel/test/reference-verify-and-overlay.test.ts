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
import {
  createPgDriver,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  PgCanonInvariantError,
  type PgDriver,
} from "@pgcanon/core";
import type { CatalogSnapshot } from "@pgcanon/verify";
import {
  defineOverlay,
  diffCatalogSnapshots,
  introspectCatalogRaw,
  loadSqlMigrationsFromDir,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { redactDatabaseUrls, runCli } from "../src/cli.js";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "../src/testing/index.js";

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
    },
  ],
  receipts: { table: "public.command_receipts" },
  ignoreTables: ["app._scope_secret", "app._system_audit_secret"],
});

function makeBaseSnapshot(): CatalogSnapshot {
  return {
    serverVersionNum: 180_007,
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
        typeKind: "b",
        typeLen: 4,
        typeAlign: "i",
        typeSchema: "pg_catalog",
        typeName: "int4",
        typeMod: -1,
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
  it("rejects asymmetric catalog evidence and changed policy dependencies even in compatible mode", () => {
    const ref = makeBaseSnapshot();
    const columns = ref.columns.map((column) => ({ ...column, defaultExpr: null }));
    const triggers = ref.triggers.map((trigger) => ({
      ...trigger,
      definition: "CREATE TRIGGER ...",
    }));
    const policies = ref.policies.map((policy) => ({ ...policy, referencedFunctions: [] }));
    for (const [snapshot, code] of [
      [{ ...ref, columns }, "COLUMN_DEFAULT_DRIFT"],
      [{ ...ref, triggers }, "TRIGGER_DEFINITION_DRIFT"],
      [{ ...ref, policies }, "POLICY_DRIFT"],
    ] as const) {
      for (const [live, reference] of [
        [ref, snapshot],
        [snapshot, ref],
      ] as const) {
        expect(
          diffCatalogSnapshots(live, reference, { mode: "compatible" }).errors.map((d) => d.code),
        ).toContain(code);
      }
    }
    const dependsOn = (...names: string[]) => ({
      ...ref,
      policies: ref.policies.map((policy) => ({ ...policy, referencedFunctions: names })),
    });
    const expected = dependsOn("app.scope_kind", "app.proof");
    expect(
      diffCatalogSnapshots(dependsOn("app.proof", "app.scope_kind", "app.proof"), expected).ok,
    ).toBe(true);
    expect(
      diffCatalogSnapshots(dependsOn("app.scope_kind", "other.proof"), expected).errors.map(
        (d) => d.code,
      ),
    ).toContain("POLICY_DRIFT");
  });

  it("checks tuple padding on a pure reorder without rejecting small compatible reorders", () => {
    const ref = makeBaseSnapshot();
    const bools = Array.from({ length: 600 }, (_, index) => ({
      schema: "public",
      table: "tenants",
      name: `flag_${index}`,
      pgType: "boolean",
      typeKind: "b",
      typeLen: 1,
      typeAlign: "c" as const,
      typeName: "bool",
      typeSchema: "pg_catalog",
      typeMod: -1,
      notNull: true,
      hasDefault: false,
      generated: false,
    }));
    const bigintColumn = (column: (typeof bools)[number], index: number) => ({
      ...column,
      name: `value_${index}`,
      pgType: "bigint",
      typeLen: 8,
      typeName: "int8",
      typeAlign: "d" as const,
    });
    const reference = { ...ref, columns: [...bools, ...bools.map(bigintColumn)] };
    const live = {
      ...ref,
      columns: bools.flatMap((flag, index) => [flag, bigintColumn(flag, index)]),
    };
    const report = diffCatalogSnapshots(live, reference, { mode: "compatible" });
    expect(report.errors).toContainEqual(
      expect.objectContaining({
        code: "INCOMPATIBLE_TABLE_TUPLE_WIDTH",
        message: expect.stringContaining("reordered"),
      }),
    );
    expect(
      diffCatalogSnapshots({ ...ref, columns: [...ref.columns].reverse() }, ref, {
        mode: "compatible",
      }).ok,
    ).toBe(true);
  });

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

  it("H01: fails closed on an extra hash index whose operator-class hash support is not recorded", () => {
    const base = makeBaseSnapshot();
    const slug = {
      schema: "public",
      table: "tenants",
      name: "slug",
      pgType: "text",
      notNull: false,
      hasDefault: false,
      generated: false,
      typeKind: "b",
      typeLen: -1,
      typeAlign: "i" as const,
      typeSchema: "pg_catalog",
      typeName: "text",
      typeMod: -1,
    };
    const ref: CatalogSnapshot = { ...base, columns: [...base.columns, slug] };
    const hashIdx = {
      schema: "public",
      table: "tenants",
      name: "tenants_slug_hash",
      valid: true,
      ready: true,
      unique: false,
      method: "hash",
      columns: ["slug"],
      predicate: null,
      definition: "CREATE INDEX tenants_slug_hash ON public.tenants USING hash (slug)",
    };
    const codes = (live: CatalogSnapshot) =>
      diffCatalogSnapshots(live, ref, { mode: "compatible" }).diagnostics.map(
        (d) => `${d.severity} ${d.code}`,
      );
    // Catalog-proved hash support: a harmless extra index (warning only).
    const proved = codes({
      ...ref,
      indexes: [...ref.indexes, { ...hashIdx, hashOpsSupported: true }],
    });
    expect(proved).toContain("warning EXTRA_INDEX");
    expect(proved).not.toContain("error INCOMPATIBLE_EXTRA_INDEX");
    // The same text hash index without `hashOpsSupported` is no longer inferred safe from its type.
    expect(codes({ ...ref, indexes: [...ref.indexes, hashIdx] })).toContain(
      "error INCOMPATIBLE_EXTRA_INDEX",
    );
    expect(
      codes({ ...ref, indexes: [...ref.indexes, { ...hashIdx, hashOpsSupported: false }] }),
    ).toContain("error INCOMPATIBLE_EXTRA_INDEX");
    // A B-tree extra index on a column without pg_type metadata is unbounded, not guessed.
    const {
      typeKind: _k,
      typeLen: _l,
      typeAlign: _a,
      typeSchema: _s,
      typeName: _n,
      typeMod: _m,
      ...bare
    } = slug;
    const bareRef: CatalogSnapshot = {
      ...base,
      columns: [...base.columns, { ...bare, pgType: "integer" }],
    };
    const btree = {
      ...hashIdx,
      name: "tenants_slug_btree",
      method: "btree",
      definition: "CREATE INDEX tenants_slug_btree ON public.tenants USING btree (slug)",
    };
    expect(
      diffCatalogSnapshots({ ...bareRef, indexes: [...bareRef.indexes, btree] }, bareRef, {
        mode: "compatible",
      }).errors.map((d) => d.code),
    ).toContain("INCOMPATIBLE_EXTRA_INDEX");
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
    expect(() =>
      defineOverlay({
        tables: {
          self_comp: { scope: { kind: "tenant" }, companionOf: "self_comp" },
        },
      }),
    ).toThrow(PgCanonInvariantError);
    expect(() =>
      defineOverlay({
        tables: {
          a: { scope: { kind: "tenant" }, companionOf: "b" },
          b: { scope: { kind: "tenant" }, companionOf: "a" },
        },
      }),
    ).toThrow(PgCanonInvariantError);

    const overlay = defineOverlay({
      tables: {
        items: { scope: { kind: "tenant" }, lifecycle: { kind: "appendOnly" } },
        item_secrets: { scope: { kind: "tenant" }, companionOf: "items" },
        item_definer_secrets: { scope: { kind: "tenant" }, companionOf: "items" },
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
        {
          kind: "counterOnAnchor",
          name: "items_counter",
          anchorTable: "items",
          counterColumn: "owner_count",
          sourceTable: "events",
          ownerRole: "invariant_owner",
          triggerName: "items_always_trg",
          constraintName: "items_counter_chk",
        },
      ],
      receipts: { table: "public.command_receipts", uniqueConstraint: "command_receipts_uq" },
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
          hasPublicColumnGrants: true,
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
          name: "item_definer_secrets",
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
        {
          schema: "public",
          name: "locked_staging_tbl",
          owner: "migrator",
          rlsEnabled: true,
          rlsForced: true,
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
        {
          schema: "public",
          table: "items",
          name: "items_counter_chk",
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
        {
          schema: "public",
          table: "events",
          name: "items_always_trg",
          enabled: "A",
          deferrable: false,
          initDeferred: false,
          isConstraintTrigger: false,
          timing: "AFTER",
          level: "ROW",
          events: ["INSERT"],
          newTable: null,
          oldTable: null,
          functionName: "app.sync_counter",
          definition:
            "CREATE TRIGGER items_always_trg AFTER INSERT ON public.events FOR EACH ROW EXECUTE FUNCTION app.sync_counter()",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.items": { app_web: { SELECT: true }, app_worker: { SELECT: true } },
          "public.item_secrets": { app_web: { SELECT: true } },
          "public.item_definer_secrets": { app_web: { SELECT: true } },
          "public.events": { app_web: { INSERT: true, DELETE: true } },
        },
        columnPrivs: {
          "public.items": {
            app_web: { SELECT: ["id", "owner_count"], INSERT: [], UPDATE: ["owner_count"] },
          },
        },
        anyColumnPrivs: {},
      },
    };

    const report = verifyOverlay(snap, overlay, { mode: "exact" });
    expect(report.ok).toBe(false);
    const codes = new Set(report.errors.map((d) => d.code));
    expect(codes).toContain("PUBLIC_TABLE_GRANT");
    expect(codes).toContain("PUBLIC_COLUMN_GRANT");
    expect(codes).toContain("UNCLASSIFIED_TABLE");
    expect(codes).toContain("RESTRICTIVE_ONLY_RLS");
    expect(codes).toContain("MISSING_SCOPE_CEILING");
    expect(codes).toContain("TENANT_PK_MISSING_TENANT_KEY");
    expect(codes).toContain("COMPANION_MISSING_1TO1_FK");
    expect(codes).toContain("COMPANION_SECRET_LEAK");
    expect(codes).toContain("SINK_MUTATION_GRANT");
    expect(codes).toContain("MISSING_APPEND_ONLY_TRIGGER");
    expect(codes).toContain("DISABLED_TRIGGER");
    expect(codes).toContain("COUNTER_COLUMN_MUTABLE");
    expect(codes).toContain("MISSING_RECEIPT_TABLE");
    expect(codes).toContain("MISSING_OR_RENAMED_CONSTRAINT");
    // Per-role ceiling check flags app_worker lacking restrictive SELECT ceiling on items
    expect(
      report.errors.some(
        (d) =>
          d.code === "MISSING_SCOPE_CEILING" && d.object === "table:public.items:app_worker:SELECT",
      ),
    ).toBe(true);
    // ENABLE ALWAYS TRIGGER ('A') must be accepted without DISABLED_TRIGGER
    expect(
      report.errors.some(
        (d) =>
          d.code === "DISABLED_TRIGGER" && d.object === "trigger:public.events.items_always_trg",
      ),
    ).toBe(false);

    const compat = verifyOverlay(snap, overlay, { mode: "compatible" });
    // Unprotected unclassified tables (no FORCE RLS) fail closed as errors even in compatible mode,
    // while locked-down staging tables (FORCE RLS + zero runtime/PUBLIC grants) warn.
    expect(
      compat.errors.some(
        (d) => d.code === "UNCLASSIFIED_TABLE" && d.object === "table:public.unclassified_tbl",
      ),
    ).toBe(true);
    expect(
      compat.warnings.some(
        (d) => d.code === "UNCLASSIFIED_TABLE" && d.object === "table:public.locked_staging_tbl",
      ),
    ).toBe(true);
    expect(
      compat.errors.some(
        (d) => d.code === "UNCLASSIFIED_TABLE" && d.object === "table:public.locked_staging_tbl",
      ),
    ).toBe(false);
  });

  it("compatible mode fails closed on security-bearing extra objects, and diff detects DB/schema/ACL/routine/view/column drift", () => {
    const ref = makeBaseSnapshot();
    const [baseTable] = ref.tables;
    const [baseFn] = ref.functions;
    const [baseView] = ref.views;
    const [basePart] = ref.partitions;
    const [pkCol, ownerCol] = ref.columns;
    const [pkIdx] = ref.indexes;
    if (
      baseTable === undefined ||
      baseFn === undefined ||
      baseView === undefined ||
      basePart === undefined ||
      pkCol === undefined ||
      ownerCol === undefined ||
      pkIdx === undefined
    ) {
      throw new Error("base fixture missing expected objects");
    }

    const live: CatalogSnapshot = {
      ...ref,
      schemas: ["app", "extra_schema", "public"],
      schemaDetails: [
        {
          name: "app",
          owner: "migrator",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { app_web: true, app_worker: true },
        },
        {
          name: "extra_schema",
          owner: "migrator",
          hasPublicUsage: false,
          hasPublicCreate: true,
          usageByRole: { app_web: false, app_worker: false },
        },
        {
          name: "public",
          owner: "migrator",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { app_web: true, app_worker: true },
        },
      ],
      tables: [
        baseTable,
        {
          schema: "public",
          name: "unprotected_extra",
          owner: "migrator",
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
        },
      ],
      partitions: [
        basePart,
        {
          schema: "public",
          name: "tenants_p_leak",
          parentSchema: "public",
          parentName: "tenants",
          rlsEnabled: true,
          rlsForced: true,
          directAppGrants: ["app_web"],
          hasPublicGrants: false,
        },
      ],
      columns: [
        pkCol,
        {
          ...ownerCol,
          defaultExpr: "42",
          identity: "d",
          collation: "C",
          generatedKind: "s",
        },
      ],
      indexes: [
        { ...pkIdx, valid: false, ready: false, backsConstraint: true },
        ...(ref.indexes[1] !== undefined ? [ref.indexes[1]] : []),
      ],
      policies: [
        ...ref.policies,
        {
          schema: "public",
          table: "tenants",
          name: "tenants_backdoor",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "true",
          withCheck: null,
        },
      ],
      views: [
        {
          ...baseView,
          definition: "SELECT id FROM public.tenants WHERE true;",
          hasPublicGrants: true,
          selectByRole: { app_web: true },
        },
        {
          schema: "public",
          name: "unsafe_extra_v",
          owner: "migrator",
          reloptions: [],
          hasPublicGrants: false,
          selectByRole: { app_web: true },
        },
      ],
      matviews: [
        {
          schema: "public",
          name: "leaked_mv",
          owner: "migrator",
          hasPublicGrants: false,
          selectByRole: { app_web: true },
          referencedTables: ["public.tenants"],
        },
      ],
      functions: [
        { ...baseFn, leakproof: true, kind: "f" },
        {
          schema: "public",
          name: "extra_definer",
          identityArgs: "",
          owner: "invariant_owner",
          securityDefiner: true,
          kind: "f",
          leakproof: false,
          language: "sql",
          source: "SELECT 1",
          definition: "CREATE FUNCTION public.extra_definer() RETURNS integer AS $$ SELECT 1 $$",
          proconfig: ["search_path=pg_catalog, public, pg_temp"],
          publicExecute: false,
          executeByRole: { app_web: true },
        },
      ],
      roles: [
        ...ref.roles,
        {
          name: "rogue_role",
          login: true,
          bypassRls: true,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        },
      ],
      trackedMemberships: [
        {
          member: "migrator",
          granted: "invariant_owner",
          adminOption: true,
          inheritOption: false,
          setOption: true,
        },
      ],
      defaultAcls: [
        {
          role: "migrator",
          schema: null,
          objType: "f",
          acl: "{migrator=X/migrator}",
          grantsPublicExecute: false,
        },
        {
          role: "migrator",
          schema: "public",
          objType: "f",
          acl: "{=X/migrator,migrator=X/migrator}",
          grantsPublicExecute: true,
        },
      ],
      databaseSettings: { statement_timeout: "0" },
      privileges: {
        ...ref.privileges,
        tablePrivs: {
          ...ref.privileges.tablePrivs,
          "public.summary_v": { app_web: { SELECT: true } },
        },
      },
    };

    const refWithDetails: CatalogSnapshot = {
      ...ref,
      schemaDetails: [
        {
          name: "app",
          owner: "migrator",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { app_web: true, app_worker: true },
        },
        {
          name: "public",
          owner: "migrator",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { app_web: true, app_worker: true },
        },
      ],
      columns: [
        pkCol,
        {
          ...ownerCol,
          defaultExpr: "0",
          identity: "",
          collation: null,
          generatedKind: "",
        },
      ],
      views: [
        {
          ...baseView,
          definition: "SELECT id FROM public.tenants WHERE false;",
          hasPublicGrants: false,
          selectByRole: { app_web: false },
        },
      ],
      functions: [{ ...baseFn, leakproof: false, kind: "f" }],
      trackedMemberships: [
        {
          member: "migrator",
          granted: "invariant_owner",
          adminOption: false,
          inheritOption: false,
          setOption: true,
        },
      ],
      defaultAcls: [
        {
          role: "migrator",
          schema: null,
          objType: "f",
          acl: "{migrator=X/migrator}",
          grantsPublicExecute: false,
        },
      ],
      databaseSettings: { statement_timeout: "5s" },
      privileges: {
        ...ref.privileges,
        tablePrivs: {
          ...ref.privileges.tablePrivs,
          "public.summary_v": { app_web: { SELECT: false } },
        },
      },
    };

    const report = diffCatalogSnapshots(live, refWithDetails, { mode: "compatible" });
    expect(report.ok).toBe(false);
    const codes = new Set(report.errors.map((d) => d.code));
    expect(codes).toContain("EXTRA_POLICY");
    expect(codes).toContain("EXTRA_FUNCTION");
    expect(codes).toContain("EXTRA_VIEW");
    expect(codes).toContain("EXTRA_MATVIEW");
    expect(codes).toContain("EXTRA_UNPROTECTED_TABLE");
    expect(codes).toContain("EXTRA_UNPROTECTED_PARTITION");
    expect(codes).toContain("EXTRA_SCHEMA");
    expect(codes).toContain("EXTRA_ROLE");
    expect(codes).toContain("ROLE_MEMBERSHIP_OPTION_DRIFT");
    expect(codes).toContain("DATABASE_SETTING_DRIFT");
    expect(codes).toContain("DEFAULT_ACL_DRIFT");
    expect(codes).toContain("FUNCTION_LEAKPROOF_DRIFT");
    expect(codes).toContain("VIEW_DEFINITION_DRIFT");
    expect(codes).toContain("VIEW_PUBLIC_GRANT_DRIFT");
    expect(codes).toContain("VIEW_PRIVILEGE_DRIFT");
    expect(codes).toContain("COLUMN_DEFAULT_DRIFT");
    expect(codes).toContain("COLUMN_GENERATED_DRIFT");
    expect(codes).toContain("COLUMN_IDENTITY_DRIFT");
    expect(codes).toContain("COLUMN_COLLATION_DRIFT");

    // Constraint-backing index must not suggest DROP INDEX CONCURRENTLY
    const invalidIdx = report.errors.find((d) => d.code === "INVALID_INDEX");
    expect(invalidIdx?.remediationSql).not.toContain("DROP INDEX CONCURRENTLY");
    expect(invalidIdx?.remediationSql).toContain("DROP CONSTRAINT");

    // Reordered ACL entries must not trigger false-positive drift
    const reorderedAclLive: CatalogSnapshot = {
      ...refWithDetails,
      defaultAcls: [
        {
          role: "migrator",
          schema: null,
          objType: "f",
          acl: "{b=X/migrator,a=X/migrator}",
          grantsPublicExecute: false,
        },
      ],
      parameterAcls: [{ name: "work_mem", acl: "{b=s/pg,a=s/pg}" }],
    };
    const reorderedAclRef: CatalogSnapshot = {
      ...refWithDetails,
      defaultAcls: [
        {
          role: "migrator",
          schema: null,
          objType: "f",
          acl: "{a=X/migrator,b=X/migrator}",
          grantsPublicExecute: false,
        },
      ],
      parameterAcls: [{ name: "work_mem", acl: "{a=s/pg,b=s/pg}" }],
    };
    expect(diffCatalogSnapshots(reorderedAclLive, reorderedAclRef).ok).toBe(true);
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
    expect(help.stdout).toContain("--allow-same-cluster");

    expect(
      redactDatabaseUrls(
        "connect failed postgres://127.0.0.1:5432/db?password=QuerySecret123&sslmode=require leaked=QuerySecret123",
        "postgres://127.0.0.1:5432/db?password=QuerySecret123&sslmode=require",
      ),
    ).not.toContain("QuerySecret123");
    expect(
      redactDatabaseUrls(
        "connect failed host=127.0.0.1 password='Libpq Secret 99' leaked=Libpq Secret 99",
        "host=127.0.0.1 password='Libpq Secret 99'",
      ),
    ).not.toContain("Libpq Secret 99");
    expect(redactDatabaseUrls("invalid: host=h password='first''second' dbname=d")).toBe(
      "invalid: host=h password=*** dbname=d",
    );

    const cases: readonly (readonly string[])[] = [
      ["diff"],
      ["diff", "--url", "postgres://u:TopSecret1@127.0.0.1:1/live"],
      [
        "diff",
        "--url",
        "postgres://u:TopSecret1@127.0.0.1:1/live",
        "--url",
        "postgres://u:RepeatedSecret4@127.0.0.1:1/live2",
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
      expect(res.stderr).not.toContain("RepeatedSecret4");
    }

    const connErr = await execCli(
      [
        "diff",
        "--url",
        "postgres://u:LivePw999@127.0.0.1:1/live",
        "--url",
        "postgres://u:LivePwRepeat@127.0.0.1:1/live",
        "--ref-url",
        "postgres://u:RefPw888@127.0.0.1:1/ref",
      ],
      { env: { PGPASSWORD: "EnvPgPassword55", PGCANON_MIGRATOR_PASSWORD: "MigEnvPw777" } },
    );
    expect(connErr.code).toBe(2);
    expect(connErr.stderr).not.toContain("LivePw999");
    expect(connErr.stderr).not.toContain("LivePwRepeat");
    expect(connErr.stderr).not.toContain("RefPw888");
    expect(connErr.stderr).not.toContain("MigEnvPw777");
    expect(connErr.stderr).not.toContain("EnvPgPassword55");

    // Passing passwords on the CLI via --migrator-password is rejected (env-only).
    const cliPwRejected = await execCli([
      "diff",
      "--url",
      "postgres://u:p@127.0.0.1:1/live",
      "--ref-url",
      "postgres://u:p@127.0.0.1:1/ref",
      "--migrator-password",
      "CliSecretPw999",
    ]);
    expect(cliPwRejected.code).toBe(2);
    expect(cliPwRejected.stderr).not.toContain("CliSecretPw999");

    const badOverlayDir = await mkdtemp(join(tmpdir(), "pgcanon-bad-overlay-"));
    try {
      const badOverlayFile = join(badOverlayDir, "bad-overlay.mjs");
      await writeFile(
        badOverlayFile,
        `export const overlay = {
          spec: { tables: { items: { scope: { kind: "tenant" }, companionOf: "items" } } },
          tables: new Map(),
          ignoreTables: new Set(),
        };\n`,
        "utf8",
      );
      const badOverlayRes = await execCli([
        "diff",
        "--url",
        "postgres://u:p@127.0.0.1:1/live",
        "--ref-url",
        "postgres://u:p@127.0.0.1:1/ref",
        "--overlay",
        badOverlayFile,
      ]);
      expect(badOverlayRes.code).toBe(2);
      expect(badOverlayRes.stderr).toContain("cannot reference itself");
    } finally {
      await rm(badOverlayDir, { recursive: true, force: true });
    }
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

  it("clean live Anti-Todo clone fails closed on same-cluster --migrations by default, and passes with allowSameCluster: true + warning", async () => {
    const migrations = await loadSqlMigrationsFromDir(ANTI_TODO_SQL_DIR);
    expect(migrations.map((m) => m.name)).toEqual([
      "0001_roles_and_helpers.sql",
      "0002_tenancy_and_system.sql",
      "0003_ledger_and_receipts.sql",
      "0004_proposals_and_credits.sql",
    ]);

    await expect(
      verifyAgainstReference(
        liveDriver,
        { kind: "migrations", adminUrl, migrations },
        { mode: "exact", overlay: antiTodoOverlay },
      ),
    ).rejects.toMatchObject({
      code: "PGCANON_SAME_CLUSTER_REFERENCE",
    });

    // Anti-Todo's hand-written Iteration 0 SQL predates emitBootstrapSql, so disable auto runtime contract here.
    const report = await verifyAgainstReference(
      liveDriver,
      { kind: "migrations", adminUrl, migrations },
      {
        mode: "exact",
        overlay: antiTodoOverlay,
        allowSameCluster: true,
        checkRuntimeContract: "never",
      },
    );
    expect(report.ok).toBe(true);
    expect(report.errors).toEqual([]);
    expect(report.warnings.map((w) => w.code)).toEqual(["SAME_CLUSTER_REFERENCE"]);

    // A reference migration whose session ends before it answers has an unknown outcome.
    await expect(
      verifyAgainstReference(
        liveDriver,
        {
          kind: "migrations",
          adminUrl,
          migrations: [
            {
              name: "0001_lost.sql",
              sql: "SELECT pg_catalog.pg_terminate_backend(pg_catalog.pg_backend_pid());",
            },
          ],
        },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) &&
        err.code === "PGCANON_MIGRATION_FAILED" &&
        isPgCanonCommitUnknownError(err.cause) &&
        err.message.startsWith(
          "Migration 0001_lost.sql (as admin) got no conclusive answer [57P01]",
        ),
    );

    // A misspelled role must not run the step as the administrator.
    const misspelled = { name: "0001_x.sql", sql: "SELECT 1;", runAs: "migrater" as "migrator" };
    await expect(
      verifyAgainstReference(
        liveDriver,
        { kind: "migrations", adminUrl, migrations: [misspelled] },
        { mode: "exact", allowSameCluster: true, checkRuntimeContract: "never" },
      ),
    ).rejects.toMatchObject({ code: "PGCANON_INVALID_MIGRATION_STEP" });

    const leftovers = await adminBase.query<{ readonly datname: string }>(
      `SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE $1::text ESCAPE '\\'`,
      [`pgc\\_ref\\_${process.pid}\\_%`],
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
        await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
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

    // Column default expression changed (present on both sides)
    await probeFault(
      "ALTER TABLE public.proposals ALTER COLUMN status SET DEFAULT 'sent';",
      (r) => {
        expect(
          r.catalogDiagnostics.some(
            (d) =>
              d.code === "COLUMN_DEFAULT_DRIFT" && d.object === "column:public.proposals.status",
          ),
        ).toBe(true);
      },
    );

    // Trigger WHEN (false) neutering caught via pg_get_triggerdef
    await probeFault(
      `DROP TRIGGER ledger_entries_forbid_mutation ON public.ledger_entries;
       CREATE TRIGGER ledger_entries_forbid_mutation
         BEFORE UPDATE OR DELETE ON public.ledger_entries
         FOR EACH ROW
         WHEN (false)
         EXECUTE FUNCTION app.forbid_mutation();`,
      (r) => {
        expect(
          r.catalogDiagnostics.some(
            (d) =>
              d.code === "TRIGGER_DEFINITION_DRIFT" &&
              d.object === "trigger:public.ledger_entries.ledger_entries_forbid_mutation",
          ),
        ).toBe(true);
        expect(r.overlayDiagnostics.some((d) => d.code === "NEUTERED_TRIGGER")).toBe(true);
      },
    );

    // Trigger UPDATE OF column restriction caught via pg_get_triggerdef
    await probeFault(
      `DROP TRIGGER proposals_state_machine ON public.proposals;
       CREATE TRIGGER proposals_state_machine
         BEFORE INSERT OR UPDATE OF version ON public.proposals
         FOR EACH ROW
         EXECUTE FUNCTION app.enforce_proposal_state_machine();`,
      (r) => {
        expect(
          r.catalogDiagnostics.some(
            (d) =>
              d.code === "TRIGGER_DEFINITION_DRIFT" &&
              d.object === "trigger:public.proposals.proposals_state_machine",
          ),
        ).toBe(true);
      },
    );

    // BEGIN ATOMIC SQL function body rewrite AND LEAKPROOF change
    {
      const liveConn = await liveDriver.connect();
      const refConn = await refDriver.connect();
      try {
        await liveConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await refConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await refConn.query(`
          CREATE FUNCTION app.atomic_probe(x integer)
          RETURNS integer
          LANGUAGE sql
          IMMUTABLE
          BEGIN ATOMIC
            SELECT x + 1;
          END;
          REVOKE ALL ON FUNCTION app.atomic_probe(integer) FROM PUBLIC;
        `);
        await liveConn.query(`
          CREATE FUNCTION app.atomic_probe(x integer)
          RETURNS integer
          LANGUAGE sql
          IMMUTABLE
          LEAKPROOF
          BEGIN ATOMIC
            SELECT x + 2;
          END;
          REVOKE ALL ON FUNCTION app.atomic_probe(integer) FROM PUBLIC;
        `);
        const report = await verifyAgainstReference(
          liveConn,
          { kind: "driver", driver: refConn },
          { mode: "exact" },
        );
        expect(report.ok).toBe(false);
        expect(
          report.catalogDiagnostics.some(
            (d) =>
              d.code === "FUNCTION_BODY_DRIFT" && d.object === "function:app.atomic_probe(integer)",
          ),
        ).toBe(true);
        expect(
          report.catalogDiagnostics.some(
            (d) =>
              d.code === "FUNCTION_LEAKPROOF_DRIFT" &&
              d.object === "function:app.atomic_probe(integer)",
          ),
        ).toBe(true);
      } finally {
        await liveConn.query("ROLLBACK").catch(() => {});
        await refConn.query("ROLLBACK").catch(() => {});
        liveConn.release();
        refConn.release();
      }
    }

    // Column-level GRANT SELECT (email) TO PUBLIC caught on tables & overlay
    await probeFault("GRANT SELECT (email) ON TABLE public.users TO PUBLIC;", (r) => {
      expect(r.catalogDiagnostics.some((d) => d.code === "PUBLIC_COLUMN_GRANT")).toBe(true);
      expect(r.overlayDiagnostics.some((d) => d.code === "PUBLIC_COLUMN_GRANT")).toBe(true);
    });

    // Schema-scoped ALTER DEFAULT PRIVILEGES IN SCHEMA public ... GRANT EXECUTE TO PUBLIC caught
    await probeFault(
      "ALTER DEFAULT PRIVILEGES FOR ROLE migrator IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO PUBLIC;",
      (r) => {
        expect(
          r.catalogDiagnostics.some(
            (d) => d.code === "DEFAULT_ACL_DRIFT" && d.object === "default_acl:migrator:public:f",
          ),
        ).toBe(true);
      },
    );

    // View definition rewrite caught via pg_get_viewdef
    {
      const liveConn = await liveDriver.connect();
      const refConn = await refDriver.connect();
      try {
        await liveConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await refConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
        await refConn.query(
          "CREATE VIEW public.audit_v WITH (security_invoker=true) AS SELECT code FROM public.currencies;",
        );
        await liveConn.query(
          "CREATE VIEW public.audit_v WITH (security_invoker=true) AS SELECT code FROM public.currencies WHERE code = 'USD';",
        );
        const report = await verifyAgainstReference(
          liveConn,
          { kind: "driver", driver: refConn },
          { mode: "exact" },
        );
        expect(report.ok).toBe(false);
        expect(
          report.catalogDiagnostics.some(
            (d) => d.code === "VIEW_DEFINITION_DRIFT" && d.object === "view:public.audit_v",
          ),
        ).toBe(true);
      } finally {
        await liveConn.query("ROLLBACK").catch(() => {});
        await refConn.query("ROLLBACK").catch(() => {});
        liveConn.release();
        refConn.release();
      }
    }

    // runtimeRoles not listed in trackedRoles must NOT be silently erased
    {
      const customSnap = await introspectCatalogRaw(liveDriver, {
        trackedRoles: ["migrator"],
        runtimeRoles: ["app_web"],
      });
      expect(customSnap.runtimeRoles).toEqual(["app_web"]);
      expect(customSnap.roles.some((r) => r.name === "app_web")).toBe(true);
    }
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

    // Anti-Todo's hand-written Iteration 0 SQL predates emitBootstrapSql (no enter_guest /
    // enter_actor / rotate_scope_secrets), so pass --no-runtime-contract here; auto runtime-contract
    // verification on emitBootstrapSql databases is tested in p0-publish-hardening.test.ts.
    const cleanRes = await execCli([
      "diff",
      "--url",
      liveClone.urlFor("postgres"),
      "--migrations",
      ANTI_TODO_SQL_DIR,
      "--admin-url",
      adminUrl,
      "--allow-same-cluster",
      "--no-runtime-contract",
      "--overlay",
      overlayFile,
    ]);
    expect(cleanRes.stderr).toBe("");
    expect(cleanRes.code).toBe(0);
    expect(cleanRes.stdout).toContain("pgcanon diff (exact): OK (0 error(s), 1 warning(s))");
    expect(cleanRes.stdout).toContain("SAME_CLUSTER_REFERENCE");

    await liveDriver.query("ALTER TABLE public.tenants NO FORCE ROW LEVEL SECURITY;");
    const driftRes = await execCli([
      "diff",
      "--url",
      liveClone.urlFor("postgres"),
      "--migrations",
      ANTI_TODO_SQL_DIR,
      "--admin-url",
      adminUrl,
      "--allow-same-cluster",
      "--no-runtime-contract",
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
      `SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE $1::text ESCAPE '\\'`,
      [`pgc\\_ref\\_${process.pid}\\_%`],
    );
    expect(leftovers.rows).toEqual([]);
  });
});
