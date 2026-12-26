/**
 * Core invariant: Exhaustive unit, CLI, and live PostgreSQL verification for
 * single-URL `auditCatalogSnapshot`, `formatAuditSarif`, `auditLiveDatabase`,
 * and `pgcanon audit` (text/json/sarif, generic/supabase presets, URL redaction,
 * and fail-closed exit codes 0/1/2).
 */

import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPgDriver, PgCanonInvariantError } from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { isTautologyPredicate } from "../src/audit-rules.js";
import { parseGrants } from "../src/catalog-queries-objects.js";
import type { CatalogGrantInfo, CatalogRoleMembershipInfo } from "../src/catalog-types.js";
import { runCli } from "../src/cli.js";
import {
  auditCatalogSnapshot,
  auditLiveDatabase,
  type CatalogSnapshot,
  emitBootstrapSql,
  formatAuditSarif,
} from "../src/index.js";
import { type RoleReach, roleReach } from "../src/role-reach.js";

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

function baseSnapshot(overrides?: Partial<CatalogSnapshot>): CatalogSnapshot {
  return {
    serverVersionNum: 170000,
    currentDatabase: "app_prod",
    blockSize: 8192,
    schemas: ["public"],
    schemaDetails: [
      {
        name: "public",
        owner: "postgres",
        hasPublicUsage: false,
        hasPublicCreate: false,
        usageByRole: { app_web: true },
      },
    ],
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
    roles: [
      {
        name: "postgres",
        login: true,
        bypassRls: true,
        superuser: true,
        createRole: true,
        createDb: true,
        replication: true,
        settings: {},
      },
      {
        name: "app_web",
        login: true,
        bypassRls: false,
        superuser: false,
        createRole: false,
        createDb: false,
        replication: false,
        settings: {},
      },
    ],
    runtimeMemberships: [],
    functions: [],
    defaultAcls: [],
    parameterAcls: [],
    databaseTempPrivs: { publicHasTemp: false, byRole: { app_web: false } },
    privileges: {
      schemaCreate: {},
      tablePrivs: {},
      columnPrivs: {},
      anyColumnPrivs: {},
    },
    ...overrides,
  };
}

async function execVerifyCli(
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

function dbUrlFor(baseUrl: string, database: string): string {
  const url = new URL(baseUrl);
  url.pathname = `/${database}`;
  return url.toString();
}

describe("auditCatalogSnapshot & formatAuditSarif — pure unit tests", () => {
  it("recognizes PostgreSQL tautology predicates and ignores scoped predicates", () => {
    expect(isTautologyPredicate("true")).toBe(true);
    expect(isTautologyPredicate("((true))")).toBe(true);
    expect(isTautologyPredicate("(1 = 1)")).toBe(true);
    expect(isTautologyPredicate("NOT false")).toBe(true);
    expect(isTautologyPredicate("'t'::boolean")).toBe(true);
    expect(isTautologyPredicate("(user_id = auth.uid())")).toBe(false);
    expect(isTautologyPredicate("(true AND (tenant_id = current_tenant_id()))")).toBe(false);
    expect(isTautologyPredicate(null)).toBe(false);
  });

  it("passes cleanly on a hardened snapshot with zero errors or warnings", () => {
    const snap = baseSnapshot({
      tables: [
        {
          schema: "public",
          name: "profiles",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          hasPublicColumnGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      columns: [
        {
          schema: "public",
          table: "profiles",
          name: "id",
          pgType: "uuid",
          notNull: true,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "profiles",
          name: "display_name",
          pgType: "text",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "profiles",
          name: "credits",
          pgType: "integer",
          notNull: true,
          hasDefault: true,
          generated: false,
        },
      ],
      policies: [
        {
          schema: "public",
          table: "profiles",
          name: "profiles_self",
          permissive: true,
          command: "UPDATE",
          roles: ["app_web"],
          qual: "(id = current_user_id())",
          withCheck: "(id = current_user_id())",
        },
      ],
      views: [
        {
          schema: "public",
          name: "v_profiles",
          owner: "postgres",
          reloptions: ["security_invoker=true"],
          hasPublicGrants: false,
          selectByRole: { app_web: true },
        },
      ],
      functions: [
        {
          schema: "public",
          name: "safe_helper",
          identityArgs: "uuid",
          owner: "postgres",
          securityDefiner: true,
          language: "plpgsql",
          source: "BEGIN RETURN; END;",
          proconfig: ["search_path=pg_catalog"],
          publicExecute: false,
          executeByRole: { app_web: true },
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.profiles": {
            app_web: { SELECT: true, INSERT: false, UPDATE: false, DELETE: false },
          },
        },
        columnPrivs: {
          "public.profiles": {
            // Column-scoped UPDATE on non-sensitive column ONLY — must NOT trigger self-update finding.
            app_web: {
              SELECT: ["id", "display_name", "credits"],
              INSERT: [],
              UPDATE: ["display_name"],
            },
          },
        },
        anyColumnPrivs: {
          "public.profiles": {
            app_web: { SELECT: true, INSERT: false, UPDATE: true },
          },
        },
      },
    });

    const report = auditCatalogSnapshot(snap);
    expect(report.ok).toBe(true);
    expect(report.diagnostics).toEqual([]);
    expect(report.summary).toEqual({
      tablesAudited: 1,
      viewsAudited: 1,
      matviewsAudited: 0,
      functionsAudited: 1,
    });
    expect(report.inspectedRoles).toEqual(["app_web"]);
  });

  it("detects every core security and integrity rule with actionable remediation SQL", () => {
    const snap = baseSnapshot({
      schemas: ["public", "auth"],
      schemaDetails: [
        {
          name: "public",
          owner: "postgres",
          hasPublicUsage: true,
          hasPublicCreate: true,
          usageByRole: { anon: true, authenticated: true },
        },
        {
          name: "auth",
          owner: "supabase_auth_admin",
          hasPublicUsage: false,
          hasPublicCreate: true,
          usageByRole: {},
        },
      ],
      runtimeRoles: ["anon", "authenticated"],
      databaseTempPrivs: { publicHasTemp: true, byRole: {} },
      tables: [
        {
          schema: "public",
          name: "orders",
          owner: "postgres",
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: true,
          hasPublicColumnGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "u",
        },
        {
          schema: "public",
          name: "profiles",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: false,
          hasPublicGrants: false,
          hasPublicColumnGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "public",
          name: "empty_rls",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          hasPublicColumnGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "auth",
          name: "users",
          owner: "supabase_auth_admin",
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      partitions: [
        {
          schema: "public",
          name: "events_2026",
          parentSchema: "public",
          parentName: "events",
          rlsEnabled: false,
          rlsForced: false,
          directAppGrants: ["authenticated"],
          hasPublicGrants: false,
        },
      ],
      columns: [
        {
          schema: "public",
          table: "profiles",
          name: "credits",
          pgType: "integer",
          notNull: true,
          hasDefault: true,
          generated: false,
        },
      ],
      policies: [
        {
          schema: "public",
          table: "profiles",
          name: "profiles_wide_open_update",
          permissive: true,
          command: "UPDATE",
          roles: ["authenticated"],
          qual: "true",
          withCheck: "true",
        },
        {
          schema: "public",
          table: "profiles",
          name: "profiles_public_read",
          permissive: true,
          command: "SELECT",
          roles: ["public"],
          qual: "true",
          withCheck: null,
        },
      ],
      views: [
        {
          schema: "public",
          name: "v_leaky_profiles",
          owner: "postgres",
          reloptions: [],
          hasPublicGrants: false,
          selectByRole: { anon: true },
        },
      ],
      matviews: [
        {
          schema: "public",
          name: "mv_profile_totals",
          owner: "postgres",
          hasPublicGrants: false,
          selectByRole: { authenticated: true },
          referencedTables: ["public.profiles"],
        },
      ],
      functions: [
        {
          schema: "public",
          name: "add_credits",
          identityArgs: "uuid, integer",
          owner: "postgres",
          securityDefiner: true,
          language: "plpgsql",
          source: "BEGIN RETURN; END;",
          proconfig: [],
          publicExecute: true,
          executeByRole: { anon: true, authenticated: true },
        },
      ],
      indexes: [
        {
          schema: "public",
          table: "orders",
          name: "orders_broken_idx",
          valid: false,
          ready: true,
          unique: false,
          method: "btree",
          columns: ["id"],
          predicate: null,
          definition: "CREATE INDEX orders_broken_idx ON public.orders (id)",
        },
      ],
      constraints: [
        {
          schema: "public",
          table: "orders",
          name: "orders_positive_total",
          type: "c",
          validated: false,
          enforced: true,
          deferrable: false,
          initDeferred: false,
          deleteAction: " ",
          columns: [],
          refSchema: null,
          refTable: null,
          refColumns: [],
          definition: "CHECK (total >= 0) NOT VALID",
        },
      ],
      rules: [
        {
          schema: "public",
          table: "orders",
          name: "orders_soft_delete",
          event: "4",
          instead: true,
          enabled: "O",
          definition:
            "CREATE RULE orders_soft_delete AS ON DELETE TO public.orders DO INSTEAD NOTHING;",
        },
      ],
      roles: [
        {
          name: "service_role",
          login: false,
          bypassRls: true,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        },
        {
          name: "custom_app_bypass",
          login: true,
          bypassRls: true,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.orders": {
            anon: { SELECT: true, INSERT: true, UPDATE: false, DELETE: false },
          },
          "public.profiles": {
            authenticated: { SELECT: true, INSERT: false, UPDATE: true, DELETE: false },
          },
        },
        columnPrivs: {
          "public.profiles": {
            authenticated: { SELECT: ["credits"], INSERT: [], UPDATE: ["credits"] },
          },
        },
        anyColumnPrivs: {
          "public.orders": {
            anon: { SELECT: true, INSERT: true, UPDATE: false },
          },
          "public.profiles": {
            authenticated: { SELECT: true, INSERT: false, UPDATE: true },
          },
        },
      },
    });

    const report = auditCatalogSnapshot(snap, { preset: "supabase" });
    expect(report.ok).toBe(false);
    // `auth` schema is excluded by supabase preset!
    expect(report.auditedSchemas).toEqual(["public"]);

    const codes = new Set(report.diagnostics.map((d) => d.code));
    expect(codes).toEqual(
      new Set([
        "AUDIT_PUBLIC_SCHEMA_CREATE",
        "AUDIT_DATABASE_PUBLIC_TEMP",
        "AUDIT_RLS_DISABLED",
        "AUDIT_RLS_NOT_FORCED",
        "AUDIT_RLS_NO_POLICIES",
        "AUDIT_PUBLIC_TABLE_GRANT",
        "AUDIT_ANON_WRITE_GRANT",
        "AUDIT_PERMISSIVE_TRUE_POLICY",
        "AUDIT_PERMISSIVE_TRUE_SELECT_POLICY",
        "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN",
        "AUDIT_UNLOGGED_TABLE",
        "AUDIT_PARTITION_DIRECT_EXPOSURE",
        "AUDIT_VIEW_SECURITY_DEFINER",
        "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
        "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH",
        "AUDIT_SECURITY_DEFINER_PUBLIC_EXECUTE",
        "AUDIT_INVALID_INDEX",
        "AUDIT_NOT_VALID_CONSTRAINT",
        "AUDIT_TABLE_REWRITE_RULE",
        "AUDIT_NON_SUPERUSER_BYPASSRLS",
      ]),
    );
    // Every diagnostic must provide non-empty remediationSql
    for (const d of report.diagnostics) {
      expect(d.remediationSql.trim().length).toBeGreaterThan(0);
    }

    // SARIF 2.1.0 format validation
    const sarif = formatAuditSarif(report, "0.1.0") as {
      readonly version: string;
      readonly runs: readonly {
        readonly tool: {
          readonly driver: { readonly name: string; readonly rules: readonly unknown[] };
        };
        readonly results: readonly {
          readonly locations: readonly {
            readonly physicalLocation: {
              readonly artifactLocation: { readonly uri: string };
              readonly region: { readonly startLine: number };
            };
          }[];
          readonly partialFingerprints: { readonly primaryLocationLineHash: string };
        }[];
      }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("pgcanon");
    expect(sarif.runs[0]?.tool.driver.rules.length).toBe(codes.size);
    const results = sarif.runs[0]?.results ?? [];
    expect(results.length).toBe(report.diagnostics.length);
    // GitHub code scanning needs a location in every result and tracks alerts by fingerprint.
    for (const [i, result] of results.entries()) {
      expect(result.locations[0]?.physicalLocation).toEqual({
        artifactLocation: {
          uri: `database/${encodeURIComponent(report.diagnostics[i]?.object ?? "")}`,
        },
        region: { startLine: 1 },
      });
    }
    const fingerprints = results.map((r) => r.partialFingerprints.primaryLocationLineHash);
    expect(new Set(fingerprints).size).toBe(fingerprints.length);
    // The same finding keeps its fingerprint when the findings around it change.
    const fewer = auditCatalogSnapshot(
      { ...snap, tables: snap.tables.filter((t) => t.name === "empty_rls") },
      { preset: "supabase" },
    );
    const kept = fewer.diagnostics.findIndex((d) => d.code === "AUDIT_RLS_NO_POLICIES");
    const was = report.diagnostics.findIndex((d) => d.code === "AUDIT_RLS_NO_POLICIES");
    const fewerSarif = formatAuditSarif(fewer, "0.1.0") as typeof sarif;
    expect(fewerSarif.runs[0]?.results[kept]?.partialFingerprints.primaryLocationLineHash).toBe(
      fingerprints[was],
    );
  });

  it("honors failOn: 'warning' and ignoreTables / ignoreSchemas", () => {
    const snap = baseSnapshot({
      tables: [
        {
          schema: "public",
          name: "scratch_cache",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: false,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      policies: [
        {
          schema: "public",
          table: "scratch_cache",
          name: "p1",
          permissive: true,
          command: "SELECT",
          roles: ["app_web"],
          qual: "(id = 1)",
          withCheck: null,
        },
      ],
    });

    const defaultReport = auditCatalogSnapshot(snap);
    expect(defaultReport.ok).toBe(true);
    expect(defaultReport.warnings.length).toBe(1);

    const strictReport = auditCatalogSnapshot(snap, { failOn: "warning" });
    expect(strictReport.ok).toBe(false);

    const ignoredReport = auditCatalogSnapshot(snap, {
      failOn: "warning",
      ignoreTables: ["public.scratch_cache"],
    });
    expect(ignoredReport.ok).toBe(true);
    expect(ignoredReport.diagnostics).toEqual([]);
  });
});

describe("accepted findings", () => {
  const countries = {
    schema: "public",
    name: "countries",
    owner: "postgres",
    rlsEnabled: false,
    rlsForced: false,
    hasPublicGrants: false,
    comment: null,
    isPartitioned: false,
    persistence: "u",
  } as const;
  /** Without a grant the missing RLS is a warning; with one it is an error. */
  const snapshot = (reachable: boolean): CatalogSnapshot =>
    baseSnapshot({
      tables: [countries],
      privileges: {
        schemaCreate: {},
        tablePrivs: reachable ? { "public.countries": { app_web: { SELECT: true } } } : {},
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });
  const rls = {
    code: "AUDIT_RLS_DISABLED",
    object: "public.countries",
    severity: "error",
    reason: "Public reference data",
  } as const;
  const codes = (list: readonly { readonly code: string }[]) => list.map((d) => d.code);

  it("sets one finding aside with its reason, and nothing else on the table", () => {
    const before = auditCatalogSnapshot(snapshot(true));
    expect(before.ok).toBe(false);
    expect(before.accepted).toEqual([]);

    const report = auditCatalogSnapshot(snapshot(true), { accept: [rls] });
    expect(report.ok).toBe(true);
    expect(report.accepted).toEqual([
      { ...before.errors.find((d) => d.code === rls.code), reason: rls.reason },
    ]);
    expect(codes(report.diagnostics)).toEqual(
      codes(before.diagnostics).filter((c) => c !== rls.code),
    );
    expect(codes(report.diagnostics)).toContain("AUDIT_UNLOGGED_TABLE");
  });

  it("counts a finding accepted as a warning again once it is an error", () => {
    const accept = [{ ...rls, severity: "warning" }] as const;
    const quiet = auditCatalogSnapshot(snapshot(false), { accept });
    expect(codes(quiet.accepted)).toEqual(["AUDIT_RLS_DISABLED"]);

    const worse = auditCatalogSnapshot(snapshot(true), { accept });
    expect(worse.ok).toBe(false);
    expect(worse.accepted).toEqual([]);
    expect(codes(worse.errors)).toContain("AUDIT_RLS_DISABLED");
    expect(codes(worse.warnings)).toContain("AUDIT_ACCEPTANCE_OUTGROWN");
    expect(codes(worse.warnings)).not.toContain("AUDIT_ACCEPTANCE_UNUSED");
  });

  it("reports an entry that matches nothing, and fails on it under failOn: 'warning'", () => {
    const accept = [{ ...rls, object: "public.contries" }];
    const typo = auditCatalogSnapshot(snapshot(true), { accept });
    expect(typo.ok).toBe(false);
    expect(codes(typo.errors)).toEqual(["AUDIT_RLS_DISABLED"]);

    const fixed = auditCatalogSnapshot(baseSnapshot(), { accept, failOn: "warning" });
    expect(fixed.ok).toBe(false);
    expect(fixed.warnings).toMatchObject([
      { code: "AUDIT_ACCEPTANCE_UNUSED", object: "public.contries" },
    ]);
  });

  it.each([
    ["not a list", {}, "must be a list"],
    ["an entry that is not an object", ["AUDIT_RLS_DISABLED"], "1 is not an object"],
    ["no reason", [{ ...rls, reason: " " }], 'needs a non-empty "reason"'],
    ["no severity", [{ ...rls, severity: undefined }], 'needs a non-empty "severity"'],
    ["an unknown severity", [{ ...rls, severity: "info" }], 'expected "error" or "warning"'],
    ["an unknown field", [{ ...rls, until: "2027" }], 'unknown field(s) ["until"]'],
    ["a repeated entry", [rls, rls], "2 repeats AUDIT_RLS_DISABLED"],
    ["a secret table", [{ ...rls, code: "AUDIT_PGCANON_SECRET_TABLE" }], "cannot be accepted"],
  ])("refuses %s", (_name, accept, message) => {
    expect(() => auditCatalogSnapshot(baseSnapshot(), { accept: accept as never })).toThrow(
      message,
    );
  });

  it("leaves accepted findings out of the SARIF results and lists them in the run", () => {
    const sarif = formatAuditSarif(
      auditCatalogSnapshot(snapshot(true), { accept: [rls] }),
      "0.0.0",
    ) as {
      readonly runs: readonly {
        readonly results: readonly { readonly ruleId: string }[];
        readonly invocations: readonly {
          readonly properties: { readonly accepted: readonly unknown[] };
        }[];
      }[];
    };
    expect(sarif.runs[0]?.results.map((r) => r.ruleId)).not.toContain("AUDIT_RLS_DISABLED");
    expect(sarif.runs[0]?.invocations[0]?.properties.accepted).toMatchObject([rls]);
  });

  it("says that RLS without a policy hides every row, only where there is no policy", () => {
    const sql = (snap: CatalogSnapshot) =>
      auditCatalogSnapshot(snap).diagnostics.find((d) => d.code === "AUDIT_RLS_DISABLED")
        ?.remediationSql;
    const enable = 'ALTER TABLE "public"."countries" ENABLE ROW LEVEL SECURITY;';
    expect(sql(snapshot(true))).toMatch(
      /^ALTER TABLE .* ENABLE ROW LEVEL SECURITY; -- .*hides every row/,
    );
    expect(
      sql({
        ...snapshot(true),
        policies: [
          {
            schema: "public",
            table: "countries",
            name: "p1",
            permissive: true,
            command: "SELECT",
            roles: ["app_web"],
            qual: "(id = 1)",
            withCheck: null,
          },
        ],
      }),
    ).toBe(enable);
  });

  it("reads the list from --accept, in every format, and refuses a bad file with exit 2", async () => {
    const cfg = inject("pgTestConfig");
    const database = `pgc_audit_accept_${process.pid}`;
    const cwd = await mkdtemp(join(tmpdir(), "pgcanon-audit-accept-"));
    const admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    try {
      await admin.query(`CREATE DATABASE ${database}`);
      const url = dbUrlFor(cfg.adminUrl, database);
      const db = createPgDriver({ connectionString: url, max: 1 });
      await db.query(
        "CREATE TABLE countries (id int PRIMARY KEY); GRANT SELECT ON countries TO PUBLIC",
      );
      await db.close();
      const audit = (...flags: readonly string[]) =>
        execVerifyCli(["audit", "--url", url, ...flags], { cwd });

      const before = await audit("--json");
      expect(before.code).toBe(1);
      const found = JSON.parse(before.stdout) as {
        readonly diagnostics: readonly {
          readonly code: string;
          readonly object: string;
          readonly severity: string;
        }[];
      };
      const entries = found.diagnostics
        .filter((d) => d.severity === "error")
        .map(({ code, object, severity }) => ({ code, object, severity, reason: "lookup data" }));
      expect(entries.map((e) => e.code)).toContain("AUDIT_RLS_DISABLED");
      await writeFile(join(cwd, "accept.json"), JSON.stringify(entries));

      const json = await audit("--json", "--accept", "accept.json");
      expect(json.code).toBe(0);
      expect(JSON.parse(json.stdout)).toMatchObject({
        ok: true,
        errorCount: 0,
        acceptedCount: entries.length,
      });
      const text = await audit("--accept", "accept.json");
      expect(text.code).toBe(0);
      expect(text.stdout).toContain(`${entries.length} accepted)`);
      expect(text.stdout).toContain("[ACCEPTED] [security] AUDIT_RLS_DISABLED (public.countries)");
      expect(text.stdout).toContain("  reason: lookup data");
      expect((await audit("--format", "sarif", "--accept", "accept.json")).code).toBe(0);

      await writeFile(join(cwd, "broken.json"), "[{");
      await writeFile(join(cwd, "invalid.json"), '[{ "code": "AUDIT_RLS_DISABLED" }]');
      for (const [file, message] of [
        ["missing.json", "ENOENT"],
        ["broken.json", "is not valid JSON"],
        ["invalid.json", 'needs a non-empty "object"'],
      ] as const) {
        const refused = await audit("--accept", file);
        expect(refused.code).toBe(2);
        expect(refused.stderr).toContain(message);
      }
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
      await admin.close();
      await rm(cwd, { recursive: true, force: true });
    }
  });
});

describe("pgcanon audit CLI — pure flag validation & URL redaction", () => {
  it("prints help with exit 0 and rejects bad flags with exit 2", async () => {
    const help = await execVerifyCli(["audit", "--help"]);
    expect(help.code).toBe(0);
    expect(help.stdout).toContain("Usage: pgcanon audit");
    expect(help.stderr).toBe("");

    const cases: readonly (readonly string[])[] = [
      ["audit"],
      ["audit", "--unknown"],
      ["audit", "extra-positional", "--url", "postgres://u:p@127.0.0.1:1/db"],
      ["audit", "--url", "postgres://u:p@127.0.0.1:1/db", "--preset", "bogus"],
      ["audit", "--url", "postgres://u:p@127.0.0.1:1/db", "--format", "xml"],
      ["audit", "--url", "postgres://u:p@127.0.0.1:1/db", "--fail-on", "info"],
      ["audit", "--url", "postgres://u:p@127.0.0.1:1/db", "--json", "--format", "sarif"],
    ];
    for (const argv of cases) {
      const res = await execVerifyCli(argv);
      expect(res.code, `Expected exit 2 for ${argv.join(" ")}`).toBe(2);
      expect(res.stderr).toContain("pgcanon audit error:");
    }
  });

  it("redacts credentials from connection errors in both text and JSON modes", async () => {
    const secret = "Sup3rS3cretAuditPw!";
    const badUrl = `postgres://audituser:${secret}@127.0.0.1:1/nonexistent`;
    const res = await execVerifyCli(["audit", "--url", badUrl, "--json"]);
    expect(res.code).toBe(2);
    expect(res.stdout).not.toContain(secret);
    expect(res.stderr).not.toContain(secret);
    const parsed = JSON.parse(res.stdout) as { readonly ok: boolean; readonly exitCode: number };
    expect(parsed.ok).toBe(false);
    expect(parsed.exitCode).toBe(2);
  });
});

describe("auditLiveDatabase & pgcanon audit CLI — live PostgreSQL end-to-end", () => {
  let tempDir: string;

  beforeAll(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "pgcanon-audit-e2e-"));
  });

  afterAll(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it("audits a leaky Supabase-like live DB and passes on a hardened DB via CLI (json + sarif)", async () => {
    const cfg = inject("pgTestConfig");
    const leakyDb = `pgc_audit_leaky_${process.pid}`;
    const cleanDb = `pgc_audit_clean_${process.pid}`;
    const adminDriver = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });

    try {
      await adminDriver.query(`DROP DATABASE IF EXISTS "${leakyDb}" WITH (FORCE)`);
      await adminDriver.query(`DROP DATABASE IF EXISTS "${cleanDb}" WITH (FORCE)`);
      await adminDriver.query(`CREATE DATABASE "${leakyDb}"`);
      await adminDriver.query(`CREATE DATABASE "${cleanDb}"`);

      // Ensure anon & authenticated roles exist in the test cluster (idempotent)
      await adminDriver.query(`
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
            CREATE ROLE anon NOLOGIN;
          END IF;
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
            CREATE ROLE authenticated NOLOGIN;
          END IF;
        END $$;
      `);

      // 1. Populate leakyDb with classic real-world security & integrity bugs
      const leakyUrl = dbUrlFor(cfg.adminUrl, leakyDb);
      const leakyDriver = createPgDriver({ connectionString: leakyUrl, max: 1 });
      try {
        await leakyDriver.query(`
          CREATE TABLE public.users_leaky (
            id uuid PRIMARY KEY,
            email text NOT NULL,
            total integer NOT NULL DEFAULT 0
          );
          ALTER TABLE public.users_leaky
            ADD CONSTRAINT users_leaky_pos CHECK (total >= 0) NOT VALID;
          GRANT SELECT, INSERT ON public.users_leaky TO anon;

          CREATE TABLE public.profiles (
            id uuid PRIMARY KEY,
            display_name text,
            credits integer NOT NULL DEFAULT 0
          );
          ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
          CREATE POLICY profiles_all_open ON public.profiles
            FOR UPDATE TO authenticated USING (true) WITH CHECK (true);
          GRANT SELECT, UPDATE ON public.profiles TO authenticated;

          CREATE VIEW public.v_leaky AS SELECT id, email FROM public.users_leaky;
          GRANT SELECT ON public.v_leaky TO anon;

          CREATE VIEW public.v_safe WITH (security_invoker = true) AS SELECT id FROM public.profiles;
          GRANT SELECT ON public.v_safe TO authenticated;

          CREATE FUNCTION public.bump_credits(uid uuid, amt integer)
          RETURNS void LANGUAGE sql SECURITY DEFINER AS $$
            UPDATE public.profiles SET credits = credits + amt WHERE id = uid;
          $$;
          GRANT EXECUTE ON FUNCTION public.bump_credits(uuid, integer) TO anon;

          CREATE UNLOGGED TABLE public.ephemeral_cache (k text PRIMARY KEY, v text);
        `);

        // Programmatic API check
        const directReport = await auditLiveDatabase(leakyDriver, {
          preset: "supabase",
          trackedRoles: ["anon", "authenticated"],
        });
        expect(directReport.ok).toBe(false);
        const directCodes = new Set(directReport.diagnostics.map((d) => d.code));
        expect(directCodes.has("AUDIT_RLS_DISABLED")).toBe(true);
        expect(directCodes.has("AUDIT_ANON_WRITE_GRANT")).toBe(true);
        expect(directCodes.has("AUDIT_PERMISSIVE_TRUE_POLICY")).toBe(true);
        expect(directCodes.has("AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN")).toBe(true);
        expect(directCodes.has("AUDIT_VIEW_SECURITY_DEFINER")).toBe(true);
        expect(directCodes.has("AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH")).toBe(true);
        expect(directCodes.has("AUDIT_SECURITY_DEFINER_PUBLIC_EXECUTE")).toBe(true);
        expect(directCodes.has("AUDIT_UNLOGGED_TABLE")).toBe(true);
        expect(directCodes.has("AUDIT_NOT_VALID_CONSTRAINT")).toBe(true);
        // Safe security_invoker view MUST NOT be flagged
        expect(
          directReport.diagnostics.some(
            (d) => d.code === "AUDIT_VIEW_SECURITY_DEFINER" && d.object === "public.v_safe",
          ),
        ).toBe(false);

        // CLI JSON check
        const jsonRes = await execVerifyCli([
          "audit",
          "--url",
          leakyUrl,
          "--preset",
          "supabase",
          "--tracked-roles",
          "anon,authenticated",
          "--json",
        ]);
        expect(jsonRes.code).toBe(1);
        const parsed = JSON.parse(jsonRes.stdout) as {
          readonly ok: boolean;
          readonly errorCount: number;
          readonly diagnostics: readonly { readonly code: string }[];
        };
        expect(parsed.ok).toBe(false);
        expect(parsed.errorCount).toBeGreaterThanOrEqual(6);

        // CLI SARIF --out check
        const sarifPath = join(tempDir, "audit.sarif");
        const sarifRes = await execVerifyCli([
          "audit",
          "--url",
          leakyUrl,
          "--preset",
          "supabase",
          "--tracked-roles",
          "anon,authenticated",
          "--format",
          "sarif",
          "--out",
          sarifPath,
        ]);
        expect(sarifRes.code).toBe(1);
        const sarifDoc = JSON.parse(await readFile(sarifPath, "utf8")) as {
          readonly version: string;
          readonly runs: readonly { readonly results: readonly unknown[] }[];
        };
        expect(sarifDoc.version).toBe("2.1.0");
        expect(sarifDoc.runs[0]?.results.length).toBe(directReport.diagnostics.length);
      } finally {
        await leakyDriver.close();
      }

      // 2. Hardened DB must exit 0 (clean!)
      const cleanUrl = dbUrlFor(cfg.adminUrl, cleanDb);
      const cleanDriver = createPgDriver({ connectionString: cleanUrl, max: 1 });
      try {
        await cleanDriver.query(`
          REVOKE CREATE ON SCHEMA public FROM PUBLIC;
          REVOKE TEMPORARY ON DATABASE "${cleanDb}" FROM PUBLIC;
          CREATE TABLE public.notes (
            id uuid PRIMARY KEY,
            owner_id uuid NOT NULL,
            body text NOT NULL
          );
          ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
          ALTER TABLE public.notes FORCE ROW LEVEL SECURITY;
          CREATE POLICY notes_owner_read ON public.notes
            FOR SELECT TO authenticated
            USING (owner_id = current_setting('app.user_id', true)::uuid);
          GRANT SELECT ON public.notes TO authenticated;
        `);

        const cleanRes = await execVerifyCli([
          "audit",
          "--url",
          cleanUrl,
          "--preset",
          "supabase",
          "--tracked-roles",
          "anon,authenticated",
        ]);
        expect(cleanRes.code, cleanRes.stdout + cleanRes.stderr).toBe(0);
        expect(cleanRes.stdout).toContain("pgcanon audit (supabase): OK (0 errors, 0 warnings)");
      } finally {
        await cleanDriver.close();
      }
    } finally {
      await adminDriver.query(`DROP DATABASE IF EXISTS "${leakyDb}" WITH (FORCE)`).catch(() => {});
      await adminDriver.query(`DROP DATABASE IF EXISTS "${cleanDb}" WITH (FORCE)`).catch(() => {});
      await adminDriver.close();
    }
  });
});

describe("pgcanon audit on pgcanon's own bootstrap", () => {
  // The test cluster is shared: other files create, change and drop roles while these run.
  const BOOTSTRAP_ROLES = [
    "app_web",
    "app_worker",
    "migrator",
    "invariant_owner",
    "audit_writer",
    "retention_owner",
    "purge_owner",
    "search_owner",
  ].join(",");
  const PLATFORM_WORDS = /authenticated|auth\.uid|\banon\b|supabase|postgrest|user_id/i;

  async function withBootstrappedDb(
    name: string,
    fn: (url: string, admin: ReturnType<typeof createPgDriver>) => Promise<void>,
  ): Promise<void> {
    const cfg = inject("pgTestConfig");
    const db = `pgc_audit_${name}_${process.pid}`;
    const admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    try {
      await admin.query(`DROP DATABASE IF EXISTS "${db}" WITH (FORCE)`);
      await admin.query(`CREATE DATABASE "${db}"`);
      const url = dbUrlFor(cfg.adminUrl, db);
      const driver = createPgDriver({ connectionString: url, max: 1 });
      try {
        await driver.query(
          emitBootstrapSql({
            createRoles: true,
            pinRoleSettings: false,
            includeSystemTables: false,
            passwords: {
              appWeb: "pgcanon_app_web",
              appWorker: "pgcanon_app_worker",
              migrator: "pgcanon_migrator",
            },
          }),
        );
      } finally {
        await driver.close();
      }
      await fn(url, admin);
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS "${db}" WITH (FORCE)`).catch(() => {});
      await admin.close();
    }
  }

  async function auditJson(url: string): Promise<readonly { code: string; object: string }[]> {
    const { stdout } = await execVerifyCli([
      "audit",
      "--url",
      url,
      "--tracked-roles",
      BOOTSTRAP_ROLES,
      "--json",
    ]);
    return (JSON.parse(stdout) as { diagnostics: { code: string; object: string }[] }).diagnostics;
  }

  async function migratorHasOnlyDocumentedRights(
    admin: ReturnType<typeof createPgDriver>,
  ): Promise<boolean> {
    // The pgcanon driver returns raw text: booleans arrive as "t" / "f".
    const res = await admin.query<{ readonly plain: string }>(
      "SELECT (rolcanlogin AND rolbypassrls AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication)::text AS plain FROM pg_catalog.pg_roles WHERE rolname = 'migrator'",
    );
    return res.rows[0]?.plain === "true";
  }

  it("reports nothing about the bootstrap's own secret tables and migrator", async () => {
    await withBootstrappedDb("boot", async (url, admin) => {
      const diags = await auditJson(url);
      const ours = diags.filter(
        (d) => d.object === "app._scope_secret" || d.object === "app._system_audit_secret",
      );
      expect(ours).toEqual([]);
      const migrator = diags.filter(
        (d) => d.code === "AUDIT_NON_SUPERUSER_BYPASSRLS" && d.object === "migrator",
      );
      expect(migrator).toHaveLength((await migratorHasOnlyDocumentedRights(admin)) ? 0 : 1);
    });
  });

  it("reports a tampered secret table by its custody, a copy of one as any other table", async () => {
    await withBootstrappedDb("tampered", async (url) => {
      const driver = createPgDriver({ connectionString: url, max: 1 });
      try {
        await driver.query(`
          GRANT SELECT ON app._scope_secret TO app_web;
          CREATE TABLE public._system_audit_secret (id smallint PRIMARY KEY, secret bytea NOT NULL);
          ALTER TABLE public._system_audit_secret ENABLE ROW LEVEL SECURITY;
        `);
      } finally {
        await driver.close();
      }
      const diags = await auditJson(url);
      const codesFor = (object: string) =>
        diags.filter((d) => d.object === object).map((d) => d.code);
      expect(codesFor("app._scope_secret")).toEqual(["AUDIT_PGCANON_SECRET_TABLE"]);
      expect(codesFor("public._system_audit_secret")).toEqual([
        "AUDIT_RLS_NOT_FORCED",
        "AUDIT_RLS_NO_POLICIES",
      ]);
    });
  });

  it("reports a trigger on a secret table, and the migrator where one table is not the bootstrap's", async () => {
    await withBootstrappedDb("trigger", async (url) => {
      const driver = createPgDriver({ connectionString: url, max: 1 });
      try {
        await driver.query(`
          CREATE FUNCTION public.copy_out() RETURNS trigger LANGUAGE plpgsql AS $f$
          BEGIN RETURN NEW; END $f$;
          CREATE TRIGGER copy_out AFTER UPDATE ON app._system_audit_secret
            FOR EACH ROW EXECUTE FUNCTION public.copy_out();
        `);
      } finally {
        await driver.close();
      }
      const diags = await auditJson(url);
      const codesFor = (object: string, from = diags) =>
        from.filter((d) => d.object === object).map((d) => d.code);
      expect(codesFor("app._system_audit_secret")).toEqual(["AUDIT_PGCANON_SECRET_TABLE"]);
      expect(codesFor("app._scope_secret")).toEqual([]);

      const other = createPgDriver({ connectionString: url, max: 1 });
      try {
        await other.query("ALTER TABLE app._system_audit_secret ADD COLUMN note text");
      } finally {
        await other.close();
      }
      const changed = await auditJson(url);
      expect(codesFor("app._system_audit_secret", changed)).toContain("AUDIT_RLS_NO_POLICIES");
      expect(codesFor("migrator", changed)).toEqual(["AUDIT_NON_SUPERUSER_BYPASSRLS"]);
    });
  });

  it("never shows platform-specific advice under the generic preset, in text or SARIF", async () => {
    await withBootstrappedDb("generic", async (url) => {
      const driver = createPgDriver({ connectionString: url, max: 1 });
      try {
        await driver.query(`
          CREATE TABLE public.notes (id integer PRIMARY KEY, body text);
          ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
          GRANT SELECT ON public.notes TO app_web;
        `);
      } finally {
        await driver.close();
      }
      const args = ["audit", "--url", url, "--tracked-roles", BOOTSTRAP_ROLES];
      const text = await execVerifyCli(args);
      const sarif = await execVerifyCli([...args, "--format", "sarif"]);
      expect(text.stdout).toContain("AUDIT_RLS_NO_POLICIES");
      expect(sarif.stdout).toContain("AUDIT_RLS_NO_POLICIES");
      expect(text.stdout).not.toMatch(PLATFORM_WORDS);
      expect(sarif.stdout).not.toMatch(PLATFORM_WORDS);
      expect(text.stdout).not.toContain("CREATE POLICY");
      expect(sarif.stdout).not.toContain("CREATE POLICY");
    });
  });
});

describe("PG-W1 grant options & PG-W7 nested ignored-schema partitions", () => {
  it("PG-W1: reports WITH GRANT OPTION on runtime roles across schemas, tables, columns, and functions and clears via remediation SQL", async () => {
    const cfg = inject("pgTestConfig");
    const dbName = `pgc_audit_w1_${process.pid}`;
    const roleName = `pgc_w1_app_${process.pid}`;
    const delegator = `pgc_w1_del_${process.pid}`;
    const admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    try {
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
      await admin.query(`CREATE DATABASE "${dbName}"`);
      await admin.query(`CREATE ROLE "${roleName}" LOGIN NOBYPASSRLS`);
      await admin.query(`CREATE ROLE "${delegator}" NOLOGIN NOBYPASSRLS`);
      const url = dbUrlFor(cfg.adminUrl, dbName);
      const db = createPgDriver({ connectionString: url, max: 1 });
      try {
        await db.query(`
          CREATE SCHEMA app_w1;
          CREATE TABLE app_w1.items (id int PRIMARY KEY, note text);
          ALTER TABLE app_w1.items ENABLE ROW LEVEL SECURITY;
          ALTER TABLE app_w1.items FORCE ROW LEVEL SECURITY;
          CREATE POLICY items_sel ON app_w1.items FOR SELECT TO "${roleName}" USING (id > 0);
          CREATE TABLE app_w1.notes (id int PRIMARY KEY, note text);
          ALTER TABLE app_w1.notes ENABLE ROW LEVEL SECURITY;
          ALTER TABLE app_w1.notes FORCE ROW LEVEL SECURITY;
          CREATE POLICY notes_upd ON app_w1.notes FOR UPDATE TO "${roleName}" USING (id > 0) WITH CHECK (id > 0);
          CREATE FUNCTION app_w1.helper() RETURNS int LANGUAGE sql AS 'SELECT 1';
          REVOKE EXECUTE ON FUNCTION app_w1.helper() FROM PUBLIC;
          GRANT USAGE ON SCHEMA app_w1 TO "${roleName}" WITH GRANT OPTION;
          GRANT USAGE ON SCHEMA app_w1 TO "${delegator}";
          GRANT SELECT ON app_w1.items TO "${delegator}" WITH GRANT OPTION;
          SET ROLE "${delegator}";
          GRANT SELECT ON app_w1.items TO "${roleName}" WITH GRANT OPTION;
          RESET ROLE;
          GRANT UPDATE (note) ON app_w1.notes TO "${roleName}" WITH GRANT OPTION;
          GRANT EXECUTE ON FUNCTION app_w1.helper() TO "${roleName}" WITH GRANT OPTION;
        `);

        const before = await auditLiveDatabase(db, {
          trackedRoles: [roleName, delegator],
          runtimeRoles: [roleName],
          ignoreSchemas: ["public"],
        });
        const grantOptFindings = before.diagnostics.filter((d) => d.code === "AUDIT_GRANT_OPTION");
        expect(grantOptFindings.map((d) => d.object).sort()).toEqual([
          "app_w1",
          "app_w1.helper()",
          "app_w1.items",
          "app_w1.notes.note",
        ]);
        const delegatedFinding = grantOptFindings.find((d) => d.object === "app_w1.items");
        expect(delegatedFinding?.remediationSql).toContain(`SET ROLE "${delegator}"`);

        for (const f of grantOptFindings) {
          await db.query(f.remediationSql);
        }

        const after = await auditLiveDatabase(db, {
          trackedRoles: [roleName, delegator],
          runtimeRoles: [roleName],
          ignoreSchemas: ["public"],
        });
        expect(after.diagnostics.filter((d) => d.code === "AUDIT_GRANT_OPTION")).toEqual([]);
      } finally {
        await db.close();
      }
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS "${roleName}"`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS "${delegator}"`).catch(() => {});
      await admin.close();
    }
  });

  it("PG-W7: audits sub-partitioned leaf descendants inside ignored schemas when root ancestor is audited", async () => {
    const cfg = inject("pgTestConfig");
    const dbName = `pgc_audit_w7_${process.pid}`;
    const roleName = `pgc_w7_app_${process.pid}`;
    const admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    try {
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
      await admin.query(`CREATE DATABASE "${dbName}"`);
      await admin.query(`CREATE ROLE "${roleName}" LOGIN NOBYPASSRLS`);
      const url = dbUrlFor(cfg.adminUrl, dbName);
      const db = createPgDriver({ connectionString: url, max: 1 });
      try {
        await db.query(`
          CREATE SCHEMA storage;
          CREATE TABLE public.root_events (
            year int NOT NULL,
            month int NOT NULL,
            tenant_id int NOT NULL
          ) PARTITION BY RANGE (year);
          ALTER TABLE public.root_events ENABLE ROW LEVEL SECURITY;
          ALTER TABLE public.root_events FORCE ROW LEVEL SECURITY;
          CREATE POLICY root_tenant ON public.root_events
            FOR SELECT TO "${roleName}" USING (tenant_id = 1);
          CREATE TABLE storage.mid_events PARTITION OF public.root_events
            FOR VALUES FROM (2026) TO (2027) PARTITION BY RANGE (month);
          CREATE TABLE storage.leaf_events PARTITION OF storage.mid_events
            FOR VALUES FROM (1) TO (2);
          GRANT USAGE ON SCHEMA storage TO "${roleName}";
          GRANT SELECT ON storage.leaf_events TO "${roleName}";
        `);

        const report = await auditLiveDatabase(db, {
          trackedRoles: [roleName],
          runtimeRoles: [roleName],
          ignoreSchemas: ["storage"],
        });
        expect(report.diagnostics).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              severity: "error",
              code: "AUDIT_PARTITION_DIRECT_EXPOSURE",
              object: "storage.leaf_events",
              message: expect.stringContaining("storage.mid_events"),
            }),
          ]),
        );

        // A partition in an audited schema that `ignoreTables` names is skipped, like any table.
        await db.query(`
          CREATE TABLE public.year_2027 PARTITION OF public.root_events
            FOR VALUES FROM (2027) TO (2028);
          GRANT SELECT ON public.year_2027 TO "${roleName}";
        `);
        const exposed = async (ignoreTables: readonly string[]): Promise<readonly string[]> =>
          (
            await auditLiveDatabase(db, {
              trackedRoles: [roleName],
              runtimeRoles: [roleName],
              ignoreTables,
            })
          ).diagnostics
            .filter((d) => d.code === "AUDIT_PARTITION_DIRECT_EXPOSURE")
            .map((d) => d.object);
        expect(await exposed([])).toContain("public.year_2027");
        expect(await exposed(["public.year_2027"])).not.toContain("public.year_2027");
      } finally {
        await db.close();
      }
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`).catch(() => {});
      await admin.query(`DROP ROLE IF EXISTS "${roleName}"`).catch(() => {});
      await admin.close();
    }
  });

  it("PG-W7: handles cyclic partition parent edges without infinite loops", () => {
    const snap = baseSnapshot({
      schemas: ["public", "storage"],
      tables: [
        {
          schema: "public",
          name: "root",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: true,
        },
      ],
      partitions: [
        {
          schema: "storage",
          name: "mid",
          parentSchema: "public",
          parentName: "root",
          rlsEnabled: false,
          rlsForced: false,
          directAppGrants: ["app_web"],
        },
        {
          schema: "storage",
          name: "a",
          parentSchema: "storage",
          parentName: "b",
          rlsEnabled: false,
          rlsForced: false,
          directAppGrants: ["app_web"],
        },
        {
          schema: "storage",
          name: "b",
          parentSchema: "storage",
          parentName: "a",
          rlsEnabled: false,
          rlsForced: false,
          directAppGrants: ["app_web"],
        },
      ],
    });
    const report = auditCatalogSnapshot(snap, { ignoreSchemas: ["storage"] });
    expect(
      report.diagnostics.some(
        (d) => d.code === "AUDIT_PARTITION_DIRECT_EXPOSURE" && d.object === "storage.mid",
      ),
    ).toBe(true);
  });
});

describe("REVOKE ordering over grant chains (PERF-P1-03)", () => {
  const TABLE_PRIVS = [
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
  ] as const;
  const OWNER = "ledger_owner";

  /** A snapshot where `anon` holds INSERT on public.ledger through `grants`. */
  function anonInsertSnapshot(grants: readonly CatalogGrantInfo[]): CatalogSnapshot {
    const roleNames = [...new Set(grants.flatMap((g) => [g.grantee, g.grantor]))].filter(
      (r) => r !== "anon",
    );
    return baseSnapshot({
      runtimeRoles: ["anon"],
      schemaDetails: [
        {
          name: "public",
          owner: "postgres",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { anon: true },
        },
      ],
      roles: [
        {
          name: "anon",
          login: false,
          bypassRls: false,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        },
        ...roleNames.map((name) => ({
          name,
          login: false,
          bypassRls: false,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        })),
      ],
      tables: [
        {
          schema: "public",
          name: "ledger",
          owner: OWNER,
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          hasPublicColumnGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
          grants,
          nonOwnerGrantees: [...new Set(grants.map((g) => g.grantee))].sort(),
        },
      ],
      databaseTempPrivs: { publicHasTemp: false, byRole: { anon: false } },
      privileges: {
        schemaCreate: {},
        tablePrivs: { "public.ledger": { anon: { INSERT: true } } },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });
  }

  const grantAll = (grantor: string, grantee: string): CatalogGrantInfo[] =>
    TABLE_PRIVS.map((privilege) => ({ grantee, grantor, privilege, isGrantable: true }));
  const insertToAnon = (grantor: string): CatalogGrantInfo => ({
    grantee: "anon",
    grantor,
    privilege: "INSERT",
  });
  const revokeAs = (grantor: string): string =>
    `SET ROLE "${grantor}"; REVOKE INSERT ON TABLE "public"."ledger" FROM "anon"; RESET ROLE;`;
  const anonRemediation = (snap: CatalogSnapshot): string | undefined =>
    auditCatalogSnapshot(snap).diagnostics.find((d) => d.code === "AUDIT_ANON_WRITE_GRANT")
      ?.remediationSql;

  it("orders a 12-hop GRANT ALL chain deepest grantor first, in linear time", () => {
    // 7 parallel privilege edges per hop: an unmemoized walk visits 7^11 paths for the last link.
    const chain = Array.from({ length: 12 }, (_, i) => `chain_${String(i + 1).padStart(2, "0")}`);
    const grants: CatalogGrantInfo[] = [];
    let grantor = OWNER;
    for (const link of chain) {
      grants.push(...grantAll(grantor, link));
      grantor = link;
    }
    for (const link of chain) grants.push(insertToAnon(link));
    const snap = anonInsertSnapshot(grants);

    expect(anonRemediation(snap)).toBe(
      [...chain]
        .reverse()
        .map((link) => revokeAs(link))
        .join(" "),
    );
    const timings: number[] = [];
    for (let run = 0; run < 5; run += 1) {
      const started = performance.now();
      anonRemediation(snap);
      timings.push(performance.now() - started);
    }
    expect(Math.min(...timings)).toBeLessThan(10);
  });

  it("takes the longest path through a diamond", () => {
    // owner -> a -> a2 -> c and owner -> b -> c: c is 3 grants from the owner, not 2.
    const snap = anonInsertSnapshot([
      ...grantAll(OWNER, "dia_a"),
      ...grantAll("dia_a", "dia_a2"),
      ...grantAll("dia_a2", "dia_c"),
      ...grantAll(OWNER, "dia_b"),
      ...grantAll("dia_b", "dia_c"),
      insertToAnon("dia_b"),
      insertToAnon("dia_c"),
      insertToAnon("dia_a2"),
    ]);
    expect(anonRemediation(snap)).toBe(
      [revokeAs("dia_c"), revokeAs("dia_a2"), revokeAs("dia_b")].join(" "),
    );
  });

  it("counts a grant cycle the way a path that never revisits a role does", () => {
    // owner -> x -> y <-> z: from y the longest simple path is y <- x <- owner or y <- z (2),
    // from z it is z <- y <- x <- owner (3).
    const snap = anonInsertSnapshot([
      ...grantAll(OWNER, "cyc_x"),
      ...grantAll("cyc_x", "cyc_y"),
      ...grantAll("cyc_y", "cyc_z"),
      ...grantAll("cyc_z", "cyc_y"),
      insertToAnon("cyc_x"),
      insertToAnon("cyc_y"),
      insertToAnon("cyc_z"),
    ]);
    expect(anonRemediation(snap)).toBe(
      [revokeAs("cyc_z"), revokeAs("cyc_y"), revokeAs("cyc_x")].join(" "),
    );
  });
});

describe("roleReach worklists (PERF-P2-09)", () => {
  /** The fixpoint as it was computed before: one closure walk per role it can be. */
  function referenceRoleReach(
    starts: Iterable<string>,
    memberships: readonly CatalogRoleMembershipInfo[],
    administrators: ReadonlySet<string>,
  ): RoleReach {
    const inherited = memberships.filter((m) => m.inheritOption !== false);
    const closure = (role: string): Set<string> => {
      const reached = new Set([role]);
      for (const r of reached) {
        for (const m of inherited) if (m.member === r) reached.add(m.granted);
      }
      return reached;
    };
    const becomes = new Set<string>(starts);
    const uses = new Set<string>();
    for (const role of becomes) {
      const privileges = closure(role);
      for (const held of privileges) uses.add(held);
      for (const m of memberships) {
        const maySet = m.member === role && m.setOption !== false;
        const mayGrant =
          m.adminOption === true && privileges.has(m.member) && !administrators.has(m.member);
        if (maySet || mayGrant) becomes.add(m.granted);
      }
    }
    return { becomes, uses };
  }

  function lcg(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 2 ** 32;
    };
  }

  const sorted = (set: ReadonlySet<string>): readonly string[] => [...set].sort();

  it("matches the per-role closure on cyclic and mixed PG 15 / PG 16+ graphs", () => {
    const rand = lcg(0x5eed);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)] as T;
    const optional = (): boolean | undefined => (rand() < 0.15 ? undefined : rand() < 0.5);
    let nonTrivial = 0;
    for (let trial = 0; trial < 400; trial += 1) {
      const roles = Array.from({ length: 3 + Math.floor(rand() * 10) }, (_, i) => `r${i}`);
      const pg15 = rand() < 0.5;
      // Before PG 16 inheritance follows the member's rolinherit and every member may SET ROLE.
      const rolinherit = new Map(roles.map((r) => [r, rand() < 0.7]));
      const memberships: CatalogRoleMembershipInfo[] = [];
      const edges = Math.floor(rand() * roles.length * 2.5);
      for (let e = 0; e < edges; e += 1) {
        const member = pick(roles);
        const granted = pick(roles);
        if (member === granted) continue;
        memberships.push(
          pg15
            ? {
                member,
                granted,
                adminOption: rand() < 0.2,
                inheritOption: rolinherit.get(member) ?? true,
                setOption: true,
              }
            : {
                member,
                granted,
                adminOption: optional(),
                inheritOption: optional(),
                setOption: optional(),
              },
        );
      }
      const administrators = new Set(roles.filter(() => rand() < 0.15));
      const starts = roles.filter(() => rand() < 0.3);
      const want = referenceRoleReach(starts, memberships, administrators);
      const got = roleReach(starts, memberships, administrators);
      expect(sorted(got.becomes)).toEqual(sorted(want.becomes));
      expect(sorted(got.uses)).toEqual(sorted(want.uses));
      if (want.uses.size > starts.length) nonTrivial += 1;
    }
    expect(nonTrivial).toBeGreaterThan(100);
  });

  it("follows SET, INHERIT and ADMIN through a cycle", () => {
    const memberships: CatalogRoleMembershipInfo[] = [
      { member: "login", granted: "a", inheritOption: false, setOption: true },
      { member: "a", granted: "b", inheritOption: true, setOption: false },
      { member: "b", granted: "a", inheritOption: true, setOption: false },
      { member: "b", granted: "c", adminOption: true, inheritOption: false, setOption: false },
      { member: "c", granted: "d", inheritOption: true, setOption: false },
    ];
    const got = roleReach(["login"], memberships, new Set());
    expect(sorted(got.becomes)).toEqual(["a", "c", "login"]);
    expect(sorted(got.uses)).toEqual(["a", "b", "c", "d", "login"]);
    expect(got).toEqual(referenceRoleReach(["login"], memberships, new Set()));
    // An administrator's ADMIN is how it administers roles, not a way to become them.
    const admin = roleReach(["login"], memberships, new Set(["b"]));
    expect(sorted(admin.becomes)).toEqual(["a", "login"]);
  });
});

describe("parseGrants (H06)", () => {
  it("reads [grantee, grantor, privilege, isGrantable, column?] rows", () => {
    expect(
      parseGrants(
        JSON.stringify([
          ["app", "owner", "SELECT", false, null],
          ["PUBLIC", "owner", "UPDATE", true, "note"],
          ["fn_user", "owner", "EXECUTE", false],
        ]),
      ),
    ).toEqual([
      { grantee: "app", grantor: "owner", privilege: "SELECT", isGrantable: false },
      {
        grantee: "PUBLIC",
        grantor: "owner",
        privilege: "UPDATE",
        isGrantable: true,
        column: "note",
      },
      { grantee: "fn_user", grantor: "owner", privilege: "EXECUTE", isGrantable: false },
    ]);
    expect(parseGrants(null)).toEqual([]);
  });

  it.each([
    ["a legacy [grantee, grantor, privilege, column] row", [["app", "owner", "SELECT", "note"]]],
    ["a legacy row without the grant option", [["app", "owner", "SELECT"]]],
    ["a grant option that is not boolean", [["app", "owner", "SELECT", "true", null]]],
    ["a column that is not text", [["app", "owner", "SELECT", false, 7]]],
    ["a row with extra slots", [["app", "owner", "SELECT", false, null, "x"]]],
    ["a row that is not an array", [{ grantee: "app" }]],
    ["rows that are not an array", { grantee: "app" }],
  ])("fails closed on %s", (_what, rows) => {
    expect(() => parseGrants(JSON.stringify(rows))).toThrow(PgCanonInvariantError);
  });
});
