/**
 * Core invariant: Self-contained dogfood regression tests for `@pgcanon/verify`
 * (`auditCatalogSnapshot`, `auditLiveDatabase`, `verifyAgainstReference`,
 * `emitOverlayPolicyStubs` alignment) covering non-UUID `TEXT`-ID partitioned
 * schemas, synthetic Azure/RDS/Supabase restricted-role fixtures, literal
 * `false` RLS policy semantics, `stripe_cust_id` detection, and PG 15–19
 * version-guarded behavior without mutating shared cluster-wide platform roles.
 */

import { createPgDriver, defineOverlay, type PgDriver } from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { MANAGED_INFRA_ROLES } from "../src/audit-rules.js";
import {
  auditCatalogSnapshot,
  auditLiveDatabase,
  type CatalogSnapshot,
  emitOverlayPolicyStubs,
  verifyAgainstReference,
} from "../src/index.js";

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

function dbUrlFor(baseUrl: string, database: string): string {
  const url = new URL(baseUrl);
  url.pathname = `/${database}`;
  return url.toString();
}

function baseSnapshot(overrides?: Partial<CatalogSnapshot>): CatalogSnapshot {
  return {
    serverVersionNum: 180000,
    currentDatabase: "app_db",
    blockSize: 8192,
    schemas: ["public"],
    schemaDetails: [
      {
        name: "public",
        owner: "postgres",
        hasPublicUsage: false,
        hasPublicCreate: false,
        usageByRole: { app_user: true, anon: true },
      },
    ],
    runtimeRoles: ["app_user", "anon"],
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
        name: "app_user",
        login: true,
        bypassRls: false,
        superuser: false,
        createRole: false,
        createDb: false,
        replication: false,
        settings: {},
      },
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
    ],
    runtimeMemberships: [],
    functions: [],
    defaultAcls: [],
    parameterAcls: [],
    databaseTempPrivs: { publicHasTemp: false, byRole: { app_user: false, anon: false } },
    privileges: {
      schemaCreate: {},
      tablePrivs: {},
      columnPrivs: {},
      anyColumnPrivs: {},
    },
    ...overrides,
  };
}

/** An invented shop whose IDs are all TEXT, with composite foreign keys and two partitioned tables. */
const PARTITIONED_TEXT_ID_SCHEMA = `
  CREATE TABLE public.accounts (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    tier TEXT NOT NULL DEFAULT 'free',
    stripe_cust_id TEXT,
    locale TEXT NOT NULL DEFAULT 'en'
  );

  CREATE TABLE public.stores (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    UNIQUE (id, account_id),
    UNIQUE (account_id, slug)
  );

  CREATE TABLE public.coupons (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    store_id TEXT,
    reach TEXT NOT NULL CHECK (reach IN ('store', 'account')),
    FOREIGN KEY (store_id, account_id) REFERENCES public.stores(id, account_id) ON DELETE CASCADE,
    CHECK ((reach = 'store') = (store_id IS NOT NULL))
  );

  CREATE TABLE public.shipments (
    store_id TEXT NOT NULL REFERENCES public.stores(id) ON DELETE CASCADE,
    tracking_code TEXT NOT NULL,
    shipped_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (store_id, tracking_code, shipped_at)
  ) PARTITION BY RANGE (shipped_at);

  CREATE TABLE public.orders (
    store_id TEXT NOT NULL REFERENCES public.stores(id) ON DELETE CASCADE,
    order_no TEXT NOT NULL,
    placed_at TIMESTAMPTZ NOT NULL,
    buyer_ref TEXT NOT NULL,
    PRIMARY KEY (store_id, placed_at, order_no)
  ) PARTITION BY RANGE (placed_at);

  CREATE TABLE public.sales_by_hour (
    store_id TEXT NOT NULL REFERENCES public.stores(id) ON DELETE CASCADE,
    day DATE NOT NULL,
    totals INT[] NOT NULL CHECK (cardinality(totals) = 24),
    PRIMARY KEY (store_id, day)
  );

  CREATE INDEX orders_buyer_idx ON public.orders(store_id, buyer_ref);
`;

describe("auditCatalogSnapshot — cloud managed role & policy semantics", () => {
  it("treats azuresu and other Azure/RDS/Supabase platform roles as managed infra roles", () => {
    for (const role of [
      "azuresu",
      "azure_pg_admin",
      "rdsadmin",
      "rds_superuser",
      "supabase_admin",
      "supabase_read_only_user",
    ]) {
      expect(MANAGED_INFRA_ROLES.has(role), `Expected ${role} in MANAGED_INFRA_ROLES`).toBe(true);
    }

    // Even if azuresu is modeled as non-superuser in a restricted fixture, it must not be treated
    // as an application runtime role causing false-positive AUDIT_RLS_DISABLED errors.
    const snap = baseSnapshot({
      schemaDetails: [
        {
          name: "public",
          owner: "azuresu",
          hasPublicUsage: false,
          hasPublicCreate: false,
          usageByRole: { azuresu: true, azure_pg_admin: true, rds_superuser: true, app_user: true },
        },
      ],
      runtimeRoles: ["app_user"],
      roles: [
        {
          name: "azuresu",
          login: true,
          bypassRls: false,
          superuser: false,
          createRole: true,
          createDb: true,
          replication: false,
          settings: {},
        },
        {
          name: "azure_pg_admin",
          login: true,
          bypassRls: true,
          superuser: false,
          createRole: true,
          createDb: true,
          replication: false,
          settings: {},
        },
        {
          name: "rds_superuser",
          login: true,
          bypassRls: true,
          superuser: false,
          createRole: true,
          createDb: true,
          replication: false,
          settings: {},
        },
        {
          name: "app_user",
          login: true,
          bypassRls: false,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: {},
        },
      ],
      tables: [
        {
          schema: "public",
          name: "items",
          owner: "azure_pg_admin",
          rlsEnabled: false,
          rlsForced: false,
          hasPublicGrants: false,
          nonOwnerGrantees: ["azuresu", "rds_superuser"],
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.items": {
            azuresu: { SELECT: true },
            rds_superuser: { SELECT: true },
            app_user: { SELECT: false },
          },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });

    const report = auditCatalogSnapshot(snap);
    expect(report.errors).toEqual([]);
    expect(
      report.diagnostics.some(
        (d) =>
          d.code === "AUDIT_NON_SUPERUSER_BYPASSRLS" &&
          (d.object === "azure_pg_admin" || d.object === "rds_superuser"),
      ),
    ).toBe(false);
    expect(report.diagnostics.find((d) => d.code === "AUDIT_RLS_DISABLED")?.severity).toBe(
      "warning",
    );
  });

  it("detects stripe_cust_id alongside stripe_customer_id and tier as sensitive columns", () => {
    const snap = baseSnapshot({
      tables: [
        {
          schema: "public",
          name: "accounts",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      columns: ["id", "email", "tier", "stripe_cust_id", "stripe_customer_id"].map((name) => ({
        schema: "public",
        table: "accounts",
        name,
        pgType: "text",
        notNull: false,
        hasDefault: false,
        generated: false,
      })),
      policies: [
        {
          schema: "public",
          table: "accounts",
          name: "accounts_self",
          permissive: true,
          command: "UPDATE",
          roles: ["app_user"],
          qual: "(id = current_setting('app.user_id', true))",
          withCheck: "(id = current_setting('app.user_id', true))",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.accounts": { app_user: { SELECT: true, UPDATE: true } },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });

    const sensitive = auditCatalogSnapshot(snap)
      .diagnostics.filter((d) => d.code === "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN")
      .map((d) => d.object)
      .sort();
    expect(sensitive).toEqual([
      "public.accounts.stripe_cust_id",
      "public.accounts.stripe_customer_id",
      "public.accounts.tier",
    ]);
  });

  it("respects literal false predicates in restrictive and permissive RLS policies", () => {
    const snap = baseSnapshot({
      tables: [
        {
          schema: "public",
          name: "world_items",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "public",
          name: "blocked_sink",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "public",
          name: "denied_insert",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "public",
          name: "split_perm_update",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
        {
          schema: "public",
          name: "split_perm_restricted",
          owner: "postgres",
          rlsEnabled: true,
          rlsForced: true,
          hasPublicGrants: false,
          comment: null,
          isPartitioned: false,
          persistence: "p",
        },
      ],
      columns: [
        {
          schema: "public",
          table: "world_items",
          name: "tier",
          pgType: "text",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
        {
          schema: "public",
          table: "split_perm_restricted",
          name: "tier",
          pgType: "text",
          notNull: false,
          hasDefault: false,
          generated: false,
        },
      ],
      policies: [
        // Matches emitOverlayPolicyStubs() world/global pattern: RESTRICTIVE WITH CHECK (false).
        {
          schema: "public",
          table: "world_items",
          name: "world_select",
          permissive: true,
          command: "SELECT",
          roles: ["app_user"],
          qual: "true",
          withCheck: null,
        },
        {
          schema: "public",
          table: "world_items",
          name: "world_ceiling",
          permissive: false,
          command: "ALL",
          roles: ["app_user"],
          qual: "((SELECT app.scope_kind()) IS NOT NULL)",
          withCheck: "false",
        },
        {
          schema: "public",
          table: "blocked_sink",
          name: "sink_open",
          permissive: true,
          command: "ALL",
          roles: ["anon"],
          qual: "true",
          withCheck: "true",
        },
        {
          schema: "public",
          table: "blocked_sink",
          name: "sink_deny",
          permissive: false,
          command: "ALL",
          roles: ["anon"],
          qual: "false",
          withCheck: "false",
        },
        {
          schema: "public",
          table: "denied_insert",
          name: "insert_deny",
          permissive: true,
          command: "INSERT",
          roles: ["anon"],
          qual: null,
          withCheck: "(NOT true)",
        },
        // Permissive UPDATE policies are OR'd independently per clause: USING from p1 + WITH CHECK from p2 allow UPDATE.
        {
          schema: "public",
          table: "split_perm_update",
          name: "p1_using_only",
          permissive: true,
          command: "UPDATE",
          roles: ["anon"],
          qual: "true",
          withCheck: "false",
        },
        {
          schema: "public",
          table: "split_perm_update",
          name: "p2_check_only",
          permissive: true,
          command: "UPDATE",
          roles: ["anon"],
          qual: "false",
          withCheck: "true",
        },
        // Adding a restrictive policy with WITH CHECK (false) ANDs across all clauses and denies UPDATE.
        {
          schema: "public",
          table: "split_perm_restricted",
          name: "p1_using_only",
          permissive: true,
          command: "UPDATE",
          roles: ["app_user"],
          qual: "true",
          withCheck: "false",
        },
        {
          schema: "public",
          table: "split_perm_restricted",
          name: "p2_check_only",
          permissive: true,
          command: "UPDATE",
          roles: ["app_user"],
          qual: "false",
          withCheck: "true",
        },
        {
          schema: "public",
          table: "split_perm_restricted",
          name: "r_deny_check",
          permissive: false,
          command: "UPDATE",
          roles: ["app_user"],
          qual: "true",
          withCheck: "false",
        },
      ],
      privileges: {
        schemaCreate: {},
        tablePrivs: {
          "public.world_items": { app_user: { SELECT: true, UPDATE: true } },
          "public.blocked_sink": { anon: { INSERT: true, UPDATE: true, DELETE: true } },
          "public.denied_insert": { anon: { INSERT: true } },
          "public.split_perm_update": { anon: { UPDATE: true } },
          "public.split_perm_restricted": { app_user: { UPDATE: true } },
        },
        columnPrivs: {},
        anyColumnPrivs: {},
      },
    });

    const report = auditCatalogSnapshot(snap);
    // RESTRICTIVE WITH CHECK (false) blocks UPDATE even with a table-wide UPDATE grant.
    expect(
      report.diagnostics.some(
        (d) =>
          d.code === "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN" &&
          (d.object === "public.world_items.tier" ||
            d.object === "public.split_perm_restricted.tier"),
      ),
    ).toBe(false);
    // Both anon write grants are still flagged, downgraded to warnings because RLS denies rows.
    expect(
      report.diagnostics.find(
        (d) => d.code === "AUDIT_ANON_WRITE_GRANT" && d.object === "public.blocked_sink",
      ),
    ).toMatchObject({ severity: "warning", message: expect.stringContaining("only RLS denies") });
    expect(
      report.diagnostics.find(
        (d) => d.code === "AUDIT_ANON_WRITE_GRANT" && d.object === "public.denied_insert",
      ),
    ).toMatchObject({ severity: "warning", message: expect.stringContaining("only RLS denies") });
    // Split-clause permissive UPDATE policies allow anon UPDATE in PostgreSQL -> MUST stay error.
    expect(
      report.diagnostics.find(
        (d) => d.code === "AUDIT_ANON_WRITE_GRANT" && d.object === "public.split_perm_update",
      ),
    ).toMatchObject({ severity: "error" });
    expect(report.errors.map((d) => `${d.code}:${d.object}`)).toEqual([
      "AUDIT_ANON_WRITE_GRANT:public.split_perm_update",
      "AUDIT_PERMISSIVE_TRUE_POLICY:public.split_perm_restricted.p1_using_only",
      "AUDIT_PERMISSIVE_TRUE_POLICY:public.split_perm_update.p1_using_only",
      "AUDIT_PERMISSIVE_TRUE_POLICY:public.split_perm_update.p2_check_only",
    ]);
  });

  it("emits world/global/tenant/sink/retention stubs that remain aligned with audit rules", () => {
    const overlay = defineOverlay({
      tables: {
        "public.accounts": { scope: { kind: "tenant", tenantKey: "account_id" } },
        "public.events": {
          scope: { kind: "sink", tenantKey: "account_id" },
          lifecycle: { kind: "appendOnly" },
        },
        "public.events_anon": { scope: { kind: "sink" }, lifecycle: { kind: "appendOnly" } },
        "public.catalog_items": { scope: { kind: "world" } },
        "public.settings": { scope: { kind: "global", public: true } },
      },
    });
    const sql = emitOverlayPolicyStubs(overlay);
    expect(sql).toContain("WITH CHECK (false)");
    expect(sql).toContain("ENABLE ROW LEVEL SECURITY;");
    expect(sql).toContain("FORCE ROW LEVEL SECURITY;");
    expect(sql).toContain("REVOKE ALL ON TABLE");
  });
});

describe("auditLiveDatabase & verifyAgainstReference — live TEXT-ID partitioned schema", () => {
  const APP_ROLE = `pgc_df_app_${process.pid}`;
  const GROUP_ROLE = `pgc_df_grp_${process.pid}`;
  let admin: PgDriver;
  let serverVersionNum: number;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    serverVersionNum = cfg.serverVersionNum;
    admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
    await admin.query(`CREATE ROLE ${GROUP_ROLE} NOLOGIN`);
    await admin.query(`CREATE ROLE ${APP_ROLE} LOGIN`);
    await admin.query(`GRANT ${GROUP_ROLE} TO ${APP_ROLE}`);
  });

  afterAll(async () => {
    await admin.query(`DROP ROLE IF EXISTS ${APP_ROLE}, ${GROUP_ROLE}`).catch(() => {});
    await admin.close();
  });

  async function withDb(name: string, fn: (db: PgDriver) => Promise<void>): Promise<void> {
    const cfg = inject("pgTestConfig");
    const dbName = `pgc_df_${name}_${process.pid}`;
    await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
    await admin.query(`CREATE DATABASE "${dbName}"`);
    const db = createPgDriver({ connectionString: dbUrlFor(cfg.adminUrl, dbName), max: 1 });
    try {
      await db.query(`REVOKE CREATE ON SCHEMA public FROM PUBLIC`);
      await db.query(`REVOKE TEMPORARY ON DATABASE "${dbName}" FROM PUBLIC`);
      await fn(db);
    } finally {
      await db.close();
      await admin.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`).catch(() => {});
    }
  }

  it("audits partitioned TEXT-ID tables, executes suggested SQL cleanly, and clears errors", async () => {
    await withDb("audit", async (db) => {
      await db.query(PARTITIONED_TEXT_ID_SCHEMA);
      await db.query(`
        CREATE TABLE public.shipments_2026_12 PARTITION OF public.shipments
          FOR VALUES FROM ('2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z');
        CREATE TABLE public.orders_2026_12 PARTITION OF public.orders
          FOR VALUES FROM ('2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z');
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${GROUP_ROLE};
      `);

      const before = await auditLiveDatabase(db, {
        preset: "generic",
        trackedRoles: [APP_ROLE, GROUP_ROLE],
        runtimeRoles: [APP_ROLE],
      });
      expect(before.ok).toBe(false);
      expect(before.summary.tablesAudited).toBe(6);

      // Direct partition exposure and both sensitive columns on public.accounts must fire.
      expect(
        before.diagnostics.some(
          (d) =>
            d.code === "AUDIT_PARTITION_DIRECT_EXPOSURE" && d.object === "public.orders_2026_12",
        ),
      ).toBe(true);
      expect(
        before.diagnostics
          .filter(
            (d) =>
              d.code === "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN" &&
              d.object.startsWith("public.accounts."),
          )
          .map((d) => d.object)
          .sort(),
      ).toEqual(["public.accounts.stripe_cust_id", "public.accounts.tier"]);

      for (const d of before.diagnostics) {
        if (d.remediationSql.startsWith("--")) continue;
        await db.query(d.remediationSql);
      }

      const after = await auditLiveDatabase(db, {
        preset: "generic",
        trackedRoles: [APP_ROLE, GROUP_ROLE],
        runtimeRoles: [APP_ROLE],
      });
      expect(after.ok).toBe(true);
      expect(after.errors).toEqual([]);
    });
  });

  it("reports zero false drift on identical partitioned TEXT-ID copies and catches real drift", async () => {
    await withDb("diff_live", async (live) => {
      await withDb("diff_ref", async (ref) => {
        for (const db of [live, ref]) {
          await db.query(PARTITIONED_TEXT_ID_SCHEMA);
          await db.query(`
            CREATE TABLE public.shipments_2026_12 PARTITION OF public.shipments
              FOR VALUES FROM ('2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z');
            CREATE TABLE public.orders_2026_12 PARTITION OF public.orders
              FOR VALUES FROM ('2026-12-01T00:00:00Z') TO ('2027-01-01T00:00:00Z');
            GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO ${APP_ROLE};
          `);
        }

        const clean = await verifyAgainstReference(
          live,
          { kind: "driver", driver: ref },
          { trackedRoles: [APP_ROLE], runtimeRoles: [APP_ROLE] },
        );
        expect(clean.ok).toBe(true);
        expect(clean.errors).toEqual([]);

        await live.query(`
          ALTER TABLE public.sales_by_hour DROP CONSTRAINT sales_by_hour_totals_check;
          ALTER TABLE public.accounts ALTER COLUMN locale SET DEFAULT 'fr';
          DROP INDEX public.orders_buyer_idx;
          CREATE TABLE public.orders_2027_01 PARTITION OF public.orders
            FOR VALUES FROM ('2027-01-01T00:00:00Z') TO ('2027-02-01T00:00:00Z');
          CREATE INDEX orders_placed_only ON ONLY public.orders (placed_at);
          CREATE INDEX orders_2026_12_placed ON public.orders_2026_12 (placed_at);
          ALTER INDEX public.orders_placed_only ATTACH PARTITION public.orders_2026_12_placed;
        `);

        const drifted = await verifyAgainstReference(
          live,
          { kind: "driver", driver: ref },
          { trackedRoles: [APP_ROLE], runtimeRoles: [APP_ROLE] },
        );
        expect(drifted.ok).toBe(false);
        const codes = new Set(drifted.errors.map((d) => d.code));
        expect(codes.has("MISSING_CONSTRAINT")).toBe(true);
        expect(codes.has("COLUMN_DEFAULT_DRIFT")).toBe(true);
        expect(codes.has("MISSING_INDEX")).toBe(true);
        expect(codes.has("EXTRA_UNPROTECTED_PARTITION")).toBe(true);
        expect(codes.has("INVALID_INDEX")).toBe(true);
      });
    });
  });

  it("handles literal false restrictive policies and PG 17+ MAINTAIN-only PUBLIC grants live", async () => {
    await withDb("live_false_maint", async (db) => {
      await db.query(`
        CREATE TABLE public.world_items (id TEXT PRIMARY KEY, tier TEXT);
        ALTER TABLE public.world_items ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.world_items FORCE ROW LEVEL SECURITY;
        GRANT SELECT, UPDATE ON public.world_items TO ${APP_ROLE};
        CREATE POLICY w_sel ON public.world_items FOR SELECT TO ${APP_ROLE} USING (true);
        CREATE POLICY w_ceil ON public.world_items AS RESTRICTIVE FOR ALL TO ${APP_ROLE}
          USING (id <> '') WITH CHECK (false);
      `);
      if (serverVersionNum >= 170000) {
        await db.query(`
          CREATE TABLE public.maint_tbl (id TEXT PRIMARY KEY);
          GRANT MAINTAIN ON public.maint_tbl TO PUBLIC;
        `);
      }

      const report = await auditLiveDatabase(db, {
        preset: "generic",
        trackedRoles: [APP_ROLE],
        runtimeRoles: [APP_ROLE],
      });
      expect(report.ok).toBe(true);
      expect(
        report.diagnostics.some(
          (d) =>
            d.code === "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN" &&
            d.object === "public.world_items.tier",
        ),
      ).toBe(false);

      if (serverVersionNum >= 170000) {
        expect(
          report.diagnostics.find(
            (d) => d.code === "AUDIT_PUBLIC_TABLE_GRANT" && d.object === "public.maint_tbl",
          ),
        ).toMatchObject({
          severity: "warning",
          message: expect.stringContaining("grants only MAINTAIN, not row access"),
        });
      }
    });
  });

  it("flags split-clause permissive UPDATE policies that PostgreSQL ORs per clause", async () => {
    await withDb("split_perm_update", async (db) => {
      await db.query(`
        CREATE TABLE public.split_perm_update (id TEXT PRIMARY KEY, tier TEXT NOT NULL);
        INSERT INTO public.split_perm_update VALUES ('a', 'free');
        ALTER TABLE public.split_perm_update ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.split_perm_update FORCE ROW LEVEL SECURITY;
        GRANT SELECT, UPDATE ON public.split_perm_update TO ${APP_ROLE};
        CREATE POLICY p_sel ON public.split_perm_update FOR SELECT TO ${APP_ROLE} USING (true);
        CREATE POLICY p1_using_only ON public.split_perm_update FOR UPDATE TO ${APP_ROLE}
          USING (true) WITH CHECK (false);
        CREATE POLICY p2_check_only ON public.split_perm_update FOR UPDATE TO ${APP_ROLE}
          USING (false) WITH CHECK (true);
      `);

      // Prove PostgreSQL actually allows UPDATE via (p1.USING OR p2.USING) AND (p1.WITH_CHECK OR p2.WITH_CHECK).
      const conn = await db.connect();
      try {
        await conn.query("BEGIN");
        await conn.query(`SET LOCAL SESSION AUTHORIZATION ${APP_ROLE}`);
        const updated = await conn.query<{ readonly tier: string }>(
          "UPDATE public.split_perm_update SET tier = 'pro' WHERE id = 'a' RETURNING tier",
        );
        expect(updated.rows).toEqual([{ tier: "pro" }]);
      } finally {
        await conn.query("ROLLBACK");
        conn.release();
      }

      const report = await auditLiveDatabase(db, {
        preset: "generic",
        trackedRoles: [APP_ROLE],
        runtimeRoles: [APP_ROLE],
      });
      expect(
        report.diagnostics.some(
          (d) =>
            d.code === "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN" &&
            d.object === "public.split_perm_update.tier",
        ),
      ).toBe(true);
    });
  });
});
