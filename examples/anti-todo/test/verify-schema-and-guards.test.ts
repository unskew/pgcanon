/**
 * Core invariant: Proves `emitCatalogGuards(antiTodoGraph)` and deep PG 18+
 * `verifySchema(clientOrPool, antiTodoGraph, { mode })` against live cloned
 * PostgreSQL 18.7 databases:
 * 1. Exact verification passes 100% on the 17-table Anti-Todo schema.
 * 2. `emitCatalogGuards` re-converges dropped/altered guards, uses `ALTER POLICY`
 *    on drifted policies, and produces 0 diff statements on a converged catalog.
 * 3. Every planted violation (20 rolled-back plants + 1 throwaway-clone failed
 *    `CREATE INDEX CONCURRENTLY`) fails loudly with concrete remediation SQL.
 * 4. Rolling-deploy `compatible` mode tolerates safe expand migrations while
 *    still rejecting security regressions.
 */

import type { PgConnection, VerifySchemaReport } from "@pgcanon/kernel";
import { emitCatalogGuards, introspectCatalog, verifySchema } from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import { antiTodoGraph } from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

async function expectPlantedViolation(
  db: TestDbContext,
  plantSql: string,
  expectedCode: string,
  referenceCatalog?: Awaited<ReturnType<typeof introspectCatalog>>,
): Promise<VerifySchemaReport> {
  const conn = await db.admin.connect();
  try {
    await conn.query("BEGIN");
    await conn.query(plantSql);
    const report = await verifySchema(conn as PgConnection, antiTodoGraph, {
      mode: "exact",
      ...(referenceCatalog !== undefined ? { referenceCatalog } : {}),
    });
    expect(report.ok, `Expected verifySchema to fail for ${expectedCode}`).toBe(false);
    const matching = report.errors.filter((e) => e.code === expectedCode);
    expect(
      matching.length,
      `Expected diagnostic ${expectedCode}, got [${report.errors.map((e) => e.code).join(", ")}]`,
    ).toBeGreaterThanOrEqual(1);
    for (const item of matching) {
      expect(item.remediationSql.trim().length).toBeGreaterThan(0);
    }
    return report;
  } finally {
    await conn.query("ROLLBACK").catch(() => {});
    conn.release();
  }
}

describe("Iteration 1 — emitCatalogGuards, verifySchema & Planted-Violation Self-Tests", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("passes verifySchema(pool, antiTodoGraph, { mode: 'exact' }) with zero errors/warnings and zero guard diff", async () => {
    const db = await openTestDatabase("verify_exact_and_diff0");
    ctx = db;

    const referenceCatalog = await introspectCatalog(db.admin, antiTodoGraph);
    const report = await verifySchema(db.admin, antiTodoGraph, {
      mode: "exact",
      referenceCatalog,
    });

    expect(
      report.diagnostics,
      `Unexpected verifySchema diagnostics:\n${JSON.stringify(report.diagnostics, null, 2)}`,
    ).toHaveLength(0);
    expect(report.ok).toBe(true);

    // Diffing emitCatalogGuards against an already-converged DB + PG 18 reference produces ZERO statements!
    const zeroDiff = emitCatalogGuards(antiTodoGraph, {
      existingCatalog: report.snapshot,
      referenceCatalog,
    });
    expect(zeroDiff.totalStatements).toBe(0);
    expect(zeroDiff.batches).toHaveLength(0);
  });

  it("re-converges dropped guards via emitCatalogGuards and prefers ALTER POLICY on drifted policy expressions", async () => {
    const db = await openTestDatabase("emit_guards_reconverge");
    ctx = db;

    const referenceCatalog = await introspectCatalog(db.admin, antiTodoGraph);

    // Strip all policies, RLS force, and COMMENT on `proposals` & `proposal_lines`, and drop a view option!
    await db.admin.query(`
      DROP POLICY proposals_web_tenant_select ON public.proposals;
      DROP POLICY proposals_web_scope_ceiling ON public.proposals;
      ALTER TABLE public.proposals NO FORCE ROW LEVEL SECURITY;
      COMMENT ON TABLE public.proposals IS NULL;
      ALTER POLICY proposal_lines_web_tenant_select ON public.proposal_lines USING (true);
      CREATE POLICY rogue_line_open ON public.proposal_lines AS PERMISSIVE FOR SELECT TO app_web USING (true);
      ALTER VIEW public.proposal_credit_summary RESET (security_invoker);
    `);

    const driftedSnap = await introspectCatalog(db.admin, antiTodoGraph);
    const emitted = emitCatalogGuards(antiTodoGraph, {
      existingCatalog: driftedSnap,
      referenceCatalog,
      lockTimeout: "1500ms",
    });

    const fullSql = emitted.toSql();
    // Verifies lock-safe ALTER POLICY preference instead of DROP/CREATE on drifted policy!
    expect(fullSql).toContain("SET LOCAL lock_timeout = '1500ms';");
    expect(fullSql).toContain(
      "ALTER POLICY proposal_lines_web_tenant_select ON public.proposal_lines",
    );
    expect(fullSql).not.toContain("CREATE POLICY proposal_lines_web_tenant_select");
    expect(fullSql).toContain("DROP POLICY rogue_line_open ON public.proposal_lines;");
    expect(fullSql).toContain(
      "ALTER VIEW public.proposal_credit_summary SET (security_invoker = true);",
    );

    // Apply each emitted transaction batch sequentially against live PostgreSQL 18.7!
    const conn = await db.admin.connect();
    try {
      for (const batch of emitted.batches) {
        await conn.query(batch.sql);
      }
    } finally {
      conn.release();
    }

    // Re-verify: exact mode MUST now pass with 0 errors and 0 warnings!
    const afterReport = await verifySchema(db.admin, antiTodoGraph, {
      mode: "exact",
      referenceCatalog,
    });
    expect(afterReport.diagnostics).toHaveLength(0);
    expect(afterReport.ok).toBe(true);
  });

  it("catches all 20 rolled-back planted security/integrity violations with actionable remediation SQL", async () => {
    const db = await openTestDatabase("planted_violations");
    ctx = db;
    const refSnap = await introspectCatalog(db.admin, antiTodoGraph);

    // 1. Unclassified table with app_web grant
    await expectPlantedViolation(
      db,
      "CREATE TABLE public.shadow_secret (id uuid PRIMARY KEY); GRANT SELECT ON public.shadow_secret TO app_web;",
      "UNCLASSIFIED_TABLE",
    );

    // 2. Missing FORCE ROW LEVEL SECURITY
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.proposals NO FORCE ROW LEVEL SECURITY;",
      "MISSING_FORCE_RLS",
    );

    // 3. Extra rogue permissive USING (true) policy
    await expectPlantedViolation(
      db,
      "CREATE POLICY rogue_open ON public.proposals AS PERMISSIVE FOR SELECT TO app_web USING (true);",
      "EXTRA_POLICY",
    );

    // 4. Policy weakened vs PG 18 reference
    await expectPlantedViolation(
      db,
      "ALTER POLICY proposals_web_tenant_select ON public.proposals USING (true);",
      "POLICY_EXPRESSION_DRIFT",
      refSnap,
    );

    // 5. Policy missing WITH CHECK
    await expectPlantedViolation(
      db,
      `DROP POLICY proposals_web_tenant_update ON public.proposals;
       CREATE POLICY proposals_web_tenant_update ON public.proposals
         AS PERMISSIVE FOR UPDATE TO app_web
         USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));`,
      "MISSING_WITH_CHECK",
    );

    // 6. Public EXECUTE granted on a definer function
    await expectPlantedViolation(
      db,
      "GRANT EXECUTE ON FUNCTION app.enter_tenant_system(uuid, text, text) TO PUBLIC;",
      "PUBLIC_FUNCTION_EXECUTE",
    );

    // 7. SECURITY DEFINER missing pg_temp-last search_path
    await expectPlantedViolation(
      db,
      "ALTER FUNCTION app.enter_user(uuid) SET search_path = pg_catalog, public;",
      "DEFINER_SEARCH_PATH",
    );

    // 8. Trigger demoted to replica-only (tgenabled = 'R')
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.tenants ENABLE REPLICA TRIGGER tenants_last_owner;",
      "DISABLED_OR_REPLICA_TRIGGER",
    );

    // 9. NOT VALID check constraint (convalidated = false)
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.proposals ADD CONSTRAINT planted_not_valid CHECK (total_minor >= 0) NOT VALID;",
      "CONSTRAINT_NOT_VALID",
    );

    // 10. PG 18 NOT ENFORCED foreign key constraint (conenforced = false)
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.proposal_lines
         ADD CONSTRAINT planted_not_enforced_fk
         FOREIGN KEY (tenant_id, proposal_id) REFERENCES public.proposals (tenant_id, id) NOT ENFORCED;`,
      "CONSTRAINT_NOT_ENFORCED",
    );

    // 11. app_web owning a table
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.currencies OWNER TO app_web;",
      "WRONG_TABLE_OWNER",
    );

    // 12. app_web holding schema CREATE privilege
    await expectPlantedViolation(
      db,
      "GRANT CREATE ON SCHEMA public TO app_web;",
      "SCHEMA_CREATE_LEAK",
    );

    // 13. app_web holding column UPDATE on counter column owner_count
    await expectPlantedViolation(
      db,
      "GRANT UPDATE (owner_count) ON TABLE public.tenants TO app_web;",
      "FORBIDDEN_COLUMN_PRIVILEGE",
    );

    // 14. pg_parameter_acl escalation on session_replication_role
    await expectPlantedViolation(
      db,
      "GRANT SET ON PARAMETER session_replication_role TO app_web;",
      "PARAMETER_ACL_ESCALATION",
    );

    // 15. View missing security_invoker=true in pg_class.reloptions
    await expectPlantedViolation(
      db,
      "ALTER VIEW public.proposal_credit_summary RESET (security_invoker);",
      "VIEW_SECURITY_INVOKER",
    );

    // 16. Materialized view over a tenant table
    await expectPlantedViolation(
      db,
      "CREATE MATERIALIZED VIEW public.planted_tenant_mv AS SELECT id FROM public.proposals;",
      "TENANT_MATVIEW",
    );

    // 17. ON DELETE CASCADE FK on appendOnly table
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.credit_adjustments
         ADD CONSTRAINT planted_cascade_fk
         FOREIGN KEY (tenant_id, proposal_id) REFERENCES public.proposals (tenant_id, id) ON DELETE CASCADE;`,
      "APPEND_ONLY_CASCADE_FK",
    );

    // 18. Renamed mapped constraint
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.ledger_transactions RENAME CONSTRAINT ledger_transactions_tenant_external_ref_unique TO renamed_ext_ref;",
      "MISSING_OR_RENAMED_CONSTRAINT",
    );

    // 19. Default privileges leaking PUBLIC EXECUTE on future functions
    await expectPlantedViolation(
      db,
      "ALTER DEFAULT PRIVILEGES FOR ROLE migrator GRANT EXECUTE ON FUNCTIONS TO PUBLIC;",
      "DEFAULT_ACL_PUBLIC_EXEC",
    );

    // 20. Direct PUBLIC grant on a table (detected via PG 18 pg_get_acl)
    await expectPlantedViolation(
      db,
      "GRANT REFERENCES ON TABLE public.proposals TO PUBLIC;",
      "PUBLIC_TABLE_GRANT",
    );
  });

  it("catches invalid concurrent index (indisvalid = false) on a throwaway clone", async () => {
    const db = await openTestDatabase("planted_invalid_concurrent_idx");
    ctx = db;

    // Seed two currencies sharing the same minor_units (2) so CREATE UNIQUE INDEX CONCURRENTLY fails
    // and leaves an `indisvalid = false` index in pg_index (cannot run inside a transaction!).
    await expect(
      db.admin.query(
        "CREATE UNIQUE INDEX CONCURRENTLY idx_planted_invalid_currency_units ON public.currencies (minor_units)",
      ),
    ).rejects.toThrow();

    const report = await verifySchema(db.admin, antiTodoGraph, { mode: "exact" });
    expect(report.ok).toBe(false);
    expect(report.errors.some((e) => e.code === "INVALID_INDEX")).toBe(true);
  });

  it("supports rolling-deploy mode='compatible' for safe expand migrations while still failing security regressions", async () => {
    const db = await openTestDatabase("verify_compatible_mode");
    ctx = db;

    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN");
      // Safe expand migrations: nullable col, defaulted NOT NULL col, and ungranted FORCE-RLS staging table.
      await conn.query(`
        ALTER TABLE public.proposals ADD COLUMN expand_note text;
        ALTER TABLE public.proposals ADD COLUMN expand_flag boolean NOT NULL DEFAULT false;
        CREATE TABLE public.expand_staging (id uuid PRIMARY KEY);
        ALTER TABLE public.expand_staging ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.expand_staging FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.expand_staging FROM PUBLIC, app_web, app_worker;
      `);

      const compat = await verifySchema(conn as PgConnection, antiTodoGraph, {
        mode: "compatible",
      });
      expect(
        compat.ok,
        `Expected compatible mode ok, got errors: ${JSON.stringify(compat.errors)}`,
      ).toBe(true);
      expect(compat.warnings.map((w) => w.code).sort()).toEqual([
        "EXTRA_EXPAND_COLUMN",
        "EXTRA_EXPAND_COLUMN",
        "UNDECLARED_LOCKED_TABLE",
      ]);

      const exact = await verifySchema(conn as PgConnection, antiTodoGraph, { mode: "exact" });
      expect(exact.ok).toBe(false);
      expect(exact.errors.length).toBeGreaterThanOrEqual(3);

      // Adding a real security violation MUST still fail compatible mode!
      await conn.query("ALTER TABLE public.proposals NO FORCE ROW LEVEL SECURITY;");
      const compatAfterSecurityRegression = await verifySchema(
        conn as PgConnection,
        antiTodoGraph,
        { mode: "compatible" },
      );
      expect(compatAfterSecurityRegression.ok).toBe(false);
      expect(compatAfterSecurityRegression.errors.some((e) => e.code === "MISSING_FORCE_RLS")).toBe(
        true,
      );

      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }
  });
});
