/**
 * Core invariant: Proves `emitCatalogGuards(antiTodoGraph)` and deep PG 18+
 * `verifySchema(clientOrPool, antiTodoGraph, { mode })` against live cloned
 * PostgreSQL 18.7 databases WITH NO self-snapshot `referenceCatalog`:
 * 1. Exact mode passes 100% on the 17-table Anti-Todo schema (both admin and
 *    non-superuser `migrator`, using independent PG-deparsed scratch replay).
 * 2. `emitCatalogGuards` re-converges dropped/altered guards, uses `ALTER POLICY`,
 *    revokes stray grants on existing tables, restores missing triggers, and
 *    produces 0 diff statements on a converged catalog using `report.expectedPolicies`.
 * 3. Every planted violation (semantic policy weakening incl. restrictive ceiling,
 *    neutered `app.forbid_mutation()`, `CHECK (true)`, cross-tenant unique index,
 *    undeclared `SECURITY DEFINER`, column type drift, matview over view, non-public
 *    schema table/function, `public` before `pg_temp`, `NULLS NOT DISTINCT` drop,
 *    trigger re-pointing, TRIGGER/REFERENCES leaks, etc.) fails loudly with NO
 *    `referenceCatalog`.
 * 4. Rolling-deploy `compatible` mode returns `ok: true` with warnings on
 *    `CREATE INDEX CONCURRENTLY` (`INVALID_INDEX`) and `ADD CONSTRAINT ... NOT VALID`
 *    while still failing security regressions.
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
  expectedCategory?: "security" | "integrity" | "drift",
): Promise<VerifySchemaReport> {
  const conn = await db.admin.connect();
  try {
    await conn.query("BEGIN");
    await conn.query(plantSql);
    // Deliberately NO referenceCatalog — verifySchema must catch every defect independently!
    const report = await verifySchema(conn as PgConnection, antiTodoGraph, {
      mode: "exact",
    });
    expect(report.ok, `Expected verifySchema to fail for ${expectedCode}`).toBe(false);
    const matching = report.errors.filter((e) => e.code === expectedCode);
    expect(
      matching.length,
      `Expected diagnostic ${expectedCode}, got [${report.errors.map((e) => e.code).join(", ")}]`,
    ).toBeGreaterThanOrEqual(1);
    for (const item of matching) {
      expect(item.remediationSql.trim().length).toBeGreaterThan(0);
      if (expectedCategory !== undefined) {
        expect(item.category).toBe(expectedCategory);
      }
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

  it("passes verifySchema(pool, antiTodoGraph, { mode: 'exact' }) with NO referenceCatalog (admin & migrator) and zero guard diff", async () => {
    const db = await openTestDatabase("verify_exact_and_diff0");
    ctx = db;

    const report = await verifySchema(db.admin, antiTodoGraph, { mode: "exact" });
    expect(
      report.diagnostics,
      `Unexpected verifySchema diagnostics:\n${JSON.stringify(report.diagnostics, null, 2)}`,
    ).toHaveLength(0);
    expect(report.ok).toBe(true);
    expect(report.expectedPolicies.length).toBe(antiTodoGraph.spec.policies.length);

    // Also prove non-superuser `migrator` (no TEMP privilege) passes exact mode cleanly (Rosetta Tier 2 path).
    const migratorReport = await verifySchema(db.migrator, antiTodoGraph, { mode: "exact" });
    expect(
      migratorReport.diagnostics,
      `Unexpected migrator verifySchema diagnostics:\n${JSON.stringify(migratorReport.diagnostics, null, 2)}`,
    ).toHaveLength(0);
    expect(migratorReport.ok).toBe(true);

    // Diffing emitCatalogGuards against converged snapshot + PG-deparsed expectedPolicies produces ZERO statements!
    const zeroDiff = emitCatalogGuards(antiTodoGraph, {
      existingCatalog: report.snapshot,
      expectedPolicies: report.expectedPolicies,
    });
    expect(zeroDiff.totalStatements).toBe(0);
    expect(zeroDiff.batches).toHaveLength(0);
  });

  it("re-converges dropped guards, revokes stray grants on existing tables, restores triggers, and prefers ALTER POLICY", async () => {
    const db = await openTestDatabase("emit_guards_reconverge");
    ctx = db;

    const baseline = await verifySchema(db.admin, antiTodoGraph, { mode: "exact" });
    expect(baseline.ok).toBe(true);

    // Strip policies, RLS force, COMMENT, view option, appendOnly trigger; weaken a policy;
    // add a rogue policy; and plant stray table/column/TRIGGER grants on existing tables.
    await db.admin.query(`
      DROP POLICY proposals_web_tenant_select ON public.proposals;
      DROP POLICY proposals_web_scope_ceiling ON public.proposals;
      ALTER TABLE public.proposals NO FORCE ROW LEVEL SECURITY;
      COMMENT ON TABLE public.proposals IS NULL;
      ALTER POLICY proposal_lines_web_tenant_select ON public.proposal_lines USING (true);
      CREATE POLICY rogue_line_open ON public.proposal_lines AS PERMISSIVE FOR SELECT TO app_web USING (true);
      ALTER VIEW public.proposal_credit_summary RESET (security_invoker);
      GRANT UPDATE (owner_count) ON TABLE public.tenants TO app_web;
      GRANT TRIGGER ON TABLE public.proposals TO app_web;
      GRANT DELETE ON TABLE public.proposals TO app_web;
      DROP TRIGGER ledger_entries_forbid_mutation ON public.ledger_entries;
    `);

    const driftedSnap = await introspectCatalog(db.admin, antiTodoGraph);
    const emitted = emitCatalogGuards(antiTodoGraph, {
      existingCatalog: driftedSnap,
      expectedPolicies: baseline.expectedPolicies,
      lockTimeout: "1500ms",
    });

    const fullSql = emitted.toSql();
    expect(fullSql).toContain("SET LOCAL lock_timeout = '1500ms';");
    expect(fullSql).toContain(
      "ALTER POLICY proposal_lines_web_tenant_select ON public.proposal_lines",
    );
    expect(fullSql).not.toContain("CREATE POLICY proposal_lines_web_tenant_select");
    expect(fullSql).toContain("DROP POLICY rogue_line_open ON public.proposal_lines;");
    expect(fullSql).toContain(
      "ALTER VIEW public.proposal_credit_summary SET (security_invoker = true);",
    );
    expect(fullSql).toContain("REVOKE UPDATE (owner_count) ON TABLE public.tenants FROM app_web;");
    expect(fullSql).toContain("REVOKE TRIGGER ON TABLE public.proposals FROM app_web;");
    expect(fullSql).toContain("REVOKE DELETE ON TABLE public.proposals FROM app_web;");
    expect(fullSql).toContain(
      "CREATE OR REPLACE TRIGGER ledger_entries_forbid_mutation BEFORE UPDATE OR DELETE ON public.ledger_entries",
    );

    const conn = await db.admin.connect();
    try {
      for (const batch of emitted.batches) {
        await conn.query(batch.sql);
      }
    } finally {
      conn.release();
    }

    // Re-verify independently with NO referenceCatalog!
    const afterReport = await verifySchema(db.admin, antiTodoGraph, { mode: "exact" });
    expect(afterReport.diagnostics).toHaveLength(0);
    expect(afterReport.ok).toBe(true);
  });

  it("catches all planted security/integrity violations independently with NO referenceCatalog", async () => {
    const db = await openTestDatabase("planted_violations");
    ctx = db;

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

    // 4. Permissive policy weakened to USING (true) — caught with NO referenceCatalog!
    await expectPlantedViolation(
      db,
      "ALTER POLICY proposals_web_tenant_select ON public.proposals USING (true);",
      "POLICY_EXPRESSION_DRIFT",
      "security",
    );

    // 5. Restrictive scope ceiling weakened to USING (true) — caught with NO referenceCatalog!
    await expectPlantedViolation(
      db,
      "ALTER POLICY tenants_web_scope_ceiling ON public.tenants USING (true);",
      "POLICY_EXPRESSION_DRIFT",
      "security",
    );

    // 6. Policy missing WITH CHECK
    await expectPlantedViolation(
      db,
      `DROP POLICY proposals_web_tenant_update ON public.proposals;
       CREATE POLICY proposals_web_tenant_update ON public.proposals
         AS PERMISSIVE FOR UPDATE TO app_web
         USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));`,
      "MISSING_WITH_CHECK",
    );

    // 7. Neutered app.forbid_mutation() returning NEW — caught!
    await expectPlantedViolation(
      db,
      `CREATE OR REPLACE FUNCTION app.forbid_mutation() RETURNS trigger
         LANGUAGE plpgsql SET search_path = pg_catalog, app, pg_temp
         AS $$ BEGIN RETURN NEW; END; $$;`,
      "TRIGGER_FUNCTION_NEUTERED",
      "security",
    );

    // 8. CHECK (true) replacing proposals_credited_le_total — caught!
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.proposals DROP CONSTRAINT proposals_credited_le_total;
       ALTER TABLE public.proposals ADD CONSTRAINT proposals_credited_le_total CHECK (true);`,
      "CHECK_CONSTRAINT_WEAKENED",
      "security",
    );

    // 9. Cross-tenant unique index on tenant-scoped table — caught!
    await expectPlantedViolation(
      db,
      "CREATE UNIQUE INDEX planted_proposals_title_uq ON public.proposals (title);",
      "CROSS_TENANT_UNIQUE_INDEX",
      "security",
    );

    // 10. Undeclared SECURITY DEFINER function granted to app_web — caught!
    await expectPlantedViolation(
      db,
      `CREATE FUNCTION app.planted_backdoor() RETURNS void
         LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, app, pg_temp
         AS $$ SELECT 1; $$;
       ALTER FUNCTION app.planted_backdoor() OWNER TO invariant_owner;
       REVOKE ALL ON FUNCTION app.planted_backdoor() FROM PUBLIC;
       GRANT EXECUTE ON FUNCTION app.planted_backdoor() TO app_web;`,
      "UNDECLARED_DEFINER_FUNCTION",
      "security",
    );

    // 11. Column type drift — caught!
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.proposals ALTER COLUMN title TYPE character varying(200);",
      "COLUMN_TYPE_MISMATCH",
      "integrity",
    );

    // 12. NULLS NOT DISTINCT dropped from command_receipts unique constraint — caught!
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.command_receipts DROP CONSTRAINT command_receipts_idempotency_unique;
       ALTER TABLE public.command_receipts ADD CONSTRAINT command_receipts_idempotency_unique
         UNIQUE (tenant_id, scope_kind, principal_key, transition_name, idempotency_key);`,
      "CONSTRAINT_DEFINITION_DRIFT",
      "security",
    );

    // 13. Trigger re-pointed to wrong function — caught!
    await expectPlantedViolation(
      db,
      `DROP TRIGGER proposals_state_machine ON public.proposals;
       CREATE TRIGGER proposals_state_machine BEFORE INSERT OR UPDATE ON public.proposals
         FOR EACH ROW EXECUTE FUNCTION app.stamp_outbox_created_at();`,
      "TRIGGER_DEFINITION_DRIFT",
      "security",
    );

    // 14. Public EXECUTE granted on a definer function
    await expectPlantedViolation(
      db,
      "GRANT EXECUTE ON FUNCTION app.enter_tenant_system(uuid, text, text) TO PUBLIC;",
      "PUBLIC_FUNCTION_EXECUTE",
    );

    // 15. SECURITY DEFINER with `public` ahead of `pg_temp` in search_path
    await expectPlantedViolation(
      db,
      "ALTER FUNCTION app.enter_user(uuid) SET search_path = pg_catalog, public, pg_temp;",
      "DEFINER_SEARCH_PATH",
    );

    // 16. Trigger demoted to replica-only (tgenabled = 'R')
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.tenants ENABLE REPLICA TRIGGER tenants_last_owner;",
      "DISABLED_OR_REPLICA_TRIGGER",
    );

    // 17. NOT VALID check constraint (convalidated = false)
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.proposals ADD CONSTRAINT planted_not_valid CHECK (total_minor >= 0) NOT VALID;",
      "CONSTRAINT_NOT_VALID",
    );

    // 18. PG 18 NOT ENFORCED foreign key constraint (conenforced = false)
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.proposal_lines
         ADD CONSTRAINT planted_not_enforced_fk
         FOREIGN KEY (tenant_id, proposal_id) REFERENCES public.proposals (tenant_id, id) NOT ENFORCED;`,
      "CONSTRAINT_NOT_ENFORCED",
    );

    // 19. app_web owning a table
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.currencies OWNER TO app_web;",
      "WRONG_TABLE_OWNER",
    );

    // 20. app_web holding schema CREATE privilege
    await expectPlantedViolation(
      db,
      "GRANT CREATE ON SCHEMA public TO app_web;",
      "SCHEMA_CREATE_LEAK",
    );

    // 21. app_web holding column UPDATE on counter column owner_count
    await expectPlantedViolation(
      db,
      "GRANT UPDATE (owner_count) ON TABLE public.tenants TO app_web;",
      "FORBIDDEN_COLUMN_PRIVILEGE",
    );

    // 22. app_web holding TRIGGER / REFERENCES privileges
    await expectPlantedViolation(
      db,
      "GRANT TRIGGER, REFERENCES ON TABLE public.proposals TO app_web;",
      "FORBIDDEN_TABLE_PRIVILEGE",
    );

    // 23. pg_parameter_acl escalation on session_replication_role
    await expectPlantedViolation(
      db,
      "GRANT SET ON PARAMETER session_replication_role TO app_web;",
      "PARAMETER_ACL_ESCALATION",
    );

    // 24. View missing security_invoker=true in pg_class.reloptions
    await expectPlantedViolation(
      db,
      "ALTER VIEW public.proposal_credit_summary RESET (security_invoker);",
      "VIEW_SECURITY_INVOKER",
    );

    // 25. Materialized view directly over a tenant table
    await expectPlantedViolation(
      db,
      "CREATE MATERIALIZED VIEW public.planted_tenant_mv AS SELECT id FROM public.proposals;",
      "TENANT_MATVIEW",
    );

    // 26. Materialized view transitively over a view over a tenant table (Fable L8)
    await expectPlantedViolation(
      db,
      `CREATE VIEW public.planted_v WITH (security_invoker = true) AS SELECT id FROM public.proposals;
       CREATE MATERIALIZED VIEW public.planted_indirect_mv AS SELECT id FROM public.planted_v;`,
      "TENANT_MATVIEW",
    );

    // 27. Non-public schema table reachable by app_web
    await expectPlantedViolation(
      db,
      `CREATE SCHEMA extra_sec;
       CREATE TABLE extra_sec.leak (id uuid PRIMARY KEY);
       GRANT SELECT ON extra_sec.leak TO app_web;`,
      "UNCLASSIFIED_TABLE",
    );

    // 28. Definer owner granted CREATEROLE
    await expectPlantedViolation(db, "ALTER ROLE invariant_owner CREATEROLE;", "ROLE_FLAGS");

    // 29. ON DELETE CASCADE FK on appendOnly table
    await expectPlantedViolation(
      db,
      `ALTER TABLE public.credit_adjustments
         ADD CONSTRAINT planted_cascade_fk
         FOREIGN KEY (tenant_id, proposal_id) REFERENCES public.proposals (tenant_id, id) ON DELETE CASCADE;`,
      "APPEND_ONLY_CASCADE_FK",
    );

    // 30. Renamed mapped constraint
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.ledger_transactions RENAME CONSTRAINT ledger_transactions_tenant_external_ref_unique TO renamed_ext_ref;",
      "MISSING_OR_RENAMED_CONSTRAINT",
    );

    // 31. Default privileges leaking PUBLIC EXECUTE on future functions
    await expectPlantedViolation(
      db,
      "ALTER DEFAULT PRIVILEGES FOR ROLE migrator GRANT EXECUTE ON FUNCTIONS TO PUBLIC;",
      "DEFAULT_ACL_PUBLIC_EXEC",
    );

    // 32. Direct PUBLIC grant on a table (detected via PG 18 pg_get_acl)
    await expectPlantedViolation(
      db,
      "GRANT REFERENCES ON TABLE public.proposals TO PUBLIC;",
      "PUBLIC_TABLE_GRANT",
    );
  });

  it("catches invalid concurrent index in exact mode and tolerates expand-phase INVALID_INDEX + CONSTRAINT_NOT_VALID in compatible mode", async () => {
    const db = await openTestDatabase("planted_invalid_concurrent_idx");
    ctx = db;

    // Seed an invalid index via failed CREATE UNIQUE INDEX CONCURRENTLY (outside a transaction).
    await expect(
      db.admin.query(
        "CREATE UNIQUE INDEX CONCURRENTLY idx_planted_invalid_currency_units ON public.currencies (minor_units)",
      ),
    ).rejects.toThrow();
    await db.admin.query(
      "ALTER TABLE public.proposals ADD CONSTRAINT planted_expand_not_valid CHECK (total_minor >= 0) NOT VALID;",
    );

    const exact = await verifySchema(db.admin, antiTodoGraph, { mode: "exact" });
    expect(exact.ok).toBe(false);
    expect(exact.errors.some((e) => e.code === "INVALID_INDEX")).toBe(true);
    expect(exact.errors.some((e) => e.code === "CONSTRAINT_NOT_VALID")).toBe(true);

    // Rolling-deploy compatible mode gates ok on security errors only!
    const compat = await verifySchema(db.admin, antiTodoGraph, { mode: "compatible" });
    expect(
      compat.ok,
      `Expected compatible mode ok, got errors: ${JSON.stringify(compat.errors)}`,
    ).toBe(true);
    expect(compat.warnings.some((w) => w.code === "INVALID_INDEX")).toBe(true);
    expect(compat.warnings.some((w) => w.code === "CONSTRAINT_NOT_VALID")).toBe(true);

    // Security regression MUST still fail compatible mode!
    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN");
      await conn.query("ALTER POLICY tenants_web_scope_ceiling ON public.tenants USING (true);");
      const afterSec = await verifySchema(conn as PgConnection, antiTodoGraph, {
        mode: "compatible",
      });
      expect(afterSec.ok).toBe(false);
      expect(afterSec.errors.some((e) => e.code === "POLICY_EXPRESSION_DRIFT")).toBe(true);
      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }
  });

  it("supports rolling-deploy mode='compatible' for safe expand migrations while still failing security regressions", async () => {
    const db = await openTestDatabase("verify_compatible_mode");
    ctx = db;

    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN");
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

  it("fails closed with POLICY_VERIFICATION_UNAVAILABLE when the verifier lacks scratch privileges, and destroys poisoned leases", async () => {
    const db = await openTestDatabase("verify_fail_closed");
    ctx = db;

    // 1. Restricted role with no TEMP and no CREATE on any schema must fail closed.
    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN");
      await conn.query(`
        CREATE ROLE pgc_readonly_probe NOLOGIN;
        GRANT USAGE ON SCHEMA public, app TO pgc_readonly_probe;
        SET LOCAL ROLE pgc_readonly_probe;
      `);
      const report = await verifySchema(conn as PgConnection, antiTodoGraph, { mode: "exact" });
      expect(report.ok).toBe(false);
      expect(report.errors.some((e) => e.code === "POLICY_VERIFICATION_UNAVAILABLE")).toBe(true);
      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }

    // 2. Pool error mid-introspection must destroy the leased connection (next query succeeds, no 25P02).
    const realConn = await db.admin.connect();
    let destroyed: boolean | undefined;
    const fakePool = {
      query: db.admin.query.bind(db.admin),
      connect: async () => ({
        query: async (sql: string, params?: readonly unknown[]) => {
          if (sql.includes("pg_parameter_acl")) throw new Error("boom mid-introspection");
          return realConn.query(sql, params);
        },
        release: (destroy?: boolean) => {
          destroyed = destroy;
          realConn.release(destroy);
        },
      }),
      end: async () => {},
    };
    await expect(introspectCatalog(fakePool, antiTodoGraph)).rejects.toThrow(
      "boom mid-introspection",
    );
    expect(destroyed).toBe(true);
    // Subsequent pool query must succeed cleanly (PgDriver uses raw text wire mode).
    const ping = await db.admin.query<{ readonly ok: string }>("SELECT 1 AS ok");
    expect(ping.rows[0]?.ok).toBe("1");
  });
});
