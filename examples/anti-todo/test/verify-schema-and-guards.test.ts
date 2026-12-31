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

import { createHash } from "node:crypto";
import type { PgConnection, VerifySchemaReport } from "@pgcanon/kernel";
import {
  codecs,
  defineGraph,
  emitCatalogGuards,
  introspectCatalog,
  reconcileCounters,
  scaffoldGraph,
  verifyCounters,
  verifySchema,
} from "@pgcanon/kernel";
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
    await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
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
      REVOKE SELECT ON TABLE public.proposals FROM app_web;
      GRANT SELECT ON TABLE public.proposals TO PUBLIC;
      REVOKE EXECUTE ON FUNCTION app.enter_user(uuid) FROM app_web;
      GRANT EXECUTE ON FUNCTION app.enter_user(uuid) TO PUBLIC;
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
    expect(fullSql).toContain("REVOKE ALL ON TABLE public.proposals FROM PUBLIC;");
    expect(fullSql).toContain("GRANT SELECT ON TABLE public.proposals TO app_web;");
    expect(fullSql).toContain("REVOKE ALL ON FUNCTION app.enter_user(uuid) FROM PUBLIC;");
    expect(fullSql).toContain("GRANT EXECUTE ON FUNCTION app.enter_user(uuid) TO app_web;");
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
         UNIQUE (tenant_id, scope_kind, principal_key, operation, idempotency_key);`,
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

    for (const restriction of ["UPDATE OF amount_minor OR DELETE", "UPDATE OR DELETE"]) {
      const condition = restriction.includes(" OF ") ? "" : "WHEN (OLD.amount_minor > 0)";
      const report = await expectPlantedViolation(
        db,
        `CREATE OR REPLACE TRIGGER ledger_entries_forbid_mutation BEFORE ${restriction}
           ON public.ledger_entries FOR EACH ROW ${condition} EXECUTE FUNCTION app.forbid_mutation();`,
        "APPEND_ONLY_GUARD_MISSING",
        "security",
      );
      expect(report.errors.some((error) => error.code === "TRIGGER_DEFINITION_DRIFT")).toBe(true);
      const repair = emitCatalogGuards(antiTodoGraph, {
        existingCatalog: report.snapshot,
        expectedPolicies: report.expectedPolicies,
      }).toSql();
      expect(repair).toContain(
        "TRIGGER ledger_entries_forbid_mutation BEFORE UPDATE OR DELETE ON public.ledger_entries FOR EACH ROW EXECUTE FUNCTION app.forbid_mutation()",
      );
    }

    // 14. Public EXECUTE granted on a definer function
    await expectPlantedViolation(
      db,
      "GRANT EXECUTE ON FUNCTION app.issue_system_audit(uuid, text, text) TO PUBLIC;",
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

    // 33. Partial index WHERE predicate drift (archived_at IS NOT NULL instead of IS NULL) — caught!
    await expectPlantedViolation(
      db,
      `DROP INDEX public.idx_ledger_accounts_tenant_active;
       CREATE INDEX idx_ledger_accounts_tenant_active
         ON public.ledger_accounts (tenant_id, code)
         WHERE archived_at IS NOT NULL;`,
      "INDEX_DEFINITION_DRIFT",
      "integrity",
    );

    // 34. Neutered counterOnAnchor trigger function retaining a RAISE and comment/string decoys — caught!
    await expectPlantedViolation(
      db,
      `CREATE OR REPLACE FUNCTION app.sync_tenant_owner_count()
         RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
         SET search_path = pg_catalog, app, pg_temp
         AS $$
         BEGIN
           -- UPDATE public.tenants SET owner_count = owner_count + 1;
           IF TG_OP = 'UPDATE' AND OLD.tenant_id <> NEW.tenant_id THEN
             RAISE EXCEPTION 'UPDATE public.tenants SET owner_count forbidden'
               USING ERRCODE = '23514', CONSTRAINT = 'tenant_members_immutable_tenant';
           END IF;
           RETURN NULL;
         END;
         $$;`,
      "COUNTER_TRIGGER_BODY_DRIFT",
      "security",
    );

    // 35. Zero-constraint live table still runs PK and NOT NULL verification (Opus H2).
    const zeroConReport = await expectPlantedViolation(
      db,
      `ALTER TABLE public.webhook_events DROP CONSTRAINT webhook_events_pkey;
       ALTER TABLE public.webhook_events DROP CONSTRAINT webhook_events_provider_event_unique;
       ALTER TABLE public.webhook_events DROP CONSTRAINT webhook_events_provider_nonempty;
       ALTER TABLE public.webhook_events DROP CONSTRAINT webhook_events_event_id_nonempty;
       ALTER TABLE public.webhook_events ALTER COLUMN id DROP NOT NULL;
       ALTER TABLE public.webhook_events ALTER COLUMN provider DROP NOT NULL;
       ALTER TABLE public.webhook_events ALTER COLUMN event_id DROP NOT NULL;
       ALTER TABLE public.webhook_events ALTER COLUMN payload_json DROP NOT NULL;
       ALTER TABLE public.webhook_events ALTER COLUMN received_at DROP NOT NULL;`,
      "PRIMARY_KEY_DRIFT",
      "security",
    );
    expect(
      zeroConReport.errors.some(
        (e) => e.code === "MISSING_NOT_NULL" && e.object === "column:webhook_events.provider",
      ),
    ).toBe(true);

    // 36. Dropped column DEFAULT on declared .default() column is caught (MISSING_COLUMN_DEFAULT).
    await expectPlantedViolation(
      db,
      "ALTER TABLE public.proposals ALTER COLUMN status DROP DEFAULT;",
      "MISSING_COLUMN_DEFAULT",
      "integrity",
    );

    // 37. Neutered app.web_scope_proven() replaced with SELECT true is caught (RLS_HELPER_BODY_NEUTERED).
    await expectPlantedViolation(
      db,
      `CREATE OR REPLACE FUNCTION app.web_scope_proven() RETURNS boolean
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, app, pg_temp
         AS $$ SELECT true; $$;`,
      "RLS_HELPER_BODY_NEUTERED",
      "security",
    );

    // 38. FunctionSpec.bodySha256 passes on match and fails with FUNCTION_BODY_DRIFT on mismatch.
    const baseSnap = await introspectCatalog(db.admin, antiTodoGraph);
    const enterWorkerFn = baseSnap.functions.find(
      (f) => f.schema === "app" && f.name === "enter_worker",
    );
    expect(enterWorkerFn).toBeDefined();
    const matchingHash = createHash("sha256")
      .update((enterWorkerFn?.source ?? "").trim().replaceAll(/\s+/g, " "), "utf8")
      .digest("hex");
    const makeHashGraph = (hash: string) =>
      defineGraph(antiTodoGraph.tables)
        .relations(antiTodoGraph.spec.relations)
        .invariants(antiTodoGraph.spec.invariants)
        .roles(antiTodoGraph.spec.roles)
        .views(antiTodoGraph.spec.views)
        .policies(antiTodoGraph.spec.policies)
        .functions(
          antiTodoGraph.spec.functions.map((f) =>
            f.schema === "app" && f.name === "enter_worker" ? { ...f, bodySha256: hash } : f,
          ),
        );
    const okHashReport = await verifySchema(db.admin, makeHashGraph(matchingHash), {
      mode: "exact",
    });
    expect(okHashReport.errors.filter((e) => e.code === "FUNCTION_BODY_DRIFT")).toHaveLength(0);
    const badHashReport = await verifySchema(db.admin, makeHashGraph("0".repeat(64)), {
      mode: "exact",
    });
    expect(badHashReport.ok).toBe(false);
    expect(
      badHashReport.errors.some(
        (e) =>
          e.code === "FUNCTION_BODY_DRIFT" &&
          e.category === "security" &&
          e.object === "function:app.enter_worker(text)",
      ),
    ).toBe(true);

    // 39. Reference catalog CHECK comparison catches drifted expression even without inline Graph expression!
    const refCatalog = await introspectCatalog(db.admin, antiTodoGraph);
    await expect(
      verifySchema(db.admin, antiTodoGraph, {
        mode: "exact",
        referenceCatalog: { ...refCatalog, serverVersionNum: 170_000 },
      }),
    ).rejects.toMatchObject({ code: "PGCANON_PG_MAJOR_MISMATCH" });
    const refConn = await db.admin.connect();
    try {
      await refConn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await refConn.query(`
        ALTER TABLE public.proposals DROP CONSTRAINT proposals_credited_le_total;
        ALTER TABLE public.proposals ADD CONSTRAINT proposals_credited_le_total CHECK (credited_minor <= total_minor + 1);
      `);
      const refReport = await verifySchema(refConn as PgConnection, antiTodoGraph, {
        mode: "exact",
        referenceCatalog: {
          ...refCatalog,
          policies: [
            ...refCatalog.policies,
            ...refCatalog.policies.map((policy) => ({ ...policy, schema: "other", qual: "false" })),
          ],
        },
      });
      expect(refReport.ok).toBe(false);
      expect(refReport.expectedPolicies.every((policy) => policy.schema !== "other")).toBe(true);
      expect(refReport.errors.some((error) => error.code === "POLICY_EXPRESSION_DRIFT")).toBe(
        false,
      );
      expect(
        refReport.errors.some(
          (e) =>
            e.code === "CHECK_DEFINITION_DRIFT" &&
            e.object === "constraint:proposals.proposals_credited_le_total",
        ),
      ).toBe(true);
      await refConn.query("ROLLBACK");
    } finally {
      refConn.release();
    }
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
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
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

    // Invalid/unready DECLARED UNIQUE index must fail with severity='error' even in compatible mode!
    const uId = "01960000-0000-7000-8000-000000000301";
    const tId = "01960000-0000-7000-8000-000000000302";
    const a1 = "01960000-0000-7000-8000-000000000303";
    const a2 = "01960000-0000-7000-8000-000000000304";
    const seedConn = await db.admin.connect();
    try {
      await seedConn.query("BEGIN");
      await seedConn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
      await seedConn.query(
        `INSERT INTO public.users (id, email, name) VALUES ($1::uuid, 'uqidx@example.com', 'UqIdx');`,
        [uId],
      );
      await seedConn.query(
        `INSERT INTO public.tenants (id, name, created_by) VALUES ($1::uuid, 'UqIdx Co', $2::uuid);`,
        [tId, uId],
      );
      await seedConn.query(
        `INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner');`,
        [tId, uId],
      );
      await seedConn.query(`DROP INDEX public.ledger_accounts_active_code_unique;`);
      await seedConn.query(
        `INSERT INTO public.ledger_accounts (tenant_id, id, code, name, type, currency) VALUES
           ($1::uuid, $2::uuid, 'CASH', 'Cash 1', 'asset', 'USD'),
           ($1::uuid, $3::uuid, 'CASH', 'Cash 2', 'asset', 'USD');`,
        [tId, a1, a2],
      );
      await seedConn.query("COMMIT");
    } catch (err) {
      await seedConn.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      seedConn.release();
    }
    await expect(
      db.admin.query(
        `CREATE UNIQUE INDEX CONCURRENTLY ledger_accounts_active_code_unique
           ON public.ledger_accounts (tenant_id, code) WHERE archived_at IS NULL;`,
      ),
    ).rejects.toThrow();
    const compatDeclaredUq = await verifySchema(db.admin, antiTodoGraph, { mode: "compatible" });
    expect(compatDeclaredUq.ok).toBe(false);
    expect(
      compatDeclaredUq.errors.some(
        (e) =>
          e.code === "INVALID_INDEX" &&
          e.object === "index:ledger_accounts.ledger_accounts_active_code_unique",
      ),
    ).toBe(true);
  });

  it("supports rolling-deploy mode='compatible' for safe expand migrations while still failing security regressions", async () => {
    const db = await openTestDatabase("verify_compatible_mode");
    ctx = db;

    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query("SET LOCAL IntervalStyle = 'iso_8601'");
      await conn.query(`
        ALTER TABLE public.proposals ADD COLUMN expand_note text;
        ALTER TABLE public.proposals ADD COLUMN expand_flag boolean NOT NULL DEFAULT false;
        CREATE INDEX idx_proposals_expand_note ON public.proposals (tenant_id, expand_note);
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

      // Missing/dropped declared constraint MUST fail compatible mode too (not just security errors).
      await conn.query("SAVEPOINT compat_drop_con;");
      await conn.query("ALTER TABLE public.proposals DROP CONSTRAINT proposals_credited_le_total;");
      const compatMissingCon = await verifySchema(conn as PgConnection, antiTodoGraph, {
        mode: "compatible",
      });
      expect(compatMissingCon.ok).toBe(false);
      expect(
        compatMissingCon.errors.some(
          (e) =>
            e.code === "MISSING_OR_RENAMED_CONSTRAINT" &&
            e.object === "constraint:proposals.proposals_credited_le_total",
        ),
      ).toBe(true);
      await conn.query("ROLLBACK TO SAVEPOINT compat_drop_con; RELEASE SAVEPOINT compat_drop_con;");

      // Missing declared column MUST fail compatible mode too.
      await conn.query("SAVEPOINT compat_drop_col;");
      await conn.query("ALTER TABLE public.proposals DROP COLUMN title;");
      const compatMissingCol = await verifySchema(conn as PgConnection, antiTodoGraph, {
        mode: "compatible",
      });
      expect(compatMissingCol.ok).toBe(false);
      expect(
        compatMissingCol.errors.some(
          (e) => e.code === "MISSING_COLUMN" && e.object === "column:proposals.title",
        ),
      ).toBe(true);
      await conn.query("ROLLBACK TO SAVEPOINT compat_drop_col; RELEASE SAVEPOINT compat_drop_col;");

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
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query("SET LOCAL IntervalStyle = 'iso_8601'");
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

  it("emits real PG 18 col.* builders from scaffoldGraph() for extended column types", async () => {
    const db = await openTestDatabase("scaffold_ext_codecs");
    ctx = db;

    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query(`
        CREATE TABLE public.ext_codec_probe (
          id uuid PRIMARY KEY,
          due_on date NOT NULL,
          digest bytea NOT NULL,
          ttl interval NOT NULL,
          tags text[] NOT NULL,
          refs uuid[] NOT NULL,
          active_window tstzrange NOT NULL
        );
        GRANT SELECT ON public.ext_codec_probe TO app_web;
      `);
      const result = await scaffoldGraph(conn as PgConnection, {
        schema: "public",
        exportName: "probeGraph",
      });
      expect(result.source).toContain("due_on: col.date(),");
      expect(result.source).toContain("digest: col.bytea(),");
      expect(result.source).toContain("ttl: col.interval(),");
      expect(result.source).toContain("tags: col.textArray(),");
      expect(result.source).toContain("refs: col.uuidArray(),");
      expect(result.source).toContain("active_window: col.tstzrange(),");
      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }
  });

  it("detects and reconciles counterOnAnchor drift via recomputeSql on live PG 18", async () => {
    const db = await openTestDatabase("reconcile_counters");
    ctx = db;

    const tenantId = "01960000-0000-7000-8000-000000000101";
    const userId = "01960000-0000-7000-8000-000000000102";
    const proposalId = "01960000-0000-7000-8000-000000000103";
    const adjId = "01960000-0000-7000-8000-000000000104";

    const seedConn = await db.admin.connect();
    try {
      await seedConn.query("BEGIN");
      await seedConn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
      await seedConn.query(
        `INSERT INTO public.users (id, email, name) VALUES ($1::uuid, 'counter@example.com', 'Counter');`,
        [userId],
      );
      await seedConn.query(
        `INSERT INTO public.tenants (id, name, created_by) VALUES ($1::uuid, 'Counter Co', $2::uuid);`,
        [tenantId, userId],
      );
      await seedConn.query(
        `INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner');`,
        [tenantId, userId],
      );
      await seedConn.query(
        `INSERT INTO public.proposals (tenant_id, id, customer_code, title, total_minor, created_by)
         VALUES ($1::uuid, $2::uuid, 'CUST-1', 'P1', 1000, $3::uuid);`,
        [tenantId, proposalId, userId],
      );
      await seedConn.query(
        `INSERT INTO public.credit_adjustments (tenant_id, id, proposal_id, amount_minor, reason, created_by)
         VALUES ($1::uuid, $2::uuid, $3::uuid, 250, 'initial', $4::uuid);`,
        [tenantId, adjId, proposalId, userId],
      );
      await seedConn.query("COMMIT");
    } catch (err) {
      await seedConn.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      seedConn.release();
    }

    const clean = await verifyCounters(db.admin, antiTodoGraph);
    expect(clean.ok).toBe(true);
    expect(clean.totalDrifted).toBe(0);
    expect(clean.invariants.map((i) => i.name)).toEqual([
      "tenants_last_owner",
      "proposals_credit_cap",
    ]);

    // Plant drift on both counter anchors as admin (bypassing app role column GRANTs).
    await db.admin.query(`
      UPDATE public.tenants SET owner_count = 7 WHERE id = '${tenantId}';
      UPDATE public.proposals SET credited_minor = 42 WHERE tenant_id = '${tenantId}' AND id = '${proposalId}';
    `);

    const drifted = await verifyCounters(db.admin, antiTodoGraph);
    expect(drifted.ok).toBe(false);
    expect(drifted.totalDrifted).toBe(2);
    expect(drifted.invariants[0]?.drifted).toEqual([
      { primaryKey: { id: tenantId }, actual: "7", expected: "1" },
    ]);
    expect(drifted.invariants[1]?.drifted).toEqual([
      { primaryKey: { tenant_id: tenantId, id: proposalId }, actual: "42", expected: "250" },
    ]);

    // Dry-run reconcile must NOT mutate database rows.
    const dryRun = await reconcileCounters(db.admin, antiTodoGraph);
    expect(dryRun.applied).toBe(false);
    expect(dryRun.totalDrifted).toBe(2);
    expect(dryRun.totalUpdated).toBe(0);
    expect(dryRun.ok).toBe(false);
    expect((await verifyCounters(db.admin, antiTodoGraph)).totalDrifted).toBe(2);

    // Apply mode restores exact counter parity transactionally.
    const applied = await reconcileCounters(db.admin, antiTodoGraph, { apply: true });
    expect(applied.ok).toBe(true);
    expect(applied.applied).toBe(true);
    expect(applied.totalDrifted).toBe(2);
    expect(applied.totalUpdated).toBe(2);

    const after = await verifyCounters(db.admin, antiTodoGraph);
    expect(after.ok).toBe(true);
    expect(after.totalDrifted).toBe(0);
  });

  it("round-trips extended PG 18 codecs (date, bytea, interval, textArray, uuidArray, pgEnum, tstzrange) live", async () => {
    const db = await openTestDatabase("ext_codec_roundtrip");
    ctx = db;

    const u1 = "01960000-0000-7000-8000-000000000201";
    const u2 = "01960000-0000-7000-8000-000000000202";
    const statusEnum = codecs.pgEnum("public.rt_status", ["open", "closed"]);
    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN");
      await conn.query("SET LOCAL IntervalStyle = 'iso_8601'");
      await conn.query(`
        CREATE TYPE public.rt_status AS ENUM ('open', 'closed');
        CREATE TABLE public.rt_codecs (
          d date NOT NULL,
          b bytea NOT NULL,
          iv interval NOT NULL,
          ta text[] NOT NULL,
          ua uuid[] NOT NULL,
          st public.rt_status NOT NULL,
          rg tstzrange NOT NULL,
          rg_null tstzrange
        );
      `);
      const tags = ["alpha", 'has "q"', "a,b", "back\\slash", "NULL", ""];
      const range = "[2026-01-01T00:00:00.123456Z,2026-01-02T00:00:00.654321Z)";
      await conn.query(
        `INSERT INTO public.rt_codecs (d, b, iv, ta, ua, st, rg, rg_null)
         VALUES ($1::date, $2::bytea, $3::interval, $4::text[], $5::uuid[], $6::public.rt_status, $7::tstzrange, NULL)`,
        [
          codecs.date.encode("2026-12-19"),
          codecs.bytea.encode("\\x00ffab"),
          codecs.interval.encode("P1DT2H3M4.5S"),
          codecs.textArray.encode(tags),
          codecs.uuidArray.encode([u1, u2]),
          statusEnum.encode("open"),
          codecs.tstzrange.encode(range),
        ],
      );
      const res = await conn.query<Readonly<Record<string, string | null>>>(
        `SELECT ${codecs.date.sqlExpr("d")} AS d,
                ${codecs.bytea.sqlExpr("b")} AS b,
                ${codecs.interval.sqlExpr("iv")} AS iv,
                ${codecs.textArray.sqlExpr("ta")} AS ta,
                ${codecs.uuidArray.sqlExpr("ua")} AS ua,
                ${statusEnum.sqlExpr("st")} AS st,
                ${codecs.tstzrange.sqlExpr("rg")} AS rg,
                ${codecs.tstzrange.sqlExpr("rg_null")} AS rg_null
           FROM public.rt_codecs`,
      );
      const row = res.rows[0];
      expect(row).toBeDefined();
      expect(codecs.date.decode(row?.["d"] ?? "")).toBe("2026-12-19");
      expect(codecs.bytea.decode(row?.["b"] ?? "")).toBe("\\x00ffab");
      expect(codecs.interval.decode(row?.["iv"] ?? "")).toBe("P1DT2H3M4.5S");
      expect(codecs.textArray.decode(row?.["ta"] ?? "")).toEqual(tags);
      expect(codecs.uuidArray.decode(row?.["ua"] ?? "")).toEqual([u1, u2]);
      expect(statusEnum.decode(row?.["st"] ?? "")).toBe("open");
      expect(codecs.tstzrange.decode(row?.["rg"] ?? "")).toBe(range);
      expect(row?.["rg_null"]).toBeNull();
      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }
  });

  it("introspectCatalog handles newly created zero-grant tables (NULL relacl / pg_get_acl)", async () => {
    const db = await openTestDatabase("introspect_zero_grant");
    ctx = db;

    const conn = await db.admin.connect();
    try {
      await conn.query("BEGIN ISOLATION LEVEL REPEATABLE READ");
      await conn.query(`
        CREATE TABLE public.zero_grant_probe (
          id uuid PRIMARY KEY
        );
      `);
      const snap = await introspectCatalog(conn as PgConnection, antiTodoGraph);
      const found = snap.tables.find((t) => t.schema === "public" && t.name === "zero_grant_probe");
      expect(found).toBeDefined();
      expect(found?.hasPublicGrants).toBe(false);
      await conn.query("ROLLBACK");
    } finally {
      conn.release();
    }
  });
});
