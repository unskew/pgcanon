/**
 * Core invariant: Verifies Iteration 0a PostgreSQL 18+ catalog security,
 * role separation, zero PUBLIC EXECUTE, RLS permissive + AS RESTRICTIVE
 * matrices, system_entry_proven(), 42P17 recursion freedom, anti-backdating,
 * and privileged purge_owner offboarding on a real cloned PG 18 database.
 */

import { isPgCanonInvariantError, isPgDatabaseError } from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import { antiTodoGraph, seedScenario } from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

const EXPECTED_TABLES = [
  "currencies",
  "users",
  "tenants",
  "tenant_members",
  "tenant_invitations",
  "system_access_log",
  "outbox_messages",
  "webhook_events",
  "ledger_accounts",
  "ledger_transactions",
  "ledger_entries",
  "command_receipts",
  "proposals",
  "proposal_lines",
  "export_batches",
  "credit_adjustments",
  "export_batch_items",
] as const;

const RLS_TABLES = [
  "users",
  "tenants",
  "tenant_members",
  "tenant_invitations",
  "system_access_log",
  "outbox_messages",
  "webhook_events",
  "ledger_accounts",
  "ledger_transactions",
  "ledger_entries",
  "command_receipts",
  "proposals",
  "proposal_lines",
  "export_batches",
  "credit_adjustments",
  "export_batch_items",
] as const;

describe("Iteration 0a — PG 18+ Catalog & Security Self-Tests", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("verifies PG 18+ server, FILE_COPY clone, and PgDriver fail-closed undefined bind rejection", async () => {
    ctx = await openTestDatabase("pg18_driver");
    expect(ctx.serverVersionNum).toBeGreaterThanOrEqual(180_000);
    if (process.platform === "darwin") {
      expect(ctx.fileCopyMethod).toBe("clone");
    } else {
      expect(["clone", "copy"]).toContain(ctx.fileCopyMethod);
    }

    await expect(ctx.web.query("SELECT $1::text", [undefined as unknown])).rejects.toSatisfy(
      (err: unknown) => {
        return isPgCanonInvariantError(err) && err.code === "PGCANON_UNDEFINED_PARAM";
      },
    );
  });

  it("enforces exact 8-role topology, zero runtime role inheritance, and ALTER ROLE session/timeout pins", async () => {
    ctx = await openTestDatabase("role_topology");

    const rolesRes = await ctx.admin.query<{
      readonly rolname: string;
      readonly rolcanlogin: string;
      readonly rolbypassrls: string;
      readonly rolsuper: string;
    }>(
      `SELECT rolname, rolcanlogin::text, rolbypassrls::text, rolsuper::text
         FROM pg_catalog.pg_roles
        WHERE rolname = ANY($1::text[])
        ORDER BY rolname`,
      [
        [
          "migrator",
          "app_web",
          "app_worker",
          "invariant_owner",
          "audit_writer",
          "retention_owner",
          "purge_owner",
          "search_owner",
        ],
      ],
    );

    const byName = new Map(rolesRes.rows.map((r) => [r.rolname, r]));
    expect(byName.size).toBe(8);

    const expectFlags = (role: string, login: string, bypass: string): void => {
      const row = byName.get(role);
      expect(row, `missing role ${role}`).toBeDefined();
      expect(row?.rolcanlogin).toBe(login);
      expect(row?.rolbypassrls).toBe(bypass);
      expect(row?.rolsuper).toBe("false");
    };

    expectFlags("migrator", "true", "true");
    expectFlags("app_web", "true", "false");
    expectFlags("app_worker", "true", "false");
    expectFlags("invariant_owner", "false", "false");
    expectFlags("audit_writer", "false", "false");
    expectFlags("retention_owner", "false", "false");
    expectFlags("purge_owner", "false", "false");
    expectFlags("search_owner", "false", "true");

    // Runtime roles must have zero memberships in any privileged or definer role.
    const memberships = await ctx.admin.query<{
      readonly member: string;
      readonly granted: string;
    }>(
      `SELECT m.rolname AS member, r.rolname AS granted
         FROM pg_catalog.pg_auth_members am
         JOIN pg_catalog.pg_roles m ON m.oid = am.member
         JOIN pg_catalog.pg_roles r ON r.oid = am.roleid
        WHERE m.rolname IN ('app_web', 'app_worker')`,
    );
    expect(memberships.rows).toHaveLength(0);

    // Verify ALTER ROLE ... SET settings take effect automatically on fresh app_web & app_worker sessions.
    for (const [label, driver] of [
      ["app_web", ctx.web],
      ["app_worker", ctx.worker],
    ] as const) {
      const settings = await driver.query<{
        readonly tz: string;
        readonly ds: string;
        readonly istyle: string;
        readonly bytea: string;
        readonly flt: string;
        readonly lock_t: string;
        readonly stmt_t: string;
        readonly tx_t: string;
        readonly idle_t: string;
      }>(
        `SELECT
           current_setting('TimeZone') AS tz,
           current_setting('DateStyle') AS ds,
           current_setting('IntervalStyle') AS istyle,
           current_setting('bytea_output') AS bytea,
           current_setting('extra_float_digits') AS flt,
           current_setting('lock_timeout') AS lock_t,
           current_setting('statement_timeout') AS stmt_t,
           current_setting('transaction_timeout') AS tx_t,
           current_setting('idle_in_transaction_session_timeout') AS idle_t`,
      );
      const s = settings.rows[0];
      expect(s, label).toBeDefined();
      expect(s?.tz).toBe("UTC");
      expect(s?.ds).toBe("ISO, YMD");
      expect(s?.istyle).toBe("iso_8601");
      expect(s?.bytea).toBe("hex");
      expect(s?.flt).toBe("1");
      expect(s?.lock_t).not.toBe("0");
      expect(s?.stmt_t).not.toBe("0");
      expect(s?.tx_t).not.toBe("0");
      expect(s?.idle_t).not.toBe("0");
    }
  });

  it("verifies catalog hygiene: zero PUBLIC EXECUTE, definer ownership & search_path, FORCE RLS + RESTRICTIVE ceilings, and table ownership", async () => {
    ctx = await openTestDatabase("catalog_hygiene");

    // 1. Zero PUBLIC EXECUTE on any function in schema app.
    const publicExec = await ctx.admin.query<{ readonly proname: string }>(
      `SELECT p.proname
         FROM pg_catalog.pg_proc p
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'app'
          AND pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')`,
    );
    expect(publicExec.rows).toHaveLength(0);

    // 2. Every SECURITY DEFINER function pins search_path = pg_catalog, app, pg_temp (pg_temp last)
    //    and is owned by a dedicated NOLOGIN NOBYPASSRLS definer role (never migrator/postgres).
    const definers = await ctx.admin.query<{
      readonly proname: string;
      readonly owner: string;
      readonly proconfig: string | null;
    }>(
      `SELECT p.proname, r.rolname AS owner, pg_catalog.array_to_string(p.proconfig, ';') AS proconfig
         FROM pg_catalog.pg_proc p
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
        WHERE n.nspname = 'app'
          AND p.prosecdef = true
        ORDER BY p.proname`,
    );
    expect(definers.rows.length).toBeGreaterThanOrEqual(10);
    for (const fn of definers.rows) {
      expect(["invariant_owner", "audit_writer", "retention_owner", "search_owner"]).toContain(
        fn.owner,
      );
      expect(fn.proconfig).toContain("search_path=pg_catalog, app, pg_temp");
    }

    // 3. All 8 tables owned by migrator with pgcanon COMMENT metadata.
    const tables = await ctx.admin.query<{
      readonly relname: string;
      readonly owner: string;
      readonly rls: string;
      readonly force_rls: string;
      readonly comment: string | null;
    }>(
      `SELECT c.relname,
              r.rolname AS owner,
              c.relrowsecurity::text AS rls,
              c.relforcerowsecurity::text AS force_rls,
              pg_catalog.obj_description(c.oid, 'pg_class') AS comment
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
        WHERE n.nspname = 'public'
          AND c.relkind = 'r'
        ORDER BY c.relname`,
    );
    expect(tables.rows.map((r) => r.relname).sort()).toEqual([...EXPECTED_TABLES].sort());
    for (const t of tables.rows) {
      expect(t.owner).toBe("migrator");
      expect(t.comment).toMatch(/^pgcanon:scope=(global|principal|tenant|sink|system) lifecycle=/);
      if ((RLS_TABLES as readonly string[]).includes(t.relname)) {
        expect(t.rls).toBe("true");
        expect(t.force_rls).toBe("true");
      }
    }

    // 4. Every RLS table has AS RESTRICTIVE ceilings for both app_web and app_worker.
    const ceilings = await ctx.admin.query<{
      readonly tablename: string;
      readonly role_name: string;
    }>(
      `SELECT c.relname AS tablename, r.rolname AS role_name
         FROM pg_catalog.pg_policy p
         JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN LATERAL unnest(p.polroles) AS role_oid ON true
         JOIN pg_catalog.pg_roles r ON r.oid = role_oid
        WHERE n.nspname = 'public'
          AND p.polpermissive = false`,
    );
    for (const table of RLS_TABLES) {
      expect(
        ceilings.rows.some((row) => row.tablename === table && row.role_name === "app_web"),
        `missing RESTRICTIVE app_web ceiling on ${table}`,
      ).toBe(true);
      expect(
        ceilings.rows.some((row) => row.tablename === table && row.role_name === "app_worker"),
        `missing RESTRICTIVE app_worker ceiling on ${table}`,
      ).toBe(true);
    }

    // 5. Runtime roles have zero CREATE privilege on public/app schemas and zero counter UPDATE privilege.
    const badPrivs = await ctx.admin.query<{
      readonly web_pub_create: string;
      readonly worker_pub_create: string;
      readonly web_app_create: string;
      readonly worker_app_create: string;
      readonly web_owner_count_upd: string;
      readonly web_credited_minor_upd: string;
      readonly worker_audit_ins: string;
      readonly web_outbox_sel: string;
      readonly search_proposals_sel: string;
    }>(
      `SELECT
         pg_catalog.has_schema_privilege('app_web', 'public', 'CREATE')::text AS web_pub_create,
         pg_catalog.has_schema_privilege('app_worker', 'public', 'CREATE')::text AS worker_pub_create,
         pg_catalog.has_schema_privilege('app_web', 'app', 'CREATE')::text AS web_app_create,
         pg_catalog.has_schema_privilege('app_worker', 'app', 'CREATE')::text AS worker_app_create,
         pg_catalog.has_column_privilege('app_web', 'public.tenants', 'owner_count', 'UPDATE')::text AS web_owner_count_upd,
         pg_catalog.has_column_privilege('app_web', 'public.proposals', 'credited_minor', 'UPDATE')::text AS web_credited_minor_upd,
         pg_catalog.has_table_privilege('app_worker', 'public.system_access_log', 'INSERT')::text AS worker_audit_ins,
         pg_catalog.has_table_privilege('app_web', 'public.outbox_messages', 'SELECT')::text AS web_outbox_sel,
         pg_catalog.has_table_privilege('search_owner', 'public.proposals', 'SELECT')::text AS search_proposals_sel`,
    );
    expect(badPrivs.rows[0]).toEqual({
      web_pub_create: "false",
      worker_pub_create: "false",
      web_app_create: "false",
      worker_app_create: "false",
      web_owner_count_upd: "false",
      web_credited_minor_upd: "false",
      worker_audit_ins: "false",
      web_outbox_sel: "false",
      search_proposals_sel: "false",
    });

    // Verify proposal_credit_summary view has security_invoker=true in pg_class.reloptions.
    const viewCheck = await ctx.admin.query<{
      readonly relname: string;
      readonly reloptions: string | null;
      readonly owner: string;
    }>(
      `SELECT c.relname,
              pg_catalog.array_to_string(c.reloptions, ',') AS reloptions,
              r.rolname AS owner
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
        WHERE n.nspname = 'public'
          AND c.relkind = 'v'`,
    );
    expect(viewCheck.rows).toEqual([
      {
        relname: "proposal_credit_summary",
        reloptions: "security_invoker=true",
        owner: "migrator",
      },
    ]);

    // 6. All user triggers enabled ('O' or 'A') and zero pg_parameter_acl escalations.
    const disabledTriggers = await ctx.admin.query<{ readonly tgname: string }>(
      `SELECT t.tgname
         FROM pg_catalog.pg_trigger t
         JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND NOT t.tgisinternal
          AND t.tgenabled NOT IN ('O', 'A')`,
    );
    expect(disabledTriggers.rows).toHaveLength(0);

    const paramAcl = await ctx.admin.query<{ readonly parname: string }>(
      `SELECT parname FROM pg_catalog.pg_parameter_acl WHERE parname = 'session_replication_role'`,
    );
    expect(paramAcl.rows).toHaveLength(0);
  });

  it("blocks role escalation, audit bypass, sink RETURNING, backdating, and rogue permissive policies", async () => {
    ctx = await openTestDatabase("adversarial_security");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
        beta: {
          name: "Beta",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      webhooks: [{ provider: "stripe", eventId: "evt_1", payload: { ok: true } }],
    });

    const aliceId = seeded.users.alice.id;
    const acmeId = seeded.tenants.acme.id;
    const betaId = seeded.tenants.beta.id;

    // A. Unentered sessions with unset or empty GUCs suffer ZERO 22P02 or 42P17 errors and return 0 rows.
    const webConn = await ctx.web.connect();
    try {
      await webConn.query("BEGIN");
      await webConn.query(
        "SELECT set_config('app.scope_kind', '', true), set_config('app.tenant_id', '', true), set_config('app.user_id', '', true)",
      );
      for (const tbl of ["users", "tenants", "tenant_members", "tenant_invitations"] as const) {
        const res = await webConn.query(`SELECT * FROM public.${tbl}`);
        expect(res.rows, `unentered app_web query on ${tbl}`).toHaveLength(0);
      }

      // B. app_web cannot read webhook_events, system_access_log, call worker/retention definers,
      //    update owner_count, insert tenants, or RETURNING on sink outbox_messages.
      const expect42501 = async (sql: string, params?: readonly unknown[]): Promise<void> => {
        await webConn.query("SAVEPOINT probe");
        try {
          await webConn.query(sql, params);
          expect.unreachable(`Expected 42501 for SQL: ${sql}`);
        } catch (err) {
          expect(
            isPgDatabaseError(err) && err.code === "42501",
            `Expected 42501, got ${String(err)}`,
          ).toBe(true);
          await webConn.query("ROLLBACK TO SAVEPOINT probe");
        }
      };

      await webConn.query("SELECT set_config('app.scope_kind', 'worker', true)");
      await expect42501("SELECT * FROM public.webhook_events");
      await expect42501("SELECT * FROM public.system_access_log");
      await expect42501("SELECT * FROM app.issue_system_audit($1::uuid, 'fake', 'bypass')", [
        acmeId,
      ]);
      await expect42501(
        "SELECT * FROM app.attach_system_audit($1::uuid, 'fake', $1::uuid, 'fake')",
        [acmeId],
      );
      await expect42501("SELECT app.prune_webhook_events(10)");
      await expect42501("SELECT app.prune_system_access_log(10)");
      await expect42501("SELECT app.prune_outbox_messages(10)");

      // Enter legitimate tenant scope as Alice, then attempt forbidden counter/sink operations.
      await webConn.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [acmeId, aliceId],
      );
      await expect42501("UPDATE public.tenants SET owner_count = 99 WHERE id = $1::uuid", [acmeId]);
      await expect42501(
        "INSERT INTO public.tenants (name, created_by) VALUES ('Rogue', $1::uuid)",
        [aliceId],
      );
      await expect42501(
        "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) VALUES ($1::uuid, 't', '{}'::jsonb) RETURNING id",
        [acmeId],
      );

      // Sink INSERT *without* RETURNING succeeds cleanly!
      await webConn.query(
        "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) VALUES ($1::uuid, 'ok.topic', '{}'::jsonb)",
        [acmeId],
      );

      await webConn.query("ROLLBACK");
    } finally {
      webConn.release();
    }

    // C. app_worker audit bypass probes + PGC01 single-tenant pin + anti-backdating + payload immutability.
    const workerConn = await ctx.worker.connect();
    try {
      await workerConn.query("BEGIN");
      // Forged set_config without app.issue_system_audit() + app.attach_system_audit() MUST fail system_entry_proven() and expose 0 rows.
      await workerConn.query(
        "SELECT set_config('app.scope_kind', 'system', true), set_config('app.tenant_id', $1::text, true)",
        [acmeId],
      );
      const proven = await workerConn.query<{ readonly p: string }>(
        "SELECT app.system_entry_proven()::text AS p",
      );
      expect(proven.rows[0]?.p).toBe("false");
      const leakedTenants = await workerConn.query("SELECT * FROM public.tenants");
      expect(leakedTenants.rows).toHaveLength(0);
      const leakedMembers = await workerConn.query("SELECT * FROM public.tenant_members");
      expect(leakedMembers.rows).toHaveLength(0);

      // Reset, commit an audit ticket pre-BEGIN, and attach inside BEGIN READ ONLY.
      await workerConn.query("ROLLBACK");
      const issuedAcme = await workerConn.query<{
        readonly audit_id: string;
        readonly proof: string;
      }>(
        "SELECT audit_id::text AS audit_id, proof FROM app.issue_system_audit($1::uuid, 'job:test', 'audit check')",
        [acmeId],
      );
      const acmeAuditId = issuedAcme.rows[0]?.audit_id;
      const acmeProof = issuedAcme.rows[0]?.proof;
      await workerConn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await workerConn.query(
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:test', $2::uuid, $3::text)",
        [acmeId, acmeAuditId, acmeProof],
      );
      const provenAfter = await workerConn.query<{ readonly p: string }>(
        "SELECT app.system_entry_proven()::text AS p",
      );
      expect(provenAfter.rows[0]?.p).toBe("true");

      // Trying to enter a second tenant in the same tx MUST raise PGC01 (TENANT_ALREADY_ENTERED).
      await workerConn.query("SAVEPOINT second_tenant");
      try {
        await workerConn.query(
          "SELECT * FROM app.attach_system_audit($1::uuid, 'job:test', $2::uuid, $3::text)",
          [betaId, acmeAuditId, acmeProof],
        );
        expect.unreachable("Expected PGC01 on second attach_system_audit");
      } catch (err) {
        expect(isPgDatabaseError(err) && err.code === "PGC01").toBe(true);
        await workerConn.query("ROLLBACK TO SAVEPOINT second_tenant");
      }

      // Trying to sneak set_config('app.tenant_id', betaId) fails system_entry_proven() for Beta!
      await workerConn.query("SELECT set_config('app.tenant_id', $1::text, true)", [betaId]);
      const betaRows = await workerConn.query("SELECT * FROM public.tenants");
      expect(betaRows.rows).toHaveLength(0);

      // Direct INSERT into system_access_log by app_worker is denied (42501) even in READ WRITE.
      await workerConn.query("ROLLBACK");
      await workerConn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await workerConn.query("SAVEPOINT direct_audit");
      try {
        await workerConn.query(
          "INSERT INTO public.system_access_log (tenant_id, xid, actor, reason) VALUES ($1::uuid, pg_current_xact_id(), 'rogue', 'fake')",
          [betaId],
        );
        expect.unreachable("Expected 42501 on direct app_worker INSERT into system_access_log");
      } catch (err) {
        expect(isPgDatabaseError(err) && err.code === "42501").toBe(true);
        await workerConn.query("ROLLBACK TO SAVEPOINT direct_audit");
      }

      // Anti-backdating: app_worker inserting a 200-day-old webhook_events row gets stamped with now().
      await workerConn.query("ROLLBACK");
      await workerConn.query("BEGIN");
      await workerConn.query("SELECT * FROM app.enter_worker('webhook-ingest')");
      const insertedWh = await workerConn.query<{ readonly recent: string }>(
        `INSERT INTO public.webhook_events (provider, event_id, payload_json, received_at)
         VALUES ('stripe', 'evt_backdate_attempt', '{}'::jsonb, now() - interval '200 days')
         RETURNING (received_at > now() - interval '1 minute')::text AS recent`,
      );
      expect(insertedWh.rows[0]?.recent).toBe("true");

      // Immutable outbox payload columns cannot be updated by app_worker (42501).
      await workerConn.query("SAVEPOINT outbox_payload");
      try {
        await workerConn.query("UPDATE public.outbox_messages SET topic = 'tampered'");
        expect.unreachable("Expected 42501 updating outbox_messages.topic");
      } catch (err) {
        expect(isPgDatabaseError(err) && err.code === "42501").toBe(true);
        await workerConn.query("ROLLBACK TO SAVEPOINT outbox_payload");
      }

      await workerConn.query("ROLLBACK");
    } finally {
      workerConn.release();
    }

    // D. Restrictive scope ceiling neutralizes an accidentally added permissive USING (true) policy!
    const adminConn = await ctx.admin.connect();
    try {
      await adminConn.query("BEGIN");
      await adminConn.query(
        "CREATE POLICY rogue_open_all ON public.tenant_members AS PERMISSIVE FOR SELECT TO app_web USING (true)",
      );
      await adminConn.query("SET LOCAL ROLE app_web");
      await adminConn.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
        [acmeId, aliceId],
      );
      const visible = await adminConn.query<{ readonly tenant_id: string }>(
        "SELECT tenant_id::text AS tenant_id FROM public.tenant_members",
      );
      expect(visible.rows.every((r) => r.tenant_id === acmeId)).toBe(true);
      expect(visible.rows.some((r) => r.tenant_id === betaId)).toBe(false);
      await adminConn.query("ROLLBACK");
    } finally {
      adminConn.release();
    }
  });

  it("supports privileged leaf-to-root tenant offboarding strictly via purge_owner without replica mode", async () => {
    ctx = await openTestDatabase("purge_owner");
    const seeded = await seedScenario(ctx.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;

    // Write a real system_access_log entry via R5 so appendOnlyWithRetention rows exist.
    const overview = await ctx.oracle.readTenantSystemOverview({
      tenantId: acmeId,
      actor: "worker:support",
      reason: "pre-purge check",
    });
    expect(overview.status).toBe("ok");

    // Migrator (NOT purge_owner) cannot UPDATE or DELETE recent system_access_log.
    await expect(
      ctx.migrator.query("DELETE FROM public.system_access_log WHERE tenant_id = $1::uuid", [
        acmeId,
      ]),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "system_access_log_retention_guard",
    );

    // purge_owner deletes leaf-to-root cleanly while deferring tenants_last_owner (no replica hack).
    const adminConn = await ctx.admin.connect();
    try {
      await adminConn.query("BEGIN");
      await adminConn.query("SET LOCAL ROLE purge_owner");
      await adminConn.query("SELECT set_config('app.tenant_id', $1::text, true)", [acmeId]);
      await adminConn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
      await adminConn.query("DELETE FROM public.system_access_log WHERE tenant_id = $1::uuid", [
        acmeId,
      ]);
      await adminConn.query("DELETE FROM public.outbox_messages WHERE tenant_id = $1::uuid", [
        acmeId,
      ]);
      await adminConn.query("DELETE FROM public.tenant_invitations WHERE tenant_id = $1::uuid", [
        acmeId,
      ]);
      await adminConn.query("DELETE FROM public.tenant_members WHERE tenant_id = $1::uuid", [
        acmeId,
      ]);
      await adminConn.query("DELETE FROM public.tenants WHERE id = $1::uuid", [acmeId]);
      await adminConn.query("COMMIT");
    } finally {
      adminConn.release();
    }

    const remaining = await ctx.migrator.query(
      "SELECT id FROM public.tenants WHERE id = $1::uuid",
      [acmeId],
    );
    expect(remaining.rows).toHaveLength(0);
  });

  it("enforces principal user directory isolation, appendOnly TRUNCATE/UPDATE bans, and operational lock_timeout mapping", async () => {
    ctx = await openTestDatabase("principal_and_lifecycle");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        carol: { email: "carol@example.com", name: "Carol" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "carol", role: "member" },
          ],
        },
        beta: {
          name: "Beta",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      webhooks: [{ provider: "stripe", eventId: "evt_immutable", payload: { v: 1 } }],
    });

    // 1. Principal isolation on users:
    //    - under asUser(alice), Alice sees ONLY herself (never Carol or Bob).
    //    - under asTenant(acme, alice), Alice sees herself + co-member Carol (never Bob).
    const webConn = await ctx.web.connect();
    try {
      await webConn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await webConn.query("SELECT * FROM app.enter_user($1::uuid)", [seeded.users.alice.id]);
      const userScopeRows = await webConn.query<{ readonly id: string }>(
        "SELECT id::text AS id FROM public.users ORDER BY email",
      );
      expect(userScopeRows.rows.map((r) => r.id)).toEqual([seeded.users.alice.id]);
      await webConn.query("ROLLBACK");

      await webConn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await webConn.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])", [
        seeded.tenants.acme.id,
        seeded.users.alice.id,
      ]);
      const tenantScopeRows = await webConn.query<{ readonly id: string }>(
        "SELECT id::text AS id FROM public.users ORDER BY email",
      );
      expect(tenantScopeRows.rows.map((r) => r.id)).toEqual([
        seeded.users.alice.id,
        seeded.users.carol.id,
      ]);
      await webConn.query("ROLLBACK");
    } finally {
      webConn.release();
    }

    // 2. Append-only TRUNCATE & UPDATE forbidden even for migrator via app.forbid_mutation().
    await expect(ctx.migrator.query("TRUNCATE public.webhook_events")).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "webhook_events_append_only",
    );
    await expect(
      ctx.migrator.query("UPDATE public.webhook_events SET provider = 'evil'"),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "webhook_events_append_only",
    );
    await expect(ctx.migrator.query("TRUNCATE public.system_access_log")).rejects.toSatisfy(
      (err: unknown) =>
        isPgDatabaseError(err) &&
        err.code === "23514" &&
        err.constraint === "system_access_log_append_only",
    );

    // 3. Operational 55P03 (lock_timeout) maps cleanly to Contended in W2 preview mode!
    const invSeed = await ctx.oracle.createInvitation({
      tenantId: seeded.tenants.acme.id,
      actorUserId: seeded.users.alice.id,
      email: "bob@example.com",
      role: "member",
      token: "tok-lock-timeout",
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    });
    expect(invSeed.status).toBe("applied");

    const blocker = await ctx.migrator.connect();
    try {
      await blocker.query("BEGIN");
      await blocker.query(
        "SELECT 1 FROM public.tenant_invitations WHERE tenant_id = $1::uuid FOR UPDATE",
        [seeded.tenants.acme.id],
      );
      // previewAcceptInvitation enforces 500ms lock_timeout -> returns Contended("55P03") cleanly!
      const contended = await ctx.oracle.previewAcceptInvitation({
        userId: seeded.users.bob.id,
        token: "tok-lock-timeout",
      });
      expect(contended.status).toBe("rejected");
      if (contended.status === "rejected") {
        expect(contended.reason).toEqual({ kind: "Contended", code: "55P03" });
      }
      await blocker.query("ROLLBACK");
    } finally {
      blocker.release();
    }
  });
});

// ---------------------------------------------------------------------------
// Audit remediation red-team probes (Fable M15, Opus H1, Fable H5) on live PG 18.
// ---------------------------------------------------------------------------

type Conn = Awaited<ReturnType<TestDbContext["web"]["connect"]>>;

async function expectSqlState(
  conn: Conn,
  code: string,
  sql: string,
  params?: readonly unknown[],
): Promise<void> {
  await conn.query("SAVEPOINT red_team_probe");
  let caught: unknown;
  try {
    await conn.query(sql, params);
  } catch (err) {
    caught = err;
  }
  await conn.query("ROLLBACK TO SAVEPOINT red_team_probe");
  expect(
    isPgDatabaseError(caught) && caught.code === code,
    `Expected SQLSTATE ${code} for: ${sql}\n got: ${String(caught)}`,
  ).toBe(true);
}

async function countRows(conn: Conn, sql: string, params?: readonly unknown[]): Promise<number> {
  const res = await conn.query<{ readonly n: string }>(
    `SELECT pg_catalog.count(*)::text AS n FROM (${sql}) q`,
    params,
  );
  return Number.parseInt(res.rows[0]?.n ?? "-1", 10);
}

async function seedRedTeamWorld(ctx: TestDbContext) {
  const seeded = await seedScenario(ctx.migrator, {
    users: {
      alice: { email: "alice@example.com", name: "Alice" },
      carol: { email: "carol@example.com", name: "Carol" },
      mallory: { email: "mallory@example.com", name: "Mallory" },
    },
    tenants: {
      acme: {
        name: "Acme",
        createdByKey: "alice",
        members: [
          { userKey: "alice", role: "owner" },
          { userKey: "carol", role: "member" },
        ],
      },
    },
    invitations: {
      malloryInvite: {
        tenantKey: "acme",
        email: "mallory@example.com",
        role: "member",
        token: "tok-mallory-member",
        createdByKey: "alice",
        expiresInSeconds: 3600,
      },
    },
    ledgerAccounts: {
      cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
      revenue: {
        tenantKey: "acme",
        code: "4000",
        name: "Revenue",
        type: "revenue",
        currency: "USD",
      },
    },
  });

  // One posted, balanced ledger transaction whose description the search helper can match.
  const migratorConn = await ctx.migrator.connect();
  try {
    await migratorConn.query("BEGIN");
    const tx = await migratorConn.query<{ readonly id: string }>(
      `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_actor)
       VALUES ($1::uuid, 'Invoice zebrafish consulting', 2, 'seed')
       RETURNING id::text AS id`,
      [seeded.tenants.acme.id],
    );
    await migratorConn.query(
      `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
       VALUES ($1::uuid, $2::uuid, $3::uuid, 500, 'USD'), ($1::uuid, $2::uuid, $4::uuid, -500, 'USD')`,
      [
        seeded.tenants.acme.id,
        tx.rows[0]?.id,
        seeded.ledgerAccounts.cash.id,
        seeded.ledgerAccounts.revenue.id,
      ],
    );
    await migratorConn.query("COMMIT");
  } finally {
    migratorConn.release();
  }
  return seeded;
}

describe("Audit remediation — unforgeable scope proofs & rollback-proof system audit (PG 18)", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("M15: search_ledger_transaction_ids returns 0 rows for unset or forged scope_kind (positive controls find the row)", async () => {
    ctx = await openTestDatabase("redteam_search_null_scope");
    const seeded = await seedRedTeamWorld(ctx);
    const acmeId = seeded.tenants.acme.id;
    const search = "SELECT id FROM app.search_ledger_transaction_ids('zebrafish', 50)";

    const worker = await ctx.worker.connect();
    try {
      // NULL scope_kind + tenant_id only: previously fell through both IF branches.
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await worker.query("SELECT pg_catalog.set_config('app.tenant_id', $1::text, true)", [acmeId]);
      expect(await countRows(worker, search)).toBe(0);

      // Unknown scope kind, forged 'tenant' (no web proof), forged 'system' (no audit proof).
      for (const forged of ["worker", "tenant", "system", "share"]) {
        await worker.query("SELECT pg_catalog.set_config('app.scope_kind', $1::text, true)", [
          forged,
        ]);
        expect(await countRows(worker, search), `forged scope ${forged}`).toBe(0);
      }
      await worker.query("ROLLBACK");

      // Positive control: a properly audited system scope finds the transaction.
      const issued = await worker.query<{ readonly audit_id: string; readonly proof: string }>(
        "SELECT audit_id::text AS audit_id, proof FROM app.issue_system_audit($1::uuid, 'job:search', 'search probe')",
        [acmeId],
      );
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await worker.query(
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:search', $2::uuid, $3::text)",
        [acmeId, issued.rows[0]?.audit_id, issued.rows[0]?.proof],
      );
      expect(await countRows(worker, search)).toBe(1);
      await worker.query("ROLLBACK");
    } finally {
      worker.release();
    }

    const web = await ctx.web.connect();
    try {
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await web.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])", [
        acmeId,
        seeded.users.carol.id,
      ]);
      expect(await countRows(web, search)).toBe(1);
      // Re-pointing the proven scope GUCs invalidates the web proof for the search helper too.
      await web.query("SELECT pg_catalog.set_config('app.actor_role', 'owner', true)");
      expect(await countRows(web, search)).toBe(0);
      await web.query("ROLLBACK");
    } finally {
      web.release();
    }
  });

  it("H1: app_web forging set_config tenant scope (actor_role = owner) sees 0 rows and cannot write", async () => {
    ctx = await openTestDatabase("redteam_forged_web_scope");
    const seeded = await seedRedTeamWorld(ctx);
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const malloryId = seeded.users.mallory.id;

    const web = await ctx.web.connect();
    try {
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await web.query(
        `SELECT pg_catalog.set_config('app.scope_kind', 'tenant', true),
                pg_catalog.set_config('app.tenant_id', $1::text, true),
                pg_catalog.set_config('app.user_id', $2::text, true),
                pg_catalog.set_config('app.actor_role', 'owner', true)`,
        [acmeId, aliceId],
      );
      const proven = await web.query<{ readonly p: string }>(
        "SELECT app.web_scope_proven()::text AS p",
      );
      expect(proven.rows[0]?.p).toBe("false");

      for (const tbl of [
        "users",
        "tenants",
        "tenant_members",
        "tenant_invitations",
        "ledger_accounts",
        "ledger_transactions",
        "ledger_entries",
        "command_receipts",
        "proposals",
        "proposal_lines",
        "export_batches",
        "credit_adjustments",
        "export_batch_items",
        "proposal_credit_summary",
      ] as const) {
        expect(await countRows(web, `SELECT 1 FROM public.${tbl}`), `forged read of ${tbl}`).toBe(
          0,
        );
      }

      // Escalation writes fail WITH CHECK (42501).
      await expectSqlState(
        web,
        "42501",
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [acmeId, malloryId],
      );
      await expectSqlState(
        web,
        "42501",
        "INSERT INTO public.ledger_accounts (tenant_id, code, name, type, currency) VALUES ($1::uuid, '9999', 'Rogue', 'asset', 'USD')",
        [acmeId],
      );
      await expectSqlState(
        web,
        "42501",
        "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) VALUES ($1::uuid, 'rogue', '{}'::jsonb)",
        [acmeId],
      );
      await expectSqlState(
        web,
        "42501",
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner') ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = 'owner'",
        [acmeId, seeded.users.carol.id],
      );
      // UPDATEs see zero target rows under the forged scope (RLS USING filters them out).
      const upd = await web.query(
        "UPDATE public.tenant_members SET role = 'owner' WHERE tenant_id = $1::uuid",
        [acmeId],
      );
      expect(upd.rowCount).toBe(0);
      const updTenant = await web.query(
        "UPDATE public.tenants SET name = 'pwned' WHERE id = $1::uuid",
        [acmeId],
      );
      expect(updTenant.rowCount).toBe(0);

      // Forged user scope cannot bootstrap tenants as the victim either.
      await web.query("SELECT pg_catalog.set_config('app.scope_kind', 'user', true)");
      await expectSqlState(web, "42501", "SELECT * FROM app.create_tenant('Rogue Co')");
      await web.query("ROLLBACK");

      // Tampering after a legitimate entry: Carol (member) relabels herself owner.
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await web.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])", [
        acmeId,
        seeded.users.carol.id,
      ]);
      expect(await countRows(web, "SELECT 1 FROM public.tenant_members")).toBe(2);
      await web.query("SELECT pg_catalog.set_config('app.actor_role', 'owner', true)");
      expect(await countRows(web, "SELECT 1 FROM public.tenant_members")).toBe(0);
      await expectSqlState(
        web,
        "42501",
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
        [acmeId, malloryId],
      );
      const demote = await web.query(
        "UPDATE public.tenant_members SET role = 'viewer' WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
        [acmeId, aliceId],
      );
      expect(demote.rowCount).toBe(0);

      // A NULL element in required_roles can no longer turn a mismatch into a pass.
      await web.query("ROLLBACK");
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await expectSqlState(
        web,
        "42501",
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner', NULL]::text[])",
        [acmeId, seeded.users.carol.id],
      );
      await web.query("ROLLBACK");

      // A proof captured in one transaction cannot be replayed into another one.
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await web.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])", [
        acmeId,
        aliceId,
      ]);
      const captured = await web.query<{ readonly proof: string }>(
        "SELECT pg_catalog.current_setting('app.web_scope_proof') AS proof",
      );
      expect(await countRows(web, "SELECT 1 FROM public.tenants")).toBe(1);
      await web.query("COMMIT");

      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await web.query(
        `SELECT pg_catalog.set_config('app.scope_kind', 'tenant', true),
                pg_catalog.set_config('app.tenant_id', $1::text, true),
                pg_catalog.set_config('app.user_id', $2::text, true),
                pg_catalog.set_config('app.actor_role', 'owner', true),
                pg_catalog.set_config('app.web_scope_proof', $3::text, true)`,
        [acmeId, aliceId, captured.rows[0]?.proof],
      );
      expect(await countRows(web, "SELECT 1 FROM public.tenants")).toBe(0);
      await web.query("ROLLBACK");
    } finally {
      web.release();
    }

    // Digest helpers and secrets are unreachable from both runtime roles.
    const privs = await ctx.admin.query<{
      readonly web_mac: string;
      readonly worker_mac: string;
      readonly web_secret: string;
      readonly worker_secret: string;
      readonly worker_sys_mac: string;
      readonly web_sys_mac: string;
      readonly worker_sys_secret: string;
    }>(
      `SELECT
         pg_catalog.has_function_privilege('app_web', 'app._web_scope_mac()', 'EXECUTE')::text AS web_mac,
         pg_catalog.has_function_privilege('app_worker', 'app._web_scope_mac()', 'EXECUTE')::text AS worker_mac,
         pg_catalog.has_table_privilege('app_web', 'app._scope_secret', 'SELECT')::text AS web_secret,
         pg_catalog.has_table_privilege('app_worker', 'app._scope_secret', 'SELECT')::text AS worker_secret,
         pg_catalog.has_function_privilege('app_worker', 'app._system_audit_mac(text, uuid, uuid, text)', 'EXECUTE')::text AS worker_sys_mac,
         pg_catalog.has_function_privilege('app_web', 'app._system_audit_mac(text, uuid, uuid, text)', 'EXECUTE')::text AS web_sys_mac,
         pg_catalog.has_table_privilege('app_worker', 'app._system_audit_secret', 'SELECT')::text AS worker_sys_secret`,
    );
    expect(privs.rows[0]).toEqual({
      web_mac: "false",
      worker_mac: "false",
      web_secret: "false",
      worker_secret: "false",
      worker_sys_mac: "false",
      web_sys_mac: "false",
      worker_sys_secret: "false",
    });
  });

  it("H1: invite scope cannot self-insert an escalated role (member invite -> owner fails 42501)", async () => {
    ctx = await openTestDatabase("redteam_invite_escalation");
    const seeded = await seedRedTeamWorld(ctx);
    const acmeId = seeded.tenants.acme.id;
    const malloryId = seeded.users.mallory.id;

    const web = await ctx.web.connect();
    try {
      await web.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await web.query("SELECT * FROM app.enter_invitation($1::uuid, $2::text)", [
        malloryId,
        "tok-mallory-member",
      ]);
      for (const escalated of ["owner", "viewer"]) {
        await expectSqlState(
          web,
          "42501",
          "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3::text)",
          [acmeId, malloryId, escalated],
        );
      }
      // Positive control: the invitation's own role is accepted.
      await web.query(
        "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'member')",
        [acmeId, malloryId],
      );
      await web.query("ROLLBACK");
    } finally {
      web.release();
    }
  });

  it("H5: issue_system_audit + attach_system_audit works inside BEGIN READ ONLY and the audit row survives ROLLBACK", async () => {
    ctx = await openTestDatabase("redteam_system_audit");
    const seeded = await seedRedTeamWorld(ctx);
    const acmeId = seeded.tenants.acme.id;

    const worker = await ctx.worker.connect();
    try {
      // Step 1 (autocommit): committed audit row + issue token.
      const issued = await worker.query<{ readonly audit_id: string; readonly proof: string }>(
        "SELECT audit_id::text AS audit_id, proof FROM app.issue_system_audit($1::uuid, ' job:support ', 'ticket 42')",
        [acmeId],
      );
      const auditId = issued.rows[0]?.audit_id;
      const proof = issued.rows[0]?.proof;
      expect(auditId).toMatch(/^[0-9a-f-]{36}$/);
      expect(proof).toMatch(/^[0-9a-f]{64}$/);

      // Step 2: attach inside a READ ONLY transaction, read tenant data, then ROLLBACK.
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      const attached = await worker.query<{
        readonly tenant_id: string;
        readonly actor: string;
        readonly audit_id: string;
      }>(
        "SELECT tenant_id::text AS tenant_id, actor, audit_id::text AS audit_id FROM app.attach_system_audit($1::uuid, 'job:support', $2::uuid, $3::text)",
        [acmeId, auditId, proof],
      );
      expect(attached.rows[0]).toEqual({
        tenant_id: acmeId,
        actor: "job:support",
        audit_id: auditId,
      });
      const provenRo = await worker.query<{ readonly p: string; readonly xid: string | null }>(
        "SELECT app.system_entry_proven()::text AS p, pg_catalog.pg_current_xact_id_if_assigned()::text AS xid",
      );
      expect(provenRo.rows[0]).toEqual({ p: "true", xid: null });
      expect(await countRows(worker, "SELECT 1 FROM public.tenants")).toBe(1);
      expect(await countRows(worker, "SELECT 1 FROM public.tenant_members")).toBe(2);
      expect(await countRows(worker, "SELECT 1 FROM public.ledger_transactions")).toBe(1);

      // Single-tenant pin survives a set_config reset of scope_kind (xact advisory lock).
      await expectSqlState(
        worker,
        "PGC01",
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:support', $2::uuid, $3::text)",
        [acmeId, auditId, proof],
      );
      await worker.query("SELECT pg_catalog.set_config('app.scope_kind', '', true)");
      await expectSqlState(
        worker,
        "PGC01",
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:support', $2::uuid, $3::text)",
        [acmeId, auditId, proof],
      );
      await expectSqlState(worker, "PGC01", "SELECT * FROM app.enter_worker('pivot')");
      await worker.query("ROLLBACK");

      // The audit record was committed before BEGIN, so the ROLLBACK did not erase it.
      const surviving = await ctx.admin.query<{ readonly actor: string; readonly reason: string }>(
        "SELECT actor, reason FROM public.system_access_log WHERE tenant_id = $1::uuid AND id = $2::uuid",
        [acmeId, auditId],
      );
      expect(surviving.rows).toEqual([{ actor: "job:support", reason: "ticket 42" }]);

      // Tampered / mismatched proofs are rejected (42501).
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await expectSqlState(
        worker,
        "42501",
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:support', $2::uuid, $3::text)",
        [acmeId, auditId, "0".repeat(64)],
      );
      await expectSqlState(
        worker,
        "42501",
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:other', $2::uuid, $3::text)",
        [acmeId, auditId, proof],
      );
      await worker.query("ROLLBACK");

      // Issuing and attaching inside ONE transaction is refused: that audit row would
      // vanish on ROLLBACK, which is exactly the custody hole being closed.
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      const sameTx = await worker.query<{ readonly audit_id: string; readonly proof: string }>(
        "SELECT audit_id::text AS audit_id, proof FROM app.issue_system_audit($1::uuid, 'job:sneaky', 'same tx')",
        [acmeId],
      );
      await expectSqlState(
        worker,
        "42501",
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:sneaky', $2::uuid, $3::text)",
        [acmeId, sameTx.rows[0]?.audit_id, sameTx.rows[0]?.proof],
      );
      await worker.query("ROLLBACK");

      // Forged system GUCs (even naming the committed audit id) prove nothing and see 0 rows;
      // a tx proof captured in one transaction cannot be replayed into another.
      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await worker.query(
        "SELECT * FROM app.attach_system_audit($1::uuid, 'job:support', $2::uuid, $3::text)",
        [acmeId, auditId, proof],
      );
      const txProof = await worker.query<{ readonly p: string }>(
        "SELECT pg_catalog.current_setting('app.system_tx_proof') AS p",
      );
      await worker.query("COMMIT");

      await worker.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
      await worker.query(
        `SELECT pg_catalog.set_config('app.scope_kind', 'system', true),
                pg_catalog.set_config('app.tenant_id', $1::text, true),
                pg_catalog.set_config('app.system_actor', 'job:support', true),
                pg_catalog.set_config('app.system_audit_id', $2::text, true),
                pg_catalog.set_config('app.system_tx_proof', $3::text, true)`,
        [acmeId, auditId, txProof.rows[0]?.p],
      );
      const forged = await worker.query<{ readonly p: string }>(
        "SELECT app.system_entry_proven()::text AS p",
      );
      expect(forged.rows[0]?.p).toBe("false");
      expect(await countRows(worker, "SELECT 1 FROM public.tenants")).toBe(0);
      expect(await countRows(worker, "SELECT 1 FROM public.system_access_log")).toBe(0);
      await worker.query("ROLLBACK");

      // Unknown tenants are rejected before any audit row is written.
      await expectSqlStateAutocommit(
        worker,
        "P0002",
        "SELECT * FROM app.issue_system_audit('00000000-0000-0000-0000-00000000dead'::uuid, 'job:x', 'missing')",
      );
    } finally {
      worker.release();
    }

    // The R5 oracle now uses the 2-step flow: READ ONLY body + committed audit row.
    const overview = await ctx.oracle.readTenantSystemOverview({
      tenantId: acmeId,
      actor: "worker:reconciler",
      reason: "oracle read",
    });
    expect(overview.status).toBe("ok");
    if (overview.status === "ok") {
      expect(overview.value.recentAuditEntries.some((e) => e.id === overview.value.auditId)).toBe(
        true,
      );
    }
  });

  it("every declared Graph policy deparses identically to the live migration policy (incl. web_scope_proven ceilings)", async () => {
    ctx = await openTestDatabase("policy_parity");
    const adminConn = await ctx.admin.connect();
    try {
      await adminConn.query("BEGIN");
      const declared = antiTodoGraph.spec.policies;
      for (const p of declared) {
        let stmt = `CREATE POLICY "_parity_${p.name}" ON public.${p.table} AS ${
          p.permissive ? "PERMISSIVE" : "RESTRICTIVE"
        } FOR ${p.command} TO ${p.roles.join(", ")}`;
        if (p.using !== undefined) stmt += ` USING (${p.using})`;
        if (p.withCheck !== undefined) stmt += ` WITH CHECK (${p.withCheck})`;
        await adminConn.query(stmt);
      }
      const drift = await adminConn.query<{ readonly policyname: string }>(
        `SELECT live.policyname
           FROM pg_catalog.pg_policies live
           LEFT JOIN pg_catalog.pg_policies decl
             ON decl.schemaname = live.schemaname
            AND decl.tablename = live.tablename
            AND decl.policyname = '_parity_' || live.policyname
          WHERE live.schemaname = 'public'
            AND live.policyname NOT LIKE '\\_parity\\_%'
            AND (decl.policyname IS NULL
                 OR decl.permissive IS DISTINCT FROM live.permissive
                 OR decl.cmd IS DISTINCT FROM live.cmd
                 OR decl.roles IS DISTINCT FROM live.roles
                 OR decl.qual IS DISTINCT FROM live.qual
                 OR decl.with_check IS DISTINCT FROM live.with_check)
          ORDER BY live.policyname`,
      );
      expect(drift.rows).toEqual([]);
      const ceilings = await adminConn.query<{ readonly n: string }>(
        `SELECT pg_catalog.count(*)::text AS n
           FROM pg_catalog.pg_policies
          WHERE schemaname = 'public'
            AND policyname LIKE '%\\_web\\_scope\\_ceiling'
            AND policyname NOT LIKE '\\_parity\\_%'
            AND (qual LIKE '%web_scope_proven()%' OR with_check LIKE '%web_scope_proven()%')`,
      );
      // 16 app_web ceilings, all but the two hard USING (false) / WITH CHECK (false) ones carry the proof.
      expect(ceilings.rows[0]?.n).toBe("14");
      expect(declared.length).toBe(156);
      await adminConn.query("ROLLBACK");
    } finally {
      adminConn.release();
    }
  });

  it("canonical_instant is inlined by the planner and still rejects non-finite instants with 22007", async () => {
    ctx = await openTestDatabase("canonical_instant_inline");

    const ok = await ctx.web.query<{ readonly a: string; readonly b: string | null }>(
      "SELECT app.canonical_instant('2024-02-29 23:59:59.5+02'::timestamptz) AS a, app.canonical_instant(NULL::timestamptz) AS b",
    );
    expect(ok.rows[0]).toEqual({ a: "2024-02-29T21:59:59.500000Z", b: null });

    for (const nonFinite of ["infinity", "-infinity"]) {
      await expect(
        ctx.web.query("SELECT app.canonical_instant(v) FROM (VALUES ($1::timestamptz)) t(v)", [
          nonFinite,
        ]),
      ).rejects.toSatisfy((err: unknown) => isPgDatabaseError(err) && err.code === "22007");
    }

    const plan = await ctx.admin.query<{ readonly "QUERY PLAN": string }>(
      "EXPLAIN (VERBOSE, COSTS OFF) SELECT app.canonical_instant(created_at) FROM public.users",
    );
    const planText = plan.rows.map((r) => r["QUERY PLAN"]).join("\n");
    expect(planText).toContain("to_char");
    expect(planText).not.toContain("canonical_instant");
  });
});

async function expectSqlStateAutocommit(conn: Conn, code: string, sql: string): Promise<void> {
  let caught: unknown;
  try {
    await conn.query(sql);
  } catch (err) {
    caught = err;
  }
  expect(
    isPgDatabaseError(caught) && caught.code === code,
    `Expected SQLSTATE ${code} for: ${sql}\n got: ${String(caught)}`,
  ).toBe(true);
}
