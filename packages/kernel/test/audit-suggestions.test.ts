/**
 * Core invariant: every SQL statement `pgcanon audit` prints runs on a real server exactly as
 * printed and clears the finding it was printed for, and the audit judges access the way
 * PostgreSQL grants it: through groups, `SET ROLE`, predefined roles, owners and views.
 */

import { createPgDriver, type PgDriver } from "@pgcanon/core";
import { ensurePgCluster, type PgClusterHandle } from "@pgcanon/pgtest";
import {
  type AuditLiveDatabaseOptions,
  type AuditReport,
  auditLiveDatabase,
  emitBootstrapSql,
  type VerifyDiagnostic,
  verifyRuntimeContract,
} from "@pgcanon/verify";
import { runCli } from "@pgcanon/verify/cli";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const P = `pgcs${process.pid}`;
const WEB = `${P}_web`;
const GROUP = `${P}_group`;
const STEP = `${P}_step`;
const SNEAKY = `${P}_sneaky`;
const HOP = `${P}_hop`;
const HIDDEN_BYPASS = `${P}_hidden_bypass`;
const LOGIN_BYPASS = `${P}_login_bypass`;
const REPORTS = `${P}_reports`;
const OWNER = `${P}_owner`;
const ADMIN = `${P}_admin`;
const ROLES = [WEB, GROUP, STEP, SNEAKY, HOP, HIDDEN_BYPASS, LOGIN_BYPASS, REPORTS, OWNER, ADMIN];
const KERNEL_ROLES = [
  "migrator",
  "app_web",
  "app_worker",
  "invariant_owner",
  "audit_writer",
  "retention_owner",
  "purge_owner",
  "search_owner",
];

// Roles are cluster-wide. These tests commit grants (`pg_read_all_data`, `invariant_owner`) that
// fail the runtime contract and the catalog diff of every other database on the server, so they
// need a cluster of their own: one they boot, or one that `pnpm test:compat` runs them on alone.
const external = process.env["PGCANON_TEST_ADMIN_URL"] !== undefined;
const describeAlone = describe.skipIf(
  external && process.env["PGCANON_TEST_PRISTINE"] === undefined,
);

let cluster: PgClusterHandle;
let admin: PgDriver;
let pg16: boolean;
let pg18: boolean;

beforeAll(async () => {
  cluster = await ensurePgCluster();
  pg16 = cluster.serverVersionNum >= 160000;
  pg18 = cluster.serverVersionNum >= 180000;
  admin = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
  await admin.query(`
    CREATE ROLE anon NOLOGIN;
    CREATE ROLE ${WEB} LOGIN;
    CREATE ROLE ${GROUP} NOLOGIN;
    CREATE ROLE ${STEP} NOLOGIN;
    CREATE ROLE ${SNEAKY} LOGIN;
    CREATE ROLE ${HOP} NOLOGIN;
    CREATE ROLE ${HIDDEN_BYPASS} NOLOGIN BYPASSRLS;
    CREATE ROLE ${LOGIN_BYPASS} LOGIN BYPASSRLS;
    CREATE ROLE ${REPORTS} LOGIN;
    CREATE ROLE ${OWNER} NOLOGIN;
    CREATE ROLE ${ADMIN} LOGIN CREATEROLE;
    GRANT ${GROUP} TO ${WEB};
    GRANT ${STEP} TO ${WEB}${pg16 ? " WITH INHERIT FALSE, SET TRUE" : ""};
    GRANT ${HOP} TO ${SNEAKY};
    GRANT ${HIDDEN_BYPASS} TO ${HOP};
    GRANT pg_read_all_data TO ${REPORTS};
  `);
});

afterAll(async () => {
  await admin.query(`DROP ROLE IF EXISTS ${[...ROLES, "anon", ...KERNEL_ROLES].join(", ")}`);
  await admin.close();
  await cluster.stop();
});

async function withDb(name: string, fn: (db: PgDriver, url: string) => Promise<void>) {
  const database = `${P}_${name}`;
  await admin.query(`CREATE DATABASE ${database}`);
  const url = new URL(cluster.adminUrl);
  url.pathname = `/${database}`;
  const db = createPgDriver({ connectionString: url.toString(), max: 1 });
  try {
    await fn(db, url.toString());
  } finally {
    await db.close();
    await admin.query(`DROP DATABASE ${database} WITH (FORCE)`);
  }
}

/** Locks down what a new database leaves open, so that a test sees only its own findings. */
async function closeDefaults(db: PgDriver): Promise<void> {
  const res = await db.query<{ readonly d: string }>("SELECT current_database() AS d");
  await db.query(
    `REVOKE TEMPORARY ON DATABASE ${res.rows[0]?.d} FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC;`,
  );
}

function audit(db: PgDriver, options?: AuditLiveDatabaseOptions): Promise<AuditReport> {
  return auditLiveDatabase(db, { trackedRoles: [...ROLES, "anon"], ...options });
}

function find(report: AuditReport, code: string, object: string): VerifyDiagnostic | undefined {
  return report.diagnostics.find((d) => d.code === code && d.object === object);
}

/** Rows of `sql` as another role sees them, or the error PostgreSQL gives it. */
async function as(db: PgDriver, role: string, sql: string, setRole?: string): Promise<string> {
  const conn = await db.connect();
  try {
    await conn.query(`BEGIN; SET LOCAL SESSION AUTHORIZATION ${role}`);
    if (setRole !== undefined) await conn.query(`SET LOCAL ROLE ${setRole}`);
    const res = await conn.query<{ readonly v: string }>(sql);
    return res.rows.map((r) => r.v).join(",");
  } catch (err) {
    return (err as { readonly code?: string }).code ?? "error";
  } finally {
    await conn.query("ROLLBACK");
    conn.release();
  }
}

const HOSTILE = `x
DROP TABLE public.keep; -- "\\`;
const HOSTILE_SQL = `"${HOSTILE.replaceAll('"', '""')}"`;

const EVERY_RULE = `
  GRANT CREATE ON SCHEMA public TO PUBLIC;
  CREATE TABLE public.keep (id int);

  CREATE TABLE public.orders (id int PRIMARY KEY, total int, dup int);
  INSERT INTO public.orders VALUES (1, 1, 1), (2, 2, 1);
  GRANT SELECT ON public.orders TO ${GROUP};
  ALTER TABLE public.orders ADD CONSTRAINT positive CHECK (total > 0) NOT VALID;
  CREATE RULE soft_delete AS ON DELETE TO public.orders DO INSTEAD NOTHING;

  CREATE TABLE public.profiles (id int PRIMARY KEY, credits int, plan text, name text);
  ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
  CREATE POLICY open_all ON public.profiles TO ${GROUP} USING (true);
  CREATE POLICY open_read ON public.profiles FOR SELECT TO ${WEB} USING (true);
  GRANT SELECT, UPDATE ON public.profiles TO ${GROUP};

  CREATE TABLE public.wallets (id int PRIMARY KEY, balance int);
  ALTER TABLE public.wallets ENABLE ROW LEVEL SECURITY;
  ALTER TABLE public.wallets FORCE ROW LEVEL SECURITY;
  CREATE POLICY own ON public.wallets TO ${WEB} USING (id = 1);
  GRANT SELECT, UPDATE (balance) ON public.wallets TO ${WEB};

  CREATE TABLE public.locked (id int);
  ALTER TABLE public.locked ENABLE ROW LEVEL SECURITY;
  ALTER TABLE public.locked FORCE ROW LEVEL SECURITY;

  CREATE TABLE public.for_all (id int);
  GRANT SELECT ON public.for_all TO PUBLIC;
  CREATE TABLE public.for_all_columns (id int, note text);
  GRANT UPDATE (note) ON public.for_all_columns TO PUBLIC;
  CREATE TABLE public.inbox (id int);
  GRANT INSERT, TRUNCATE ON public.inbox TO anon;
  CREATE UNLOGGED TABLE public.z_root (id int PRIMARY KEY);
  CREATE UNLOGGED TABLE public.m_step (id int PRIMARY KEY REFERENCES public.z_root);
  CREATE UNLOGGED TABLE public.cache (id int REFERENCES public.m_step, up int REFERENCES public.cache (id), UNIQUE (id));

  CREATE FOREIGN DATA WRAPPER nowhere;
  CREATE SERVER nowhere FOREIGN DATA WRAPPER nowhere;
  CREATE FOREIGN TABLE public.remote (id int) SERVER nowhere;
  GRANT SELECT ON public.remote TO ${GROUP}, PUBLIC;

  CREATE TABLE public.events (id int, tenant int) PARTITION BY RANGE (id);
  ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
  CREATE POLICY own ON public.events TO ${WEB} USING (tenant = 1);
  GRANT SELECT ON public.events TO ${WEB};
  CREATE TABLE public.events_bare PARTITION OF public.events FOR VALUES FROM (0) TO (10);
  GRANT SELECT ON public.events_bare TO ${STEP};
  CREATE TABLE public.events_open PARTITION OF public.events FOR VALUES FROM (10) TO (20);
  ALTER TABLE public.events_open ENABLE ROW LEVEL SECURITY;
  CREATE POLICY open_part ON public.events_open TO ${GROUP} USING (true);
  GRANT INSERT, SELECT ON public.events_open TO ${GROUP};
  CREATE UNLOGGED TABLE public.events_unlogged PARTITION OF public.events FOR VALUES FROM (20) TO (30);
  CREATE INDEX events_tenant ON ONLY public.events (tenant);

  CREATE VIEW public.v_wallets AS SELECT * FROM public.wallets;
  CREATE VIEW public.v_outer AS SELECT * FROM public.v_wallets;
  GRANT SELECT ON public.v_outer TO ${GROUP};
  CREATE MATERIALIZED VIEW public.mv_wallets AS SELECT * FROM public.wallets;
  GRANT SELECT ON public.mv_wallets TO ${GROUP};
  CREATE VIEW public.v_copy AS SELECT * FROM public.mv_wallets;
  GRANT SELECT ON public.v_copy TO ${WEB};
  CREATE MATERIALIZED VIEW public.mv_reports AS SELECT * FROM public.events_bare;

  CREATE FUNCTION public.unpinned(int) RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
  CREATE PROCEDURE public.proc(IN a int, INOUT b text) LANGUAGE sql SECURITY DEFINER AS 'SELECT b';
  CREATE PROCEDURE public.twin(IN a int, OUT b text) LANGUAGE sql SECURITY DEFINER AS $$SELECT ''::text$$;
  CREATE PROCEDURE public.twin(IN a int, IN b text) LANGUAGE sql SECURITY DEFINER AS $$SELECT 1$$;
  CREATE FUNCTION public.no_temp() RETURNS int LANGUAGE sql SECURITY DEFINER
    SET search_path = "$user", public AS 'SELECT 1';
  REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA public FROM PUBLIC;
  GRANT EXECUTE ON FUNCTION public.unpinned(int) TO PUBLIC;
  GRANT EXECUTE ON PROCEDURE public.proc(int, text) TO anon;

  CREATE SCHEMA ${HOSTILE_SQL};
  CREATE TABLE ${HOSTILE_SQL}.${HOSTILE_SQL} (id int, ${HOSTILE_SQL} int);
  ALTER TABLE ${HOSTILE_SQL}.${HOSTILE_SQL} ENABLE ROW LEVEL SECURITY;
  CREATE TYPE public.${HOSTILE_SQL} AS (a int);
  CREATE FUNCTION public.${HOSTILE_SQL}(public.${HOSTILE_SQL}) RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
`;

const NOT_ENFORCED = `
  ALTER TABLE public.orders ADD CONSTRAINT small CHECK (total < 100) NOT ENFORCED;
  CREATE TABLE public.lines (order_id int CONSTRAINT to_order REFERENCES public.orders (id) NOT ENFORCED);
`;

describeAlone("suggested SQL", () => {
  it("runs exactly as printed and clears its own finding, for every rule", async () => {
    await withDb("every_rule", async (db) => {
      await db.query(EVERY_RULE);
      if (pg18) await db.query(NOT_ENFORCED);
      await db
        .query("CREATE UNIQUE INDEX CONCURRENTLY orders_dup ON public.orders (dup)")
        .catch(() => {});

      const before = await audit(db);
      const codes = new Set(before.diagnostics.map((d) => d.code));
      expect([...codes].sort()).toEqual([
        "AUDIT_ANON_WRITE_GRANT",
        "AUDIT_DATABASE_PUBLIC_TEMP",
        "AUDIT_FOREIGN_TABLE_EXPOSURE",
        "AUDIT_INVALID_INDEX",
        "AUDIT_MATVIEW_EXPOSES_RLS_TABLE",
        "AUDIT_NON_SUPERUSER_BYPASSRLS",
        "AUDIT_NOT_VALID_CONSTRAINT",
        "AUDIT_PARTITION_DIRECT_EXPOSURE",
        "AUDIT_PERMISSIVE_TRUE_POLICY",
        "AUDIT_PERMISSIVE_TRUE_SELECT_POLICY",
        "AUDIT_PUBLIC_SCHEMA_CREATE",
        "AUDIT_PUBLIC_TABLE_GRANT",
        "AUDIT_RLS_DISABLED",
        "AUDIT_RLS_NOT_FORCED",
        "AUDIT_RLS_NO_POLICIES",
        "AUDIT_ROLE_CAN_BYPASS_RLS",
        "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH",
        "AUDIT_SECURITY_DEFINER_PUBLIC_EXECUTE",
        "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN",
        "AUDIT_TABLE_REWRITE_RULE",
        "AUDIT_UNLOGGED_TABLE",
        "AUDIT_VIEW_SECURITY_DEFINER",
      ]);

      const failures: string[] = [];
      for (const d of before.diagnostics) {
        await db.query(d.remediationSql).catch((err: Error) => {
          failures.push(`${d.code} ${d.object}: ${d.remediationSql}\n  ${err.message}`);
        });
      }
      expect(failures).toEqual([]);

      const after = await audit(db);
      const cleared = before.diagnostics.filter((d) => d.code !== "AUDIT_RLS_NO_POLICIES");
      expect(
        cleared.filter((d) => find(after, d.code, d.object)).map((d) => d.remediationSql),
      ).toEqual([]);
      const keep = await db.query("SELECT 1 FROM public.keep");
      expect(keep.rows).toEqual([]);
    });
  });
});

describeAlone("revoking access", () => {
  const holds = async (db: PgDriver, role: string, table: string, privilege: string) =>
    (
      await db.query<{ readonly v: string }>("SELECT has_table_privilege($1, $2, $3)::text AS v", [
        role,
        table,
        privilege,
      ])
    ).rows[0]?.v === "true";

  it("revokes as the role that granted, and with what was passed on", async () => {
    await withDb("grantors", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.via (v int); CREATE TABLE public.chain (v int);
        GRANT INSERT, SELECT ON public.via TO ${OWNER} WITH GRANT OPTION;
        GRANT DELETE ON public.chain TO anon WITH GRANT OPTION;
        SET ROLE ${OWNER}; GRANT INSERT ON public.via TO ${GROUP} WITH GRANT OPTION;
        SET ROLE ${GROUP}; GRANT INSERT ON public.via TO anon;
        SET ROLE anon; GRANT DELETE ON public.chain TO ${WEB}; RESET ROLE;
      `);
      const before = await audit(db);
      const via = find(before, "AUDIT_ANON_WRITE_GRANT", "public.via");
      const chain = find(before, "AUDIT_ANON_WRITE_GRANT", "public.chain");
      expect(via?.remediationSql).toBe(
        `SET ROLE "${GROUP}"; REVOKE INSERT ON TABLE "public"."via" FROM "anon"; RESET ROLE;`,
      );
      expect(chain?.remediationSql).toBe(
        'REVOKE DELETE ON TABLE "public"."chain" FROM "anon" CASCADE;',
      );
      await db.query(via?.remediationSql ?? "");
      await db.query(chain?.remediationSql ?? "");
      expect(await holds(db, "anon", "public.via", "INSERT")).toBe(false);
      expect(await holds(db, GROUP, "public.via", "INSERT")).toBe(true);
      expect(await holds(db, "anon", "public.chain", "DELETE")).toBe(false);
      const after = await audit(db);
      expect(after.diagnostics.filter((d) => d.code === "AUDIT_ANON_WRITE_GRANT")).toEqual([]);
    });
  });

  it("names every way a role has a privilege, and says when there is none to revoke", async () => {
    await withDb("ways", async (db) => {
      await closeDefaults(db);
      const database = `${P}_ways`;
      await admin.query(`
        GRANT pg_write_all_data TO ${SNEAKY}; GRANT ${OWNER} TO ${REPORTS};
        ALTER DATABASE ${database} OWNER TO ${LOGIN_BYPASS}; ALTER ROLE ${LOGIN_BYPASS} NOBYPASSRLS;
      `);
      try {
        await db.query(`
          CREATE TABLE public.accounts (id int, balance int);
          ALTER TABLE public.accounts OWNER TO ${OWNER};
          GRANT SELECT ON public.accounts TO PUBLIC;
          GRANT UPDATE (id, balance) ON public.accounts TO ${GROUP};
          GRANT UPDATE ON public.accounts TO pg_database_owner;
        `);
        const sensitive = async () =>
          find(await audit(db), "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN", "public.accounts.balance");
        const before = await sensitive();
        for (const role of [SNEAKY, REPORTS, GROUP, WEB, LOGIN_BYPASS]) {
          expect(before?.message).toContain(role);
        }
        expect(before?.remediationSql).toContain(`-- No grant gives ${LOGIN_BYPASS} this access`);
        await db.query(before?.remediationSql ?? "");
        for (const role of [SNEAKY, REPORTS, GROUP]) {
          expect(await holds(db, role, "public.accounts", "UPDATE")).toBe(false);
        }
        // The other column's grant stays, and so does the grant to PUBLIC, which gives no UPDATE.
        const kept = await db.query<{ readonly v: string }>(
          "SELECT has_column_privilege($1, 'public.accounts', 'id', 'UPDATE')::text || has_table_privilege('public', 'public.accounts', 'SELECT')::text AS v",
          [GROUP],
        );
        expect(kept.rows[0]?.v).toBe("truetrue");
        expect((await sensitive())?.message).toMatch(new RegExp(`^${LOGIN_BYPASS} can UPDATE`));
      } finally {
        await admin.query(`
          ALTER DATABASE ${database} OWNER TO CURRENT_USER; ALTER ROLE ${LOGIN_BYPASS} BYPASSRLS;
          REVOKE pg_write_all_data FROM ${SNEAKY}; REVOKE ${OWNER} FROM ${REPORTS};
        `);
      }
    });
  });

  it("revokes a membership that was passed on, and follows only what SET ROLE needs", async () => {
    await withDb("memberships", async (db) => {
      await closeDefaults(db);
      await db.query("CREATE TABLE public.accounts (balance int)");
      const bypass = async (role: string) =>
        find(await audit(db, { trackedRoles: [role] }), "AUDIT_ROLE_CAN_BYPASS_RLS", role);
      try {
        await admin.query(`GRANT ${HIDDEN_BYPASS} TO ${REPORTS} WITH ADMIN OPTION`);
        await admin.query(`SET ROLE ${REPORTS}; GRANT ${HIDDEN_BYPASS} TO ${WEB}; RESET ROLE`);
        const reports = await bypass(REPORTS);
        expect(reports?.remediationSql.endsWith(" CASCADE;")).toBe(pg16);
        await admin.query(reports?.remediationSql ?? "");
        expect(await bypass(REPORTS)).toBeUndefined();
        await admin.query(`REVOKE ${HIDDEN_BYPASS} FROM ${WEB}`);

        // ADMIN that comes with a group is enough: the member can grant the role to itself.
        await admin.query(`GRANT ${HIDDEN_BYPASS} TO ${GROUP} WITH ADMIN OPTION`);
        const web = await bypass(WEB);
        expect(web?.remediationSql).toContain(`REVOKE "${GROUP}" FROM "${WEB}"`);
        await admin.query(`REVOKE ${HIDDEN_BYPASS} FROM ${GROUP}`);
        expect(await bypass(WEB)).toBeUndefined();

        if (pg16) {
          await admin.query(`GRANT ${HIDDEN_BYPASS} TO ${REPORTS} WITH INHERIT TRUE, SET FALSE`);
          expect(await as(db, REPORTS, "SELECT '' AS v", HIDDEN_BYPASS)).toBe("42501");
          expect(await bypass(REPORTS)).toBeUndefined();

          await admin.query(`GRANT pg_write_all_data TO ${SNEAKY} WITH INHERIT FALSE`);
          const balance = async () =>
            find(
              await audit(db, { trackedRoles: [SNEAKY] }),
              "AUDIT_SELF_UPDATABLE_SENSITIVE_COLUMN",
              "public.accounts.balance",
            );
          const bySetRole = await balance();
          expect(bySetRole?.message).toMatch(/^pg_write_all_data can UPDATE/);
          await db.query(bySetRole?.remediationSql ?? "");
          expect(await balance()).toBeUndefined();
        }
      } finally {
        await admin.query(
          `RESET ROLE; REVOKE pg_write_all_data FROM ${SNEAKY}; REVOKE ${HIDDEN_BYPASS} FROM ${GROUP}, ${WEB}, ${REPORTS} CASCADE`,
        );
      }
    });
  });
});

describeAlone("who can use what", () => {
  it("ignores PUBLIC and anon grants in a schema nobody audited can use", async () => {
    await withDb("unreachable", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE SCHEMA hidden;
        CREATE TABLE hidden.t (v int); ALTER TABLE hidden.t ENABLE ROW LEVEL SECURITY;
        CREATE TABLE hidden.plain (v int);
        CREATE TABLE hidden.parted (v int) PARTITION BY LIST (v);
        CREATE TABLE hidden.part PARTITION OF hidden.parted DEFAULT;
        CREATE VIEW hidden.view AS SELECT * FROM hidden.t;
        CREATE MATERIALIZED VIEW hidden.copy AS SELECT * FROM hidden.t;
        GRANT SELECT ON ALL TABLES IN SCHEMA hidden TO PUBLIC;
        GRANT INSERT ON hidden.plain TO anon;
      `);
      expect(await as(db, WEB, "SELECT 1 AS v FROM hidden.view")).toBe("42501");
      // anon is read, but not named as one of the application's roles.
      const report = await audit(db, { runtimeRoles: [WEB] });
      expect(report.errors).toEqual([]);
      expect(find(report, "AUDIT_PUBLIC_TABLE_GRANT", "hidden.part")?.severity).toBe("warning");
      expect(find(report, "AUDIT_ANON_WRITE_GRANT", "hidden.plain")?.message).toContain(
        'cannot use schema "hidden"',
      );

      await db.query(`GRANT USAGE ON SCHEMA hidden TO ${WEB}`);
      const opened = await audit(db, { runtimeRoles: [WEB] });
      expect(opened.errors.map((d) => `${d.code} ${d.object}`).sort()).toEqual([
        "AUDIT_MATVIEW_EXPOSES_RLS_TABLE hidden.copy",
        "AUDIT_PARTITION_DIRECT_EXPOSURE hidden.part",
        "AUDIT_PUBLIC_TABLE_GRANT hidden.parted",
        "AUDIT_PUBLIC_TABLE_GRANT hidden.plain",
        "AUDIT_PUBLIC_TABLE_GRANT hidden.t",
        "AUDIT_RLS_DISABLED hidden.parted",
        "AUDIT_RLS_DISABLED hidden.plain",
        "AUDIT_VIEW_SECURITY_DEFINER hidden.view",
      ]);
    });
  });

  it("judges only roles a session can be, and only grants that show or change rows", async () => {
    if (!pg16) return;
    await withDb("actors", async (db) => {
      await closeDefaults(db);
      await admin.query(`GRANT ${OWNER} TO ${REPORTS} WITH INHERIT TRUE, SET FALSE`);
      try {
        await db.query(`
          CREATE TABLE public.own (v text); ALTER TABLE public.own OWNER TO ${REPORTS};
          GRANT SELECT ON public.own TO ${OWNER}, pg_write_all_data;
          CREATE TABLE public.t (v text); ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
          CREATE MATERIALIZED VIEW public.copy AS SELECT * FROM public.t;
          CREATE VIEW public.view AS SELECT * FROM public.t;
          GRANT REFERENCES ON public.copy, public.view TO PUBLIC;
        `);
        expect(await as(db, REPORTS, "SELECT '' AS v", OWNER)).toBe("42501");
        expect((await audit(db, { trackedRoles: [REPORTS, WEB] })).errors).toEqual([]);

        await db.query(`GRANT SELECT ON public.own TO ${WEB}`);
        const opened = find(await audit(db), "AUDIT_RLS_DISABLED", "public.own");
        expect(opened?.message).toContain(`(accessible to: ${WEB})`);
      } finally {
        await admin.query(`REVOKE ${OWNER} FROM ${REPORTS}`);
      }
    });
  });

  it("does not take maintenance rights for access to rows", async () => {
    if (!pg18) return;
    await withDb("maintain", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.t (v text) PARTITION BY LIST (v);
        CREATE TABLE public.part PARTITION OF public.t DEFAULT;
        GRANT MAINTAIN ON public.t, public.part TO ${WEB};
      `);
      expect(await as(db, WEB, "SELECT v FROM public.part")).toBe("42501");
      expect((await audit(db, { trackedRoles: [WEB] })).errors).toEqual([]);
    });
  });

  it("finds rows that leave through a view of a materialized view", async () => {
    await withDb("copies", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.t (tenant int); INSERT INTO public.t VALUES (1), (2);
        ALTER TABLE public.t ENABLE ROW LEVEL SECURITY; ALTER TABLE public.t FORCE ROW LEVEL SECURITY;
        CREATE POLICY one ON public.t USING (tenant = 1);
        CREATE MATERIALIZED VIEW public.copy AS SELECT * FROM public.t;
        CREATE VIEW public.leak AS SELECT tenant AS v FROM public.copy;
        CREATE VIEW public.inner_invoker WITH (security_invoker) AS SELECT tenant AS v FROM public.t;
        CREATE VIEW public.over_invoker AS SELECT v FROM public.inner_invoker;
        GRANT SELECT ON public.t, public.leak, public.inner_invoker, public.over_invoker TO ${WEB};
      `);
      const rows = (view: string) =>
        as(db, WEB, `SELECT string_agg(v::text, '' ORDER BY v) AS v FROM public.${view}`);
      expect([await rows("leak"), await rows("over_invoker")]).toEqual(["12", "1"]);
      const report = await audit(db, { trackedRoles: [WEB] });
      expect(report.errors.map((d) => `${d.code} ${d.object}`)).toEqual([
        "AUDIT_VIEW_SECURITY_DEFINER public.leak",
      ]);
      expect(report.errors[0]?.message).toContain("public.t");
      await db.query(report.errors[0]?.remediationSql ?? "");
      expect(await rows("leak")).toBe("42501");
      expect((await audit(db, { trackedRoles: [WEB] })).ok).toBe(true);
    });
  });

  it("does not pass an application role that no policy limits", async () => {
    await withDb("named", async (db) => {
      await closeDefaults(db);
      const superuser = new URL(cluster.adminUrl).username;
      for (const role of [superuser, LOGIN_BYPASS, HIDDEN_BYPASS]) {
        const report = await audit(db, { runtimeRoles: [role] });
        expect(report.errors.map((d) => [d.code, d.object])).toEqual([
          ["AUDIT_RUNTIME_ROLE_BYPASSES_RLS", role],
        ]);
      }
      expect((await audit(db)).ok).toBe(true);
    });
  });

  it("counts what a login reaches with SET ROLE, and an administrator's reach only for BYPASSRLS", async () => {
    await withDb("set_role", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.t (v text); INSERT INTO public.t VALUES ('row');
        GRANT SELECT ON public.t TO ${STEP};
        CREATE TABLE public.unused (v text);
      `);
      // SET SESSION AUTHORIZATION, then SET ROLE: the login has no privilege of its own.
      if (pg16) expect(await as(db, WEB, "SELECT v FROM public.t")).toBe("42501");
      expect(await as(db, WEB, "SELECT v FROM public.t", STEP)).toBe("row");

      const byLogin = await audit(db, { trackedRoles: [WEB] });
      expect(byLogin.inspectedRoles).toEqual([GROUP, STEP, WEB].sort());
      expect(find(byLogin, "AUDIT_RLS_DISABLED", "public.t")).toMatchObject({
        severity: "error",
        message: expect.stringContaining(STEP),
      });
      expect(find(byLogin, "AUDIT_RLS_DISABLED", "public.unused")?.severity).toBe("warning");

      await admin.query(`GRANT ${STEP}, ${HIDDEN_BYPASS} TO ${ADMIN}`);
      const byAdmin = await audit(db, { trackedRoles: [ADMIN] });
      expect(byAdmin.inspectedRoles).toEqual([ADMIN]);
      const bypass = find(byAdmin, "AUDIT_ROLE_CAN_BYPASS_RLS", ADMIN);
      expect(bypass?.message).toContain(HIDDEN_BYPASS);
      await admin.query(bypass?.remediationSql ?? "");
      expect(
        find(await audit(db, { trackedRoles: [ADMIN] }), "AUDIT_ROLE_CAN_BYPASS_RLS", ADMIN),
      ).toBeUndefined();
    });
  });

  it("does not count a table's owner, a superuser, or a role that cannot use the schema", async () => {
    await withDb("owner", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.mine (balance int); ALTER TABLE public.mine OWNER TO ${WEB};
        CREATE SCHEMA hidden;
        CREATE TABLE hidden.t (v text); GRANT SELECT ON hidden.t TO ${GROUP};
        CREATE TABLE hidden.p (v text); GRANT SELECT ON hidden.p TO PUBLIC;
        CREATE TABLE public.idle (v text);
        CREATE TABLE public.definer_only (v text); GRANT SELECT ON public.definer_only TO ${OWNER};
      `);
      expect(await as(db, WEB, "SELECT v FROM hidden.t")).toBe("42501");
      const report = await audit(db, { trackedRoles: [WEB] });
      expect(find(report, "AUDIT_RLS_DISABLED", "public.mine")?.severity).toBe("warning");
      expect(find(report, "AUDIT_RLS_DISABLED", "hidden.t")?.severity).toBe("warning");
      expect(find(report, "AUDIT_PUBLIC_TABLE_GRANT", "hidden.p")?.severity).toBe("warning");
      expect(report.diagnostics.filter((d) => d.code.includes("SENSITIVE"))).toEqual([]);

      // A role that no login can act as is used only through its SECURITY DEFINER functions.
      const definerOnly = async () =>
        find(await audit(db), "AUDIT_RLS_DISABLED", "public.definer_only")?.severity;
      expect(await definerOnly()).toBe("warning");
      await admin.query(`GRANT ${OWNER} TO ${SNEAKY}`);
      expect(await definerOnly()).toBe("error");
      await admin.query(`REVOKE ${OWNER} FROM ${SNEAKY}`);

      const superuser = new URL(cluster.adminUrl).username;
      const bySuperuser = await audit(db, { trackedRoles: [superuser], runtimeRoles: [superuser] });
      expect(find(bySuperuser, "AUDIT_RLS_DISABLED", "public.idle")?.severity).toBe("warning");

      await db.query(`GRANT USAGE ON SCHEMA hidden TO ${STEP}`);
      const opened = await audit(db, { trackedRoles: [WEB] });
      expect(find(opened, "AUDIT_PUBLIC_TABLE_GRANT", "hidden.p")?.severity).toBe("error");
      // From 16 on, the schema comes only with SET ROLE, which leaves the table grant behind.
      const reads = (await as(db, WEB, "SELECT v FROM hidden.t")) !== "42501";
      expect(reads).toBe(!pg16);
      expect(find(opened, "AUDIT_RLS_DISABLED", "hidden.t")?.severity).toBe(
        reads ? "error" : "warning",
      );
    });
  });

  it("accepts an open policy that a restrictive policy limits for the same rows and roles", async () => {
    await withDb("restrictive", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.t (tenant int); INSERT INTO public.t VALUES (1), (2);
        ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.t FORCE ROW LEVEL SECURITY;
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.t TO ${GROUP};
        CREATE POLICY path ON public.t TO ${GROUP} USING (true);
        CREATE POLICY ceiling ON public.t AS RESTRICTIVE FOR SELECT TO ${GROUP} USING (tenant = 1);
      `);
      const sees = () => as(db, WEB, "SELECT string_agg(tenant::text, '') AS v FROM public.t");
      const open = async () =>
        (await audit(db, { trackedRoles: [WEB] })).diagnostics
          .filter((d) => d.object === "public.t.path")
          .map((d) => `${d.severity} ${/limit (.*) for/.exec(d.message)?.[1]}`);
      expect(await sees()).toBe("1");
      expect(await open()).toEqual(["error INSERT, UPDATE, DELETE"]);

      await db.query("DROP POLICY ceiling ON public.t");
      await db.query(
        `CREATE POLICY ceiling ON public.t AS RESTRICTIVE TO ${GROUP} USING (tenant = 1)`,
      );
      expect(await open()).toEqual([]);

      // A ceiling for one role leaves an open policy for PUBLIC open to every other user.
      await db.query(`
        DROP POLICY path ON public.t; CREATE POLICY path ON public.t FOR SELECT USING (true);
      `);
      expect(await open()).toEqual([]);
      await db.query(`GRANT SELECT ON public.t TO ${STEP}`);
      expect(
        await as(db, WEB, "SELECT string_agg(tenant::text, '') AS v FROM public.t", STEP),
      ).toBe("12");
      expect(await open()).toEqual(["warning SELECT"]);
    });
  });

  it("reports a view only where its owner reads around row-level security", async () => {
    await withDb("views", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.t (tenant int); INSERT INTO public.t VALUES (1), (2);
        ALTER TABLE public.t ENABLE ROW LEVEL SECURITY;
        CREATE POLICY one ON public.t USING (tenant = 1);
        GRANT SELECT ON public.t TO ${WEB}, ${OWNER};
        CREATE TABLE public.plain (v int);
        CREATE VIEW public.bypassing AS SELECT tenant AS v FROM public.t;
        CREATE VIEW public.invoker WITH (security_invoker = yes) AS SELECT tenant AS v FROM public.t;
        CREATE VIEW public.wrapped WITH (security_invoker) AS SELECT v FROM public.bypassing;
        CREATE VIEW public.off WITH (security_invoker = of) AS SELECT tenant AS v FROM public.t;
        CREATE VIEW public.held AS SELECT tenant AS v FROM public.t;
        ALTER VIEW public.held OWNER TO ${OWNER};
        CREATE VIEW public.no_rls AS SELECT v FROM public.plain;
        GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${WEB};
      `);
      const flagged = async (options?: AuditLiveDatabaseOptions) =>
        (await audit(db, { trackedRoles: [WEB, OWNER, "postgres"], ...options })).diagnostics
          .filter((d) => d.code === "AUDIT_VIEW_SECURITY_DEFINER")
          .map((d) => d.object);
      const leaks: string[] = [];
      for (const v of ["bypassing", "invoker", "wrapped", "off", "held"]) {
        const rows = await as(db, WEB, `SELECT string_agg(v::text, '') AS v FROM public.${v}`);
        if (rows === "12") leaks.push(`public.${v}`);
      }
      expect(leaks).toEqual(["public.bypassing", "public.wrapped", "public.off"]);
      // `wrapped` leaks only through `bypassing`, where the fix belongs.
      expect(await flagged()).toEqual(["public.bypassing", "public.off"]);
      expect(await flagged({ preset: "supabase" })).toEqual([
        "public.bypassing",
        "public.held",
        "public.no_rls",
        "public.off",
      ]);
    });
  });

  it("tells anon's grants that RLS denies from those that work", async () => {
    await withDb("anon", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.denied (v int); ALTER TABLE public.denied ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own ON public.denied TO ${WEB} USING (v = 1);
        CREATE TABLE public.allowed (v int); ALTER TABLE public.allowed ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own ON public.allowed FOR INSERT TO anon WITH CHECK (v = 1);
        GRANT INSERT, UPDATE, DELETE, TRUNCATE ON public.denied, public.allowed TO anon;
      `);
      expect(await as(db, "anon", "INSERT INTO public.denied VALUES (1) RETURNING ''")).toBe(
        "42501",
      );
      const report = await audit(db);
      expect(find(report, "AUDIT_ANON_WRITE_GRANT", "public.denied")).toMatchObject({
        severity: "warning",
        message: expect.stringContaining("TRUNCATE ignores RLS"),
      });
      expect(find(report, "AUDIT_ANON_WRITE_GRANT", "public.allowed")?.severity).toBe("error");
    });
  });

  it("reports a pinned search_path that a temporary table can shadow", async () => {
    await withDb("temp", async (db) => {
      await db.query(`
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        CREATE TABLE public.admins (name text); INSERT INTO public.admins VALUES ('real');
        CREATE FUNCTION public.who() RETURNS text LANGUAGE sql SECURITY DEFINER
          SET search_path = public AS 'SELECT name FROM admins';
        CREATE FUNCTION public.empty_path() RETURNS text LANGUAGE sql SECURITY DEFINER
          SET search_path = '' AS 'SELECT name FROM public.admins';
        REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.who() TO ${WEB};
      `);
      const attack = async () => {
        const conn = await db.connect();
        try {
          await conn.query(`BEGIN; SET LOCAL SESSION AUTHORIZATION ${WEB};
            CREATE TEMP TABLE admins (name text); INSERT INTO pg_temp.admins VALUES ('forged');
            GRANT SELECT ON pg_temp.admins TO PUBLIC`);
          return (await conn.query<{ readonly v: string }>("SELECT public.who() AS v")).rows[0]?.v;
        } finally {
          await conn.query("ROLLBACK");
          conn.release();
        }
      };
      expect(await attack()).toBe("forged");
      const report = await audit(db);
      const paths = report.diagnostics.filter((d) => d.code.endsWith("MUTABLE_SEARCH_PATH"));
      expect(paths.map((d) => d.object)).toEqual(["public.who()"]);
      expect(
        report.diagnostics.find((d) => d.code === "AUDIT_DATABASE_PUBLIC_TEMP")?.message,
      ).toContain("2 SECURITY DEFINER functions pin");

      await db.query(paths[0]?.remediationSql ?? "");
      expect(await attack()).toBe("real");
      expect(
        find(await audit(db), "AUDIT_SECURITY_DEFINER_MUTABLE_SEARCH_PATH", "public.who()"),
      ).toBeUndefined();
    });
  });

  it("leaves an extension's own tables alone and skips a bare name only in public", async () => {
    await withDb("scope", async (db) => {
      await closeDefaults(db);
      await db.query(`
        CREATE TABLE public.ext (v int); ALTER TABLE public.ext ADD CONSTRAINT c CHECK (v > 0) NOT VALID;
        CREATE RULE r AS ON DELETE TO public.ext DO INSTEAD NOTHING;
        ALTER EXTENSION plpgsql ADD TABLE public.ext;
        CREATE SCHEMA other;
        CREATE TABLE public.skipped (v int); CREATE TABLE other.skipped (v int);
      `);
      const report = await audit(db, { ignoreTables: ["skipped"] });
      expect(report.diagnostics.map((d) => d.object)).not.toContain("public.skipped");
      expect(find(report, "AUDIT_RLS_DISABLED", "other.skipped")).toBeDefined();
      expect(report.diagnostics.filter((d) => d.object.startsWith("public.ext"))).toEqual([]);
    });
  });
});

describeAlone("roles named on the command line", () => {
  it("points to JSON for SQL that text output has to escape", async () => {
    await withDb("escaped", async (db, url) => {
      await closeDefaults(db);
      await db.query(
        "CREATE TABLE public.t (v text); ALTER TABLE public.t ADD CONSTRAINT c CHECK (v <> E'a\\rb') NOT VALID",
      );
      if (pg18) await db.query("ALTER TABLE public.t ADD CHECK (v <> E'c\\rd') NOT ENFORCED");
      let output = "";
      const io = { stdout: (chunk: string) => (output += chunk), stderr: () => {}, env: {} };
      await runCli(["audit", "--url", url, "--tracked-roles", WEB], io);
      expect(output).not.toContain("\r");
      expect(output.includes("run it from --json output")).toBe(pg18);
    });
  });

  it("refuses a role that does not exist, and says when no application role was inspected", async () => {
    await withDb("roles", async (db, url) => {
      await closeDefaults(db);
      let output = "";
      const io = {
        stdout: (chunk: string) => {
          output += chunk;
        },
        stderr: (chunk: string) => {
          output += chunk;
        },
        env: {},
      };
      const run = async (...args: string[]) => {
        output = "";
        return runCli(["audit", "--url", url, ...args], io);
      };
      for (const flag of ["--runtime-roles", "--tracked-roles"]) {
        expect(await run(flag, `${WEB},no_such_role`)).toBe(2);
        expect(output).toContain('"no_such_role"');
      }
      expect(await run("--tracked-roles", OWNER, "--fail-on", "warning")).toBe(1);
      expect(output).toContain("AUDIT_NO_RUNTIME_ROLES");
      expect(output).toContain("roles inspected: none");
      expect(await run("--tracked-roles", WEB, "--fail-on", "warning")).toBe(0);
      expect(output).toContain(`roles inspected: ${[GROUP, STEP, WEB].sort().join(", ")}`);
    });
  });
});

describeAlone("pgcanon's own secret tables", () => {
  const SECRET = "app._scope_secret";

  it("reports each break of their custody with the SQL that restores it", async () => {
    await withDb("custody", async (db) => {
      const bootstrap = emitBootstrapSql({ includeSystemTables: false, pinRoleSettings: false });
      await db.query(bootstrap);
      const options = { trackedRoles: ["app_web", "invariant_owner", "audit_writer", WEB, OWNER] };
      const custody = async () =>
        (await audit(db, options)).diagnostics.filter((d) => d.object.startsWith("app._"));
      expect(await custody()).toEqual([]);

      await db.query(`
        CREATE FUNCTION public.copy_out() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
        CREATE TRIGGER copy_out AFTER UPDATE ON ${SECRET} FOR EACH ROW EXECUTE FUNCTION public.copy_out();
        CREATE POLICY show ON ${SECRET} USING (true);
        GRANT SELECT ON ${SECRET} TO ${WEB}, PUBLIC;
        ALTER TABLE ${SECRET} FORCE ROW LEVEL SECURITY;
        ALTER TABLE app._system_audit_secret DISABLE ROW LEVEL SECURITY;
        ALTER TABLE app._system_audit_secret OWNER TO ${OWNER};
      `);
      const hooks = (await verifyRuntimeContract(db)).diagnostics.filter((d) =>
        d.message.includes("can copy the secret out"),
      );
      expect(hooks.map((d) => [d.code, d.remediationSql])).toEqual([
        ["KERNEL_SECRET_TABLE_EXPOSED", `DROP TRIGGER "copy_out" ON ${SECRET};`],
      ]);

      const broken = await custody();
      expect(new Set(broken.map((d) => d.code))).toEqual(new Set(["AUDIT_PGCANON_SECRET_TABLE"]));
      expect(broken.map((d) => d.severity)).toEqual(broken.map(() => "error"));
      expect(broken).toHaveLength(6);
      for (const d of broken) await db.query(d.remediationSql);
      expect(await custody()).toEqual([]);

      await admin.query(`GRANT invariant_owner TO ${OWNER}; GRANT ${OWNER} TO ${WEB}`);
      try {
        const member = await custody();
        expect(member.map((d) => [d.severity, d.object])).toEqual([["error", SECRET]]);
        await admin.query(member[0]?.remediationSql ?? "");
        expect(await custody()).toEqual([]);
      } finally {
        await admin.query(`REVOKE invariant_owner FROM ${OWNER}; REVOKE ${OWNER} FROM ${WEB}`);
      }
      // The scope functions still work on what the suggestions left.
      await db.query("SELECT app._rotate_web_scope_secret()");
    });
  });
});
