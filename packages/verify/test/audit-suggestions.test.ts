/**
 * Core invariant: every SQL statement `pgcanon audit` prints runs on a real server exactly as
 * printed and clears the finding it was printed for, and the audit judges access the way
 * PostgreSQL grants it: through groups, `SET ROLE`, predefined roles, owners and views.
 */

import { createPgDriver, type PgDriver } from "@pgcanon/core";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { runCli } from "../src/cli.js";
import {
  type AuditLiveDatabaseOptions,
  type AuditReport,
  auditLiveDatabase,
  emitBootstrapSql,
  type VerifyDiagnostic,
  verifyRuntimeContract,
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

let admin: PgDriver;
let pg16: boolean;
let pg18: boolean;

beforeAll(async () => {
  const cfg = inject("pgTestConfig");
  pg16 = cfg.serverVersionNum >= 160000;
  pg18 = cfg.serverVersionNum >= 180000;
  admin = createPgDriver({ connectionString: cfg.adminUrl, max: 1 });
  await admin.query(`
    DO $$ BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN END $$;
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
  await admin.query(`DROP ROLE IF EXISTS ${ROLES.join(", ")}`);
  await admin.close();
});

async function withDb(name: string, fn: (db: PgDriver, url: string) => Promise<void>) {
  const database = `${P}_${name}`;
  await admin.query(`CREATE DATABASE ${database}`);
  const url = new URL(inject("pgTestConfig").adminUrl);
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
  CREATE UNLOGGED TABLE public.cache (id int);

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
  CREATE VIEW public.v_outer WITH (security_invoker = on) AS SELECT * FROM public.v_wallets;
  GRANT SELECT ON public.v_outer TO ${GROUP};
  CREATE MATERIALIZED VIEW public.mv_wallets AS SELECT * FROM public.wallets;
  GRANT SELECT ON public.mv_wallets TO ${GROUP};
  CREATE MATERIALIZED VIEW public.mv_reports AS SELECT * FROM public.events_bare;

  CREATE FUNCTION public.unpinned(int) RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
  CREATE PROCEDURE public.proc(IN a int, INOUT b text) LANGUAGE sql SECURITY DEFINER AS 'SELECT b';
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

describe("suggested SQL", () => {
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

describe("who can use what", () => {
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

      const superuser = new URL(inject("pgTestConfig").adminUrl).username;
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

describe("roles named on the command line", () => {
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

describe("pgcanon's own secret tables", () => {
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
