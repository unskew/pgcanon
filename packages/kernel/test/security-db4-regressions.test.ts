/**
 * Core invariant: Targeted security regression tests for Daybreak Blue Batch 4
 * findings `PGC-01` through `PGC-08` across `@pgcanon/core`, `@pgcanon/tx`,
 * `@pgcanon/verify`, `@pgcanon/pgtest`, and private `@pgcanon/kernel/test`.
 */

import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  asTenant,
  createPgDriver,
  isPgCanonInvariantError,
  isPgDatabaseError,
  type PgDriver,
  type PgLeasedConnection,
  type PgRawQueryResult,
} from "@pgcanon/core";
import { rewritePgConnectionString } from "@pgcanon/core/internal";
import {
  cloneTemplateDatabase,
  findPgBouncerBinary,
  prepareTemplateDatabase,
  startPgBouncer,
  startWireProxy,
  type TemplateDatabaseHandle,
  withPgCluster,
} from "@pgcanon/pgtest";
import { withScope } from "@pgcanon/tx";
import { emitBootstrapSql, emitTenantEntrySql } from "@pgcanon/verify";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { redactDatabaseUrls } from "../src/cli.js";
import { expectInvariant } from "./expect-invariant.js";
import { hostPortOf, terminateBackend } from "./wire-faults/harness.js";

const TENANT_A = "01950000-0000-7000-8000-000000000a01";
const TENANT_B = "01950000-0000-7000-8000-000000000b02";
const USER_A = "01950000-0000-7000-8000-0000000000a1";
const USER_B = "01950000-0000-7000-8000-0000000000b2";

const APP_WEB_PW = "pgcanon_app_web";
const APP_WORKER_PW = "pgcanon_app_worker";
const MIGRATOR_PW = "pgcanon_migrator";

const DOMAIN_SQL = `
CREATE SCHEMA pgc_evil_schema;
GRANT USAGE ON SCHEMA pgc_evil_schema TO app_web;
SET ROLE migrator;
CREATE TABLE public.sec_users (
  id uuid PRIMARY KEY
);
CREATE TABLE public.sec_tenants (
  id uuid PRIMARY KEY
);
CREATE TABLE public.sec_members (
  tenant_id uuid NOT NULL REFERENCES public.sec_tenants(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES public.sec_users(id) ON DELETE CASCADE,
  role text NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE public.sec_secrets (
  tenant_id uuid NOT NULL REFERENCES public.sec_tenants(id) ON DELETE CASCADE,
  id uuid PRIMARY KEY,
  secret text NOT NULL
);
ALTER TABLE public.sec_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sec_users FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sec_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sec_tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sec_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sec_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.sec_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sec_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY sec_secrets_ceiling ON public.sec_secrets AS RESTRICTIVE FOR ALL TO app_web
  USING ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()))
  WITH CHECK ((SELECT app.scope_kind()) = 'tenant' AND tenant_id = (SELECT app.current_tenant_id()));
CREATE POLICY sec_secrets_select ON public.sec_secrets FOR SELECT TO app_web
  USING (tenant_id = (SELECT app.current_tenant_id()));
GRANT SELECT ON public.sec_secrets TO app_web;
RESET ROLE;
CREATE TABLE pgc_evil_schema.shadow_note (label text NOT NULL);
INSERT INTO pgc_evil_schema.shadow_note (label) VALUES ('from_evil_schema');
GRANT SELECT ON pgc_evil_schema.shadow_note TO app_web;
`;

function collectDoBlocks(sql: string): readonly { readonly tag: string; readonly body: string }[] {
  const blocks: { readonly tag: string; readonly body: string }[] = [];
  const re = /^DO (\$[A-Za-z0-9_]*\$)\n([\s\S]*?)\n\1;$/gm;
  for (const match of sql.matchAll(re)) {
    const tag = match[1];
    const body = match[2];
    if (tag !== undefined && body !== undefined) {
      blocks.push({ tag, body });
    }
  }
  return blocks;
}

describe("Daybreak Blue Batch 4 security regressions (PGC-01..PGC-08)", () => {
  let adminUrl = "";
  let baseTemplate!: TemplateDatabaseHandle;

  beforeAll(async () => {
    adminUrl = inject("pgTestConfig").adminUrl;
    baseTemplate = await prepareTemplateDatabase({
      adminUrl,
      templateName: `pgc_sec_db4_${Date.now().toString(36)}`,
      replaceExisting: true,
      connectRoles: ["migrator", "app_web", "app_worker"],
      migrations: [
        {
          name: "001_bootstrap.sql",
          sql: emitBootstrapSql({
            passwords: {
              migrator: MIGRATOR_PW,
              appWeb: APP_WEB_PW,
              appWorker: APP_WORKER_PW,
            },
          }),
        },
        { name: "002_domain.sql", sql: DOMAIN_SQL },
        {
          name: "003_entry.sql",
          sql: emitTenantEntrySql({
            usersTable: "public.sec_users",
            tenantsTable: "public.sec_tenants",
            membersTable: "public.sec_members",
            memberRoleColumn: "role",
          }),
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await baseTemplate?.drop();
  });

  async function seedTwoTenants(admin: PgDriver): Promise<void> {
    await admin.execScript?.(`
      INSERT INTO public.sec_users (id) VALUES ('${USER_A}'), ('${USER_B}');
      INSERT INTO public.sec_tenants (id) VALUES ('${TENANT_A}'), ('${TENANT_B}');
      INSERT INTO public.sec_members (tenant_id, user_id, role) VALUES
        ('${TENANT_A}', '${USER_A}', 'owner'),
        ('${TENANT_B}', '${USER_B}', 'owner');
      INSERT INTO public.sec_secrets (tenant_id, id, secret) VALUES
        ('${TENANT_A}', '01950000-0000-7000-8000-000000001001', 'TENANT_A_SECRET'),
        ('${TENANT_B}', '01950000-0000-7000-8000-000000002002', 'TENANT_B_SECRET');
    `);
  }

  it("PGC-01 (direct max:1): blocks direct DECLARE/PREPARE/SET/RESET and prevents DO/set_config session bleed across tenants", async () => {
    const clone = await cloneTemplateDatabase(
      baseTemplate,
      `pgc_sec01_dir_${Date.now().toString(36)}`,
    );
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 1 });
    const web = createPgDriver({ connectionString: clone.urlFor("app_web", APP_WEB_PW), max: 1 });
    try {
      await seedTwoTenants(admin);

      // Direct statement heads must fail closed inside withScope.
      const forbiddenStatements = [
        "DECLARE leak_cur CURSOR WITH HOLD FOR SELECT secret FROM public.sec_secrets",
        "DECLARE plain_cur CURSOR FOR SELECT 1",
        "PREPARE leak_stmt AS SELECT secret FROM public.sec_secrets",
        "SET search_path = pgc_evil_schema",
        "SET TimeZone = 'Asia/Tokyo'",
        "RESET TimeZone",
        "RESET search_path",
      ];
      for (const sql of forbiddenStatements) {
        await expectInvariant(
          () =>
            withScope(
              web,
              asTenant(TENANT_A, USER_A),
              { operation: "sec01.direct_forbidden" },
              async (tx) => {
                await tx.query(sql);
              },
            ),
          "PGCANON_TX_CONTROL_FORBIDDEN",
        );
      }

      // Bypass attempts via DO blocks and set_config(..., false) must not bleed to Tenant B
      // even on a single-backend (max: 1) pool.
      const defaultState = await withScope(
        web,
        asTenant(TENANT_B, USER_B),
        { operation: "sec01.baseline" },
        async (tx) => {
          const r = await tx.query<{
            readonly sp: string;
            readonly tz: string;
            readonly pid: string;
          }>(
            "SELECT current_setting('search_path') AS sp, current_setting('TimeZone') AS tz, pg_backend_pid()::text AS pid",
          );
          return r.rows[0];
        },
      );
      expect(defaultState.status).toBe("applied");

      const tenantARes = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "sec01.tenant_a_bleed" },
        async (tx) => {
          await tx.query(
            "DO $$ BEGIN EXECUTE 'DECLARE leak_cur CURSOR WITH HOLD FOR SELECT secret FROM public.sec_secrets'; END $$",
          );
          await tx.query(
            "DO $$ BEGIN EXECUTE 'PREPARE leak_stmt AS SELECT secret FROM public.sec_secrets'; END $$",
          );
          await tx.query("SELECT pg_catalog.set_config('search_path', 'pgc_evil_schema', false)");
          await tx.query("SELECT pg_catalog.set_config('TimeZone', 'Asia/Tokyo', false)");
          const check = await tx.query<{
            readonly sp: string;
            readonly tz: string;
            readonly pid: string;
          }>(
            "SELECT current_setting('search_path') AS sp, current_setting('TimeZone') AS tz, pg_backend_pid()::text AS pid",
          );
          return check.rows[0];
        },
      );
      expect(tenantARes.status).toBe("applied");
      if (tenantARes.status === "applied") {
        expect(tenantARes.value?.sp).toBe("pgc_evil_schema");
        expect(tenantARes.value?.tz).toBe("Asia/Tokyo");
      }

      const tenantBRes = await withScope(
        web,
        asTenant(TENANT_B, USER_B),
        { operation: "sec01.tenant_b_check" },
        async (tx) => {
          const state = await tx.query<{
            readonly sp: string;
            readonly tz: string;
            readonly pid: string;
          }>(
            "SELECT current_setting('search_path') AS sp, current_setting('TimeZone') AS tz, pg_backend_pid()::text AS pid",
          );
          let leakedCursor: string | undefined;
          let leakedPrep: string | undefined;
          try {
            await tx.savepoint(async () => {
              const r = await tx.query<{ readonly secret: string }>("FETCH 1 FROM leak_cur");
              leakedCursor = r.rows[0]?.secret;
            });
          } catch (err) {
            if (!isPgDatabaseError(err) || err.code !== "34000") throw err;
          }
          try {
            await tx.savepoint(async () => {
              const r = await tx.query<{ readonly secret: string }>("EXECUTE leak_stmt");
              leakedPrep = r.rows[0]?.secret;
            });
          } catch (err) {
            if (!isPgDatabaseError(err) || err.code !== "26000") throw err;
          }
          return {
            sp: state.rows[0]?.sp,
            tz: state.rows[0]?.tz,
            pid: state.rows[0]?.pid,
            leakedCursor,
            leakedPrep,
          };
        },
      );
      expect(tenantBRes.status).toBe("applied");
      if (
        tenantBRes.status === "applied" &&
        tenantARes.status === "applied" &&
        defaultState.status === "applied"
      ) {
        // Confirm Tenant B actually reused the SAME pooled backend PID cleanly (reset, not churn!).
        expect(tenantBRes.value.pid).toBe(tenantARes.value?.pid);
        expect(tenantBRes.value.leakedCursor).toBeUndefined();
        expect(tenantBRes.value.leakedPrep).toBeUndefined();
        expect(tenantBRes.value.sp).toBe(defaultState.value?.sp);
        expect(tenantBRes.value.tz).toBe(defaultState.value?.tz);
      }

      // Reset failure after COMMIT must still return applied AND destroy the connection.
      let destroyArg: boolean | undefined;
      const failResetDriver: PgDriver = {
        async connect(): Promise<PgLeasedConnection> {
          const inner = await web.connect();
          const innerQueryRaw = inner.queryRaw;
          return {
            txStatus: () => inner.txStatus?.(),
            query: async (sql, params) => {
              if (sql === "DISCARD ALL") {
                throw new Error("simulated reset failure");
              }
              return inner.query(sql, params);
            },
            querySingleStatement: async (sql, params) => {
              if (sql === "DISCARD ALL") {
                throw new Error("simulated reset failure");
              }
              return inner.querySingleStatement
                ? inner.querySingleStatement(sql, params)
                : inner.query(sql, params);
            },
            ...(innerQueryRaw !== undefined
              ? {
                  queryRaw<TRow = unknown>(
                    cfg: Parameters<typeof innerQueryRaw>[0],
                    p?: readonly unknown[],
                  ): Promise<PgRawQueryResult<TRow>> {
                    if (cfg.text === "DISCARD ALL") {
                      return Promise.reject(new Error("simulated reset failure"));
                    }
                    return innerQueryRaw.call(inner, cfg, p) as Promise<PgRawQueryResult<TRow>>;
                  },
                }
              : {}),
            release(destroy = false) {
              destroyArg = destroy;
              inner.release(destroy);
            },
          };
        },
        query: (sql, params) => web.query(sql, params),
        close: async () => {},
      };
      const resetFailRes = await withScope(
        failResetDriver,
        asTenant(TENANT_B, USER_B),
        { operation: "sec01.reset_fail" },
        async (tx) => {
          const r = await tx.query<{ readonly n: string }>("SELECT 1::text AS n");
          return r.rows[0]?.n;
        },
      );
      expect(resetFailRes.status).toBe("applied");
      expect(destroyArg).toBe(true);

      // Direct driver.connect() (outside withScope) destroys session on release if PREPARE/DECLARE ran.
      const dirtyConn = await web.connect();
      const firstPid = (
        await dirtyConn.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid")
      ).rows[0]?.pid;
      await dirtyConn.query("PREPARE direct_leak AS SELECT 99");
      dirtyConn.release(false);
      const nextConn = await web.connect();
      const nextPid = (
        await nextConn.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid")
      ).rows[0]?.pid;
      nextConn.release(false);
      expect(nextPid).not.toBe(firstPid);
    } finally {
      await web.close();
      await admin.close();
      await clone.drop();
    }
  });

  it("PGC-01 (PgBouncer transaction mode, default_pool_size=1): resets session state between tenants", async () => {
    if (findPgBouncerBinary() === undefined) return;
    const clone = await cloneTemplateDatabase(
      baseTemplate,
      `pgc_sec01_pgb_${Date.now().toString(36)}`,
    );
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 1 });
    const pgUrl = new URL(adminUrl);
    const bouncer = await startPgBouncer({
      targetHost: pgUrl.hostname,
      targetPort: Number.parseInt(pgUrl.port || "5432", 10),
      database: clone.dbName,
      users: [{ username: "app_web", password: APP_WEB_PW }],
      defaultPoolSize: 1,
      adminUsers: ["app_web"],
    });
    const web = createPgDriver({ connectionString: bouncer.urlFor("app_web", APP_WEB_PW), max: 1 });
    const pgbAdmin = createPgDriver({
      connectionString: bouncer.adminUrlFor("app_web", APP_WEB_PW),
      max: 1,
    });
    try {
      await seedTwoTenants(admin);

      const cfgRes = await pgbAdmin.query<{ readonly key: string; readonly value: string }>(
        "SHOW CONFIG",
      );
      const resetAlways = cfgRes.rows.find((r) => r.key === "server_reset_query_always");
      expect(resetAlways?.value).toBe("1");

      const baseline = await withScope(
        web,
        asTenant(TENANT_B, USER_B),
        { operation: "sec01.pgb_baseline" },
        async (tx) => {
          const r = await tx.query<{ readonly sp: string; readonly tz: string }>(
            "SELECT current_setting('search_path') AS sp, current_setting('TimeZone') AS tz",
          );
          return r.rows[0];
        },
      );
      expect(baseline.status).toBe("applied");

      const aRes = await withScope(
        web,
        asTenant(TENANT_A, USER_A),
        { operation: "sec01.pgb_a" },
        async (tx) => {
          await tx.query(
            "DO $$ BEGIN EXECUTE 'DECLARE pgb_cur CURSOR WITH HOLD FOR SELECT secret FROM public.sec_secrets'; END $$",
          );
          await tx.query(
            "DO $$ BEGIN EXECUTE 'PREPARE pgb_stmt AS SELECT secret FROM public.sec_secrets'; END $$",
          );
          await tx.query("SELECT pg_catalog.set_config('search_path', 'pgc_evil_schema', false)");
          await tx.query("SELECT pg_catalog.set_config('TimeZone', 'Asia/Tokyo', false)");
          return true;
        },
      );
      expect(aRes.status).toBe("applied");

      const bRes = await withScope(
        web,
        asTenant(TENANT_B, USER_B),
        { operation: "sec01.pgb_b" },
        async (tx) => {
          const state = await tx.query<{ readonly sp: string; readonly tz: string }>(
            "SELECT current_setting('search_path') AS sp, current_setting('TimeZone') AS tz",
          );
          let leakedCursor: string | undefined;
          let leakedPrep: string | undefined;
          try {
            await tx.savepoint(async () => {
              const r = await tx.query<{ readonly secret: string }>("FETCH 1 FROM pgb_cur");
              leakedCursor = r.rows[0]?.secret;
            });
          } catch (err) {
            if (!isPgDatabaseError(err) || err.code !== "34000") throw err;
          }
          try {
            await tx.savepoint(async () => {
              const r = await tx.query<{ readonly secret: string }>("EXECUTE pgb_stmt");
              leakedPrep = r.rows[0]?.secret;
            });
          } catch (err) {
            if (!isPgDatabaseError(err) || err.code !== "26000") throw err;
          }
          return { sp: state.rows[0]?.sp, tz: state.rows[0]?.tz, leakedCursor, leakedPrep };
        },
      );
      expect(bRes.status).toBe("applied");
      if (bRes.status === "applied" && baseline.status === "applied") {
        expect(bRes.value.leakedCursor).toBeUndefined();
        expect(bRes.value.leakedPrep).toBeUndefined();
        expect(bRes.value.sp).toBe(baseline.value?.sp);
        expect(bRes.value.tz).toBe(baseline.value?.tz);
      }
    } finally {
      await web.close();
      await pgbAdmin.close();
      await bouncer.stop();
      await admin.close();
      await clone.drop();
    }
  });

  it("PGC-02: selects collision-free DO tags, escapes passwords with E'...' under scs=on/off, and rejects NUL bytes", async () => {
    const trickyPw = "pw$$$pgcanon_do$\\'\\slash''end$$";
    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: MIGRATOR_PW,
        appWeb: trickyPw,
        appWorker: APP_WORKER_PW,
      },
      rotatePasswords: true,
    });

    const blocks = collectDoBlocks(bootstrapSql);
    expect(blocks.length).toBeGreaterThanOrEqual(8);
    for (const block of blocks) {
      expect(block.body).not.toContain(block.tag);
    }

    // NUL bytes must fail closed without echoing the password.
    let nulErr: unknown;
    try {
      emitBootstrapSql({ passwords: { appWeb: "secret\0pw" } });
    } catch (err) {
      nulErr = err;
    }
    expect(isPgCanonInvariantError(nulErr)).toBe(true);
    if (isPgCanonInvariantError(nulErr)) {
      expect(nulErr.code).toBe("PGCANON_INVALID_PASSWORD");
      expect(nulErr.message).not.toContain("secret");
    }

    // Live PG execution with standard_conforming_strings = off AND on must set the exact password.
    // Roles are cluster-wide, so on the shared server every other file's `app_web` login would
    // fail (28P01) for as long as this password is in place.
    await withPgCluster(async (cluster) => {
      const admin = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
      try {
        for (const scsMode of ["off", "on"] as const) {
          if (scsMode === "off" && cluster.serverVersionNum >= 190_000) continue;
          const conn = await admin.connect();
          try {
            await conn.query(`SET standard_conforming_strings = ${scsMode}`);
            await conn.execScript?.(bootstrapSql);
          } finally {
            conn.release(true);
          }
          const authDriver = createPgDriver({
            connectionString: rewritePgConnectionString(cluster.adminUrl, {
              user: "app_web",
              password: trickyPw,
            }),
            max: 1,
          });
          try {
            const ok = await authDriver.query<{ readonly u: string }>("SELECT current_user AS u");
            expect(ok.rows[0]?.u).toBe("app_web");
          } finally {
            await authDriver.close();
          }
        }
      } finally {
        await admin.close();
      }
    });
  });

  it("PGC-03: clears inherited authority and query-param passwords when overrides.user changes", async () => {
    // Authority password cleared on user change, preserved on unchanged user.
    const changedAuth = new URL(
      rewritePgConnectionString("postgresql://admin:AdminSecret@127.0.0.1:5432/postgres", {
        database: "clone",
        user: "app_web",
      }),
    );
    expect(changedAuth.username).toBe("app_web");
    expect(changedAuth.password).toBe("");
    expect(changedAuth.searchParams.has("password")).toBe(false);

    const sameAuth = new URL(
      rewritePgConnectionString("postgresql://admin:AdminSecret@127.0.0.1:5432/postgres", {
        database: "clone",
        user: "admin",
      }),
    );
    expect(sameAuth.username).toBe("admin");
    expect(sameAuth.password).toBe("AdminSecret");

    // Case-insensitive query password cleared on user change even when authority also has password.
    const changedMixed = new URL(
      rewritePgConnectionString(
        "postgresql://admin:AuthPw@127.0.0.1:5432/postgres?PASSWORD=QueryPw&sslmode=disable",
        { user: "app_web" },
      ),
    );
    expect(changedMixed.username).toBe("app_web");
    expect(changedMixed.password).toBe("");
    expect(changedMixed.searchParams.get("PASSWORD")).toBeNull();
    expect(changedMixed.searchParams.get("password")).toBeNull();
    expect(changedMixed.searchParams.get("sslmode")).toBe("disable");

    // Query ?user= takes precedence over authority user when determining change.
    const queryUserChanged = new URL(
      rewritePgConnectionString(
        "postgresql://admin:AuthPw@127.0.0.1:5432/postgres?user=other&password=QueryPw",
        { user: "admin" },
      ),
    );
    expect(queryUserChanged.username).toBe("admin");
    expect(queryUserChanged.password).toBe("");
    expect(queryUserChanged.searchParams.has("password")).toBe(false);

    // Base with no username clears password when user is introduced.
    const noBaseUser = new URL(
      rewritePgConnectionString("postgresql://:AnonPw@127.0.0.1:5432/postgres", {
        user: "app_web",
      }),
    );
    expect(noBaseUser.username).toBe("app_web");
    expect(noBaseUser.password).toBe("");

    // Unix-socket form clears query password on change and preserves on unchanged user.
    const sockChanged = new URL(
      rewritePgConnectionString(
        "postgresql:///postgres?host=/tmp/pgsock&user=admin&Password=SockPw",
        { database: "clone", user: "app_web" },
      ),
    );
    expect(sockChanged.searchParams.get("user")).toBe("app_web");
    expect(sockChanged.searchParams.has("password")).toBe(false);
    expect(sockChanged.searchParams.has("Password")).toBe(false);

    const sockSame = new URL(
      rewritePgConnectionString(
        "postgresql:///postgres?host=/tmp/pgsock&user=admin&password=SockPw",
        { database: "clone", user: "admin" },
      ),
    );
    expect(sockSame.searchParams.get("user")).toBe("admin");
    expect(sockSame.searchParams.get("password")).toBe("SockPw");

    // clone.urlFor strips admin password for non-admin role and inherits for admin role.
    const clone = await cloneTemplateDatabase(baseTemplate, `pgc_sec03_${Date.now().toString(36)}`);
    try {
      const otherUrl = new URL(clone.urlFor("app_web"));
      expect(otherUrl.username).toBe("app_web");
      expect(otherUrl.password).toBe("");
      expect(otherUrl.searchParams.has("password")).toBe(false);

      const adminParsed = new URL(adminUrl);
      const adminRole = decodeURIComponent(adminParsed.username);
      const adminCloneUrl = new URL(clone.urlFor(adminRole));
      expect(adminCloneUrl.username).toBe(adminRole);
      expect(adminCloneUrl.password).toBe(adminParsed.password);
    } finally {
      await clone.drop();
    }
  });

  it("PGC-04: startPgBouncer probes private Unix socket without sending TCP credentials and verifies TCP listener log", async () => {
    const fakeDir = await mkdtemp(join(tmpdir(), "pgcanon-pgc04-"));
    const fakeBin = join(fakeDir, "squatter-pgbouncer.mjs");
    const tcpMarker = join(fakeDir, "tcp-pw-seen");
    const prevBin = process.env["PGCANON_PGBOUNCER_BIN"];
    try {
      const pgUrl = new URL(adminUrl);
      const targetPort = Number(pgUrl.port || "5432");
      const targetUser = decodeURIComponent(pgUrl.username);
      const targetPass = decodeURIComponent(pgUrl.password);
      await writeFile(
        fakeBin,
        `#!/usr/bin/env node
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
const ini = readFileSync(process.argv[2], "utf8");
const listenPort = Number(/listen_port\\s*=\\s*(\\d+)/.exec(ini)[1]);
const sockDir = /unix_socket_dir\\s*=\\s*(.+)/.exec(ini)[1].trim();
const logFile = /logfile\\s*=\\s*(.+)/.exec(ini)[1].trim();
const targetPort = Number(/port=(\\d+)/.exec(ini)[1]);
const tcpServer = net.createServer((sock) => {
  sock.once("data", () => {
    const authReq = Buffer.alloc(9);
    authReq.write("R", 0);
    authReq.writeInt32BE(8, 1);
    authReq.writeInt32BE(3, 5);
    sock.write(authReq);
    sock.once("data", () => {
      writeFileSync(${JSON.stringify(tcpMarker)}, "TCP_PASSWORD_RECEIVED");
      sock.destroy();
    });
  });
  sock.on("error", () => {});
});
tcpServer.listen(listenPort, "127.0.0.1", () => {
  appendFileSync(logFile, \`[\${process.pid}] LOG listening on 127.0.0.1:\${listenPort}\\n\`);
});
const unixServer = net.createServer((sock) => {
  const up = net.connect(targetPort, "127.0.0.1");
  sock.pipe(up);
  up.pipe(sock);
  sock.on("error", () => up.destroy());
  up.on("error", () => sock.destroy());
});
unixServer.listen(join(sockDir, ".s.PGSQL." + listenPort));
process.on("SIGTERM", () => {
  tcpServer.close();
  unixServer.close();
  process.exit(0);
});
`,
        "utf8",
      );
      await chmod(fakeBin, 0o755);
      process.env["PGCANON_PGBOUNCER_BIN"] = fakeBin;

      const pgb = await startPgBouncer({
        targetHost: "127.0.0.1",
        targetPort,
        database: "postgres",
        users: [{ username: targetUser, password: targetPass }],
      });
      await pgb.stop();

      const { existsSync } = await import("node:fs");
      expect(existsSync(tcpMarker)).toBe(false);

      // Missing TCP listener log line must fail closed instead of returning TCP URLs.
      const unixOnlyBin = join(fakeDir, "unix-only-pgbouncer.mjs");
      await writeFile(
        unixOnlyBin,
        `#!/usr/bin/env node
import { readFileSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";
const ini = readFileSync(process.argv[2], "utf8");
const listenPort = Number(/listen_port\\s*=\\s*(\\d+)/.exec(ini)[1]);
const sockDir = /unix_socket_dir\\s*=\\s*(.+)/.exec(ini)[1].trim();
const targetPort = Number(/port=(\\d+)/.exec(ini)[1]);
const unixServer = net.createServer((sock) => {
  const up = net.connect(targetPort, "127.0.0.1");
  sock.pipe(up);
  up.pipe(sock);
  sock.on("error", () => up.destroy());
  up.on("error", () => sock.destroy());
});
unixServer.listen(join(sockDir, ".s.PGSQL." + listenPort));
process.on("SIGTERM", () => {
  unixServer.close();
  process.exit(0);
});
`,
        "utf8",
      );
      await chmod(unixOnlyBin, 0o755);
      process.env["PGCANON_PGBOUNCER_BIN"] = unixOnlyBin;
      await expectInvariant(
        () =>
          startPgBouncer({
            targetHost: "127.0.0.1",
            targetPort,
            database: "postgres",
            users: [{ username: targetUser, password: targetPass }],
          }),
        "PGCANON_PGBOUNCER_TIMEOUT",
      );
    } finally {
      if (prevBin === undefined) {
        delete process.env["PGCANON_PGBOUNCER_BIN"];
      } else {
        process.env["PGCANON_PGBOUNCER_BIN"] = prevBin;
      }
      await rm(fakeDir, { recursive: true, force: true });
    }
  });

  it("PGC-05: wireProxy.urlFor never echoes credentials in thrown errors or causes", async () => {
    const proxy = await startWireProxy({ targetHost: "127.0.0.1", targetPort: 5432 });
    const secret = "TOP_SECRET_PROXY_PW_99";
    try {
      for (const bad of [
        `host=127.0.0.1 user=admin password=${secret} dbname=app`,
        `postgres://admin:${secret}@[bad host/app`,
        `http://admin:${secret}@db:5432/app`,
      ]) {
        let caught: unknown;
        try {
          proxy.urlFor(bad);
        } catch (err) {
          caught = err;
        }
        expect(isPgCanonInvariantError(caught)).toBe(true);
        if (isPgCanonInvariantError(caught)) {
          expect(caught.code).toBe("PGCANON_WIRE_PROXY_URL");
          expect(caught.message).not.toContain(secret);
          expect(caught.cause).toBeUndefined();
          expect("input" in caught).toBe(false);
        }
      }
    } finally {
      await proxy.stop();
    }
  });

  it("PGC-06: redactDatabaseUrls masks escaped/quoted libpq passwords and unescaped secret values", () => {
    const r1 = redactDatabaseUrls(
      "connect failed host=127.0.0.1 password=alpha\\ beta dbname=app leaked=alpha beta",
      "host=127.0.0.1 password=alpha\\ beta dbname=app",
    );
    expect(r1).toBe("connect failed host=127.0.0.1 password=*** dbname=app leaked=***");

    const r2 = redactDatabaseUrls(
      "connect failed host=127.0.0.1 password='foo\\\\ bar' dbname=app leaked=foo\\ bar",
      "host=127.0.0.1 password='foo\\\\ bar' dbname=app",
    );
    expect(r2).toBe("connect failed host=127.0.0.1 password=*** dbname=app leaked=***");

    const r3 = redactDatabaseUrls(
      "connect failed host=127.0.0.1 password='secret\\\\' dbname=app leaked=secret\\",
      "host=127.0.0.1 password='secret\\\\' dbname=app",
    );
    expect(r3).toBe("connect failed host=127.0.0.1 password=*** dbname=app leaked=***");

    const r4 = redactDatabaseUrls(
      "connect failed host=127.0.0.1 password='unterminated_secret dbname=app",
      "host=127.0.0.1 password='unterminated_secret dbname=app",
    );
    expect(r4).not.toContain("unterminated_secret");
    expect(r4).toBe("connect failed host=127.0.0.1 password=***");
  });

  it("PGC-07: cloneTemplateDatabase initializes clone with ALLOW_CONNECTIONS false before publishing true", async () => {
    const { readFile } = await import("node:fs/promises");
    const tplSrc = await readFile(
      join(process.cwd(), "packages/pgtest/src/template-db.ts"),
      "utf8",
    );
    expect(tplSrc).toMatch(
      /CREATE DATABASE "\$\{safeClone\}" TEMPLATE "\$\{safeTemplate\}" STRATEGY FILE_COPY ALLOW_CONNECTIONS false/,
    );
    expect(tplSrc).toMatch(/ALTER DATABASE "\$\{safeClone\}" ALLOW_CONNECTIONS true/);
    const createIdx = tplSrc.indexOf("ALLOW_CONNECTIONS false");
    const aclIdx = tplSrc.indexOf("REVOKE ALL ON DATABASE");
    const settingsIdx = tplSrc.indexOf("queryDbRoleSettings(conn, safeClone)");
    const publishIdx = tplSrc.indexOf("ALLOW_CONNECTIONS true");
    expect(createIdx).toBeGreaterThan(-1);
    expect(createIdx).toBeLessThan(aclIdx);
    expect(aclIdx).toBeLessThan(settingsIdx);
    expect(settingsIdx).toBeLessThan(publishIdx);

    const clone = await cloneTemplateDatabase(baseTemplate, `pgc_sec07_${Date.now().toString(36)}`);
    const admin = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 1 });
    try {
      const res = await admin.query<{ readonly datallowconn: string }>(
        "SELECT datallowconn::text AS datallowconn FROM pg_catalog.pg_database WHERE datname = $1::text",
        [clone.dbName],
      );
      expect(res.rows[0]?.datallowconn).toBe("true");
    } finally {
      await admin.close();
      await clone.drop();
    }
  });

  it("PGC-08: wire-faults hostPortOf rejects conflicting/unsupported targets and terminateBackend scopes to current_database()", async () => {
    expect(hostPortOf("postgresql://u:p@127.0.0.1:5439/app")).toEqual({
      host: "127.0.0.1",
      port: 5439,
    });
    expect(hostPortOf("postgresql:///app?host=127.0.0.1&port=5440")).toEqual({
      host: "127.0.0.1",
      port: 5440,
    });
    expect(hostPortOf("host=127.0.0.1 port=5441 user=u dbname=app")).toEqual({
      host: "127.0.0.1",
      port: 5441,
    });
    expect(hostPortOf("postgresql://u:p@127.0.0.1:5439/app?host=127.0.0.1&port=5439")).toEqual({
      host: "127.0.0.1",
      port: 5439,
    });

    for (const bad of [
      "/var/run/postgresql app",
      "postgresql:///app?host=/var/run/postgresql",
      "postgresql://u:p@h1:5432,h2:5433/app",
      "postgresql://u:p@127.0.0.1:5432/app?host=h1,h2",
      "postgresql://u:p@127.0.0.1:5432/app?port=5432,5433",
      "postgresql://u:p@127.0.0.1:5432/app?hostaddr=127.0.0.1",
      "postgresql://u:p@127.0.0.1:5432/app?host=other.invalid",
      "postgresql://u:p@127.0.0.1:5432/app?port=6543",
    ]) {
      expect(() => hostPortOf(bad), bad).toThrow();
    }

    const cloneA = await cloneTemplateDatabase(
      baseTemplate,
      `pgc_sec08_a_${Date.now().toString(36)}`,
    );
    const cloneB = await cloneTemplateDatabase(
      baseTemplate,
      `pgc_sec08_b_${Date.now().toString(36)}`,
    );
    const adminA = createPgDriver({ connectionString: cloneA.urlFor("postgres"), max: 2 });
    const adminB = createPgDriver({ connectionString: cloneB.urlFor("postgres"), max: 1 });
    try {
      const otherPidRow = await adminB.query<{ readonly pid: string }>(
        "SELECT pg_backend_pid()::text AS pid",
      );
      const otherPid = Number.parseInt(otherPidRow.rows[0]?.pid ?? "", 10);
      await expect(
        terminateBackend(adminA, { backendPid: otherPid, upstreamLocalPort: undefined }),
      ).rejects.toThrow(/could not be terminated/);

      // Backend in cloneB must still be alive.
      const stillAlive = await adminB.query<{ readonly ok: string }>("SELECT 'alive' AS ok");
      expect(stillAlive.rows[0]?.ok).toBe("alive");

      // Mismatched client_port must refuse termination even within the same database.
      const selfConn = await adminA.connect();
      try {
        const selfPid = Number.parseInt(
          (await selfConn.query<{ readonly pid: string }>("SELECT pg_backend_pid()::text AS pid"))
            .rows[0]?.pid ?? "",
          10,
        );
        await expect(
          terminateBackend(adminA, { backendPid: selfPid, upstreamLocalPort: 1 }),
        ).rejects.toThrow(/could not be terminated/);
      } finally {
        selfConn.release(false);
      }
    } finally {
      await adminA.close();
      await adminB.close();
      await cloneA.drop();
      await cloneB.drop();
    }
  });
});
