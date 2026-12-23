/**
 * Round 12 pre-publish audit regression tests covering EVERY hard defect found by
 * GPT-6.3-Astra xhigh (H1, H2, M1–M8, L1–L2) and Claude Opus xhigh (M1, M2, L1, L2)
 * against live PostgreSQL 18.7 clusters and pure unit paths.
 */

import { execFile } from "node:child_process";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  asTenant,
  canonicalJsonStringify,
  codecs,
  createPgDriver,
  defineCodec,
  fromPgPool,
  isPgCanonInvariantError,
  outputShape,
  PgCanonInvariantError,
  type PgCodec,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  ensurePgCluster,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import { completeQueueItem, defineQueue, withScope } from "@pgcanon/tx";
import {
  type CatalogSnapshot,
  defineOverlay,
  diffCatalogSnapshots,
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { antiTodoGraph } from "../../../examples/anti-todo/src/graph/index.js";
import { runCli } from "../../verify/src/cli.js";
import { verifySchema } from "../src/verify-schema.js";
import { itOnPg } from "./pg-major.js";

const execFileAsync = promisify(execFile);

const TENANT_A = "01960000-0000-7000-8000-00000000c001";
const USER_A = "01960000-0000-7000-8000-00000000c002";

async function reserveFreePort(): Promise<number> {
  return await new Promise<number>((resolvePort, rejectPort) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", rejectPort);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr === null || typeof addr === "string") {
        srv.close(() => rejectPort(new Error("Failed to reserve TCP port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) rejectPort(err);
        else resolvePort(port);
      });
    });
  });
}

function makeMinimalSnapshot(): CatalogSnapshot {
  return {
    serverVersionNum: 180_007,
    schemas: ["public"],
    runtimeRoles: ["app_web"],
    tables: [
      {
        schema: "public",
        name: "items",
        owner: "migrator",
        rlsEnabled: true,
        rlsForced: true,
        hasPublicGrants: false,
        comment: null,
        isPartitioned: false,
        persistence: "p",
      },
    ],
    partitions: [],
    views: [],
    matviews: [],
    columns: [
      {
        schema: "public",
        table: "items",
        name: "id",
        pgType: "uuid",
        notNull: true,
        hasDefault: false,
        generated: false,
      },
    ],
    policies: [],
    constraints: [],
    indexes: [],
    triggers: [],
    rules: [],
    roles: [],
    runtimeMemberships: [],
    functions: [],
    defaultAcls: [],
    parameterAcls: [],
    privileges: { schemaCreate: {}, tablePrivs: {}, anyColumnPrivs: {}, columnPrivs: {} },
  };
}

describe("Round 12 pre-publish audit regressions (live PG 18.7 + unit)", () => {
  let adminUrl = "";
  let template: TemplateDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    adminUrl = cfg.adminUrl;

    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const domainSql = `
      SET ROLE migrator;
      CREATE TABLE public.tenants (id uuid PRIMARY KEY);
      CREATE TABLE public.users (id uuid PRIMARY KEY);
      CREATE TABLE public.tenant_members (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        user_id uuid NOT NULL REFERENCES public.users(id),
        role text NOT NULL,
        PRIMARY KEY (tenant_id, user_id)
      );
      CREATE TABLE public.jobs (
        tenant_id uuid NOT NULL REFERENCES public.tenants(id),
        id bigint NOT NULL,
        status text NOT NULL DEFAULT 'pending',
        attempts integer NOT NULL DEFAULT 0,
        lease_epoch bigint NOT NULL DEFAULT 0,
        available_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        delivered_at timestamptz,
        PRIMARY KEY (tenant_id, id)
      );
      CREATE TABLE public.orders (
        tenant_id uuid NOT NULL,
        id bigint NOT NULL,
        created_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id, id, created_at)
      ) PARTITION BY RANGE (created_at);
      CREATE TABLE public.orders_2026 PARTITION OF public.orders
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      CREATE TABLE public.orders_default PARTITION OF public.orders DEFAULT;

      CREATE TABLE public.ev (
        tenant_id uuid NOT NULL,
        id bigint NOT NULL,
        created_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id, id, created_at)
      ) PARTITION BY RANGE (created_at);
      CREATE TABLE public.ev_2026 PARTITION OF public.ev
        FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
      CREATE TABLE public.att (
        tenant_id uuid NOT NULL,
        id bigint NOT NULL,
        ev_id bigint NOT NULL,
        ev_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id, id),
        CONSTRAINT att_ev_fkey FOREIGN KEY (tenant_id, ev_id, ev_at)
          REFERENCES public.ev (tenant_id, id, created_at) ON DELETE RESTRICT
      );

      DO $$
      DECLARE t text;
      BEGIN
        FOREACH t IN ARRAY ARRAY[
          'public.tenants', 'public.users', 'public.tenant_members',
          'public.jobs', 'public.orders', 'public.orders_2026', 'public.orders_default',
          'public.ev', 'public.ev_2026', 'public.att'
        ] LOOP
          EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
          EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
          EXECUTE format('REVOKE ALL ON TABLE %s FROM PUBLIC', t);
        END LOOP;
      END $$;

      GRANT SELECT, INSERT, UPDATE, DELETE ON public.jobs, public.orders, public.ev, public.att TO app_web;
      CREATE POLICY jobs_ceiling ON public.jobs AS RESTRICTIVE FOR ALL TO app_web
        USING (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id())
        WITH CHECK (app.scope_kind() = 'tenant' AND tenant_id = app.current_tenant_id());
      CREATE POLICY jobs_allow ON public.jobs FOR ALL TO app_web USING (true) WITH CHECK (true);
      RESET ROLE;
    `;
    const entrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      usersTable: "public.users",
      membersTable: "public.tenant_members",
    });

    template = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r12_tpl",
      replaceExisting: true,
      migrations: [
        { name: "0001_bootstrap.sql", sql: bootstrapSql },
        { name: "0002_domain.sql", sql: domainSql },
        { name: "0003_entries.sql", sql: entrySql },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await template?.drop();
  });

  itOnPg(18, "NOT ENFORCED constraints")(
    "H1, H2, Opus L2, Opus M2, Opus L1: compatible mode closes unlogged partitions, incoming FKs, partition FK clones, domains, and float underflow (live PG 18.7)",
    async () => {
      const refClone = await cloneTemplateDatabase(template, "pgcanon_r12_ref_cat");
      const liveClone = await cloneTemplateDatabase(template, "pgcanon_r12_live_cat");
      const refAdmin = createPgDriver({ connectionString: refClone.urlFor("postgres"), max: 2 });
      const liveAdmin = createPgDriver({ connectionString: liveClone.urlFor("postgres"), max: 2 });

      try {
        const refSnap = await introspectCatalogRaw(refAdmin);

        // --- H1: Unlogged extra leaf partition & nested unlogged sub-partition under logged root ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE UNLOGGED TABLE public.orders_unlogged PARTITION OF public.orders
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.orders_unlogged ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_unlogged FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_unlogged FROM PUBLIC;

        CREATE TABLE public.orders_sub PARTITION OF public.orders
          FOR VALUES FROM ('2028-01-01 00:00:00+00') TO ('2029-01-01 00:00:00+00')
          PARTITION BY LIST (tenant_id);
        ALTER TABLE public.orders_sub ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_sub FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_sub FROM PUBLIC;

        CREATE UNLOGGED TABLE public.orders_sub_unlogged PARTITION OF public.orders_sub DEFAULT;
        ALTER TABLE public.orders_sub_unlogged ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_sub_unlogged FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_sub_unlogged FROM PUBLIC;

        CREATE TABLE public.orders_logged_ok PARTITION OF public.orders
          FOR VALUES FROM ('2029-01-01 00:00:00+00') TO ('2030-01-01 00:00:00+00');
        ALTER TABLE public.orders_logged_ok ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.orders_logged_ok FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.orders_logged_ok FROM PUBLIC;
        RESET ROLE;
      `);

        const h1Snap = await introspectCatalogRaw(liveAdmin);
        const h1Diff = diffCatalogSnapshots(h1Snap, refSnap, { mode: "compatible" });
        expect(h1Diff.ok).toBe(false);
        expect(
          h1Diff.errors.some(
            (e) =>
              e.code === "PARTITION_PERSISTENCE_DRIFT" &&
              e.object === "partition:public.orders_unlogged",
          ),
        ).toBe(true);
        expect(
          h1Diff.errors.some(
            (e) =>
              e.code === "PARTITION_PERSISTENCE_DRIFT" &&
              e.object === "partition:public.orders_sub_unlogged",
          ),
        ).toBe(true);
        expect(h1Diff.errors.some((e) => e.object === "partition:public.orders_logged_ok")).toBe(
          false,
        );

        // Clean up unlogged partitions; keep orders_logged_ok to confirm control passes cleanly
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.orders_unlogged, public.orders_sub;
        RESET ROLE;
      `);
        const h1Clean = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(h1Clean.ok).toBe(true);
        expect(h1Clean.warnings.some((w) => w.code === "EXTRA_PARTITION")).toBe(true);

        // --- H2: Incoming enforced FK from RLS-locked extra table into matched table ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.staging (
          tenant_id uuid NOT NULL,
          job_id bigint NOT NULL,
          CONSTRAINT staging_job_fkey FOREIGN KEY (tenant_id, job_id)
            REFERENCES public.jobs (tenant_id, id) ON DELETE RESTRICT
        );
        ALTER TABLE public.staging ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.staging FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.staging FROM PUBLIC;
        RESET ROLE;
      `);
        const h2Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(h2Diff.ok).toBe(false);
        expect(
          h2Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.staging.staging_job_fkey",
          ),
        ).toBe(true);

        // NOT VALID incoming FK is still enforced on DELETE/UPDATE/TRUNCATE in PG 18
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.staging DROP CONSTRAINT staging_job_fkey;
        ALTER TABLE public.staging ADD CONSTRAINT staging_job_not_valid_fkey
          FOREIGN KEY (tenant_id, job_id) REFERENCES public.jobs (tenant_id, id) NOT VALID;
        RESET ROLE;
      `);
        const h2NotValidDiff = diffCatalogSnapshots(
          await introspectCatalogRaw(liveAdmin),
          refSnap,
          {
            mode: "compatible",
          },
        );
        expect(h2NotValidDiff.ok).toBe(false);
        expect(
          h2NotValidDiff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.staging.staging_job_not_valid_fkey",
          ),
        ).toBe(true);

        // NOT ENFORCED incoming FK: verify PG 18 TRUNCATE behavior too!
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.staging DROP CONSTRAINT staging_job_not_valid_fkey;
        ALTER TABLE public.staging ADD CONSTRAINT staging_job_not_enforced_fkey
          FOREIGN KEY (tenant_id, job_id) REFERENCES public.jobs (tenant_id, id) NOT ENFORCED;
        RESET ROLE;
      `);
        // PostgreSQL 18 still refuses to TRUNCATE a table that a NOT ENFORCED FK references,
        // so the extra constraint changes behaviour and compatible mode must reject it.
        await expect(
          liveAdmin.execScript?.("BEGIN; TRUNCATE public.jobs; ROLLBACK;"),
        ).rejects.toMatchObject({ code: "0A000" });
        const h2NotEnforcedDiff = diffCatalogSnapshots(
          await introspectCatalogRaw(liveAdmin),
          refSnap,
          { mode: "compatible" },
        );
        expect(h2NotEnforcedDiff.ok).toBe(false);
        expect(
          h2NotEnforcedDiff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_CONSTRAINT" &&
              e.object === "constraint:public.staging.staging_job_not_enforced_fkey",
          ),
        ).toBe(true);

        await liveAdmin.execScript?.("SET ROLE migrator; DROP TABLE public.staging; RESET ROLE;");

        // --- Opus L2: Extra partition of FK-referenced partitioned table + detach/re-attach rename ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE TABLE public.ev_2027 PARTITION OF public.ev
          FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');
        ALTER TABLE public.ev_2027 ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.ev_2027 FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.ev_2027 FROM PUBLIC;
        RESET ROLE;
      `);
        const l2Compat = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(l2Compat.errors).toEqual([]);
        expect(l2Compat.ok).toBe(true);

        // Control: disabling internal RI trigger on ev_2027 MUST still fail closed!
        await liveAdmin.execScript?.("ALTER TABLE public.ev_2027 DISABLE TRIGGER ALL;");
        const l2Tampered = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(l2Tampered.ok).toBe(false);
        expect(l2Tampered.errors.some((e) => e.code === "CONSTRAINT_TRIGGER_DRIFT")).toBe(true);
        await liveAdmin.execScript?.("ALTER TABLE public.ev_2027 ENABLE TRIGGER ALL;");

        // Exact mode: detach & re-attach ev_2026 shifts PG's auto-generated cloned FK suffix (_1 -> _2)
        // Detach & drop ev_2027 and drop orders_logged_ok so live and ref have identical logical structure
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        DROP TABLE public.orders_logged_ok;
        ALTER TABLE public.ev DETACH PARTITION public.ev_2027;
        DROP TABLE public.ev_2027;
        ALTER TABLE public.ev DETACH PARTITION public.ev_2026;
        ALTER TABLE public.ev ATTACH PARTITION public.ev_2026
          FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
        RESET ROLE;
      `);
        const l2Exact = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "exact",
        });
        expect(l2Exact.errors).toEqual([]);
        expect(l2Exact.ok).toBe(true);

        // --- Opus M2: Domain types on extra columns in compatible mode ---
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        CREATE SEQUENCE public.r12_dom_seq;
        CREATE DOMAIN public.dom_seq_def AS bigint DEFAULT nextval('public.r12_dom_seq');
        CREATE DOMAIN public.dom_div0_def AS integer;
        CREATE DOMAIN public.dom_chk_not_valid AS integer;
        ALTER DOMAIN public.dom_chk_not_valid ADD CONSTRAINT chk_nn CHECK (VALUE IS NOT NULL) NOT VALID;
        CREATE DOMAIN public.dom_nested AS public.dom_chk_not_valid;
        CREATE DOMAIN public.dom_plain_alias AS integer;

        ALTER TABLE public.jobs
          ADD COLUMN d_seq public.dom_seq_def,
          ADD COLUMN d_div0 public.dom_div0_def,
          ADD COLUMN d_chk public.dom_chk_not_valid,
          ADD COLUMN d_nested public.dom_nested,
          ADD COLUMN d_plain public.dom_plain_alias;
        ALTER DOMAIN public.dom_div0_def SET DEFAULT (1 / (0 * (extract(epoch from clock_timestamp())::int)));
        RESET ROLE;
      `);
        const m2Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(m2Diff.ok).toBe(false);
        for (const col of ["d_seq", "d_div0", "d_chk", "d_nested"]) {
          expect(
            m2Diff.errors.some(
              (e) =>
                e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === `column:public.jobs.${col}`,
            ),
          ).toBe(true);
        }
        expect(m2Diff.errors.some((e) => e.object === "column:public.jobs.d_plain")).toBe(false);
        expect(
          m2Diff.warnings.some(
            (w) => w.code === "EXTRA_COLUMN" && w.object === "column:public.jobs.d_plain",
          ),
        ).toBe(true);

        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.jobs
          DROP COLUMN d_seq, DROP COLUMN d_div0, DROP COLUMN d_chk,
          DROP COLUMN d_nested, DROP COLUMN d_plain;
        DROP DOMAIN public.dom_nested, public.dom_chk_not_valid, public.dom_div0_def,
          public.dom_seq_def, public.dom_plain_alias;
        DROP SEQUENCE public.r12_dom_seq;
        RESET ROLE;
      `);

        // --- Opus L1: Float literal underflow rejected in compatible mode ---
        const underflowReal = `0.${"0".repeat(50)}1`;
        const underflowDouble = `0.${"0".repeat(400)}1`;
        await liveAdmin.execScript?.(`
        SET ROLE migrator;
        ALTER TABLE public.jobs
          ADD COLUMN r_under real,
          ADD COLUMN d_under double precision,
          ADD COLUMN r_ok real NOT NULL DEFAULT 0.0,
          ADD COLUMN d_ok double precision NOT NULL DEFAULT -3.14;
        ALTER TABLE public.jobs
          ALTER COLUMN r_under SET DEFAULT ${underflowReal},
          ALTER COLUMN r_under SET NOT NULL,
          ALTER COLUMN d_under SET DEFAULT ${underflowDouble},
          ALTER COLUMN d_under SET NOT NULL;
        RESET ROLE;
      `);
        const l1Diff = diffCatalogSnapshots(await introspectCatalogRaw(liveAdmin), refSnap, {
          mode: "compatible",
        });
        expect(l1Diff.ok).toBe(false);
        expect(
          l1Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.jobs.r_under",
          ),
        ).toBe(true);
        expect(
          l1Diff.errors.some(
            (e) =>
              e.code === "INCOMPATIBLE_EXTRA_COLUMN" && e.object === "column:public.jobs.d_under",
          ),
        ).toBe(true);
        expect(l1Diff.errors.some((e) => e.object === "column:public.jobs.r_ok")).toBe(false);
        expect(l1Diff.errors.some((e) => e.object === "column:public.jobs.d_ok")).toBe(false);
      } finally {
        await Promise.allSettled([refAdmin.close(), liveAdmin.close()]);
        await Promise.allSettled([refClone.drop(), liveClone.drop()]);
      }
    },
    60_000,
  );

  // Needs a pristine cluster of its own, so it cannot share an external one.
  it.skipIf(process.env["PGCANON_TEST_ADMIN_URL"] !== undefined)(
    "Opus M1 & Astra M5: cross-cluster bootstrap superuser plpgsql ownership matches without --ignore-owners, and --system-tables enforces runtime contract unconditionally (live PG 18.7)",
    async () => {
      const rootDir = await mkdtemp(join(tmpdir(), "pgcanon-r12-rdsadmin-"));
      const dataDir = join(rootDir, "pgdata");
      const logFile = join(rootDir, "pg.log");
      const port = await reserveFreePort();
      const pgBinDir = process.env["PGCANON_PG18_BIN"];
      const bin = (name: string) => (pgBinDir ? join(pgBinDir, name) : name);

      let rdsStarted = false;
      const rdsUrl = `postgresql://rdsadmin_sim@127.0.0.1:${port}/postgres`;
      const refCluster = await ensurePgCluster();
      let rdsDriver: ReturnType<typeof createPgDriver> | undefined;
      let refDriver: ReturnType<typeof createPgDriver> | undefined;

      try {
        await execFileAsync(bin("initdb"), [
          "-D",
          dataDir,
          "-U",
          "rdsadmin_sim",
          "-A",
          "trust",
          "--encoding=UTF8",
          "--no-locale",
        ]);
        await execFileAsync(bin("pg_ctl"), [
          "-D",
          dataDir,
          "-l",
          logFile,
          "-o",
          `-k ${rootDir} -p ${port} -h 127.0.0.1`,
          "start",
        ]);
        rdsStarted = true;

        const sharedDdl = `
        CREATE TABLE public.widgets (id uuid PRIMARY KEY, label text NOT NULL);
        ALTER TABLE public.widgets ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.widgets FORCE ROW LEVEL SECURITY;
        REVOKE ALL ON TABLE public.widgets FROM PUBLIC;
      `;
        rdsDriver = createPgDriver({ connectionString: rdsUrl, max: 2 });
        refDriver = createPgDriver({ connectionString: refCluster.adminUrl, max: 2 });
        await rdsDriver.execScript?.(sharedDdl);
        await refDriver.execScript?.(sharedDdl);

        // Re-point table ownership on rdsadmin_sim to match postgres? Better: create a shared
        // role `migrator` on BOTH clusters so only built-in `plpgsql` differs in bootstrap superuser!
        for (const drv of [rdsDriver, refDriver]) {
          await drv.execScript?.(`
          CREATE ROLE migrator LOGIN;
          ALTER SCHEMA public OWNER TO migrator;
          ALTER TABLE public.widgets OWNER TO migrator;
        `);
        }

        // 1. Opus M1: cross-cluster exact & compatible diff MUST pass WITHOUT --ignore-owners!
        const exactReport = await verifyAgainstReference(
          rdsDriver,
          { kind: "driver", driver: refDriver },
          { mode: "exact" },
        );
        expect(exactReport.errors.filter((e) => e.code === "EXTENSION_OWNER_DRIFT")).toEqual([]);
        expect(exactReport.ok).toBe(true);

        const compatReport = await verifyAgainstReference(
          rdsDriver,
          { kind: "driver", driver: refDriver },
          { mode: "compatible" },
        );
        expect(compatReport.ok).toBe(true);

        // 2. Astra M5: `pgcanon diff --system-tables` on two matching NON-bootstrapped DBs MUST FAIL!
        const outLines: string[] = [];
        const errLines: string[] = [];
        const sysTablesExit = await runCli(
          ["diff", "--url", rdsUrl, "--ref-url", refCluster.adminUrl, "--system-tables", "--json"],
          {
            stdout: (s) => outLines.push(s),
            stderr: (s) => errLines.push(s),
            env: {},
          },
        );
        expect(sysTablesExit).toBe(1);
        const parsed = JSON.parse(outLines.join("")) as {
          readonly ok: boolean;
          readonly diagnostics: readonly { readonly code: string }[];
        };
        expect(parsed.ok).toBe(false);
        expect(parsed.diagnostics.length).toBeGreaterThan(0);

        // Contradictory flags `--system-tables --no-runtime-contract` must fail with usage error (exit 2)
        const contraErr: string[] = [];
        const contraExit = await runCli(
          [
            "diff",
            "--url",
            rdsUrl,
            "--ref-url",
            refCluster.adminUrl,
            "--system-tables",
            "--no-runtime-contract",
          ],
          {
            stdout: () => {},
            stderr: (s) => contraErr.push(s),
            env: {},
          },
        );
        expect(contraExit).toBe(2);
        expect(contraErr.join("")).toContain("Contradictory flags");
      } finally {
        await Promise.allSettled([rdsDriver?.close(), refDriver?.close(), refCluster.stop()]);
        if (rdsStarted) {
          await execFileAsync(bin("pg_ctl"), ["-D", dataDir, "-m", "immediate", "stop"]).catch(
            () => {},
          );
        }
        await rm(rootDir, { recursive: true, force: true }).catch(() => {});
      }
    },
    60_000,
  );

  it("Astra M2, M6, M7, M8: single-pass receipt serialization, max:1 pool slot recovery on throwing release listener, template clone pg_db_role_setting parity, and queue completion validation (live PG 18.7)", async () => {
    // --- M7: Template clone replicates database-wide AND per-database role pg_db_role_setting ---
    const settingsTpl = await prepareTemplateDatabase({
      adminUrl,
      templateName: "pgcanon_r12_settings_tpl",
      replaceExisting: true,
      migrations: [
        {
          name: "0001_settings.sql",
          sql: `
            ALTER DATABASE pgcanon_r12_settings_tpl SET statement_timeout = '7s';
            ALTER DATABASE pgcanon_r12_settings_tpl SET search_path = "$user", public, app;
            ALTER DATABASE pgcanon_r12_settings_tpl SET app.custom_flag = 'strict,v1';
            ALTER ROLE app_web IN DATABASE pgcanon_r12_settings_tpl SET lock_timeout = '1500ms';
          `,
        },
      ],
    });
    const settingsClone = await cloneTemplateDatabase(settingsTpl, "pgcanon_r12_settings_clone");
    const settingsAdmin = createPgDriver({
      connectionString: settingsClone.urlFor("postgres"),
      max: 1,
    });
    const settingsWeb = createPgDriver({
      connectionString: settingsClone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
    });
    try {
      const dbShow = await settingsAdmin.query<{
        readonly st: string;
        readonly sp: string;
        readonly cf: string;
      }>(
        "SELECT current_setting('statement_timeout') AS st, current_setting('search_path') AS sp, current_setting('app.custom_flag') AS cf",
      );
      expect(dbShow.rows[0]?.st).toBe("7s");
      expect(dbShow.rows[0]?.sp).toBe('"$user", public, app');
      expect(dbShow.rows[0]?.cf).toBe("strict,v1");

      const roleShow = await settingsWeb.query<{ readonly lt: string }>(
        "SELECT current_setting('lock_timeout') AS lt",
      );
      expect(roleShow.rows[0]?.lt).toBe("1500ms");
    } finally {
      await Promise.allSettled([settingsAdmin.close(), settingsWeb.close()]);
      await Promise.allSettled([settingsClone.drop(), settingsTpl.drop()]);
    }

    // --- M2, M6, M8 on cloned domain DB ---
    const clone = await cloneTemplateDatabase(template, "pgcanon_r12_tx_clone");
    const adminDriver = createPgDriver({ connectionString: clone.urlFor("postgres"), max: 2 });
    const max1Pool = new pg.Pool({
      connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
      connectionTimeoutMillis: 2_500,
    });
    max1Pool.on("error", () => {});

    try {
      await adminDriver.execScript?.(`
        INSERT INTO public.tenants (id) VALUES ('${TENANT_A}');
        INSERT INTO public.users (id) VALUES ('${USER_A}');
        INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ('${TENANT_A}', '${USER_A}', 'admin');
        INSERT INTO public.jobs (tenant_id, id, status, attempts, lease_epoch)
          VALUES ('${TENANT_A}', 42, 'processing', 1, 1);
      `);

      // M2a: jsonb codec & canonicalJsonStringify reject getter/accessor properties
      const getterObj = {};
      Object.defineProperty(getterObj, "seq", {
        enumerable: true,
        get: () => 1,
      });
      expect(() => codecs.jsonb.toWire(getterObj)).toThrow(PgCanonInvariantError);
      expect(() => canonicalJsonStringify(getterObj)).toThrow(PgCanonInvariantError);

      // M2b: Keyed withScope with custom output codec returning a stateful getter serializes ONCE
      let reads = 0;
      const mutatingCodec: PgCodec<{ readonly seq: number }, { readonly seq: number }> =
        defineCodec({
          name: "r12_mutating_test",
          pgType: "jsonb",
          sqlExpr: (c) => `${c}::text`,
          sqlJsonExpr: (c) => c,
          decode: (r) => JSON.parse(String(r)) as { readonly seq: number },
          decodeJson: (r) => r as { readonly seq: number },
          encode: (v) => JSON.stringify(v),
          toWire: () => {
            const obj = {} as { seq: number };
            Object.defineProperty(obj, "seq", {
              enumerable: true,
              get() {
                reads += 1;
                return reads;
              },
            });
            return obj;
          },
          fromWire: (w) => w as { readonly seq: number },
        });
      const mutShape = outputShape({ payload: mutatingCodec });
      const poolDriver = fromPgPool(max1Pool);

      const firstKeyed = await withScope(
        poolDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r12_m2_single_ser",
          output: mutShape,
          idempotency: () => ({ key: "idem-r12-m2", canonicalInput: { op: 1 } }),
        },
        async () => ({ payload: { seq: 0 } }),
      );
      expect(firstKeyed.status).toBe("applied");
      const replayKeyed = await withScope(
        poolDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r12_m2_single_ser",
          output: mutShape,
          idempotency: () => ({ key: "idem-r12-m2", canonicalInput: { op: 1 } }),
        },
        async () => {
          throw new Error("should replay from receipt");
        },
      );
      expect(replayKeyed.status).toBe("applied");
      if (firstKeyed.status === "applied" && replayKeyed.status === "applied") {
        expect(replayKeyed.replayed).toBe(true);
        expect(firstKeyed.value).toEqual(replayKeyed.value);
        expect(reads).toBe(1);
      }

      // M2c: custom output codec returning undefined from toWire fails closed with typed error
      const undefCodec: PgCodec<string, unknown> = defineCodec({
        name: "r12_undef_wire",
        pgType: "text",
        sqlExpr: (c) => c,
        sqlJsonExpr: (c) => c,
        decode: (r) => String(r),
        decodeJson: (r) => String(r),
        encode: (v) => v,
        toWire: () => undefined,
        fromWire: (w) => String(w),
      });
      await expect(
        withScope(
          poolDriver,
          asTenant(TENANT_A, USER_A),
          { operation: "r12_m2_undef", output: undefCodec },
          async () => "hello",
        ),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_UNDEFINED_WIRE_OUTPUT",
      );

      // M6: max: 1 pg.Pool with throwing 'release' listener MUST recover its single slot immediately
      // and allow subsequent checkouts + clean max1Pool.end() without hanging!
      max1Pool.once("release", () => {
        throw new Error("synthetic max:1 pool release listener crash");
      });
      const releaseErrors: unknown[] = [];
      const afterCrash1 = await withScope(
        poolDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "r12_m6_release_crash",
          onReleaseError: (err) => releaseErrors.push(err),
        },
        async (tx) => {
          const r = await tx.query<{ readonly v: string }>("SELECT 'ok' AS v");
          return r.rows[0]?.v ?? "";
        },
      );
      expect(afterCrash1.status).toBe("applied");
      if (afterCrash1.status === "applied") expect(afterCrash1.value).toBe("ok");
      expect(releaseErrors).toHaveLength(1);

      // Second checkout on the SAME max: 1 pool must succeed immediately (not hit 2.5s timeout!)
      const afterCrash2 = await withScope(
        poolDriver,
        asTenant(TENANT_A, USER_A),
        { operation: "r12_m6_followup_checkout" },
        async (tx) => {
          const r = await tx.query<{ readonly v: string }>("SELECT 'recovered' AS v");
          return r.rows[0]?.v ?? "";
        },
      );
      expect(afterCrash2.status).toBe("applied");
      if (afterCrash2.status === "applied") expect(afterCrash2.value).toBe("recovered");

      // M8: completeQueueItem rejects invalid runtime outcome & null/blank status BEFORE touching DB
      const jobsQueue = defineQueue({
        table: "jobs",
        primaryKey: ["tenant_id", "id"] as const,
        columns: {
          tenant_id: codecs.uuid,
          id: codecs.bigint,
          status: codecs.text,
          attempts: codecs.integer,
          lease_epoch: codecs.bigint,
          available_at: codecs.timestamptz,
          updated_at: codecs.timestamptz,
          delivered_at: codecs.timestamptz,
        },
      });
      await expect(
        completeQueueItem(poolDriver, jobsQueue, {
          scope: asTenant(TENANT_A, USER_A),
          key: { tenant_id: TENANT_A, id: 42n },
          outcome: "bogus" as unknown as "delivered",
          expectedLeaseEpoch: 1n,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_OUTCOME",
      );
      await expect(
        // @ts-expect-error legacy status option is rejected on descriptor completeQueueItem
        completeQueueItem(poolDriver, jobsQueue, {
          scope: asTenant(TENANT_A, USER_A),
          key: { tenant_id: TENANT_A, id: 42n },
          status: null as unknown as string,
          expectedLeaseEpoch: 1n,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_STATUS",
      );
      await expect(
        // @ts-expect-error legacy status option is rejected on descriptor completeQueueItem
        completeQueueItem(poolDriver, jobsQueue, {
          scope: asTenant(TENANT_A, USER_A),
          key: { tenant_id: TENANT_A, id: 42n },
          status: "   ",
          expectedLeaseEpoch: 1n,
        }),
      ).rejects.toSatisfy(
        (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_QUEUE_STATUS",
      );

      // Verify row 42 remained untouched in 'processing' with NULL delivered_at
      const jobRow = await adminDriver.query<{
        readonly status: string;
        readonly delivered_at: string | null;
      }>("SELECT status, delivered_at::text FROM public.jobs WHERE id = 42");
      expect(jobRow.rows[0]).toEqual({ status: "processing", delivered_at: null });
    } finally {
      // M6 teardown assertion: max1Pool.end() MUST complete promptly without hanging!
      await Promise.race([
        max1Pool.end(),
        new Promise<never>((_, reject) =>
          setTimeout(
            () => reject(new Error("max1Pool.end() hung after throwing release listener")),
            3_000,
          ),
        ),
      ]);
      await adminDriver.close();
      await clone.drop();
    }
  }, 60_000);

  it("Astra M1, M3, M4, L1, L2: overlay invariant validation, fail-closed verify mode, global-vs-db role setting drift, canonical requireRole, and cluster error env var", async () => {
    const snap = makeMinimalSnapshot();

    // M1: defineOverlay rejects blank invariant enforcement identifiers
    expect(() =>
      defineOverlay({
        tables: { items: { scope: { kind: "tenant" } } },
        invariants: [
          {
            kind: "states",
            table: "items",
            column: "",
            initial: ["open"],
            transitions: { open: [] },
            constraintName: "",
            triggerName: "",
          },
        ],
      }),
    ).toThrow(PgCanonInvariantError);

    expect(() =>
      defineOverlay({
        tables: { items: { scope: { kind: "tenant" } } },
        invariants: [
          {
            kind: "setInvariant",
            name: "blank_set",
            table: "items",
            triggerName: "",
            constraintNames: [],
            deferred: true,
          },
        ],
      }),
    ).toThrow(PgCanonInvariantError);

    expect(() =>
      defineOverlay({
        tables: { items: { scope: { kind: "tenant" } } },
        invariants: [
          {
            kind: "counterOnAnchor",
            name: "blank_ctr",
            anchorTable: "items",
            counterColumn: "cnt",
            sourceTable: "items",
            ownerRole: "invariant_owner",
            triggerName: "",
            constraintName: "chk",
          },
        ],
      }),
    ).toThrow(PgCanonInvariantError);

    // M1b: verifyOverlay also fails closed if a manually constructed overlay bypasses defineOverlay
    const rawMalformedOverlay = {
      spec: {
        tables: { items: { scope: { kind: "tenant" as const } } },
        invariants: [
          {
            kind: "setInvariant" as const,
            name: "bypass_set",
            table: "items",
            triggerName: "",
            constraintNames: [],
            deferred: true,
          },
        ],
      },
      tables: new Map([["public.items", { scope: { kind: "tenant" as const } }]]),
      ignoreTables: new Set<string>(),
      unclassifiedTables: new Set<string>(),
      ignoreSchemas: new Set<string>(),
    };
    const m1BypassReport = verifyOverlay(snap, rawMalformedOverlay);
    expect(m1BypassReport.ok).toBe(false);
    expect(m1BypassReport.errors.some((e) => e.code === "INVALID_OVERLAY_INVARIANT")).toBe(true);

    // M3: Invalid programmatic verify mode fails closed across all verification entrypoints
    const validOverlay = defineOverlay({
      tables: { items: { scope: { kind: "tenant" } } },
    });
    expect(() => diffCatalogSnapshots(snap, snap, { mode: "excat" as unknown as "exact" })).toThrow(
      PgCanonInvariantError,
    );
    expect(() =>
      verifyOverlay(snap, validOverlay, { mode: "excat" as unknown as "exact" }),
    ).toThrow(PgCanonInvariantError);

    const dummyDriver = {
      connect: async () => {
        throw new Error("should not connect on invalid mode");
      },
      query: async () => {
        throw new Error("should not query on invalid mode");
      },
      close: async () => {},
    };
    await expect(
      verifyAgainstReference(
        dummyDriver,
        { kind: "driver", driver: dummyDriver },
        { mode: "excat" as unknown as "exact" },
      ),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_VERIFY_MODE",
    );
    await expect(
      verifySchema(dummyDriver, antiTodoGraph, { mode: "excat" as unknown as "exact" }),
    ).rejects.toSatisfy(
      (e: unknown) => isPgCanonInvariantError(e) && e.code === "PGCANON_INVALID_VERIFY_MODE",
    );

    // M4: Global role setting drift masked by identical per-database override MUST fail!
    const refRoleSnap: CatalogSnapshot = {
      ...snap,
      currentDatabase: "ref_db",
      roles: [
        {
          name: "app_web",
          login: true,
          bypassRls: false,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: { statement_timeout: "2s" },
          globalSettings: { statement_timeout: "5s" },
          databaseSettings: { statement_timeout: "2s" },
        },
      ],
    };
    const liveRoleSnap: CatalogSnapshot = {
      ...snap,
      currentDatabase: "live_db",
      roles: [
        {
          name: "app_web",
          login: true,
          bypassRls: false,
          superuser: false,
          createRole: false,
          createDb: false,
          replication: false,
          settings: { statement_timeout: "2s" },
          globalSettings: { statement_timeout: "1s" },
          databaseSettings: { statement_timeout: "2s" },
        },
      ],
    };
    const m4Diff = diffCatalogSnapshots(liveRoleSnap, refRoleSnap, { mode: "exact" });
    expect(m4Diff.ok).toBe(false);
    const m4Diag = m4Diff.errors.find(
      (e) => e.code === "ROLE_SETTINGS_DRIFT" && e.object === "role:app_web.statement_timeout",
    );
    expect(m4Diag).toBeDefined();
    expect(m4Diag?.message).toContain("global setting");
    expect(m4Diag?.remediationSql).toBe(`ALTER ROLE "app_web" SET "statement_timeout" = '5s';`);

    // L1: requireRole rejects leading/trailing whitespace so runtime matches inferred literal type
    expect(() => asTenant(TENANT_A, USER_A).requireRole(" admin ")).toThrow(PgCanonInvariantError);
    expect(asTenant(TENANT_A, USER_A).requireRole("admin").requiredRoles).toEqual(["admin"]);

    // L2: Ephemeral cluster startup error recommends PGCANON_TEST_ADMIN_URL (never PGCANON_PG18_URL)
    const fakeBinDir = await mkdtemp(join(tmpdir(), "pgcanon-r12-fakebin-"));
    const prevBin = process.env["PGCANON_PG_BIN"];
    const prevAdmin = process.env["PGCANON_TEST_ADMIN_URL"];
    try {
      const fakeInitdb = join(fakeBinDir, "initdb");
      const fakePgCtl = join(fakeBinDir, "pg_ctl");
      await writeFile(
        fakeInitdb,
        `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "initdb (PostgreSQL) 18.7"; exit 0; fi\nmkdir -p "$2"\nexit 0\n`,
      );
      await writeFile(
        fakePgCtl,
        `#!/bin/sh\ncase "$*" in\n  *status*) exit 3;;\n  *stop*) exit 0;;\n  *) echo "synthetic pg_ctl start failure" >&2; exit 1;;\nesac\n`,
      );
      await chmod(fakeInitdb, 0o755);
      await chmod(fakePgCtl, 0o755);
      process.env["PGCANON_PG_BIN"] = fakeBinDir;
      delete process.env["PGCANON_TEST_ADMIN_URL"];

      await expect(ensurePgCluster()).rejects.toSatisfy((err: unknown) => {
        if (!isPgCanonInvariantError(err)) return false;
        const rem = err.remediation ?? "";
        return rem.includes("PGCANON_TEST_ADMIN_URL") && !rem.includes("PGCANON_PG18_URL");
      });
    } finally {
      if (prevBin === undefined) delete process.env["PGCANON_PG_BIN"];
      else process.env["PGCANON_PG_BIN"] = prevBin;
      if (prevAdmin === undefined) delete process.env["PGCANON_TEST_ADMIN_URL"];
      else process.env["PGCANON_TEST_ADMIN_URL"] = prevAdmin;
      await rm(fakeBinDir, { recursive: true, force: true }).catch(() => {});
    }
  });
});
