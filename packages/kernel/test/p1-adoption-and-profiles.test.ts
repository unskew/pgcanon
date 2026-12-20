/**
 * Core invariant: Unit + live PostgreSQL 18.7 verification for P1/P2 adoption
 * workflows and managed-host profiles:
 * - Top-level SQL statement splitting (`splitTopLevelSqlStatements` /
 *   `requiresNonTransactionalExecution`) enabling `CREATE INDEX CONCURRENTLY`,
 *   `DROP INDEX CONCURRENTLY`, and Drizzle Kit `--> statement-breakpoint`
 *   migrations in both `@pgcanon/verify` and `@pgcanon/pgtest`
 * - Native Node >=22.12 TypeScript overlay loading (`pgcanon diff --overlay *.ts`)
 * - CLI `--version` / `-v` and libpq `key=value` `--admin-url` support
 * - Managed-host profile verification matrix (Self-hosted, AWS RDS/Aurora
 *   `--table-schema app --no-manage-public`, Cloud SQL/Neon/Supabase IaC
 *   `--no-create-roles --no-pin-role-settings --no-search-bypass-rls`, and
 *   restricted `migrator NOBYPASSRLS` with `--no-migrator-bypass-rls`) on an
 *   isolated ephemeral PG 18 cluster so role mutations never affect parallel suites.
 */

import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  createPgDriver,
  isPgCanonInvariantError,
  requiresNonTransactionalExecution,
  rewritePgConnectionString,
  splitTopLevelSqlStatements,
} from "@pgcanon/core";
import {
  cloneTemplateDatabase,
  ensurePg18Cluster,
  type PgClusterHandle,
  prepareTemplateDatabase,
  type TemplateDatabaseHandle,
} from "@pgcanon/pgtest";
import {
  emitKernelBootstrapSql,
  loadSqlMigrationsFromDir,
  verifyKernelRuntimeContract,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { afterAll, describe, expect, inject, it } from "vitest";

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

async function execVerifyCli(
  argv: readonly string[],
  cwd?: string,
): Promise<{ readonly code: number; readonly stdout: string; readonly stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await runVerifyCli(argv, {
    ...(cwd !== undefined ? { cwd } : {}),
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
  });
  return { code, stdout, stderr };
}

describe("P1/P2 adoption workflows: concurrent migrations, Drizzle Kit, native .ts overlays, libpq URLs, and managed-host profiles", () => {
  const createdTemplates: TemplateDatabaseHandle[] = [];

  afterAll(async () => {
    for (const tpl of createdTemplates) {
      await tpl.drop().catch(() => {});
    }
  });

  it("splits top-level SQL statements safely (DO $$, BEGIN ATOMIC with CASE, Drizzle Kit breakpoints) and rewrites URI + libpq connection strings", () => {
    const sql = [
      "-- Drizzle Kit header",
      "CREATE TABLE public.t (id int PRIMARY KEY, note text DEFAULT 'a;b');",
      "--> statement-breakpoint",
      "CREATE INDEX CONCURRENTLY t_note_idx ON public.t (note);",
      "--> statement-breakpoint",
      `DO $$ BEGIN PERFORM 'inside;dollar'; END; $$;`,
      `CREATE FUNCTION public.atomic_case(x int) RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN x > 0 THEN 1 ELSE 0 END; END;`,
      "/* trailing ; comment */",
    ].join("\n");

    expect(requiresNonTransactionalExecution(sql)).toBe(true);
    const stmts = splitTopLevelSqlStatements(sql);
    expect(stmts).toHaveLength(4);
    expect(stmts[0]).toContain("CREATE TABLE public.t");
    expect(stmts[1]).toContain("CREATE INDEX CONCURRENTLY t_note_idx");
    expect(stmts[2]).toContain("DO $$ BEGIN PERFORM 'inside;dollar'; END; $$");
    expect(stmts[3]).toContain("BEGIN ATOMIC SELECT CASE WHEN x > 0 THEN 1 ELSE 0 END; END");

    // Comments, strings, and dollar-quoted blocks never trigger non-transactional splitting.
    const normalSql = [
      "-- CREATE INDEX CONCURRENTLY should not trigger",
      "INSERT INTO public.t VALUES (1, 'VACUUM; CREATE INDEX CONCURRENTLY');",
      "DO $$ BEGIN PERFORM 'VACUUM'; END; $$;",
    ].join("\n");
    expect(requiresNonTransactionalExecution(normalSql)).toBe(false);

    // URI rewriting
    expect(
      rewritePgConnectionString(
        "postgres://postgres:secret@127.0.0.1:5432/postgres?sslmode=disable",
        {
          database: "mydb",
          user: "migrator",
        },
      ),
    ).toBe("postgres://migrator:secret@127.0.0.1:5432/mydb?sslmode=disable");

    // Libpq key=value rewriting (converts to canonical node-postgres URI while preserving extra params & encoding password)
    const rewrittenLibpq = rewritePgConnectionString(
      "host=127.0.0.1 port=5432 dbname=postgres user=postgres sslmode=require",
      {
        database: "pgc_ref_1",
        password: "p'w with\\space",
      },
    );
    const parsedLibpq = new URL(rewrittenLibpq);
    expect(parsedLibpq.protocol).toBe("postgresql:");
    expect(parsedLibpq.hostname).toBe("127.0.0.1");
    expect(parsedLibpq.port).toBe("5432");
    expect(parsedLibpq.pathname).toBe("/pgc_ref_1");
    expect(parsedLibpq.username).toBe("postgres");
    expect(decodeURIComponent(parsedLibpq.password)).toBe("p'w with\\space");
    expect(parsedLibpq.searchParams.get("sslmode")).toBe("require");

    // Fails closed on invalid/empty connection string
    let invalidErr: unknown;
    try {
      rewritePgConnectionString("not-a-valid-conn-string", { database: "x" });
    } catch (err) {
      invalidErr = err;
    }
    expect(
      isPgCanonInvariantError(invalidErr) && invalidErr.code === "PGCANON_INVALID_CONN_STRING",
    ).toBe(true);
  });

  it("replays Drizzle Kit --> statement-breakpoint + CREATE/DROP INDEX CONCURRENTLY, libpq --admin-url, native .ts overlay, and --version on live PG 18.7", async () => {
    const cfg = inject("pgTestConfig");
    const tmpRoot = await mkdtemp(join(tmpdir(), "pgc-p1-adopt-"));
    const migDir = join(tmpRoot, "drizzle-sql");
    await mkdir(migDir, { recursive: true });

    try {
      // CLI --version / -v
      const v1 = await execVerifyCli(["--version"]);
      expect(v1.code).toBe(0);
      expect(v1.stderr).toBe("");
      expect(v1.stdout.trim()).toBe("@pgcanon/verify 0.1.0");
      const v2 = await execVerifyCli(["-v"]);
      expect(v2.code).toBe(0);
      expect(v2.stdout.trim()).toBe("@pgcanon/verify 0.1.0");

      // Migration 0001: Drizzle Kit style with `--> statement-breakpoint` + CREATE INDEX CONCURRENTLY
      await writeFile(
        join(migDir, "0001_init.sql"),
        [
          "CREATE TABLE public.articles (",
          "  id uuid PRIMARY KEY,",
          "  slug text NOT NULL,",
          "  title text NOT NULL",
          ");",
          "--> statement-breakpoint",
          "ALTER TABLE public.articles ENABLE ROW LEVEL SECURITY;",
          "--> statement-breakpoint",
          "ALTER TABLE public.articles FORCE ROW LEVEL SECURITY;",
          "--> statement-breakpoint",
          "REVOKE ALL ON TABLE public.articles FROM PUBLIC;",
          "--> statement-breakpoint",
          "CREATE POLICY articles_allow_read ON public.articles AS PERMISSIVE FOR SELECT TO app_web USING (true);",
          "--> statement-breakpoint",
          "CREATE POLICY articles_ceiling ON public.articles AS RESTRICTIVE FOR ALL TO app_web USING (true);",
          "--> statement-breakpoint",
          "CREATE UNIQUE INDEX CONCURRENTLY articles_slug_uidx ON public.articles (slug);",
          "--> statement-breakpoint",
          "CREATE INDEX CONCURRENTLY articles_tmp_idx ON public.articles (title);",
          "--> statement-breakpoint",
          "DROP INDEX CONCURRENTLY public.articles_tmp_idx;",
        ].join("\n"),
        "utf8",
      );

      // Native Node >=22.12 TypeScript overlay file (type annotations + `import type`, zero build step!)
      const verifyDistUrl = resolve("packages/verify/dist/index.js");
      const overlayTsPath = join(tmpRoot, "overlay.ts");
      await writeFile(
        overlayTsPath,
        [
          `import type { SemanticOverlay } from ${JSON.stringify(verifyDistUrl)};`,
          `import { defineOverlay } from ${JSON.stringify(verifyDistUrl)};`,
          "",
          "export const overlay: SemanticOverlay = defineOverlay({",
          "  tables: {",
          `    articles: { scope: { kind: "global", public: false }, lifecycle: { kind: "mutable" } },`,
          "  },",
          "});",
        ].join("\n"),
        "utf8",
      );

      // Load migrations and prove BOTH prepareTemplateDatabase and verifyAgainstReference succeed with CONCURRENTLY!
      const migrations = await loadSqlMigrationsFromDir(migDir);
      const tpl = await prepareTemplateDatabase({
        adminUrl: cfg.adminUrl,
        templateName: `pgc_p1_conc_${process.pid}`,
        migrations,
      });
      createdTemplates.push(tpl);

      const liveClone = await cloneTemplateDatabase(tpl, `pgc_p1_conc_live_${process.pid}`);
      try {
        // Build libpq key=value admin connection string from cfg.adminUrl
        const parsedAdmin = new URL(cfg.adminUrl);
        const libpqAdminUrl = [
          `host=${parsedAdmin.hostname}`,
          `port=${parsedAdmin.port || "5432"}`,
          `dbname=${decodeURIComponent(parsedAdmin.pathname.slice(1) || "postgres")}`,
          `user=${decodeURIComponent(parsedAdmin.username || "postgres")}`,
          ...(parsedAdmin.password ? [`password=${decodeURIComponent(parsedAdmin.password)}`] : []),
        ].join(" ");

        // Run pgcanon diff CLI with libpq --admin-url AND native .ts --overlay!
        const res = await execVerifyCli([
          "diff",
          "--url",
          liveClone.urlFor("postgres"),
          "--migrations",
          migDir,
          "--admin-url",
          libpqAdminUrl,
          "--allow-same-cluster",
          "--overlay",
          overlayTsPath,
          "--json",
        ]);
        expect(res.stderr).toBe("");
        expect(res.code, res.stdout).toBe(0);
        const parsed = JSON.parse(res.stdout) as {
          readonly ok: boolean;
          readonly errorCount: number;
        };
        expect(parsed.ok).toBe(true);
        expect(parsed.errorCount).toBe(0);
      } finally {
        await liveClone.drop();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("verifies managed-host bootstrap profiles (self-hosted, AWS RDS app-schema, Cloud SQL/Neon/Supabase IaC, and migrator NOBYPASSRLS) end-to-end on isolated PG 18.7", async () => {
    // Boot a dedicated isolated ephemeral PG 18 cluster so altering cluster-wide roles
    // (unpinning role GUCs, search_owner/migrator NOBYPASSRLS) never interferes with parallel tests.
    const prevExternal = process.env["PGCANON_TEST_ADMIN_URL"];
    delete process.env["PGCANON_TEST_ADMIN_URL"];
    let cluster: PgClusterHandle | undefined;
    const clusterPromise = ensurePg18Cluster();
    if (prevExternal !== undefined) {
      process.env["PGCANON_TEST_ADMIN_URL"] = prevExternal;
    }

    cluster = await clusterPromise;
    const tmpRoot = await mkdtemp(join(tmpdir(), "pgc-p1-profiles-"));
    try {
      const admin = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
      try {
        // Profile 1: Self-hosted / Docker defaults
        {
          const dir = join(tmpRoot, "selfhosted");
          await mkdir(dir, { recursive: true });
          const sql = emitKernelBootstrapSql({});
          await writeFile(join(dir, "0001_bootstrap.sql"), sql, "utf8");
          const migrations = await loadSqlMigrationsFromDir(dir);
          const tpl = await prepareTemplateDatabase({
            adminUrl: cluster.adminUrl,
            templateName: "pgc_prof_selfhosted",
            migrations,
          });
          const live = await cloneTemplateDatabase(tpl, "pgc_prof_selfhosted_live");
          const liveDrv = createPgDriver({ connectionString: live.urlFor("postgres"), max: 1 });
          try {
            const contract = await verifyKernelRuntimeContract(liveDrv);
            expect(contract.ok, JSON.stringify(contract.diagnostics)).toBe(true);
            const cli = await execVerifyCli([
              "diff",
              "--url",
              live.urlFor("postgres"),
              "--migrations",
              dir,
              "--admin-url",
              cluster.adminUrl,
              "--allow-same-cluster",
            ]);
            expect(cli.stderr).toBe("");
            expect(cli.code).toBe(0);
          } finally {
            await liveDrv.close();
            await live.drop();
            await tpl.drop();
          }
        }

        // Profile 2: AWS RDS / Aurora (`--table-schema app --no-manage-public`)
        {
          const dir = join(tmpRoot, "rds-app");
          await mkdir(dir, { recursive: true });
          const bootCli = await execVerifyCli([
            "bootstrap",
            "--table-schema",
            "app",
            "--no-manage-public",
            "--out",
            join(dir, "0001_bootstrap.sql"),
          ]);
          expect(bootCli.code).toBe(0);
          const migrations = await loadSqlMigrationsFromDir(dir);
          const tpl = await prepareTemplateDatabase({
            adminUrl: cluster.adminUrl,
            templateName: "pgc_prof_rds",
            migrations,
          });
          const live = await cloneTemplateDatabase(tpl, "pgc_prof_rds_live");
          const liveDrv = createPgDriver({ connectionString: live.urlFor("postgres"), max: 1 });
          try {
            // Public schema must NOT have been altered to migrator when --no-manage-public is set (PG 18 default is pg_database_owner)!
            const pubOwner = await liveDrv.query<{ readonly owner: string }>(
              "SELECT pg_get_userbyid(nspowner) AS owner FROM pg_catalog.pg_namespace WHERE nspname = 'public'",
            );
            expect(pubOwner.rows[0]?.owner).toBe("pg_database_owner");

            const contract = await verifyKernelRuntimeContract(liveDrv, { tableSchema: "app" });
            expect(contract.ok, JSON.stringify(contract.diagnostics)).toBe(true);

            // pgcanon diff auto-detects tableSchema: "app" from the reference DB!
            const cli = await execVerifyCli([
              "diff",
              "--url",
              live.urlFor("postgres"),
              "--migrations",
              dir,
              "--admin-url",
              cluster.adminUrl,
              "--allow-same-cluster",
            ]);
            expect(cli.stderr).toBe("");
            expect(cli.code).toBe(0);

            // Negative control: dropping app.command_receipts fails closed!
            await liveDrv.query("DROP TABLE app.command_receipts");
            const droppedCli = await execVerifyCli([
              "diff",
              "--url",
              live.urlFor("postgres"),
              "--migrations",
              dir,
              "--admin-url",
              cluster.adminUrl,
              "--allow-same-cluster",
              "--json",
            ]);
            expect(droppedCli.code).toBe(1);
            const droppedParsed = JSON.parse(droppedCli.stdout) as {
              readonly diagnostics: readonly { readonly code: string }[];
            };
            expect(
              droppedParsed.diagnostics.some((d) => d.code === "KERNEL_MISSING_SYSTEM_TABLE"),
            ).toBe(true);
          } finally {
            await liveDrv.close();
            await live.drop();
            await tpl.drop();
          }
        }

        // Profile 3 & 4: Cloud SQL / Neon / Supabase IaC-provisioned roles:
        // Reset role GUCs and switch search_owner to NOBYPASSRLS (Profile 3), then also migrator to NOBYPASSRLS (Profile 4).
        await admin.query(`
          ALTER ROLE app_web RESET ALL;
          ALTER ROLE app_worker RESET ALL;
          ALTER ROLE migrator RESET ALL;
          ALTER ROLE search_owner WITH NOLOGIN NOBYPASSRLS;
        `);
        {
          const dir = join(tmpRoot, "managed-iac");
          await mkdir(dir, { recursive: true });
          const bootCli = await execVerifyCli([
            "bootstrap",
            "--table-schema",
            "app",
            "--no-manage-public",
            "--no-create-roles",
            "--no-pin-role-settings",
            "--no-search-bypass-rls",
            "--out",
            join(dir, "0001_bootstrap.sql"),
          ]);
          expect(bootCli.code).toBe(0);
          const migrations = await loadSqlMigrationsFromDir(dir);
          const tpl = await prepareTemplateDatabase({
            adminUrl: cluster.adminUrl,
            templateName: "pgc_prof_iac",
            migrations,
          });
          const live = await cloneTemplateDatabase(tpl, "pgc_prof_iac_live");
          const liveDrv = createPgDriver({ connectionString: live.urlFor("postgres"), max: 1 });
          try {
            // Profile 3 passes with pinRoleSettings: false + allowSearchOwnerBypassRls: false
            const c3 = await verifyKernelRuntimeContract(liveDrv, {
              tableSchema: "app",
              pinRoleSettings: false,
              allowSearchOwnerBypassRls: false,
            });
            expect(c3.ok, JSON.stringify(c3.diagnostics)).toBe(true);

            // Negative control: default pinRoleSettings: true fails on unpinned IaC roles!
            const c3Strict = await verifyKernelRuntimeContract(liveDrv, {
              tableSchema: "app",
              allowSearchOwnerBypassRls: false,
            });
            expect(c3Strict.ok).toBe(false);
            expect(c3Strict.diagnostics.some((d) => d.code === "KERNEL_ROLE_SETTING")).toBe(true);

            const cli3 = await execVerifyCli([
              "diff",
              "--url",
              live.urlFor("postgres"),
              "--migrations",
              dir,
              "--admin-url",
              cluster.adminUrl,
              "--allow-same-cluster",
              "--no-pin-role-settings",
              "--no-search-bypass-rls",
            ]);
            expect(cli3.stderr).toBe("");
            expect(cli3.code).toBe(0);

            // Profile 4: restricted host where migrator is also LOGIN NOBYPASSRLS!
            await admin.query("ALTER ROLE migrator WITH LOGIN NOBYPASSRLS");
            const c4Strict = await verifyKernelRuntimeContract(liveDrv, {
              tableSchema: "app",
              pinRoleSettings: false,
              allowSearchOwnerBypassRls: false,
            });
            expect(c4Strict.ok).toBe(false);
            expect(
              c4Strict.diagnostics.some(
                (d) => d.code === "KERNEL_ROLE_FLAGS" && d.object === "role:migrator",
              ),
            ).toBe(true);

            const c4 = await verifyKernelRuntimeContract(liveDrv, {
              tableSchema: "app",
              pinRoleSettings: false,
              allowSearchOwnerBypassRls: false,
              allowMigratorBypassRls: false,
            });
            expect(c4.ok, JSON.stringify(c4.diagnostics)).toBe(true);

            const cli4 = await execVerifyCli([
              "diff",
              "--url",
              live.urlFor("postgres"),
              "--migrations",
              dir,
              "--admin-url",
              cluster.adminUrl,
              "--allow-same-cluster",
              "--no-pin-role-settings",
              "--no-search-bypass-rls",
              "--no-migrator-bypass-rls",
            ]);
            expect(cli4.stderr).toBe("");
            expect(cli4.code).toBe(0);
          } finally {
            await liveDrv.close();
            await live.drop();
            await tpl.drop();
          }
        }

        // Verify zero leftover databases on the isolated cluster
        const leftover = await admin.query<{ readonly datname: string }>(
          "SELECT datname FROM pg_catalog.pg_database WHERE datname LIKE 'pgc_%'",
        );
        expect(leftover.rows).toEqual([]);
      } finally {
        await admin.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
      await cluster.stop();
    }
  }, 60_000);
});
