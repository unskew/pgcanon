/**
 * Core invariant: Unit + live PostgreSQL 18 proof for managed-Postgres bootstrap
 * options (`managePublicSchema`, `createRoles`, `pinRoleSettings`,
 * `allowSearchOwnerBypassRls`), re-run idempotency, and the zero-dependency
 * `pgcanon` CLI (`bootstrap`, `scaffold`, `verify`, `guards`) including exit
 * codes (`0`/`1`/`2`), auto-detection fail-closed behavior, and URL redaction.
 */

import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { emitKernelBootstrapSql, verifyKernelRuntimeContract } from "../src/bootstrap-sql.js";
import { redactDatabaseUrls, runCli } from "../src/cli.js";
import { emitCatalogGuards } from "../src/emit-guards.js";
import { PgCanonInvariantError } from "../src/errors.js";
import { createPgDriver, type Graph, type PgDriver } from "../src/index.js";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "../src/testing/index.js";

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

interface CapturedCli {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function execCli(
  argv: readonly string[],
  opts?: { readonly env?: Readonly<Record<string, string | undefined>>; readonly cwd?: string },
): Promise<CapturedCli> {
  let stdout = "";
  let stderr = "";
  const code = await runCli(argv, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
    env: opts?.env ?? {},
    ...(opts?.cwd !== undefined ? { cwd: opts.cwd } : {}),
  });
  return { code, stdout, stderr };
}

const ANTI_TODO_COMPILED_GRAPH = resolve("examples/anti-todo/dist/src/graph/index.js");

function dbUrlFor(baseUrl: string, database: string, user = "postgres", password?: string): string {
  const url = new URL(baseUrl);
  url.pathname = `/${database}`;
  url.username = user;
  if (password !== undefined) {
    url.password = password;
  } else {
    url.password = "";
  }
  return url.toString();
}

describe("pgcanon CLI & managed bootstrap — pure unit tests", () => {
  let tempDir: string;

  beforeAll(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "pgcanon-cli-unit-"));
  });

  afterAll(async () => {
    await rm(tempDir, { recursive: true, force: true });
  });

  it("prints help on --help / -h / help and subcommand --help with exit code 0", async () => {
    for (const argv of [
      ["--help"],
      ["-h"],
      ["help"],
      ["bootstrap", "--help"],
      ["scaffold", "--help"],
      ["verify", "--help"],
      ["guards", "--help"],
    ]) {
      const res = await execCli(argv);
      expect(res.code).toBe(0);
      expect(res.stdout).toContain("Usage:");
      expect(res.stderr).toBe("");
    }
  });

  it("returns exit code 2 on missing command, unknown command/flags, positionals, or invalid values", async () => {
    const cases: readonly (readonly string[])[] = [
      [],
      ["bogus"],
      ["bootstrap", "--unknown-flag"],
      ["bootstrap", "extra-pos"],
      ["bootstrap", "--schema", "custom"],
      ["scaffold"],
      ["scaffold", "--url", "postgres://u:p@127.0.0.1:1/db", "--export-name", "123bad"],
      ["verify"],
      ["verify", "--graph", "x.js"],
      ["verify", "--graph", "x.js", "--url", "postgres://u:p@127.0.0.1:1/db", "--mode", "loose"],
      ["guards"],
      ["guards", "--graph", "x.js", "--lock-timeout", "2s; DROP TABLE x"],
      ["guards", "--graph", "x.js", "--triggers", "sometimes"],
    ];
    for (const argv of cases) {
      const res = await execCli(argv);
      expect(res.code, `argv=${JSON.stringify(argv)}`).toBe(2);
      expect(res.stderr.length).toBeGreaterThan(0);
    }
  });

  it("redacts database URL userinfo and passwords in errors", async () => {
    const raw = "postgres://admin:Sup3rS3cretP@ss@127.0.0.1:1/mydb";
    const redacted = redactDatabaseUrls(`connect failed for ${raw} (secret=Sup3rS3cretP@ss)`, raw);
    expect(redacted).not.toContain("Sup3rS3cretP@ss");
    expect(redacted).toContain("postgres://***@127.0.0.1:1/mydb");

    const encodedUrl = "postgres://admin:My%20S3cr3t%21@127.0.0.1:1/mydb";
    const encodedRedacted = redactDatabaseUrls(
      `failed URL=${encodedUrl} decoded=My S3cr3t!`,
      encodedUrl,
    );
    expect(encodedRedacted).not.toContain("My%20S3cr3t%21");
    expect(encodedRedacted).not.toContain("My S3cr3t!");

    const scaffoldRes = await execCli([
      "scaffold",
      "--url",
      "postgres://secretuser:UltraSecretPw99@127.0.0.1:1/nonexistent",
    ]);
    expect(scaffoldRes.code).toBe(2);
    expect(scaffoldRes.stderr).not.toContain("UltraSecretPw99");
    expect(scaffoldRes.stderr).not.toContain("secretuser:");

    const verifyRes = await execCli([
      "verify",
      "--graph",
      "missing-graph.js",
      "--url=postgres://secretuser:UltraSecretPw99@127.0.0.1:1/nonexistent",
    ]);
    expect(verifyRes.code).toBe(2);
    expect(verifyRes.stderr).not.toContain("UltraSecretPw99");
  });

  it("emits expected SQL for all managed-Postgres bootstrap flag combinations and --out", async () => {
    const defaultRes = await execCli(["bootstrap"]);
    expect(defaultRes.code).toBe(0);
    expect(defaultRes.stdout).toContain("CREATE ROLE migrator");
    expect(defaultRes.stdout).toContain("ALTER ROLE app_web SET TimeZone = 'UTC';");
    expect(defaultRes.stdout).toContain("ALTER SCHEMA public OWNER TO migrator;");
    expect(defaultRes.stdout).toContain("REVOKE ALL ON SCHEMA public FROM PUBLIC;");
    expect(defaultRes.stdout).toContain("GRANT CREATE ON SCHEMA public TO migrator;");
    expect(defaultRes.stdout).toContain("NOLOGIN BYPASSRLS");
    expect(defaultRes.stdout).toContain("system_access_log");
    expect(defaultRes.stdout).toContain("command_receipts");

    const noPublic = await execCli(["bootstrap", "--no-manage-public"]);
    expect(noPublic.code).toBe(0);
    expect(noPublic.stdout).not.toContain("ALTER SCHEMA public OWNER TO migrator;");
    expect(noPublic.stdout).not.toContain("REVOKE ALL ON SCHEMA public FROM PUBLIC;");
    expect(noPublic.stdout).not.toContain("GRANT CREATE ON SCHEMA public TO migrator;");
    expect(noPublic.stdout).toContain("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION migrator;");

    const appOnly = await execCli([
      "bootstrap",
      "--table-schema",
      "app",
      "--no-manage-public",
      "--no-create-roles",
      "--no-search-bypass-rls",
    ]);
    expect(appOnly.code).toBe(0);
    expect(appOnly.stdout).not.toContain("CREATE ROLE");
    expect(appOnly.stdout).not.toContain("ALTER ROLE migrator WITH");
    expect(appOnly.stdout).toContain("ALTER ROLE app_web SET TimeZone = 'UTC';");
    expect(appOnly.stdout).toContain("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION migrator;");
    expect(appOnly.stdout).toContain("app.system_access_log");
    expect(appOnly.stdout).not.toContain("ALTER SCHEMA public");
    expect(appOnly.stdout).not.toContain("REVOKE ALL ON SCHEMA public");

    const noPin = await execCli([
      "bootstrap",
      "--no-create-roles",
      "--no-pin-role-settings",
      "--no-system-tables",
      "--tenants-table",
      "app.tenants",
      "--actors-table",
      "app.actors",
    ]);
    expect(noPin.code).toBe(0);
    expect(noPin.stdout).not.toContain("CREATE ROLE");
    expect(noPin.stdout).not.toContain("ALTER ROLE app_web SET");
    expect(noPin.stdout).not.toContain("CREATE TABLE IF NOT EXISTS public.system_access_log");
    expect(noPin.stdout).toContain("FROM app.tenants t");
    expect(noPin.stdout).toContain("FROM app.actors a");

    const noSearchBypass = await execCli(["bootstrap", "--no-search-bypass-rls"]);
    expect(noSearchBypass.code).toBe(0);
    expect(noSearchBypass.stdout).toContain("rolname = 'search_owner'");
    expect(noSearchBypass.stdout).toContain("CREATE ROLE search_owner NOLOGIN NOBYPASSRLS;");
    expect(noSearchBypass.stdout).not.toContain("CREATE ROLE search_owner NOLOGIN BYPASSRLS;");

    const outPath = join(tempDir, "nested", "bootstrap.sql");
    const outRes = await execCli(["bootstrap", "--table-schema", "app", "--out", outPath]);
    expect(outRes.code).toBe(0);
    expect(outRes.stdout).toBe("");
    const saved = await readFile(outPath, "utf8");
    expect(saved).toContain("CREATE TABLE IF NOT EXISTS app.command_receipts");
  });

  it("loads Graph exports fail-closed (0 exports, >1 exports, deduped default+named) and emits offline guards", async () => {
    const emptyMod = join(tempDir, "empty-graph.mjs");
    await writeFile(emptyMod, "export const notAGraph = { hello: 'world' };\n", "utf8");
    const emptyRes = await execCli(["guards", "--graph", emptyMod]);
    expect(emptyRes.code).toBe(2);
    expect(emptyRes.stderr).toContain("No exported Graph found");

    const makeGraphSrc = (tableName: string): string => `{
      tables: {
        ${tableName}: {
          schema: "public",
          name: ${JSON.stringify(tableName)},
          owner: "migrator",
          scope: { kind: "global", public: true },
          lifecycle: { kind: "mutable" },
          columns: {
            id: {
              codec: { name: "uuid", pgType: "uuid" },
              isNullable: false,
              hasDefault: true,
              isGenerated: false,
              isSensitive: false,
            },
          },
          primaryKey: ["id"],
          foreignKeys: [],
          uniques: [],
          checks: [],
          indexes: [],
          triggers: [],
          grants: { app_web: { select: true } },
        },
      },
      spec: {
        relations: {},
        invariants: [],
        policies: [],
        roles: [],
        functions: [],
        views: [],
        lockOrder: [],
        triggerConstraints: [],
      },
    }`;

    const multiMod = join(tempDir, "multi-graph.mjs");
    await writeFile(
      multiMod,
      `export const firstGraph = ${makeGraphSrc("alpha")};\nexport const secondGraph = ${makeGraphSrc("beta")};\n`,
      "utf8",
    );
    const multiRes = await execCli(["guards", "--graph", multiMod]);
    expect(multiRes.code).toBe(2);
    expect(multiRes.stderr).toContain("Multiple Graph exports");
    expect(multiRes.stderr).toContain("firstGraph");
    expect(multiRes.stderr).toContain("secondGraph");

    const selectedRes = await execCli([
      "guards",
      "--graph",
      multiMod,
      "--export",
      "secondGraph",
      "--lock-timeout",
      "500ms",
      "--triggers",
      "none",
    ]);
    expect(selectedRes.code).toBe(0);
    expect(selectedRes.stdout).toContain("SET LOCAL lock_timeout = '500ms';");
    expect(selectedRes.stdout).toContain("COMMENT ON TABLE public.beta");
    expect(selectedRes.stdout).not.toContain("public.alpha");

    const dupRefMod = join(tempDir, "dup-ref-graph.mjs");
    await writeFile(
      dupRefMod,
      `export const onlyGraph = ${makeGraphSrc("gamma")};\nexport default onlyGraph;\n`,
      "utf8",
    );
    const dupRefRes = await execCli(["guards", "--graph", dupRefMod]);
    expect(dupRefRes.code).toBe(0);
    expect(dupRefRes.stdout).toContain("COMMENT ON TABLE public.gamma");

    // Unsupported --schema explains that runtime kernel targets "app" while --table-schema is configurable.
    const badSchemaRes = await execCli(["bootstrap", "--schema", "custom"]);
    expect(badSchemaRes.code).toBe(2);
    expect(badSchemaRes.stderr).toContain('"app"');
    expect(badSchemaRes.stderr).toContain("--table-schema");

    // --schema app is accepted, and --rotate-passwords emits PASSWORD on existing roles.
    const rotateRes = await execCli(["bootstrap", "--schema", "app", "--rotate-passwords"]);
    expect(rotateRes.code).toBe(0);
    expect(rotateRes.stdout).toMatch(/ELSE\s+ALTER ROLE app_web WITH LOGIN NOBYPASSRLS PASSWORD '/);

    // Default bootstrap omits PASSWORD on the existing-role ELSE branch (and skips no-op ALTER ROLE).
    const noRotateRes = await execCli(["bootstrap"]);
    expect(noRotateRes.code).toBe(0);
    expect(noRotateRes.stdout).toContain("ALTER ROLE app_web WITH LOGIN NOBYPASSRLS;");
    expect(noRotateRes.stdout).not.toMatch(
      /ELSE[\s\S]{0,200}ALTER ROLE app_web WITH LOGIN NOBYPASSRLS PASSWORD '/,
    );

    // emitCatalogGuards validates lockTimeout directly (not only in cli.ts).
    const minimalGraph: Graph = {
      tables: {},
      spec: {
        relations: {},
        invariants: [],
        policies: [],
        roles: [],
        functions: [],
        views: [],
        lockOrder: [],
        triggerConstraints: [],
      },
    };
    let caught: unknown;
    try {
      emitCatalogGuards(minimalGraph, { lockTimeout: "2s; DROP TABLE x" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(PgCanonInvariantError);
    expect((caught as PgCanonInvariantError).code).toBe("PGCANON_INVALID_LOCK_TIMEOUT");
    expect(() => emitCatalogGuards(minimalGraph, { lockTimeout: "2\ns" })).toThrow(
      PgCanonInvariantError,
    );
    expect(() => emitCatalogGuards(minimalGraph, { lockTimeout: "" })).toThrow(
      PgCanonInvariantError,
    );
    expect(emitCatalogGuards(minimalGraph, { lockTimeout: "1.5s" }).totalStatements).toBe(0);
  });
});

describe("pgcanon CLI & managed bootstrap — live PostgreSQL 18 proof", () => {
  let managedDbName: string;
  let adminBase: PgDriver;
  let managedAdmin: PgDriver;
  let clone: ClonedDatabaseHandle;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    managedDbName = `pgc_managed_${process.pid}`;
    adminBase = createPgDriver({ connectionString: cfg.adminUrl, max: 2 });

    await adminBase.query(
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1::text AND pid <> pg_backend_pid()`,
      [managedDbName],
    );
    await adminBase.query(`DROP DATABASE IF EXISTS "${managedDbName}"`);
    await adminBase.query(`CREATE DATABASE "${managedDbName}"`);

    managedAdmin = createPgDriver({
      connectionString: dbUrlFor(cfg.adminUrl, managedDbName),
      max: 2,
    });
    // Ensure migrator does NOT own `public` and has no CREATE on `public`.
    await managedAdmin.query(`REVOKE CREATE ON SCHEMA public FROM PUBLIC, migrator`);

    clone = await cloneTemplateDatabase(
      {
        adminUrl: cfg.adminUrl,
        templateName: cfg.templateName,
        connectRoles: ["migrator", "app_web", "app_worker"],
      },
      `pgc_cli_${process.pid}`,
    );
  });

  afterAll(async () => {
    await Promise.allSettled([managedAdmin?.close(), clone?.drop()]);
    if (adminBase !== undefined) {
      await adminBase
        .query(
          `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1::text AND pid <> pg_backend_pid()`,
          [managedDbName],
        )
        .catch(() => {});
      await adminBase.query(`DROP DATABASE IF EXISTS "${managedDbName}"`).catch(() => {});
      await adminBase.close();
    }
  });

  it("applies managed bootstrap (tableSchema='app', managePublicSchema=false) idempotently when migrator does not own public", async () => {
    const ownerBefore = await managedAdmin.query<{ readonly owner: string }>(
      `SELECT pg_catalog.pg_get_userbyid(nspowner) AS owner FROM pg_catalog.pg_namespace WHERE nspname = 'public'`,
    );
    expect(ownerBefore.rows[0]?.owner).not.toBe("migrator");

    const sql = emitKernelBootstrapSql({
      tableSchema: "app",
      managePublicSchema: false,
      createRoles: false,
      pinRoleSettings: true,
    });
    expect(sql).not.toContain("CREATE ROLE");
    expect(sql).not.toContain("ALTER SCHEMA public");

    // Apply twice to verify full idempotency (tables, indexes, triggers, policies, secrets, owned functions).
    await managedAdmin.query(sql);
    await managedAdmin.query(sql);

    const ownerAfter = await managedAdmin.query<{ readonly owner: string }>(
      `SELECT pg_catalog.pg_get_userbyid(nspowner) AS owner FROM pg_catalog.pg_namespace WHERE nspname = 'public'`,
    );
    expect(ownerAfter.rows[0]?.owner).toBe(ownerBefore.rows[0]?.owner);

    const contract = await verifyKernelRuntimeContract(managedAdmin, {
      schema: "app",
      tableSchema: "app",
    });
    expect(contract.diagnostics).toEqual([]);
    expect(contract.ok).toBe(true);

    // Inside a rolled-back tx (so cluster-wide search_owner is never mutated for sibling tests),
    // verify `allowSearchOwnerBypassRls: false` + `createRoles: true` + `pinRoleSettings: false`
    // applies cleanly twice and sets search_owner to NOBYPASSRLS.
    const conn = await managedAdmin.connect();
    try {
      await conn.query("BEGIN");
      const noBypassSql = emitKernelBootstrapSql({
        tableSchema: "app",
        managePublicSchema: false,
        createRoles: true,
        pinRoleSettings: false,
        allowSearchOwnerBypassRls: false,
      });
      await conn.query(noBypassSql);
      await conn.query(noBypassSql);
      const roleRes = await conn.query<{ readonly rolbypassrls: string }>(
        `SELECT rolbypassrls::text AS rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = 'search_owner'`,
      );
      expect(roleRes.rows[0]?.rolbypassrls).toBe("false");

      // Password preservation: default rotatePasswords=false keeps externally managed password hash;
      // rotatePasswords=true updates it. Rolled back so cluster-wide role password stays intact.
      await conn.query("ALTER ROLE app_web WITH PASSWORD 'external_managed_pw_1'");
      const beforeHash = (
        await conn.query<{ readonly rolpassword: string | null }>(
          `SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = 'app_web'`,
        )
      ).rows[0]?.rolpassword;
      expect(beforeHash).toBeTruthy();

      const preserveSql = emitKernelBootstrapSql({
        tableSchema: "app",
        managePublicSchema: false,
        createRoles: true,
        pinRoleSettings: false,
        passwords: { appWeb: "should_not_overwrite_pw" },
      });
      await conn.query(preserveSql);
      const preservedHash = (
        await conn.query<{ readonly rolpassword: string | null }>(
          `SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = 'app_web'`,
        )
      ).rows[0]?.rolpassword;
      expect(preservedHash).toBe(beforeHash);

      const rotateSql = emitKernelBootstrapSql({
        tableSchema: "app",
        managePublicSchema: false,
        createRoles: true,
        pinRoleSettings: false,
        rotatePasswords: true,
        passwords: { appWeb: "rotated_pw_2" },
      });
      await conn.query(rotateSql);
      const rotatedHash = (
        await conn.query<{ readonly rolpassword: string | null }>(
          `SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = 'app_web'`,
        )
      ).rows[0]?.rolpassword;
      expect(rotatedHash).toBeTruthy();
      expect(rotatedHash).not.toBe(beforeHash);
    } finally {
      await conn.query("ROLLBACK").catch(() => {});
      conn.release();
    }
  });

  it("scaffolds a cloned PG 18 database into valid defineGraph TS source via CLI", async () => {
    const res = await execCli([
      "scaffold",
      "--url",
      clone.urlFor("migrator", "pgcanon_migrator"),
      "--schema",
      "public",
      "--export-name",
      "clonedGraph",
      "--exclude",
      "command_receipts",
    ]);
    expect(res.code).toBe(0);
    expect(res.stdout).toContain("import {");
    expect(res.stdout).toContain("export const clonedGraph = defineGraph({");
    expect(res.stdout).toContain('defineTable("tenants"');
    expect(res.stdout).not.toContain('defineTable("command_receipts"');
  });

  it("verifies clean Anti-Todo clone (exit 0), detects planted drift with --json (exit 1), and diffs guards minimally", async () => {
    const migratorUrl = clone.urlFor("migrator", "pgcanon_migrator");

    const okRes = await execCli([
      "verify",
      "--graph",
      ANTI_TODO_COMPILED_GRAPH,
      "--url",
      migratorUrl,
      "--mode",
      "exact",
    ]);
    expect(okRes.code).toBe(0);
    expect(okRes.stdout).toContain("OK (0 errors, 0 warnings)");

    // Converged DB -> zero redundant ALTER POLICY statements.
    const convergedGuards = await execCli([
      "guards",
      "--graph",
      ANTI_TODO_COMPILED_GRAPH,
      "--url",
      migratorUrl,
    ]);
    expect(convergedGuards.code).toBe(0);
    expect(convergedGuards.stdout).not.toContain("ALTER POLICY");
    expect(convergedGuards.stdout).not.toContain("CREATE POLICY");

    // Offline fresh guards -> emits full guards DDL.
    const freshGuards = await execCli([
      "guards",
      "--graph",
      ANTI_TODO_COMPILED_GRAPH,
      "--lock-timeout",
      "3s",
    ]);
    expect(freshGuards.code).toBe(0);
    expect(freshGuards.stdout).toContain("SET LOCAL lock_timeout = '3s';");
    expect(freshGuards.stdout).toContain("CREATE POLICY");

    // Plant a reversible policy drift fault and confirm verify exits 1 with actionable JSON.
    const cloneAdmin = createPgDriver({
      connectionString: dbUrlFor(inject("pgTestConfig").adminUrl, clone.dbName),
      max: 1,
    });
    try {
      await cloneAdmin.query(`COMMENT ON TABLE public.tenants IS 'drifted-comment-for-cli-test'`);
      const drifted = await execCli([
        "verify",
        "--graph",
        ANTI_TODO_COMPILED_GRAPH,
        "--url",
        migratorUrl,
        "--mode",
        "exact",
        "--json",
      ]);
      expect(drifted.code).toBe(1);
      const parsed = JSON.parse(drifted.stdout) as {
        readonly ok: boolean;
        readonly errorCount: number;
        readonly diagnostics: readonly {
          readonly code: string;
          readonly object: string;
          readonly remediationSql: string;
        }[];
      };
      expect(parsed.ok).toBe(false);
      expect(parsed.errorCount).toBeGreaterThan(0);
      const commentDiag = parsed.diagnostics.find((d) => d.code === "TABLE_COMMENT_DRIFT");
      expect(commentDiag).toBeDefined();
      expect(commentDiag?.remediationSql).toContain("COMMENT ON TABLE public.tenants");

      // Live-diff guards emits only the comment repair (no redundant policy alters).
      const diffGuards = await execCli([
        "guards",
        "--graph",
        ANTI_TODO_COMPILED_GRAPH,
        "--url",
        migratorUrl,
      ]);
      expect(diffGuards.code).toBe(0);
      expect(diffGuards.stdout).toContain("COMMENT ON TABLE public.tenants");
      expect(diffGuards.stdout).not.toContain("ALTER POLICY");

      // Restore comment, then drop a non-guard constraint to verify `guards --url` does NOT claim convergence.
      await cloneAdmin.query(
        `COMMENT ON TABLE public.tenants IS 'pgcanon:scope=tenant lifecycle=mutable tenantKey=id'`,
      );
      await cloneAdmin.query(
        `ALTER TABLE public.proposals DROP CONSTRAINT proposals_credited_le_total`,
      );
      const nonConvergedGuards = await execCli([
        "guards",
        "--graph",
        ANTI_TODO_COMPILED_GRAPH,
        "--url",
        migratorUrl,
      ]);
      expect(nonConvergedGuards.code).toBe(0);
      expect(nonConvergedGuards.stdout).not.toContain("schema converged");
      expect(nonConvergedGuards.stdout).toContain("non-guard verify error(s) remain");
      expect(nonConvergedGuards.stdout).toContain("pgcanon verify");
    } finally {
      await cloneAdmin
        .query(
          `COMMENT ON TABLE public.tenants IS 'pgcanon:scope=tenant lifecycle=mutable tenantKey=id'`,
        )
        .catch(() => {});
      await cloneAdmin
        .query(
          `DO $$ BEGIN
             IF NOT EXISTS (
               SELECT 1 FROM pg_catalog.pg_constraint
                WHERE conname = 'proposals_credited_le_total'
                  AND conrelid = 'public.proposals'::regclass
             ) THEN
               ALTER TABLE public.proposals ADD CONSTRAINT proposals_credited_le_total CHECK (credited_minor <= total_minor);
             END IF;
           END $$;`,
        )
        .catch(() => {});
      await cloneAdmin.close();
    }
  });
});
