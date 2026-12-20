/**
 * Core invariant: Unit + live PostgreSQL 18 proof for managed-Postgres bootstrap
 * options (`managePublicSchema`, `createRoles`, `pinRoleSettings`,
 * `allowSearchOwnerBypassRls`), re-run idempotency, and the zero-dependency
 * `pgcanon` CLI (`bootstrap`, `scaffold`, `verify`, `guards`) including exit
 * codes (`0`/`1`/`2`), auto-detection fail-closed behavior, and URL redaction.
 */

import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { emitKernelBootstrapSql, verifyKernelRuntimeContract } from "../src/bootstrap-sql.js";
import { redactDatabaseUrls, runCli } from "../src/cli.js";
import { emitCatalogGuards } from "../src/emit-guards.js";
import { PgCanonInvariantError } from "../src/errors.js";
import {
  apply,
  asSystem,
  col,
  createPgDriver,
  defineGraph,
  defineTable,
  type Graph,
  introspectCatalog,
  outputShape,
  type PgConnection,
  type PgDriver,
  transition,
  verifySchema,
} from "../src/index.js";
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
    expect(defaultRes.stdout).not.toContain("PASSWORD 'pgcanon_");
    expect(defaultRes.stdout).not.toContain("PASSWORD '");
    expect(defaultRes.stdout).toContain("ALTER ROLE app_web SET TimeZone = 'UTC';");
    expect(defaultRes.stdout).toContain("ALTER ROLE app_web SET standard_conforming_strings = on;");
    expect(defaultRes.stdout).toContain(
      "ALTER ROLE app_worker SET standard_conforming_strings = on;",
    );
    expect(defaultRes.stdout).toContain(
      "ALTER ROLE migrator SET standard_conforming_strings = on;",
    );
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

    // --rotate-passwords without password env vars fails closed (exit code 2).
    const rotateNoEnv = await execCli(["bootstrap", "--schema", "app", "--rotate-passwords"]);
    expect(rotateNoEnv.code).toBe(2);
    expect(rotateNoEnv.stderr).toContain("PGCANON_MIGRATOR_PASSWORD");
    expect(rotateNoEnv.stderr).toContain("PGCANON_APP_WEB_PASSWORD");
    expect(rotateNoEnv.stderr).toContain("PGCANON_APP_WORKER_PASSWORD");

    // emitKernelBootstrapSql({ rotatePasswords: true }) without passwords throws loudly.
    let rotateErr: unknown;
    try {
      emitKernelBootstrapSql({ rotatePasswords: true });
    } catch (err) {
      rotateErr = err;
    }
    expect(rotateErr).toBeInstanceOf(PgCanonInvariantError);
    expect((rotateErr as PgCanonInvariantError).code).toBe("PGCANON_ROTATE_REQUIRES_PASSWORDS");

    // --schema app with only PGCANON_APP_WEB_PASSWORD rotates only app_web.
    const rotateRes = await execCli(["bootstrap", "--schema", "app", "--rotate-passwords"], {
      env: { PGCANON_APP_WEB_PASSWORD: "EnvOnlyRotatedPw!9" },
    });
    expect(rotateRes.code).toBe(0);
    expect(rotateRes.stdout).toMatch(
      /ELSE\s+ALTER ROLE app_web WITH LOGIN NOBYPASSRLS PASSWORD 'EnvOnlyRotatedPw!9';/,
    );
    expect(rotateRes.stdout).not.toMatch(/ALTER ROLE migrator WITH LOGIN BYPASSRLS PASSWORD '/);
    expect(rotateRes.stdout).not.toMatch(/ALTER ROLE app_worker WITH LOGIN NOBYPASSRLS PASSWORD '/);

    // Env password values are redacted from stderr errors.
    const envLeakProbe = await execCli(["bootstrap", "--schema", "custom"], {
      env: { PGCANON_APP_WEB_PASSWORD: "custom" },
    });
    expect(envLeakProbe.code).toBe(2);
    expect(envLeakProbe.stderr).not.toContain('"custom"');
    expect(envLeakProbe.stderr).toContain("***");

    // Default bootstrap omits PASSWORD on both CREATE ROLE and the existing-role ELSE branch.
    const noRotateRes = await execCli(["bootstrap"]);
    expect(noRotateRes.code).toBe(0);
    expect(noRotateRes.stdout).toContain("ALTER ROLE app_web WITH LOGIN NOBYPASSRLS;");
    expect(noRotateRes.stdout).not.toContain("PASSWORD '");

    // Graph.receipts() preserves configuration across builder chaining and validates identifiers.
    const receiptGraph = defineGraph({
      items: defineTable("items", {
        schema: "app",
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_worker: { select: true, insert: true } },
      }),
    })
      .receipts({ table: "app.command_receipts" })
      .relations({})
      .policies([]);
    expect(receiptGraph.spec.receipts).toEqual({ table: "app.command_receipts" });
    expect(() => defineGraph({}).receipts({ table: "bad table name" })).toThrow(
      PgCanonInvariantError,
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
      // rotatePasswords=true with only appWeb updates ONLY app_web (leaving app_worker & migrator untouched).
      await conn.query("ALTER ROLE app_web WITH PASSWORD 'external_managed_pw_1'");
      await conn.query("ALTER ROLE app_worker WITH PASSWORD 'external_worker_pw_1'");
      const beforeHashes = new Map(
        (
          await conn.query<{ readonly rolname: string; readonly rolpassword: string | null }>(
            `SELECT rolname, rolpassword FROM pg_catalog.pg_authid WHERE rolname IN ('app_web', 'app_worker', 'migrator')`,
          )
        ).rows.map((r) => [r.rolname, r.rolpassword]),
      );
      const beforeHash = beforeHashes.get("app_web");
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
      const rotatedHashes = new Map(
        (
          await conn.query<{ readonly rolname: string; readonly rolpassword: string | null }>(
            `SELECT rolname, rolpassword FROM pg_catalog.pg_authid WHERE rolname IN ('app_web', 'app_worker', 'migrator')`,
          )
        ).rows.map((r) => [r.rolname, r.rolpassword]),
      );
      expect(rotatedHashes.get("app_web")).toBeTruthy();
      expect(rotatedHashes.get("app_web")).not.toBe(beforeHash);
      expect(rotatedHashes.get("app_worker")).toBe(beforeHashes.get("app_worker"));
      expect(rotatedHashes.get("migrator")).toBe(beforeHashes.get("migrator"));
    } finally {
      await conn.query("ROLLBACK").catch(() => {});
      conn.release();
    }
  });

  it("runs a keyed transition and replays it via Graph.receipts({ table: 'app.command_receipts' }) in single-schema app mode", async () => {
    await managedAdmin.query(`
      SET ROLE migrator;
      CREATE TABLE IF NOT EXISTS app.managed_notes (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),
        body text NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      REVOKE ALL ON TABLE app.managed_notes FROM PUBLIC;
      GRANT SELECT, INSERT ON TABLE app.managed_notes TO app_worker;
      ALTER TABLE app.managed_notes ENABLE ROW LEVEL SECURITY;
      ALTER TABLE app.managed_notes FORCE ROW LEVEL SECURITY;
      DROP POLICY IF EXISTS managed_notes_worker_select ON app.managed_notes;
      DROP POLICY IF EXISTS managed_notes_worker_insert ON app.managed_notes;
      DROP POLICY IF EXISTS managed_notes_worker_scope_ceiling ON app.managed_notes;
      CREATE POLICY managed_notes_worker_select ON app.managed_notes
        AS PERMISSIVE FOR SELECT TO app_worker
        USING ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));
      CREATE POLICY managed_notes_worker_insert ON app.managed_notes
        AS PERMISSIVE FOR INSERT TO app_worker
        WITH CHECK ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));
      CREATE POLICY managed_notes_worker_scope_ceiling ON app.managed_notes
        AS RESTRICTIVE FOR ALL TO app_worker
        USING ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()))
        WITH CHECK ((SELECT app.scope_kind()) = 'system' AND tenant_id = (SELECT app.current_tenant_id()) AND (SELECT app.system_entry_proven()));
      RESET ROLE;
    `);

    const managedGraph = defineGraph({
      managed_notes: defineTable("managed_notes", {
        schema: "app",
        scope: { kind: "tenant" },
        lifecycle: { kind: "mutable" },
        columns: {
          tenant_id: col.uuid(),
          id: col.uuid().default(),
          body: col.text(),
        },
        primaryKey: ["tenant_id", "id"],
        grants: { app_worker: { select: true, insert: true } },
      }),
    }).receipts({ table: "app.command_receipts" });

    const createNote = transition(managedGraph, "createManagedNote")
      .input<{ readonly tenantId: string; readonly id: string; readonly body: string }>()
      .scopes("system")
      .touchesTables("managed_notes")
      .output(outputShape({ noteId: col.uuid().codec }))
      .idempotency(({ input }) => ({
        key: `note:${input.id}`,
        canonicalInput: input,
      }))
      .sql({
        execute: async ({ input, runEffect, effects }) => {
          await runEffect(
            effects.insert("managed_notes", {
              tenant_id: input.tenantId,
              id: input.id,
              body: input.body,
            }),
          );
          return { kind: "applied" as const, value: { noteId: input.id } };
        },
      });

    const cfg = inject("pgTestConfig");
    const worker = createPgDriver({
      connectionString: dbUrlFor(cfg.adminUrl, managedDbName, "app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    const tenantId = "01960000-0000-7000-8000-000000000901";
    const noteId = "01960000-0000-7000-8000-000000000902";
    try {
      const scope = asSystem("managed-receipt-test").forTenant(
        tenantId,
        "verify app.command_receipts",
      );
      const first = await apply(worker, createNote, scope, {
        tenantId,
        id: noteId,
        body: "hello app schema",
      });
      expect(first.status).toBe("applied");
      if (first.status === "applied") {
        expect(first.value).toEqual({ noteId });
      }

      const second = await apply(worker, createNote, scope, {
        tenantId,
        id: noteId,
        body: "hello app schema",
      });
      expect(second.status).toBe("replayed");
      if (second.status === "replayed") {
        expect(second.value).toEqual({ noteId });
      }

      const receiptRows = await managedAdmin.query<{ readonly count: string }>(
        `SELECT count(*)::text AS count FROM app.command_receipts WHERE tenant_id = $1::uuid`,
        [tenantId],
      );
      expect(receiptRows.rows[0]?.count).toBe("1");
    } finally {
      await worker.close();
    }
  });

  it("generated emitCatalogGuards freezeAfter trigger allows legal sent -> approved while blocking payload edits in sent and terminal updates", async () => {
    const smGraph = defineGraph({
      sm_proposals: defineTable("sm_proposals", {
        schema: "app",
        scope: { kind: "global", public: true },
        lifecycle: { kind: "mutable" },
        columns: {
          id: col.uuid(),
          status: col.enum("draft", "sent", "approved"),
          title: col.text(),
        },
        primaryKey: ["id"],
        grants: { app_web: { select: true, insert: true, update: true } },
      }),
    }).invariants([
      {
        kind: "states",
        table: "sm_proposals",
        column: "status",
        initial: ["draft"],
        transitions: { draft: ["sent"], sent: ["approved"], approved: [] },
        freezeAfter: ["sent", "approved"],
        constraintName: "sm_proposals_state_machine",
        triggerName: "sm_proposals_state_machine",
      },
    ]);

    const guards = emitCatalogGuards(smGraph, { triggers: "all" });
    const conn = await managedAdmin.connect();
    try {
      await conn.query("BEGIN");
      await conn.query(`
        CREATE TABLE app.sm_proposals (
          id uuid PRIMARY KEY,
          status text NOT NULL,
          title text NOT NULL
        );
      `);
      for (const batch of guards.batches) {
        for (const stmt of batch.statements) {
          await conn.query(stmt);
        }
      }

      const id = "01960000-0000-7000-8000-000000000950";
      await conn.query(
        `INSERT INTO app.sm_proposals (id, status, title) VALUES ($1::uuid, 'draft', 'v1')`,
        [id],
      );
      await conn.query(`UPDATE app.sm_proposals SET title = 'v2' WHERE id = $1::uuid`, [id]);
      await conn.query(`UPDATE app.sm_proposals SET status = 'sent' WHERE id = $1::uuid`, [id]);

      // Payload edit while in 'sent' (freezeAfter) must fail with 23514.
      await conn.query("SAVEPOINT sp_payload_edit");
      await expect(
        conn.query(`UPDATE app.sm_proposals SET title = 'tampered' WHERE id = $1::uuid`, [id]),
      ).rejects.toMatchObject({ code: "23514" });
      await conn.query("ROLLBACK TO SAVEPOINT sp_payload_edit; RELEASE SAVEPOINT sp_payload_edit");

      // Legal state-only transition sent -> approved must succeed.
      await conn.query(`UPDATE app.sm_proposals SET status = 'approved' WHERE id = $1::uuid`, [id]);

      // Illegal transition approved -> draft must fail with 23514.
      await conn.query("SAVEPOINT sp_bad_transition");
      await expect(
        conn.query(`UPDATE app.sm_proposals SET status = 'draft' WHERE id = $1::uuid`, [id]),
      ).rejects.toMatchObject({ code: "23514" });
      await conn.query(
        "ROLLBACK TO SAVEPOINT sp_bad_transition; RELEASE SAVEPOINT sp_bad_transition",
      );

      // Non-state update in terminal frozen state 'approved' must fail with 23514.
      await conn.query("SAVEPOINT sp_terminal_noop");
      await expect(
        conn.query(`UPDATE app.sm_proposals SET status = 'approved' WHERE id = $1::uuid`, [id]),
      ).rejects.toMatchObject({ code: "23514" });
      await conn.query(
        "ROLLBACK TO SAVEPOINT sp_terminal_noop; RELEASE SAVEPOINT sp_terminal_noop",
      );

      await conn.query("ROLLBACK");
    } finally {
      await conn.query("ROLLBACK").catch(() => {});
      conn.release();
    }
  });

  it("verifySchema source catches zero-constraint tables, dropped defaults, neutered RLS helpers, bodySha256 drift, and invalid declared unique indexes in compatible mode", async () => {
    const enterWorkerSnap = await introspectCatalog(
      managedAdmin,
      defineGraph({}).roles([
        { name: "migrator", login: true, bypassRls: true },
        { name: "app_web", login: true, bypassRls: false },
        { name: "app_worker", login: true, bypassRls: false },
        { name: "invariant_owner", login: false, bypassRls: false },
        { name: "audit_writer", login: false, bypassRls: false },
        { name: "retention_owner", login: false, bypassRls: false },
        { name: "purge_owner", login: false, bypassRls: false },
        { name: "search_owner", login: false, bypassRls: true },
      ]),
    );
    const enterWorkerFn = enterWorkerSnap.functions.find(
      (f) => f.schema === "app" && f.name === "enter_worker",
    );
    expect(enterWorkerFn).toBeDefined();
    const enterWorkerHash = createHash("sha256")
      .update((enterWorkerFn?.source ?? "").trim().replaceAll(/\s+/g, " "), "utf8")
      .digest("hex");

    const buildProbeGraph = (hash: string) =>
      defineGraph({
        v_probe: defineTable("v_probe", {
          schema: "app",
          scope: { kind: "global", public: true },
          lifecycle: { kind: "mutable" },
          columns: {
            id: col.uuid().default(),
            code: col.text(),
          },
          primaryKey: ["id"],
          grants: { app_web: { select: true } },
          indexes: [{ name: "v_probe_code_uq", columns: ["code"], unique: true }],
        }),
      }).functions([
        {
          schema: "app",
          name: "enter_worker",
          argTypes: ["text"],
          owner: "migrator",
          securityDefiner: false,
          searchPath: ["pg_catalog", "app", "pg_temp"],
          executeRoles: ["app_worker"],
          bodySha256: hash,
        },
      ]);

    const probeGraph = buildProbeGraph(enterWorkerHash);
    const conn = await managedAdmin.connect();
    try {
      await conn.query("BEGIN");
      await conn.query(`
        CREATE TABLE app.v_probe (
          id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
          code text NOT NULL
        );
        CREATE UNIQUE INDEX v_probe_code_uq ON app.v_probe (code);
      `);
      // Drop ALL constraints (0 constraints left on table), drop DEFAULT, neuter web_scope_proven.
      await conn.query(`
        ALTER TABLE app.v_probe DROP CONSTRAINT v_probe_pkey;
        ALTER TABLE app.v_probe ALTER COLUMN id DROP NOT NULL;
        ALTER TABLE app.v_probe ALTER COLUMN code DROP NOT NULL;
        ALTER TABLE app.v_probe ALTER COLUMN id DROP DEFAULT;
        CREATE OR REPLACE FUNCTION app.web_scope_proven() RETURNS boolean
          LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, app, pg_temp
          AS $$ SELECT true; $$;
      `);
      const report = await verifySchema(conn as PgConnection, probeGraph, { mode: "exact" });
      expect(report.ok).toBe(false);
      expect(
        report.errors.some((e) => e.code === "PRIMARY_KEY_DRIFT" && e.object === "table:v_probe"),
      ).toBe(true);
      expect(
        report.errors.some(
          (e) => e.code === "MISSING_NOT_NULL" && e.object === "column:v_probe.code",
        ),
      ).toBe(true);
      expect(
        report.errors.some(
          (e) => e.code === "MISSING_COLUMN_DEFAULT" && e.object === "column:v_probe.id",
        ),
      ).toBe(true);
      expect(
        report.errors.some(
          (e) =>
            e.code === "RLS_HELPER_BODY_NEUTERED" &&
            e.category === "security" &&
            e.object === "function:app.web_scope_proven()",
        ),
      ).toBe(true);
      expect(report.errors.filter((e) => e.code === "FUNCTION_BODY_DRIFT")).toHaveLength(0);

      const badHashReport = await verifySchema(
        conn as PgConnection,
        buildProbeGraph("0".repeat(64)),
        { mode: "exact" },
      );
      expect(
        badHashReport.errors.some(
          (e) =>
            e.code === "FUNCTION_BODY_DRIFT" &&
            e.category === "security" &&
            e.object === "function:app.enter_worker(text)",
        ),
      ).toBe(true);
      await conn.query("ROLLBACK");
    } finally {
      await conn.query("ROLLBACK").catch(() => {});
      conn.release();
    }

    // Invalid/unready declared UNIQUE index fails with severity='error' even in compatible mode.
    try {
      await managedAdmin.query(`
        CREATE TABLE app.v_probe (
          id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
          code text NOT NULL
        );
        INSERT INTO app.v_probe (code) VALUES ('DUP'), ('DUP');
      `);
      await expect(
        managedAdmin.query(
          `CREATE UNIQUE INDEX CONCURRENTLY v_probe_code_uq ON app.v_probe (code)`,
        ),
      ).rejects.toThrow();
      const compat = await verifySchema(managedAdmin, probeGraph, { mode: "compatible" });
      expect(compat.ok).toBe(false);
      expect(
        compat.errors.some(
          (e) => e.code === "INVALID_INDEX" && e.object === "index:v_probe.v_probe_code_uq",
        ),
      ).toBe(true);
    } finally {
      await managedAdmin.query(`DROP TABLE IF EXISTS app.v_probe`).catch(() => {});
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
