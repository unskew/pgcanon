/**
 * Core invariant: Thin zero-dependency CLI (`pgcanon`) over existing kernel
 * primitives (`emitKernelBootstrapSql`, `scaffoldGraph`, `verifySchema`,
 * `emitCatalogGuards`). Injects I/O (`stdout`, `stderr`, `env`, `cwd`) for pure
 * testing, closes every `PgDriver` in `finally`, redacts URL credentials from
 * diagnostics, and returns explicit exit codes (`0` ok, `1` verify failure,
 * `2` usage/config/runtime error).
 */

import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { emitKernelBootstrapSql } from "./bootstrap-sql.js";
import { createPgDriver } from "./driver.js";
import { emitCatalogGuards } from "./emit-guards.js";
import { validateGraph } from "./graph.js";
import { defineOverlay, type SemanticOverlay } from "./overlay.js";
import { scaffoldGraph } from "./scaffold-graph.js";
import type { Graph } from "./types/graph-types.js";
import {
  loadSqlMigrationsFromDir,
  type ReferenceSource,
  verifyAgainstReference,
} from "./verify-reference.js";
import { type VerifyMode, verifySchema } from "./verify-schema.js";

export interface CliIo {
  readonly stdout?: (chunk: string) => void;
  readonly stderr?: (chunk: string) => void;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
}

interface ResolvedCliIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly cwd: string;
}

const EXIT_OK = 0;
const EXIT_VERIFY_FAILED = 1;
const EXIT_USAGE_ERROR = 2;

const JS_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const LOCK_TIMEOUT_RE = /^[0-9]+(?:\.[0-9]+)?[ \t]*(?:us|ms|s|min|h|d)?$/i;
const URL_USERINFO_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]+@/gi;
const URL_QUERY_PASSWORD_RE = /([?&]password=)[^&#\s]*/gi;
const LIBPQ_PASSWORD_RE = /(\bpassword\s*=\s*)('(?:\\'|''|[^'])*'|\S+)/gi;
const BOOTSTRAP_PASSWORD_ENV_VARS = [
  "PGCANON_MIGRATOR_PASSWORD",
  "PGCANON_APP_WEB_PASSWORD",
  "PGCANON_APP_WORKER_PASSWORD",
] as const;
const REDACT_PASSWORD_ENV_VARS = [...BOOTSTRAP_PASSWORD_ENV_VARS, "PGPASSWORD"] as const;

const TOP_HELP = `pgcanon — PostgreSQL 18+ kernel CLI

Usage:
  pgcanon <command> [options]

Commands:
  bootstrap   Emit idempotent PG 18+ kernel bootstrap SQL
  scaffold    Introspect a live PG 18+ DB and emit starter defineGraph() TS
  verify      Verify a live PG 18+ DB against an exported Graph module
  diff        Diff a live PG 18+ DB against a reference DB or SQL migrations
  guards      Emit fresh or live catalog-diffed DDL guard batches

Exit codes:
  0  Success (or verify passed)
  1  Verification failed (verify/diff only)
  2  Usage, config, module-load, or connection error

Run \`pgcanon <command> --help\` for command-specific options.
`;

const COMMAND_HELP: Readonly<Record<string, string>> = {
  bootstrap: `Usage: pgcanon bootstrap [options]

Options:
  --schema <name>           Kernel helper/secret schema (must be "app"; default: app)
  --table-schema <name>     Schema for system_access_log & command_receipts (default: public)
  --tenants-table <s.t>     Optional schema-qualified tenants table for FKs/checks
  --actors-table <s.t>      Optional schema-qualified actors table for enter_actor()
  --rotate-passwords        Update passwords on existing LOGIN roles (requires env var(s) below)
  --no-system-tables        Omit system_access_log and command_receipts
  --no-manage-public        Do not alter/revoke/grant on schema public
  --no-create-roles         Omit CREATE ROLE / ALTER ROLE WITH blocks
  --no-pin-role-settings    Omit ALTER ROLE ... SET session/timeout defaults
  --no-search-bypass-rls    Provision search_owner as NOLOGIN NOBYPASSRLS
  --out <file>              Write SQL to file instead of stdout
  -h, --help                Show this help

Optional password env vars (never hardcoded; omitted roles have no PASSWORD clause):
  PGCANON_MIGRATOR_PASSWORD, PGCANON_APP_WEB_PASSWORD, PGCANON_APP_WORKER_PASSWORD
`,
  scaffold: `Usage: pgcanon scaffold [options]

Options:
  --url <DATABASE_URL>      PostgreSQL connection string (or DATABASE_URL env var)
  --schema <name>           Target schema to introspect (default: public)
  --export-name <ident>     Exported constant name (default: scaffoldedGraph)
  --exclude <t1,t2>         Comma-separated table names to exclude
  --out <file>              Write TypeScript source to file instead of stdout
  -h, --help                Show this help
`,
  verify: `Usage: pgcanon verify --graph <path> [options]

Options:
  --graph <path>            Path to a compiled JS/TS module exporting a Graph
  --export <name>           Export name (auto-detects if module exports exactly one Graph)
  --url <DATABASE_URL>      PostgreSQL connection string (or DATABASE_URL env var)
  --mode <exact|compatible> Verification mode (default: exact)
  --json                    Emit structured JSON report
  -h, --help                Show this help
`,
  diff: `Usage: pgcanon diff --url <LIVE_URL> (--ref-url <REF_URL> | --migrations <dir> --admin-url <ADMIN_URL>) [options]

Options:
  --url <DATABASE_URL>      Live database URL (or DATABASE_URL env var)
  --ref-url <REF_URL>       Already-migrated reference database URL
  --migrations <dir>        Directory of ordered .sql migrations to build an ephemeral PG 18 reference DB
  --admin-url <ADMIN_URL>   Admin connection URL used with --migrations (or PGCANON_ADMIN_URL env var)
  --migrator-password <pw>  Optional migrator password (or PGCANON_MIGRATOR_PASSWORD env var)
  --overlay <path>          Optional compiled JS/TS module exporting a SemanticOverlay
  --overlay-export <name>   Export name for overlay module (auto-detects if single SemanticOverlay)
  --allow-same-cluster      Allow --migrations on the same PG cluster (dev/CI only; emits warning)
  --mode <exact|compatible> Verification mode (default: exact)
  --json                    Emit structured JSON report
  -h, --help                Show this help
`,
  guards: `Usage: pgcanon guards --graph <path> [options]

Options:
  --graph <path>            Path to a compiled JS/TS module exporting a Graph
  --export <name>           Export name (auto-detects if module exports exactly one Graph)
  --url <DATABASE_URL>      Optional PG URL for minimal catalog-diffed guards (or DATABASE_URL)
  --lock-timeout <duration> Per-batch SET LOCAL lock_timeout (default: 2s)
  --triggers <none|missing|all>
                            Trigger guard emission mode (default: missing when live, else all)
  --out <file>              Write SQL to file instead of stdout
  -h, --help                Show this help
`,
};

function redactInlineCredentials(text: string): string {
  return text
    .replace(URL_USERINFO_RE, "$1***@")
    .replace(URL_QUERY_PASSWORD_RE, "$1***")
    .replace(LIBPQ_PASSWORD_RE, "$1***");
}

function unquoteLibpqValue(raw: string): string {
  if (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) {
    return raw.slice(1, -1).replaceAll("\\'", "'").replaceAll("''", "'");
  }
  return raw;
}

/** Redacts userinfo (`://user:pass@`), `?password=`, libpq `password=`, and raw passwords. */
export function redactDatabaseUrls(text: string, rawUrl?: string): string {
  let out = text;
  if (rawUrl !== undefined && rawUrl.length > 0) {
    const redactedUrl = redactInlineCredentials(rawUrl);
    if (redactedUrl !== rawUrl) {
      out = out.replaceAll(rawUrl, redactedUrl);
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.password.length >= 4) {
        out = out.replaceAll(parsed.password, "***");
      }
      if (parsed.password.length > 0) {
        const decoded = decodeURIComponent(parsed.password);
        if (decoded.length >= 4) {
          out = out.replaceAll(decoded, "***");
        }
      }
      for (const paramPw of parsed.searchParams.getAll("password")) {
        if (paramPw.length >= 4) {
          out = out.replaceAll(paramPw, "***");
          out = out.replaceAll(encodeURIComponent(paramPw), "***");
        }
      }
    } catch {
      // Keyword-value or unparseable connection string; extract password=... values below.
    }
    for (const match of rawUrl.matchAll(LIBPQ_PASSWORD_RE)) {
      const rawPw = match[2];
      if (rawPw !== undefined) {
        const unquoted = unquoteLibpqValue(rawPw);
        if (rawPw.length >= 4) out = out.replaceAll(rawPw, "***");
        if (unquoted.length >= 4) out = out.replaceAll(unquoted, "***");
      }
    }
  }
  return redactInlineCredentials(out);
}

function readBootstrapPasswords(env: Readonly<Record<string, string | undefined>>): {
  readonly migrator?: string;
  readonly appWeb?: string;
  readonly appWorker?: string;
} {
  const migrator = env["PGCANON_MIGRATOR_PASSWORD"];
  const appWeb = env["PGCANON_APP_WEB_PASSWORD"];
  const appWorker = env["PGCANON_APP_WORKER_PASSWORD"];
  return {
    ...(migrator !== undefined && migrator.length > 0 ? { migrator } : {}),
    ...(appWeb !== undefined && appWeb.length > 0 ? { appWeb } : {}),
    ...(appWorker !== undefined && appWorker.length > 0 ? { appWorker } : {}),
  };
}

function redactEnvPasswords(
  text: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  let out = text;
  for (const name of REDACT_PASSWORD_ENV_VARS) {
    const val = env[name];
    if (val !== undefined && val.length >= 4) {
      out = out.replaceAll(val, "***");
    }
  }
  return out;
}

function errorText(
  err: unknown,
  rawUrl?: string,
  env?: Readonly<Record<string, string | undefined>>,
  extraUrls?: readonly (string | undefined)[],
  extraSecrets?: readonly (string | undefined)[],
): string {
  let out = err instanceof Error ? err.message : String(err);
  out = redactDatabaseUrls(out, rawUrl);
  for (const url of extraUrls ?? []) {
    if (url !== undefined && url.length > 0) {
      out = redactDatabaseUrls(out, url);
    }
  }
  for (const secret of extraSecrets ?? []) {
    if (secret !== undefined && secret.length >= 4) {
      out = out.replaceAll(secret, "***");
    }
  }
  return env !== undefined ? redactEnvPasswords(out, env) : out;
}

function resolveIo(io?: CliIo): ResolvedCliIo {
  return {
    stdout: io?.stdout ?? ((chunk: string) => void process.stdout.write(chunk)),
    stderr: io?.stderr ?? ((chunk: string) => void process.stderr.write(chunk)),
    env: io?.env ?? process.env,
    cwd: io?.cwd ?? process.cwd(),
  };
}

async function emitOutput(
  io: ResolvedCliIo,
  content: string,
  outFile: string | undefined,
): Promise<void> {
  if (outFile === undefined) {
    io.stdout(content);
    return;
  }
  const absPath = resolve(io.cwd, outFile);
  await mkdir(dirname(absPath), { recursive: true });
  await writeFile(absPath, content, "utf8");
}

function requireDatabaseUrl(
  flagUrl: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const url = flagUrl ?? env["DATABASE_URL"];
  if (url === undefined || url.trim() === "") {
    throw new Error(
      "Missing database connection string. Pass --url <DATABASE_URL> or set DATABASE_URL.",
    );
  }
  return url;
}

function isGraphObject(value: unknown): value is Graph {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  const tables = v["tables"];
  const spec = v["spec"];
  if (typeof tables !== "object" || tables === null || Array.isArray(tables)) return false;
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  return (
    typeof s["relations"] === "object" &&
    s["relations"] !== null &&
    Array.isArray(s["invariants"]) &&
    Array.isArray(s["policies"]) &&
    Array.isArray(s["roles"]) &&
    Array.isArray(s["functions"]) &&
    Array.isArray(s["views"]) &&
    Array.isArray(s["lockOrder"])
  );
}

async function loadGraphFromModule(
  cwd: string,
  graphPath: string,
  exportName: string | undefined,
): Promise<Graph> {
  const absPath = resolve(cwd, graphPath);
  const mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;

  let candidate: unknown;
  if (exportName !== undefined) {
    if (!Object.hasOwn(mod, exportName)) {
      const available = Object.keys(mod).sort().join(", ");
      throw new Error(
        `Export "${exportName}" not found in ${graphPath}. Available exports: [${available}].`,
      );
    }
    candidate = mod[exportName];
    if (!isGraphObject(candidate)) {
      throw new Error(`Export "${exportName}" in ${graphPath} is not a pgcanon Graph object.`);
    }
  } else {
    const byIdentity = new Map<object, string[]>();
    for (const [key, value] of Object.entries(mod)) {
      if (!isGraphObject(value)) continue;
      const names = byIdentity.get(value) ?? [];
      names.push(key);
      byIdentity.set(value, names);
    }
    if (byIdentity.size === 0) {
      throw new Error(
        `No exported Graph found in ${graphPath}. Export a defineGraph(...) value or pass --export <name>.`,
      );
    }
    if (byIdentity.size > 1) {
      const names = [...byIdentity.values()].flat().sort().join(", ");
      throw new Error(
        `Multiple Graph exports found in ${graphPath}: [${names}]. Pass --export <name> to select one.`,
      );
    }
    candidate = byIdentity.keys().next().value;
  }

  const graph = candidate as Graph;
  validateGraph(graph);
  return graph;
}

function isOverlayObject(value: unknown): value is SemanticOverlay {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  const spec = v["spec"];
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  return (
    v["tables"] instanceof Map &&
    v["ignoreTables"] instanceof Set &&
    typeof s["tables"] === "object" &&
    s["tables"] !== null &&
    !Array.isArray(s["tables"])
  );
}

async function loadOverlayFromModule(
  cwd: string,
  overlayPath: string,
  exportName: string | undefined,
): Promise<SemanticOverlay> {
  const absPath = resolve(cwd, overlayPath);
  const mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;

  let candidate: unknown;
  if (exportName !== undefined) {
    if (!Object.hasOwn(mod, exportName)) {
      const available = Object.keys(mod).sort().join(", ");
      throw new Error(
        `Export "${exportName}" not found in ${overlayPath}. Available exports: [${available}].`,
      );
    }
    candidate = mod[exportName];
    if (!isOverlayObject(candidate)) {
      throw new Error(
        `Export "${exportName}" in ${overlayPath} is not a pgcanon SemanticOverlay object.`,
      );
    }
  } else {
    const byIdentity = new Map<object, string[]>();
    for (const [key, value] of Object.entries(mod)) {
      if (!isOverlayObject(value)) continue;
      const names = byIdentity.get(value) ?? [];
      names.push(key);
      byIdentity.set(value, names);
    }
    if (byIdentity.size === 0) {
      throw new Error(
        `No exported SemanticOverlay found in ${overlayPath}. Export a defineOverlay(...) value or pass --overlay-export <name>.`,
      );
    }
    if (byIdentity.size > 1) {
      const names = [...byIdentity.values()].flat().sort().join(", ");
      throw new Error(
        `Multiple SemanticOverlay exports found in ${overlayPath}: [${names}]. Pass --overlay-export <name> to select one.`,
      );
    }
    candidate = byIdentity.keys().next().value;
  }

  const overlay = candidate as SemanticOverlay;
  return defineOverlay(overlay.spec);
}

function rejectPositionals(command: string, positionals: readonly string[]): void {
  if (positionals.length > 0) {
    throw new Error(
      `Unexpected positional argument(s) for \`${command}\`: ${positionals.join(" ")}`,
    );
  }
}

async function cmdBootstrap(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: true,
    allowPositionals: true,
    options: {
      schema: { type: "string" },
      "table-schema": { type: "string" },
      "tenants-table": { type: "string" },
      "actors-table": { type: "string" },
      "rotate-passwords": { type: "boolean", default: false },
      "system-tables": { type: "boolean", default: true },
      "manage-public": { type: "boolean", default: true },
      "create-roles": { type: "boolean", default: true },
      "pin-role-settings": { type: "boolean", default: true },
      "search-bypass-rls": { type: "boolean", default: true },
      out: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["bootstrap"] ?? TOP_HELP);
    return EXIT_OK;
  }
  rejectPositionals("bootstrap", positionals);

  if (values.schema !== undefined && values.schema !== "app") {
    throw new Error(
      `Unsupported --schema ${JSON.stringify(values.schema)}: the runtime kernel (exec-scope/codecs) currently targets helper schema "app". Omit --schema or pass --schema app; use --table-schema <name> for application/system tables.`,
    );
  }

  const passwords = readBootstrapPasswords(io.env);
  const hasAnyPassword =
    passwords.migrator !== undefined ||
    passwords.appWeb !== undefined ||
    passwords.appWorker !== undefined;
  if (values["rotate-passwords"] && !hasAnyPassword) {
    throw new Error(
      "Refusing --rotate-passwords without credentials. Set at least one of PGCANON_MIGRATOR_PASSWORD, PGCANON_APP_WEB_PASSWORD, or PGCANON_APP_WORKER_PASSWORD.",
    );
  }

  const sql = emitKernelBootstrapSql({
    ...(values.schema !== undefined ? { schema: values.schema } : {}),
    ...(values["table-schema"] !== undefined ? { tableSchema: values["table-schema"] } : {}),
    ...(values["tenants-table"] !== undefined ? { tenantsTable: values["tenants-table"] } : {}),
    ...(values["actors-table"] !== undefined ? { actorsTable: values["actors-table"] } : {}),
    ...(hasAnyPassword ? { passwords } : {}),
    rotatePasswords: values["rotate-passwords"],
    includeSystemTables: values["system-tables"],
    managePublicSchema: values["manage-public"],
    createRoles: values["create-roles"],
    pinRoleSettings: values["pin-role-settings"],
    allowSearchOwnerBypassRls: values["search-bypass-rls"],
  });
  await emitOutput(io, sql, values.out);
  return EXIT_OK;
}

async function cmdScaffold(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowPositionals: true,
    options: {
      url: { type: "string" },
      schema: { type: "string" },
      "export-name": { type: "string" },
      exclude: { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["scaffold"] ?? TOP_HELP);
    return EXIT_OK;
  }
  rejectPositionals("scaffold", positionals);

  const exportName = values["export-name"] ?? "scaffoldedGraph";
  if (!JS_IDENT_RE.test(exportName)) {
    throw new Error(`Invalid --export-name identifier: ${JSON.stringify(exportName)}`);
  }
  const excludeTables =
    values.exclude === undefined
      ? undefined
      : values.exclude
          .split(",")
          .map((t) => t.trim())
          .filter((t) => t.length > 0);

  const dbUrl = requireDatabaseUrl(values.url, io.env);
  const driver = createPgDriver({
    connectionString: dbUrl,
    max: 1,
    applicationName: "pgcanon-cli",
  });
  try {
    const result = await scaffoldGraph(driver, {
      ...(values.schema !== undefined ? { schema: values.schema } : {}),
      exportName,
      ...(excludeTables !== undefined ? { excludeTables } : {}),
    });
    await emitOutput(io, result.source, values.out);
    return EXIT_OK;
  } catch (err) {
    io.stderr(`pgcanon scaffold error: ${errorText(err, dbUrl, io.env)}\n`);
    return EXIT_USAGE_ERROR;
  } finally {
    await driver.close();
  }
}

async function cmdVerify(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowPositionals: true,
    options: {
      graph: { type: "string" },
      export: { type: "string" },
      url: { type: "string" },
      mode: { type: "string", default: "exact" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["verify"] ?? TOP_HELP);
    return EXIT_OK;
  }
  rejectPositionals("verify", positionals);

  if (values.graph === undefined || values.graph.trim() === "") {
    throw new Error("Missing required flag --graph <path>.");
  }
  if (values.mode !== "exact" && values.mode !== "compatible") {
    throw new Error(
      `Invalid --mode ${JSON.stringify(values.mode)}; expected "exact" or "compatible".`,
    );
  }
  const mode: VerifyMode = values.mode;
  const dbUrl = requireDatabaseUrl(values.url, io.env);
  const graph = await loadGraphFromModule(io.cwd, values.graph, values.export);

  const driver = createPgDriver({
    connectionString: dbUrl,
    max: 1,
    applicationName: "pgcanon-cli",
  });
  try {
    const report = await verifySchema(driver, graph, { mode });
    if (values.json) {
      io.stdout(
        `${JSON.stringify(
          {
            ok: report.ok,
            mode: report.mode,
            errorCount: report.errors.length,
            warningCount: report.warnings.length,
            diagnostics: report.diagnostics,
          },
          null,
          2,
        )}\n`,
      );
    } else if (report.diagnostics.length === 0) {
      io.stdout(`pgcanon verify (${report.mode}): OK (0 errors, 0 warnings)\n`);
    } else {
      const status = report.ok ? "OK" : "FAILED";
      const lines = [
        `pgcanon verify (${report.mode}): ${status} (${report.errors.length} error(s), ${report.warnings.length} warning(s))`,
      ];
      for (const d of report.diagnostics) {
        lines.push(`[${d.severity.toUpperCase()}] [${d.category}] ${d.code} (${d.object})`);
        lines.push(`  ${d.message}`);
        lines.push(`  remediation: ${d.remediationSql}`);
      }
      io.stdout(`${lines.join("\n")}\n`);
    }
    return report.ok ? EXIT_OK : EXIT_VERIFY_FAILED;
  } catch (err) {
    io.stderr(`pgcanon verify error: ${errorText(err, dbUrl, io.env)}\n`);
    return EXIT_USAGE_ERROR;
  } finally {
    await driver.close();
  }
}

async function cmdDiff(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowPositionals: true,
    options: {
      url: { type: "string" },
      "ref-url": { type: "string" },
      migrations: { type: "string" },
      "admin-url": { type: "string" },
      "migrator-password": { type: "string" },
      overlay: { type: "string" },
      "overlay-export": { type: "string" },
      "allow-same-cluster": { type: "boolean", default: false },
      mode: { type: "string", default: "exact" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["diff"] ?? TOP_HELP);
    return EXIT_OK;
  }
  rejectPositionals("diff", positionals);

  if (values.mode !== "exact" && values.mode !== "compatible") {
    throw new Error(
      `Invalid --mode ${JSON.stringify(values.mode)}; expected "exact" or "compatible".`,
    );
  }
  const mode: VerifyMode = values.mode;
  const liveUrl = requireDatabaseUrl(values.url, io.env);
  const refUrl = values["ref-url"];
  const migrationsDir = values.migrations;
  const normalizedRefUrl = refUrl !== undefined && refUrl.trim() !== "" ? refUrl : undefined;
  const normalizedMigrationsDir =
    migrationsDir !== undefined && migrationsDir.trim() !== "" ? migrationsDir : undefined;

  if (normalizedRefUrl === undefined && normalizedMigrationsDir === undefined) {
    throw new Error("Specify exactly one of --ref-url <REF_URL> or --migrations <dir>.");
  }
  if (normalizedRefUrl !== undefined && normalizedMigrationsDir !== undefined) {
    throw new Error("Pass only one of --ref-url <REF_URL> or --migrations <dir>, not both.");
  }

  const adminUrl =
    normalizedMigrationsDir !== undefined
      ? (values["admin-url"] ?? io.env["PGCANON_ADMIN_URL"])
      : undefined;
  const normalizedAdminUrl =
    adminUrl !== undefined && adminUrl.trim() !== "" ? adminUrl : undefined;
  if (normalizedMigrationsDir !== undefined && normalizedAdminUrl === undefined) {
    throw new Error(
      "Missing admin URL for --migrations. Pass --admin-url <ADMIN_URL> or set PGCANON_ADMIN_URL.",
    );
  }
  const migratorPassword = values["migrator-password"] ?? io.env["PGCANON_MIGRATOR_PASSWORD"];

  const overlay =
    values.overlay !== undefined && values.overlay.trim() !== ""
      ? await loadOverlayFromModule(io.cwd, values.overlay, values["overlay-export"])
      : undefined;

  const migrations =
    normalizedMigrationsDir !== undefined
      ? await loadSqlMigrationsFromDir(resolve(io.cwd, normalizedMigrationsDir))
      : undefined;

  const liveDriver = createPgDriver({
    connectionString: liveUrl,
    max: 1,
    applicationName: "pgcanon-cli-diff-live",
  });
  let refDriver: ReturnType<typeof createPgDriver> | undefined;
  try {
    let reference: ReferenceSource;
    if (normalizedRefUrl !== undefined) {
      refDriver = createPgDriver({
        connectionString: normalizedRefUrl,
        max: 1,
        applicationName: "pgcanon-cli-diff-ref",
      });
      reference = { kind: "driver", driver: refDriver };
    } else if (normalizedAdminUrl !== undefined && migrations !== undefined) {
      reference = {
        kind: "migrations",
        adminUrl: normalizedAdminUrl,
        migrations,
        ...(migratorPassword !== undefined && migratorPassword.length > 0
          ? { migratorPassword }
          : {}),
      };
    } else {
      throw new Error("Specify exactly one of --ref-url <REF_URL> or --migrations <dir>.");
    }

    const report = await verifyAgainstReference(liveDriver, reference, {
      mode,
      allowSameCluster: values["allow-same-cluster"],
      ...(overlay !== undefined ? { overlay } : {}),
    });

    if (values.json) {
      io.stdout(
        `${JSON.stringify(
          {
            ok: report.ok,
            mode: report.mode,
            errorCount: report.errors.length,
            warningCount: report.warnings.length,
            diagnostics: report.diagnostics,
            catalogDiagnostics: report.catalogDiagnostics,
            overlayDiagnostics: report.overlayDiagnostics,
          },
          null,
          2,
        )}\n`,
      );
    } else if (report.diagnostics.length === 0) {
      io.stdout(`pgcanon diff (${report.mode}): OK (0 errors, 0 warnings)\n`);
    } else {
      const status = report.ok ? "OK" : "FAILED";
      const lines = [
        `pgcanon diff (${report.mode}): ${status} (${report.errors.length} error(s), ${report.warnings.length} warning(s))`,
      ];
      for (const d of report.diagnostics) {
        lines.push(`[${d.severity.toUpperCase()}] [${d.category}] ${d.code} (${d.object})`);
        lines.push(`  ${d.message}`);
        lines.push(`  remediation: ${d.remediationSql}`);
      }
      io.stdout(`${lines.join("\n")}\n`);
    }
    return report.ok ? EXIT_OK : EXIT_VERIFY_FAILED;
  } catch (err) {
    const allUrls = [
      liveUrl,
      refUrl,
      adminUrl,
      ...extractAllFlagValues(args, "--url"),
      ...extractAllFlagValues(args, "--ref-url"),
      ...extractAllFlagValues(args, "--admin-url"),
    ];
    const allSecrets = [migratorPassword, ...extractAllFlagValues(args, "--migrator-password")];
    io.stderr(`pgcanon diff error: ${errorText(err, liveUrl, io.env, allUrls, allSecrets)}\n`);
    return EXIT_USAGE_ERROR;
  } finally {
    await Promise.allSettled([liveDriver.close(), refDriver?.close()]);
  }
}

async function cmdGuards(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowPositionals: true,
    options: {
      graph: { type: "string" },
      export: { type: "string" },
      url: { type: "string" },
      "lock-timeout": { type: "string", default: "2s" },
      triggers: { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["guards"] ?? TOP_HELP);
    return EXIT_OK;
  }
  rejectPositionals("guards", positionals);

  if (values.graph === undefined || values.graph.trim() === "") {
    throw new Error("Missing required flag --graph <path>.");
  }
  const lockTimeout = values["lock-timeout"];
  if (!LOCK_TIMEOUT_RE.test(lockTimeout)) {
    throw new Error(
      `Invalid --lock-timeout ${JSON.stringify(lockTimeout)}; expected a PostgreSQL duration like "2s" or "500ms".`,
    );
  }
  let triggersMode: "none" | "missing" | "all" | undefined;
  if (values.triggers !== undefined) {
    if (values.triggers !== "none" && values.triggers !== "missing" && values.triggers !== "all") {
      throw new Error(
        `Invalid --triggers ${JSON.stringify(values.triggers)}; expected "none", "missing", or "all".`,
      );
    }
    triggersMode = values.triggers;
  }

  const graph = await loadGraphFromModule(io.cwd, values.graph, values.export);
  const dbUrl = values.url ?? io.env["DATABASE_URL"];

  if (dbUrl === undefined || dbUrl.trim() === "") {
    const guards = emitCatalogGuards(graph, {
      lockTimeout,
      ...(triggersMode !== undefined ? { triggers: triggersMode } : {}),
    });
    const out =
      guards.totalStatements === 0
        ? "-- pgcanon: 0 guard statements emitted\n"
        : `${guards.toSql()}\n`;
    await emitOutput(io, out, values.out);
    return EXIT_OK;
  }

  const driver = createPgDriver({
    connectionString: dbUrl,
    max: 1,
    applicationName: "pgcanon-cli",
  });
  try {
    const report = await verifySchema(driver, graph, { mode: "compatible" });
    if (report.diagnostics.some((d) => d.code === "POLICY_VERIFICATION_UNAVAILABLE")) {
      io.stderr(
        "pgcanon guards warning: scratch policy deparse unavailable; falling back to normalized text diff.\n",
      );
    }
    const guards = emitCatalogGuards(graph, {
      lockTimeout,
      existingCatalog: report.snapshot,
      expectedPolicies: report.expectedPolicies,
      ...(triggersMode !== undefined ? { triggers: triggersMode } : {}),
    });
    const out =
      guards.totalStatements === 0
        ? report.ok && report.errors.length === 0
          ? "-- pgcanon: schema converged (0 guard statements)\n"
          : `-- pgcanon: 0 guard statements emitted (${report.errors.length} non-guard verify error(s) remain; run \`pgcanon verify\`)\n`
        : `${guards.toSql()}\n`;
    await emitOutput(io, out, values.out);
    return EXIT_OK;
  } catch (err) {
    io.stderr(`pgcanon guards error: ${errorText(err, dbUrl, io.env)}\n`);
    return EXIT_USAGE_ERROR;
  } finally {
    await driver.close();
  }
}

/** Runs the `pgcanon` CLI with injectable I/O and returns the process exit code. */
export async function runCli(argv: readonly string[], io?: CliIo): Promise<number> {
  const resolved = resolveIo(io);
  const first = argv[0];
  if (first === undefined) {
    resolved.stderr(TOP_HELP);
    return EXIT_USAGE_ERROR;
  }
  if (first === "--help" || first === "-h" || first === "help") {
    resolved.stdout(TOP_HELP);
    return EXIT_OK;
  }

  const rest = argv.slice(1);
  try {
    switch (first) {
      case "bootstrap":
        return await cmdBootstrap(rest, resolved);
      case "scaffold":
        return await cmdScaffold(rest, resolved);
      case "verify":
        return await cmdVerify(rest, resolved);
      case "diff":
        return await cmdDiff(rest, resolved);
      case "guards":
        return await cmdGuards(rest, resolved);
      default:
        resolved.stderr(`Unknown command: ${first}\n\n${TOP_HELP}`);
        return EXIT_USAGE_ERROR;
    }
  } catch (err) {
    const rawUrls = [...extractAllFlagValues(rest, "--url"), resolved.env["DATABASE_URL"]];
    const refUrls = extractAllFlagValues(rest, "--ref-url");
    const adminUrls = [
      ...extractAllFlagValues(rest, "--admin-url"),
      resolved.env["PGCANON_ADMIN_URL"],
    ];
    const migratorPasswords = extractAllFlagValues(rest, "--migrator-password");
    resolved.stderr(
      `pgcanon ${first} error: ${errorText(err, rawUrls[0], resolved.env, [...rawUrls, ...refUrls, ...adminUrls], migratorPasswords)}\n`,
    );
    return EXIT_USAGE_ERROR;
  }
}

function extractAllFlagValues(args: readonly string[], flag: string): string[] {
  const prefix = `${flag}=`;
  const values: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === flag) {
      const next = args[i + 1];
      if (next !== undefined) values.push(next);
      i += 1;
    } else if (arg?.startsWith(prefix)) {
      values.push(arg.slice(prefix.length));
    }
  }
  return values;
}
