/**
 * Core invariant: Thin Graph-free CLI (`pgcanon`) over `@pgcanon/verify`
 * primitives (`verifyAgainstReference`, `emitBootstrapSql`). Injects I/O
 * (`stdout`, `stderr`, `env`, `cwd`) for pure testing, closes every `PgDriver`
 * in `finally`, redacts URL credentials and password env vars from diagnostics,
 * and returns explicit exit codes (`0` ok, `1` verify failure, `2` usage,
 * config, or runtime error).
 */

import { randomBytes } from "node:crypto";
import {
  constants as fsConstants,
  mkdir,
  open,
  readFile,
  rename,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import {
  createPgDriver,
  isPgCanonInvariantError,
  PgCanonInvariantError,
  type VerifyDiagnostic,
  type VerifyMode,
} from "@pgcanon/core";
import { DEFAULT_TRACKED_ROLES } from "@pgcanon/core/internal";
import { auditLiveDatabase } from "./audit.js";
import { type AuditAcceptance, parseAcceptances } from "./audit-accept.js";
import type { AuditFailOn, AuditPreset } from "./audit-rules.js";
import { formatAuditSarif } from "./audit-sarif.js";
import { emitBootstrapSql, emitTenantEntrySql } from "./bootstrap-sql.js";
import { displayText } from "./catalog-types.js";
import {
  assertNoContradictoryRepeatedFlags,
  extractAllFlagValues,
  loadOverlayFromModule,
  redactDatabaseUrls,
} from "./cli-helpers.js";
import { emitOverlayPolicyStubs } from "./overlay-stubs.js";
import {
  loadSqlMigrationsFromDir,
  type ReferenceSource,
  verifyAgainstReference,
} from "./verify-reference.js";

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

const BOOTSTRAP_PASSWORD_ENV_VARS = [
  "PGCANON_MIGRATOR_PASSWORD",
  "PGCANON_APP_WEB_PASSWORD",
  "PGCANON_APP_WORKER_PASSWORD",
] as const;
const REDACT_PASSWORD_ENV_VARS = [...BOOTSTRAP_PASSWORD_ENV_VARS, "PGPASSWORD"] as const;

let cachedCliVersion: string | undefined;

async function readCliVersion(): Promise<string> {
  if (cachedCliVersion !== undefined) return cachedCliVersion;
  try {
    const raw = await readFile(new URL("../package.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw) as { readonly version?: unknown };
    cachedCliVersion = typeof parsed.version === "string" ? parsed.version : "0.0.0";
  } catch {
    cachedCliVersion = "0.0.0";
  }
  return cachedCliVersion;
}

const TOP_HELP = `pgcanon — PostgreSQL 15+ verification & bootstrap CLI (@pgcanon/verify)

Usage:
  pgcanon <command> [options]

Commands:
  audit       Audit a single live PG 15+ DB for RLS, privilege, view, and integrity risks
  diff        Diff a live PG 15+ DB against a reference DB or SQL migrations
  bootstrap   Emit idempotent PG 15+ kernel bootstrap SQL
  stubs       Emit starter RLS, privilege, and trigger SQL stubs from a SemanticOverlay

Global options:
  -h, --help      Show help
  -v, --version   Show CLI version

Exit codes:
  0  Success (or diff/audit passed)
  1  Verification or audit failed (diff/audit only)
  2  Usage, config, module-load, or connection error

Run \`pgcanon <command> --help\` for command-specific options.
`;

const COMMAND_HELP: Readonly<Record<string, string>> = {
  audit: `Usage: pgcanon audit --url <DATABASE_URL> [options]

Audits a single live PostgreSQL 15+ database in a single read-only transaction
(always rolled back) with zero migrations, overlays, or reference DB required.

Options:
  --url <DATABASE_URL>      Live database URL (or DATABASE_URL env var)
  --preset <generic|supabase>
                            Rule preset (default: generic; "supabase" excludes managed schemas and checks PostgREST exposure)
  --format <text|json|sarif>
                            Output format (default: text; "sarif" emits OASIS SARIF 2.1.0)
  --json                    Alias for --format json
  --fail-on <error|warning> Minimum severity that exits with code 1 (default: error)
  --ignore-schema <s1,s2>   Comma-separated additional schemas to skip
  --ignore-table <t1,t2>    Comma-separated tables or views to skip (schema.name; a bare name means public.name)
  --accept <file>           JSON list of known findings that do not count, each
                            { "code", "object", "severity", "reason" } as the report prints them
  --tracked-roles <r1,r2>   Roles to read, with every role they can act as (default: every role except pg_*)
  --runtime-roles <r1,r2>   Roles the application connects as (default: every LOGIN role that is neither a
                            superuser nor the host's own); each is judged with every role it can act as
  --out <file>              Write report to file instead of stdout
  -h, --help                Show this help
`,
  bootstrap: `Usage: pgcanon bootstrap [options]

Options:
  --table-schema <name>     Schema for system_access_log & command_receipts (default: public)
  --tenants-table <s.t>     Optional schema-qualified tenants table for FKs/checks/policies
  --actors-table <s.t>      Optional schema-qualified actors table for enter_actor()
  --users-table <s.t>       Optional schema-qualified users table to emit app.enter_user(uuid)
  --members-table <s.t>     Optional schema-qualified tenant members table to emit app.enter_tenant_user(...)
  --emit-passwords          Explicitly embed password env vars in CREATE ROLE (off by default to keep migration files secret-free)
  --rotate-passwords        Update passwords on existing LOGIN roles (requires password env var(s) and role creation enabled)
  --no-system-tables        Omit system_access_log and command_receipts
  --no-manage-public        Do not alter schema public. One exception: if a table named above is in public, the
                            NOLOGIN roles that read it get USAGE there when PUBLIC does not have it
  --no-manage-temp          Do not revoke TEMPORARY on current database from PUBLIC/app_web/app_worker
  --no-create-roles         Omit CREATE ROLE / ALTER ROLE WITH blocks
  --no-pin-role-settings    Omit ALTER ROLE ... SET session/timeout defaults
  --no-search-bypass-rls    Provision search_owner as NOLOGIN NOBYPASSRLS
  --out <file>              Write SQL to file instead of stdout
  -h, --help                Show this help

Optional password env vars (only embedded with --emit-passwords or --rotate-passwords):
  PGCANON_MIGRATOR_PASSWORD, PGCANON_APP_WEB_PASSWORD, PGCANON_APP_WORKER_PASSWORD
`,
  diff: `Usage: pgcanon diff --url <LIVE_URL> (--ref-url <REF_URL> | --migrations <dir> --admin-url <ADMIN_URL>) [options]

Options:
  --url <DATABASE_URL>      Live database URL (or DATABASE_URL env var)
  --ref-url <REF_URL>       Already-migrated reference database URL (recommended for Prisma/Flyway/golang-migrate/dbmate)
  --migrations <dir>        Directory of flat ordered .sql migrations to build an ephemeral reference DB
  --admin-url <ADMIN_URL>   Admin connection URL or libpq key=value string used with --migrations (or PGCANON_ADMIN_URL)
  --overlay <path>          Optional JS module, or native TS module on Node >=22.18 (use --experimental-strip-types on 22.12–22.17)
  --overlay-export <name>   Export name for overlay module (auto-detects if single SemanticOverlay)
  --ignore-schema <s1,s2>   Comma-separated unmodeled schemas to exclude (never hides kernel "app" schema or explicitly declared overlay tables)
  --ignore-table <t1,t2>    Comma-separated unmodeled tables to exclude (e.g. public._prisma_migrations; never hides kernel secret tables)
  --tracked-roles <r1,r2>   Compare only these roles (default: pgcanon's own role names and every role that holds a
                            grant, owns something, or can act as such a role)
  --runtime-roles <r1,r2>   Tracked roles the application uses; overlay runtime rules apply to these
                            (default for those rules: app_web, app_worker)
  --allow-member <r1,r2>    Non-runtime admin roles allowed to hold memberships in tracked owner roles (e.g. managed-host admin role)
  --ignore-owners           Ignore schema/table/view/function/extension owner differences (e.g. managed DB vs local Docker; OID-10 bootstrap superuser extension owners already match across clusters)
  --table-schema <name>     Schema for system_access_log & command_receipts in runtime contract checks (auto-detected from reference by default)
  --system-tables           Explicitly require kernel system tables (system_access_log & command_receipts) in runtime contract checks
  --no-system-tables        Explicitly disable kernel system-table contract checks (for --no-system-tables bootstrap profiles)
  --runtime-contract <mode> Runtime contract check mode: auto (default), always, or never
  --no-runtime-contract     Alias for --runtime-contract never (skip automatic verifyRuntimeContract)
  --no-pin-role-settings    Do not require ALTER ROLE ... SET pinning in runtime contract checks
  --no-search-bypass-rls    Expect search_owner as NOBYPASSRLS in runtime contract checks
  --no-migrator-bypass-rls  Expect migrator as NOBYPASSRLS in runtime contract checks
  --allow-runtime-temp      Allow PUBLIC/app_web/app_worker TEMPORARY database privilege in runtime contract checks
  --allow-same-cluster      Allow --migrations on the same/unverified PG cluster (dev/CI only; emits warning)
  --mode <exact|compatible> Verification mode (default: exact)
  --json                    Emit structured JSON report (including on operational exit-2 errors)
  -h, --help                Show this help
`,
  stubs: `Usage: pgcanon stubs --overlay <path> [options]

Emits opt-in starter FORCE RLS, scope ceiling policy, grant, and appendOnly
trigger SQL directly from a SemanticOverlay (not a schema migration generator).

Options:
  --overlay <path>          Required JS module, or native TS module on Node >=22.18 (use --experimental-strip-types on 22.12–22.17)
  --overlay-export <name>   Export name for overlay module (auto-detects if single SemanticOverlay)
  --set-role <role>         Role for SET ROLE wrapper (default: migrator)
  --no-set-role             Omit SET ROLE / RESET ROLE wrapper
  --lock-timeout <dur>      Optional SET LOCAL lock_timeout (e.g. 2s)
  --out <file>              Write SQL to file instead of stdout
  -h, --help                Show this help
`,
};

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

function redactAllStrings(
  text: string,
  rawUrl?: string,
  env?: Readonly<Record<string, string | undefined>>,
  extraUrls?: readonly (string | undefined)[],
  extraSecrets?: readonly (string | undefined)[],
): string {
  let out = redactDatabaseUrls(text, rawUrl);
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

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    if (err.message.trim().length > 0) return err.message;
    if ("errors" in err && Array.isArray((err as { readonly errors?: unknown }).errors)) {
      const sub = (err as { readonly errors: readonly unknown[] }).errors
        .map((e) => (e instanceof Error ? e.message : String(e)))
        .filter((s) => s.trim().length > 0);
      if (sub.length > 0) return sub.join("; ");
    }
    if ("code" in err && typeof (err as { readonly code?: unknown }).code === "string") {
      return `${err.name}: ${(err as { readonly code: string }).code}`;
    }
    return err.name;
  }
  return String(err);
}

function extractCliErrorCode(err: unknown): string {
  if (isPgCanonInvariantError(err)) return err.code;
  if (typeof err === "object" && err !== null) {
    const directCode = (err as { readonly code?: unknown }).code;
    if (typeof directCode === "string" && directCode.trim().length > 0) {
      return directCode;
    }
    if ("errors" in err && Array.isArray((err as { readonly errors?: unknown }).errors)) {
      for (const sub of (err as { readonly errors: readonly unknown[] }).errors) {
        if (typeof sub === "object" && sub !== null) {
          const subCode = (sub as { readonly code?: unknown }).code;
          if (typeof subCode === "string" && subCode.trim().length > 0) {
            return subCode;
          }
        }
      }
    }
  }
  return "PGCANON_CLI_ERROR";
}

function errorText(
  err: unknown,
  rawUrl?: string,
  env?: Readonly<Record<string, string | undefined>>,
  extraUrls?: readonly (string | undefined)[],
  extraSecrets?: readonly (string | undefined)[],
): string {
  return redactAllStrings(extractErrorMessage(err), rawUrl, env, extraUrls, extraSecrets);
}

function emitCliError(
  io: ResolvedCliIo,
  command: string,
  err: unknown,
  options: {
    readonly json: boolean;
    readonly rawUrl?: string | undefined;
    readonly extraUrls?: readonly (string | undefined)[] | undefined;
    readonly extraSecrets?: readonly (string | undefined)[] | undefined;
  },
): number {
  const redactedMessage = errorText(
    err,
    options.rawUrl,
    io.env,
    options.extraUrls,
    options.extraSecrets,
  );
  const remediation =
    isPgCanonInvariantError(err) && err.remediation !== undefined
      ? redactAllStrings(
          err.remediation,
          options.rawUrl,
          io.env,
          options.extraUrls,
          options.extraSecrets,
        )
      : undefined;
  if (options.json) {
    const code = extractCliErrorCode(err);
    io.stdout(
      `${JSON.stringify(
        {
          ok: false,
          exitCode: EXIT_USAGE_ERROR,
          error: {
            code,
            message: redactedMessage,
            ...(remediation !== undefined ? { remediation } : {}),
          },
        },
        null,
        2,
      )}\n`,
    );
  }
  io.stderr(`pgcanon ${command} error: ${redactedMessage}\n`);
  if (remediation !== undefined) {
    io.stderr(`  remediation: ${remediation}\n`);
  }
  return EXIT_USAGE_ERROR;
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
  fileMode?: number,
): Promise<void> {
  if (outFile === undefined) {
    io.stdout(content);
    return;
  }
  const absPath = resolve(io.cwd, outFile);
  await mkdir(dirname(absPath), { recursive: true });
  if (fileMode === undefined) {
    await writeFile(absPath, content, { encoding: "utf8" });
    return;
  }
  // Write secret-bearing files atomically via an exclusive sibling temp file created
  // with restricted mode so an existing file never briefly exposes secrets under looser permissions.
  const tmpPath = `${absPath}.pgcanon-tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
      fileMode,
    );
    if (process.platform !== "win32") {
      await handle.chmod(fileMode);
    }
    await handle.writeFile(content, { encoding: "utf8" });
    await handle.close();
    handle = undefined;
    await rename(tmpPath, absPath);
  } catch (err) {
    if (handle !== undefined) {
      await handle.close().catch(() => {});
    }
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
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

function rejectPositionals(command: string, positionals: readonly string[]): void {
  if (positionals.length > 0) {
    throw new Error(
      `Unexpected positional argument(s) for \`${command}\`: ${positionals.join(" ")}`,
    );
  }
}

function parseCsvList(raw: string | undefined): readonly string[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return parts.length > 0 ? parts : undefined;
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

/** A report's findings as terminal text; suggested SQL keeps its own line breaks and tabs. */
function diagnosticLines(diagnostics: readonly VerifyDiagnostic[]): readonly string[] {
  return diagnostics.flatMap((d) => {
    const sql = d.remediationSql
      .split(/([\n\t])/)
      .map((part, i) => (i % 2 === 1 ? part : displayText(part)))
      .join("");
    return [
      `[${d.severity.toUpperCase()}] [${d.category}] ${d.code} (${displayText(d.object)})`,
      `  ${displayText(d.message)}`,
      `  remediation: ${sql}`,
      ...(sql === d.remediationSql
        ? []
        : ["  note: this SQL has characters that text output escapes; run it from --json output"]),
    ];
  });
}

async function readAcceptances(cwd: string, file: string): Promise<readonly AuditAcceptance[]> {
  const text = await readFile(resolve(cwd, file), "utf8");
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    throw new Error(`--accept file ${JSON.stringify(file)} is not valid JSON`, { cause });
  }
  return parseAcceptances(value);
}

async function cmdAudit(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals, tokens } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: false,
    allowPositionals: true,
    tokens: true,
    options: {
      url: { type: "string" },
      preset: { type: "string", default: "generic" },
      format: { type: "string" },
      json: { type: "boolean", default: false },
      "fail-on": { type: "string", default: "error" },
      "ignore-schema": { type: "string" },
      "ignore-table": { type: "string" },
      accept: { type: "string" },
      "tracked-roles": { type: "string" },
      "runtime-roles": { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["audit"] ?? TOP_HELP);
    return EXIT_OK;
  }
  assertNoContradictoryRepeatedFlags(tokens);
  rejectPositionals("audit", positionals);

  if (values.preset !== "generic" && values.preset !== "supabase") {
    throw new Error(
      `Invalid --preset ${JSON.stringify(values.preset)}; expected "generic" or "supabase".`,
    );
  }
  const preset: AuditPreset = values.preset;

  const rawFailOn = values["fail-on"];
  if (rawFailOn !== "error" && rawFailOn !== "warning") {
    throw new Error(
      `Invalid --fail-on ${JSON.stringify(rawFailOn)}; expected "error" or "warning".`,
    );
  }
  const failOn: AuditFailOn = rawFailOn;

  const rawFormat = values.format;
  if (
    rawFormat !== undefined &&
    rawFormat !== "text" &&
    rawFormat !== "json" &&
    rawFormat !== "sarif"
  ) {
    throw new Error(
      `Invalid --format ${JSON.stringify(rawFormat)}; expected "text", "json", or "sarif".`,
    );
  }
  if (values.json && rawFormat !== undefined && rawFormat !== "json") {
    throw new Error(`Contradictory flags: cannot combine --json with --format ${rawFormat}.`);
  }
  const format: "text" | "json" | "sarif" = values.json ? "json" : (rawFormat ?? "text");

  const liveUrl = requireDatabaseUrl(values.url, io.env);
  const ignoreSchemas = parseCsvList(values["ignore-schema"]);
  const ignoreTables = parseCsvList(values["ignore-table"]);
  const trackedRoles = parseCsvList(values["tracked-roles"]);
  const runtimeRoles = parseCsvList(values["runtime-roles"]);
  const accept =
    values.accept !== undefined ? await readAcceptances(io.cwd, values.accept) : undefined;

  const liveDriver = createPgDriver({
    connectionString: liveUrl,
    max: 1,
    applicationName: "pgcanon-cli-audit",
  });
  try {
    const report = await auditLiveDatabase(liveDriver, {
      preset,
      failOn,
      ...(ignoreSchemas !== undefined ? { ignoreSchemas } : {}),
      ...(ignoreTables !== undefined ? { ignoreTables } : {}),
      ...(accept !== undefined ? { accept } : {}),
      ...(trackedRoles !== undefined ? { trackedRoles } : {}),
      ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
    });

    let rendered: string;
    if (format === "json") {
      rendered = `${JSON.stringify(
        {
          ok: report.ok,
          preset: report.preset,
          failOn: report.failOn,
          serverVersionNum: report.serverVersionNum,
          database: report.database,
          auditedSchemas: report.auditedSchemas,
          inspectedRoles: report.inspectedRoles,
          summary: report.summary,
          errorCount: report.errors.length,
          warningCount: report.warnings.length,
          acceptedCount: report.accepted.length,
          diagnostics: report.diagnostics,
          accepted: report.accepted,
        },
        null,
        2,
      )}\n`;
    } else if (format === "sarif") {
      const version = await readCliVersion();
      rendered = `${JSON.stringify(formatAuditSarif(report, version), null, 2)}\n`;
    } else {
      const { summary } = report;
      const lines = [
        `pgcanon audit (${report.preset}): ${report.ok ? "OK" : "FAILED"} (${count(report.errors.length, "error")}, ${count(report.warnings.length, "warning")}${report.accepted.length > 0 ? `, ${report.accepted.length} accepted` : ""}) [${count(summary.tablesAudited, "table")}, ${count(summary.viewsAudited, "view")}, ${count(summary.matviewsAudited, "materialized view")}, ${count(summary.functionsAudited, "function")}]`,
        `roles inspected: ${displayText(report.inspectedRoles.join(", ")) || "none"}`,
        ...diagnosticLines(report.diagnostics),
        ...report.accepted.flatMap((d) => [
          `[ACCEPTED] [${d.category}] ${d.code} (${displayText(d.object)})`,
          `  ${displayText(d.message)}`,
          `  reason: ${displayText(d.reason)}`,
        ]),
      ];
      rendered = `${lines.join("\n")}\n`;
    }

    await emitOutput(io, rendered, values.out);
    return report.ok ? EXIT_OK : EXIT_VERIFY_FAILED;
  } catch (err) {
    const allUrls = [liveUrl, ...extractAllFlagValues(args, "--url")];
    return emitCliError(io, "audit", err, {
      json: format === "json",
      rawUrl: liveUrl,
      extraUrls: allUrls,
    });
  } finally {
    await liveDriver.close().catch(() => {});
  }
}

async function cmdBootstrap(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals, tokens } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: true,
    allowPositionals: true,
    tokens: true,
    options: {
      "table-schema": { type: "string" },
      "tenants-table": { type: "string" },
      "actors-table": { type: "string" },
      "users-table": { type: "string" },
      "members-table": { type: "string" },
      "emit-passwords": { type: "boolean", default: false },
      "rotate-passwords": { type: "boolean", default: false },
      "system-tables": { type: "boolean", default: true },
      "manage-public": { type: "boolean", default: true },
      "manage-temp": { type: "boolean", default: true },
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
  assertNoContradictoryRepeatedFlags(tokens);
  rejectPositionals("bootstrap", positionals);

  if (!values["create-roles"] && (values["rotate-passwords"] || values["emit-passwords"])) {
    throw new Error(
      "Cannot combine --no-create-roles with --rotate-passwords or --emit-passwords (role DDL is disabled, so no password statements would be emitted).",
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
  if (values["emit-passwords"] && !hasAnyPassword) {
    throw new Error(
      "Refusing --emit-passwords without credentials. Set at least one of PGCANON_MIGRATOR_PASSWORD, PGCANON_APP_WEB_PASSWORD, or PGCANON_APP_WORKER_PASSWORD.",
    );
  }
  // Never silently embed ambient password env vars into migration SQL files unless explicitly opted in.
  const shouldEmbedPasswords =
    hasAnyPassword && (values["rotate-passwords"] || values["emit-passwords"]);

  let sql = emitBootstrapSql({
    ...(values["table-schema"] !== undefined ? { tableSchema: values["table-schema"] } : {}),
    ...(values["tenants-table"] !== undefined ? { tenantsTable: values["tenants-table"] } : {}),
    ...(values["actors-table"] !== undefined ? { actorsTable: values["actors-table"] } : {}),
    ...(shouldEmbedPasswords ? { passwords } : {}),
    rotatePasswords: values["rotate-passwords"],
    includeSystemTables: values["system-tables"],
    managePublicSchema: values["manage-public"],
    manageDatabaseTempAcl: values["manage-temp"],
    createRoles: values["create-roles"],
    pinRoleSettings: values["pin-role-settings"],
    allowSearchOwnerBypassRls: values["search-bypass-rls"],
  });
  if (
    values["users-table"] !== undefined ||
    values["members-table"] !== undefined ||
    values["tenants-table"] !== undefined ||
    values["actors-table"] !== undefined
  ) {
    sql = `${sql}\n${emitTenantEntrySql({
      ...(values["users-table"] !== undefined ? { usersTable: values["users-table"] } : {}),
      ...(values["members-table"] !== undefined ? { membersTable: values["members-table"] } : {}),
      ...(values["tenants-table"] !== undefined ? { tenantsTable: values["tenants-table"] } : {}),
      ...(values["actors-table"] !== undefined ? { actorsTable: values["actors-table"] } : {}),
    })}`;
  }
  await emitOutput(io, sql, values.out, shouldEmbedPasswords ? 0o600 : undefined);
  return EXIT_OK;
}

async function cmdStubs(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals, tokens } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: false,
    allowPositionals: true,
    tokens: true,
    options: {
      overlay: { type: "string" },
      "overlay-export": { type: "string" },
      "set-role": { type: "string" },
      "no-set-role": { type: "boolean", default: false },
      "lock-timeout": { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    io.stdout(COMMAND_HELP["stubs"] ?? TOP_HELP);
    return EXIT_OK;
  }
  assertNoContradictoryRepeatedFlags(tokens);
  rejectPositionals("stubs", positionals);

  if (values["no-set-role"] && values["set-role"] !== undefined) {
    throw new Error("Contradictory flags: cannot combine --set-role with --no-set-role.");
  }

  const overlayPath = values.overlay;
  if (overlayPath === undefined || overlayPath.trim() === "") {
    throw new Error("Missing required --overlay <path> for `pgcanon stubs`.");
  }
  const overlay = await loadOverlayFromModule(io.cwd, overlayPath, values["overlay-export"]);
  const sql = emitOverlayPolicyStubs(overlay, {
    ...(values["no-set-role"]
      ? { setRole: false as const }
      : values["set-role"] !== undefined
        ? { setRole: values["set-role"] }
        : {}),
    ...(values["lock-timeout"] !== undefined ? { lockTimeout: values["lock-timeout"] } : {}),
  });
  await emitOutput(io, sql, values.out);
  return EXIT_OK;
}

async function cmdDiff(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const hasNoRuntimeContractArg = args.includes("--no-runtime-contract");
  const normalizedArgs = args.filter((a) => a !== "--no-runtime-contract");
  const { values, positionals, tokens } = parseArgs({
    args: normalizedArgs,
    strict: true,
    allowNegative: true,
    allowPositionals: true,
    tokens: true,
    options: {
      url: { type: "string" },
      "ref-url": { type: "string" },
      migrations: { type: "string" },
      "admin-url": { type: "string" },
      overlay: { type: "string" },
      "overlay-export": { type: "string" },
      "ignore-schema": { type: "string" },
      "ignore-table": { type: "string" },
      "tracked-roles": { type: "string" },
      "runtime-roles": { type: "string" },
      "allow-member": { type: "string" },
      "table-schema": { type: "string" },
      "system-tables": { type: "boolean" },
      "ignore-owners": { type: "boolean", default: false },
      "runtime-contract": { type: "string" },
      "pin-role-settings": { type: "boolean", default: true },
      "search-bypass-rls": { type: "boolean", default: true },
      "migrator-bypass-rls": { type: "boolean", default: true },
      "allow-runtime-temp": { type: "boolean", default: false },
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
  assertNoContradictoryRepeatedFlags(tokens);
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
  if (normalizedRefUrl !== undefined && values["admin-url"] !== undefined) {
    throw new Error(
      "Contradictory flags: --admin-url is only valid with --migrations, not --ref-url.",
    );
  }

  const rawRuntimeContract = values["runtime-contract"];
  if (hasNoRuntimeContractArg && rawRuntimeContract !== undefined) {
    throw new Error(
      "Contradictory flags: cannot combine --no-runtime-contract with --runtime-contract.",
    );
  }
  if (
    rawRuntimeContract !== undefined &&
    rawRuntimeContract !== "auto" &&
    rawRuntimeContract !== "always" &&
    rawRuntimeContract !== "never"
  ) {
    throw new Error(
      `Invalid --runtime-contract ${JSON.stringify(rawRuntimeContract)}; expected "auto", "always", or "never".`,
    );
  }
  const runtimeContractMode: "auto" | "always" | "never" = hasNoRuntimeContractArg
    ? "never"
    : (rawRuntimeContract ?? "auto");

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
  const migratorPassword = io.env["PGCANON_MIGRATOR_PASSWORD"];

  if (values.overlay !== undefined && values.overlay.trim() === "") {
    throw new Error("Invalid empty --overlay path; pass a valid module path or omit --overlay.");
  }
  if (values["overlay-export"] !== undefined && values.overlay === undefined) {
    throw new Error("--overlay-export requires --overlay <path>.");
  }
  if (values["overlay-export"] !== undefined && values["overlay-export"].trim() === "") {
    throw new Error("Invalid empty --overlay-export name.");
  }
  if (normalizedRefUrl !== undefined && liveUrl.trim() === normalizedRefUrl.trim()) {
    throw new PgCanonInvariantError(
      "PGCANON_SAME_DATABASE_REFERENCE",
      "Refusing to diff identical --url and --ref-url targets.",
      {
        remediation:
          "Point --ref-url at a separate freshly migrated reference database (ideally on an isolated cluster on the same PostgreSQL major).",
      },
    );
  }

  const explicitSystemTables = values["system-tables"];
  if (runtimeContractMode === "never") {
    const conflictingContractFlags: string[] = [];
    if (explicitSystemTables !== undefined) {
      conflictingContractFlags.push(
        explicitSystemTables ? "--system-tables" : "--no-system-tables",
      );
    }
    if (values["table-schema"] !== undefined) conflictingContractFlags.push("--table-schema");
    if (!values["pin-role-settings"]) conflictingContractFlags.push("--no-pin-role-settings");
    if (!values["search-bypass-rls"]) conflictingContractFlags.push("--no-search-bypass-rls");
    if (!values["migrator-bypass-rls"]) conflictingContractFlags.push("--no-migrator-bypass-rls");
    if (values["allow-runtime-temp"]) conflictingContractFlags.push("--allow-runtime-temp");
    if (conflictingContractFlags.length > 0) {
      throw new Error(
        `Contradictory flags: ${conflictingContractFlags.join(", ")} cannot be combined with --no-runtime-contract / --runtime-contract never.`,
      );
    }
  }

  const overlay =
    values.overlay !== undefined
      ? await loadOverlayFromModule(io.cwd, values.overlay, values["overlay-export"])
      : undefined;

  const migrations =
    normalizedMigrationsDir !== undefined
      ? await loadSqlMigrationsFromDir(resolve(io.cwd, normalizedMigrationsDir))
      : undefined;

  const ignoreSchemas = parseCsvList(values["ignore-schema"]);
  const ignoreTables = parseCsvList(values["ignore-table"]);
  const trackedRoles = parseCsvList(values["tracked-roles"]);
  const runtimeRoles = parseCsvList(values["runtime-roles"]);
  const allowedRoleMembers = parseCsvList(values["allow-member"]);
  if (allowedRoleMembers !== undefined) {
    const forbiddenAllowed = new Set<string>([
      ...DEFAULT_TRACKED_ROLES,
      ...(trackedRoles ?? []),
      ...(runtimeRoles ?? []),
    ]);
    for (const member of allowedRoleMembers) {
      if (forbiddenAllowed.has(member)) {
        throw new Error(`Tracked or kernel role "${member}" cannot be passed to --allow-member.`);
      }
    }
  }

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

    const hasCustomContractFlags =
      values["table-schema"] !== undefined ||
      explicitSystemTables !== undefined ||
      !values["pin-role-settings"] ||
      !values["search-bypass-rls"] ||
      !values["migrator-bypass-rls"] ||
      values["allow-runtime-temp"] ||
      allowedRoleMembers !== undefined;
    const contractWhen =
      runtimeContractMode === "always" || explicitSystemTables === true
        ? ("always" as const)
        : ("auto" as const);
    const report = await verifyAgainstReference(liveDriver, reference, {
      mode,
      allowSameCluster: values["allow-same-cluster"],
      ignoreOwners: values["ignore-owners"],
      checkRuntimeContract:
        runtimeContractMode === "never"
          ? "never"
          : hasCustomContractFlags
            ? {
                when: contractWhen,
                ...(values["table-schema"] !== undefined
                  ? { tableSchema: values["table-schema"] }
                  : {}),
                ...(explicitSystemTables !== undefined
                  ? { includeSystemTables: explicitSystemTables }
                  : {}),
                pinRoleSettings: values["pin-role-settings"],
                expectSearchOwnerBypassRls: values["search-bypass-rls"],
                expectMigratorBypassRls: values["migrator-bypass-rls"],
                allowRuntimeTempTables: values["allow-runtime-temp"],
                ...(allowedRoleMembers !== undefined ? { allowedRoleMembers } : {}),
              }
            : contractWhen,
      ...(overlay !== undefined ? { overlay } : {}),
      ...(ignoreSchemas !== undefined ? { ignoreSchemas } : {}),
      ...(ignoreTables !== undefined ? { ignoreTables } : {}),
      ...(trackedRoles !== undefined ? { trackedRoles } : {}),
      ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
      ...(allowedRoleMembers !== undefined ? { allowedRoleMembers } : {}),
    });

    const contractSummary = report.runtimeContractChecked ? "checked" : "skipped";
    if (values.json) {
      io.stdout(
        `${JSON.stringify(
          {
            ok: report.ok,
            mode: report.mode,
            runtimeContractChecked: report.runtimeContractChecked,
            errorCount: report.errors.length,
            warningCount: report.warnings.length,
            diagnostics: report.diagnostics,
          },
          null,
          2,
        )}\n`,
      );
    } else if (report.diagnostics.length === 0) {
      io.stdout(
        `pgcanon diff (${report.mode}): OK (0 errors, 0 warnings) [runtime contract: ${contractSummary}]\n`,
      );
    } else {
      const status = report.ok ? "OK" : "FAILED";
      const lines = [
        `pgcanon diff (${report.mode}): ${status} (${report.errors.length} error(s), ${report.warnings.length} warning(s)) [runtime contract: ${contractSummary}]`,
      ];
      lines.push(...diagnosticLines(report.diagnostics));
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
    return emitCliError(io, "diff", err, {
      json: values.json,
      rawUrl: liveUrl,
      extraUrls: allUrls,
      extraSecrets: [migratorPassword],
    });
  } finally {
    await Promise.allSettled([liveDriver.close(), refDriver?.close()]);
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
  if (first === "--version" || first === "-v") {
    const version = await readCliVersion();
    resolved.stdout(`@pgcanon/verify ${version}\n`);
    return EXIT_OK;
  }

  const rest = argv.slice(1);
  try {
    switch (first) {
      case "audit":
        return await cmdAudit(rest, resolved);
      case "bootstrap":
        return await cmdBootstrap(rest, resolved);
      case "diff":
        return await cmdDiff(rest, resolved);
      case "stubs":
        return await cmdStubs(rest, resolved);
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
    const allUrls = [...rawUrls, ...refUrls, ...adminUrls];
    const formatValues = extractAllFlagValues(rest, "--format");
    const wantsJson =
      (first === "diff" && rest.includes("--json")) ||
      (first === "audit" && (rest.includes("--json") || formatValues.includes("json")));
    return emitCliError(resolved, first, err, {
      json: wantsJson,
      rawUrl: rawUrls[0],
      extraUrls: allUrls,
    });
  }
}
