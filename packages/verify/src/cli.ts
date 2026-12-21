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
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import {
  createPgDriver,
  defineOverlay,
  isPgCanonInvariantError,
  PgCanonInvariantError,
  type SemanticOverlay,
  type VerifyMode,
} from "@pgcanon/core";
import { DEFAULT_TRACKED_ROLES } from "@pgcanon/core/internal";
import { emitBootstrapSql, emitTenantEntrySql } from "./bootstrap-sql.js";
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

const URL_USERINFO_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]+@/gi;
const URL_QUERY_PASSWORD_RE = /([?&]password=)[^&#\s]*/gi;
const LIBPQ_PASSWORD_RE = /(\bpassword\s*=\s*)('(?:\\'|''|[^'])*'|\S+)/gi;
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

const TOP_HELP = `pgcanon — PostgreSQL 18+ verification & bootstrap CLI (@pgcanon/verify)

Usage:
  pgcanon <command> [options]

Commands:
  diff        Diff a live PG 18+ DB against a reference DB or SQL migrations
  bootstrap   Emit idempotent PG 18+ kernel bootstrap SQL
  stubs       Emit starter RLS, privilege, and trigger SQL stubs from a SemanticOverlay

Global options:
  -h, --help      Show help
  -v, --version   Show CLI version

Exit codes:
  0  Success (or diff passed)
  1  Verification failed (diff only)
  2  Usage, config, module-load, or connection error

Run \`pgcanon <command> --help\` for command-specific options.
`;

const COMMAND_HELP: Readonly<Record<string, string>> = {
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
  --no-manage-public        Do not alter/revoke/grant on schema public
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
  --migrations <dir>        Directory of flat ordered .sql migrations to build an ephemeral PG 18 reference DB
  --admin-url <ADMIN_URL>   Admin connection URL or libpq key=value string used with --migrations (or PGCANON_ADMIN_URL)
  --overlay <path>          Optional JS module, or native TS module on Node >=22.18 (use --experimental-strip-types on 22.12–22.17)
  --overlay-export <name>   Export name for overlay module (auto-detects if single SemanticOverlay)
  --ignore-schema <s1,s2>   Comma-separated unmodeled schemas to exclude (never hides kernel "app" schema or explicitly declared overlay tables)
  --ignore-table <t1,t2>    Comma-separated unmodeled tables to exclude (e.g. public._prisma_migrations; never hides kernel secret tables)
  --tracked-roles <r1,r2>   Comma-separated PostgreSQL roles to inspect privileges for
  --runtime-roles <r1,r2>   Comma-separated runtime roles (subset of tracked roles)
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

function isOverlayObject(value: unknown): value is SemanticOverlay {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  const spec = v["spec"];
  if (typeof spec !== "object" || spec === null || Array.isArray(spec)) return false;
  const s = spec as Record<string, unknown>;
  const tables = v["tables"] as { readonly get?: unknown; readonly entries?: unknown } | null;
  const ignoreTables = v["ignoreTables"] as { readonly has?: unknown } | null;
  return (
    typeof tables === "object" &&
    tables !== null &&
    typeof tables.get === "function" &&
    typeof tables.entries === "function" &&
    typeof ignoreTables === "object" &&
    ignoreTables !== null &&
    typeof ignoreTables.has === "function" &&
    typeof s["tables"] === "object" &&
    s["tables"] !== null &&
    !Array.isArray(s["tables"])
  );
}

/** Dynamically imports and re-validates a `SemanticOverlay` export from a JS/TS module. */
export async function loadOverlayFromModule(
  cwd: string,
  overlayPath: string,
  exportName: string | undefined,
): Promise<SemanticOverlay> {
  const absPath = resolve(cwd, overlayPath);
  let mod: Record<string, unknown>;
  try {
    mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { readonly code?: unknown }).code
        : undefined;
    if (code === "ERR_UNKNOWN_FILE_EXTENSION" && /\.(?:m|c)?ts$/i.test(overlayPath)) {
      throw new Error(
        `Cannot load TypeScript overlay "${overlayPath}" on ${process.version}: native TypeScript type-stripping is enabled by default on Node >=22.18.0. On Node 22.12–22.17, run with NODE_OPTIONS=--experimental-strip-types or pass a compiled .js/.mjs overlay module.`,
        { cause: err },
      );
    }
    throw err;
  }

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

function parseCsvList(raw: string | undefined): readonly string[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return parts.length > 0 ? parts : undefined;
}

async function cmdBootstrap(args: readonly string[], io: ResolvedCliIo): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: true,
    allowPositionals: true,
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
  const { values, positionals } = parseArgs({
    args: [...args],
    strict: true,
    allowNegative: false,
    allowPositionals: true,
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
  const { values, positionals } = parseArgs({
    args: normalizedArgs,
    strict: true,
    allowNegative: true,
    allowPositionals: true,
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
          "Point --ref-url at a separate freshly migrated reference database (ideally on an isolated PostgreSQL 18 cluster).",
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
          ? false
          : hasCustomContractFlags || contractWhen === "always"
            ? {
                when: contractWhen,
                ...(values["table-schema"] !== undefined
                  ? { tableSchema: values["table-schema"] }
                  : {}),
                ...(explicitSystemTables !== undefined
                  ? { includeSystemTables: explicitSystemTables }
                  : {}),
                pinRoleSettings: values["pin-role-settings"],
                allowSearchOwnerBypassRls: values["search-bypass-rls"],
                allowMigratorBypassRls: values["migrator-bypass-rls"],
                allowRuntimeTempTables: values["allow-runtime-temp"],
                ...(allowedRoleMembers !== undefined ? { allowedRoleMembers } : {}),
              }
            : "auto",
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
            catalogDiagnostics: report.catalogDiagnostics,
            overlayDiagnostics: report.overlayDiagnostics,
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
    const migratorPasswords = extractAllFlagValues(rest, "--migrator-password");
    const allUrls = [...rawUrls, ...refUrls, ...adminUrls];
    return emitCliError(resolved, first, err, {
      json: first === "diff" && rest.includes("--json"),
      rawUrl: rawUrls[0],
      extraUrls: allUrls,
      extraSecrets: migratorPasswords,
    });
  }
}

/** Extracts every value supplied for `flag` (both `--flag val` and `--flag=val`). */
export function extractAllFlagValues(args: readonly string[], flag: string): string[] {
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
