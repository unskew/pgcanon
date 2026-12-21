/**
 * Core invariant: Self-contained, zero-extension PostgreSQL 18+ bootstrap DDL
 * (`emitKernelBootstrapSql`) for any `pgcanon` application — emitting the full
 * role topology, session/timeout pinning, schema & default-ACL lockdown,
 * owner-only secret tables with nested SHA-256 keyed digests, secret rotation,
 * unforgeable scope accessors & proof verifiers, guest/actor/worker entrypoints,
 * rollback-proof 2-step system audit custody, canonical instant / SHA-256 /
 * append-only helpers, `system_access_log`, and `command_receipts`. Also exports
 * `verifyKernelRuntimeContract` to verify live PG 18 catalogs match the contract.
 */

import {
  assertSqlIdentifier,
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  sha256Hex,
  type VerifyDiagnostic,
} from "@pgcanon/core";
import {
  CANONICAL_APP_SCHEMA,
  MAX_PG_IDENT_BYTES,
  UTF8,
  validateReceiptTableColumns,
} from "@pgcanon/core/internal";
import { withCatalogSession } from "./catalog-introspect-raw.js";
import { parsePgBool, parsePgTextArray, quoteIdent } from "./catalog-types.js";

export interface KernelBootstrapPasswords {
  readonly migrator?: string;
  readonly appWeb?: string;
  readonly appWorker?: string;
}

export interface KernelBootstrapOptions {
  /** Schema holding kernel helpers, entry functions, and secret tables (default `"app"`). */
  readonly schema?: string;
  /** Schema holding `system_access_log` and `command_receipts` (default `"public"`). */
  readonly tableSchema?: string;
  /**
   * Optional passwords for the three `LOGIN` roles. When omitted (or empty),
   * `CREATE ROLE` emits no `PASSWORD` clause (for IAM/peer/cert or external
   * secret provisioning). Never falls back to hardcoded defaults.
   */
  readonly passwords?: KernelBootstrapPasswords;
  /** Rotate passwords on existing `LOGIN` roles during re-run (default `false` preserves externally managed credentials). */
  readonly rotatePasswords?: boolean;
  /** Optional schema-qualified tenants table (e.g. `"public.tenants"`) for FK and audit checks. */
  readonly tenantsTable?: string;
  /** Optional schema-qualified actors table (e.g. `"public.world_actors"`) verified in `enter_actor`. */
  readonly actorsTable?: string;
  /** Emit `system_access_log`, `command_receipts`, triggers, RLS, and retention RPCs (default `true`). */
  readonly includeSystemTables?: boolean;
  /** Grant `search_owner` `NOLOGIN BYPASSRLS` (default `true`; false keeps it `NOBYPASSRLS`). */
  readonly allowSearchOwnerBypassRls?: boolean;
  /** Manage ownership, `PUBLIC` revokes, and `migrator` `CREATE` on schema `public` (default `true`). */
  readonly managePublicSchema?: boolean;
  /** Revoke database-level `TEMPORARY` privilege from `PUBLIC`, `app_web`, and `app_worker` (default `true`). */
  readonly manageDatabaseTempAcl?: boolean;
  /** Emit `CREATE ROLE` / `ALTER ROLE ... WITH ...` blocks (default `true`; `false` for pre-provisioned roles). */
  readonly createRoles?: boolean;
  /** Emit `ALTER ROLE ... SET` session and timeout pinning (default `true`). */
  readonly pinRoleSettings?: boolean;
}

export interface VerifyKernelContractOptions {
  readonly schema?: string;
  readonly tableSchema?: string;
  readonly includeSystemTables?: boolean;
  readonly allowSearchOwnerBypassRls?: boolean;
  /** Require `migrator` to have `BYPASSRLS` (default `true`; set `false` on managed hosts forbidding `BYPASSRLS`). */
  readonly allowMigratorBypassRls?: boolean;
  /** Require role-level `ALTER ROLE ... SET` pinning on login roles (default `true`). */
  readonly pinRoleSettings?: boolean;
  /** Allow `PUBLIC`, `app_web`, or `app_worker` to hold database-level `TEMPORARY` privilege (default `false`). */
  readonly allowRuntimeTempTables?: boolean;
  /**
   * Non-runtime admin/provisioning roles permitted to hold memberships in kernel
   * secret-owner roles (`invariant_owner`, `audit_writer`) on managed hosts
   * (e.g. `mgadmin`). Runtime roles (`app_web`, `app_worker`) are never exempted.
   */
  readonly allowedRoleMembers?: readonly string[];
  /**
   * Explicit opt-in permitting verification on an already-open caller `PgConnection`
   * transaction with isolation weaker than `REPEATABLE READ` (default `false`).
   */
  readonly allowNonRepeatableSnapshot?: boolean;
}

export interface TenantEntrySqlOptions {
  /** Schema holding kernel helper functions (default `"app"`). */
  readonly schema?: string | undefined;
  /** Optional schema-qualified users table (e.g. `"public.users"`) to emit `app.enter_user(uuid)`. */
  readonly usersTable?: string | undefined;
  /** Primary key column on `usersTable` (default `"id"`). */
  readonly userIdColumn?: string | undefined;
  /** Optional schema-qualified tenant membership table (e.g. `"public.tenant_members"`) to emit `app.enter_tenant_user(uuid, uuid, text[])`. */
  readonly membersTable?: string | undefined;
  /** Tenant column on `membersTable` (default `"tenant_id"`). */
  readonly memberTenantIdColumn?: string | undefined;
  /** User column on `membersTable` (default `"user_id"`). */
  readonly memberUserIdColumn?: string | undefined;
  /** Role column on `membersTable` (default `"role"`). */
  readonly memberRoleColumn?: string | undefined;
  /** Optional schema-qualified tenants table (e.g. `"public.tenants"`) to emit `audit_writer`/`invariant_owner` SELECT grants & policies. */
  readonly tenantsTable?: string | undefined;
  /** Optional schema-qualified actors table (e.g. `"public.world_actors"`) to emit `invariant_owner` SELECT grant & policy for `enter_actor(uuid)`. */
  readonly actorsTable?: string | undefined;
}

export interface VerifyKernelContractReport {
  readonly ok: boolean;
  readonly diagnostics: readonly VerifyDiagnostic[];
}

const SYSTEM_PIN_CLASS_ID = 1885823793; // 0x70676331 ('pgc1')
const WEB_PIN_CLASS_ID = 1885823794; // 0x70676332 ('pgc2')

function assertCanonicalHelperSchema(schema: string | undefined, label: string): string {
  const s = assertSqlIdentifier(schema ?? CANONICAL_APP_SCHEMA, label);
  if (s !== CANONICAL_APP_SCHEMA) {
    throw new PgCanonInvariantError(
      "PGCANON_UNSUPPORTED_HELPER_SCHEMA",
      `Unsupported helper schema ${JSON.stringify(s)} for ${label}: pgcanon 0.1.x runtime scope helpers and verifiers require helper schema "${CANONICAL_APP_SCHEMA}". Use tableSchema for application/system tables.`,
    );
  }
  return s;
}

const LOWER_UNQUOTED_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const UNQUOTED_KERNEL_SCHEMAS = new Set(["public", "app"]);
const DEFAULT_ENTRY_COLUMNS = new Set(["id", "tenant_id", "user_id", "role"]);
/** PostgreSQL 18 reserved / type-function reserved keywords that must be double-quoted as identifiers. */
const PG_RESERVED_KEYWORDS = new Set([
  "all",
  "analyse",
  "analyze",
  "and",
  "any",
  "array",
  "as",
  "asc",
  "asymmetric",
  "authorization",
  "binary",
  "both",
  "case",
  "cast",
  "check",
  "collate",
  "collation",
  "column",
  "concurrently",
  "constraint",
  "create",
  "cross",
  "current_catalog",
  "current_date",
  "current_role",
  "current_schema",
  "current_time",
  "current_timestamp",
  "current_user",
  "default",
  "deferrable",
  "desc",
  "distinct",
  "do",
  "else",
  "end",
  "except",
  "false",
  "fetch",
  "for",
  "foreign",
  "freeze",
  "from",
  "full",
  "grant",
  "group",
  "having",
  "ilike",
  "in",
  "initially",
  "inner",
  "intersect",
  "into",
  "is",
  "isnull",
  "join",
  "lateral",
  "leading",
  "left",
  "like",
  "limit",
  "localtime",
  "localtimestamp",
  "natural",
  "not",
  "notnull",
  "null",
  "offset",
  "on",
  "only",
  "or",
  "order",
  "outer",
  "overlaps",
  "placing",
  "primary",
  "references",
  "returning",
  "right",
  "select",
  "session_user",
  "similar",
  "some",
  "symmetric",
  "system_user",
  "table",
  "tablesample",
  "then",
  "to",
  "trailing",
  "true",
  "union",
  "unique",
  "user",
  "using",
  "variadic",
  "verbose",
  "when",
  "where",
  "window",
  "with",
]);

function sqlSchemaIdent(ident: string): string {
  return UNQUOTED_KERNEL_SCHEMAS.has(ident) ? ident : `"${ident.replaceAll('"', '""')}"`;
}

function sqlIdent(ident: string): string {
  return LOWER_UNQUOTED_IDENT_RE.test(ident) && !PG_RESERVED_KEYWORDS.has(ident)
    ? ident
    : `"${ident.replaceAll('"', '""')}"`;
}

function sqlTableIdent(ident: string): string {
  return sqlIdent(ident);
}

function sqlQualifiedTable(fq: string): string {
  const dot = fq.indexOf(".");
  const schema = fq.slice(0, dot);
  const table = fq.slice(dot + 1);
  return `${sqlSchemaIdent(schema)}.${sqlTableIdent(table)}`;
}

function sqlEntryColIdent(ident: string): string {
  return DEFAULT_ENTRY_COLUMNS.has(ident) ? ident : `"${ident.replaceAll('"', '""')}"`;
}

function boundedBootstrapPolicyName(tableName: string, suffix: string): string {
  const full = `${tableName}_${suffix}`;
  if (UTF8.encode(full).length <= MAX_PG_IDENT_BYTES) {
    return full;
  }
  const hash = sha256Hex(full).slice(0, 8);
  const tail = `_${suffix}_${hash}`;
  const budget = MAX_PG_IDENT_BYTES - UTF8.encode(tail).length;
  let prefix = tableName;
  while (prefix.length > 0 && UTF8.encode(prefix).length > budget) {
    prefix = prefix.slice(0, -1);
  }
  return `${prefix}${tail}`;
}

function sqlLit(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function assertQualifiedTable(value: string, label: string): string {
  const dot = value.indexOf(".");
  if (dot <= 0 || dot === value.length - 1 || value.indexOf(".", dot + 1) !== -1) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENT",
      `Expected schema-qualified identifier ("schema.table") for ${label}, got ${JSON.stringify(value)}`,
    );
  }
  const schema = assertSqlIdentifier(value.slice(0, dot), `${label}.schema`);
  const table = assertSqlIdentifier(value.slice(dot + 1), `${label}.table`);
  return `${schema}.${table}`;
}

function roleEnsureSql(
  name: string,
  flags: string,
  password?: string,
  rotatePasswords = false,
): string {
  const pwClause = password !== undefined ? ` PASSWORD ${sqlLit(password)}` : "";
  const wantLogin = /\bLOGIN\b/.test(flags) && !/\bNOLOGIN\b/.test(flags);
  const wantBypass = /\bBYPASSRLS\b/.test(flags) && !/\bNOBYPASSRLS\b/.test(flags);
  const alterBranch =
    rotatePasswords && pwClause !== ""
      ? `    ALTER ROLE ${name} WITH ${flags}${pwClause};`
      : [
          `    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ${sqlLit(name)} AND (rolcanlogin <> ${wantLogin ? "true" : "false"} OR rolbypassrls <> ${wantBypass ? "true" : "false"})) THEN`,
          `      ALTER ROLE ${name} WITH ${flags};`,
          "    END IF;",
        ].join("\n");
  return [
    `  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = ${sqlLit(name)}) THEN`,
    `    CREATE ROLE ${name} ${flags}${pwClause};`,
    "  ELSE",
    alterBranch,
    "  END IF;",
  ].join("\n");
}

function roleSettingEnsureSql(
  role: string,
  param: string,
  valueSql: string,
  canonicalEntry: string,
): string {
  return [
    "  FOR _attempt IN 1..5 LOOP",
    "    EXIT WHEN EXISTS (",
    "      SELECT 1",
    "        FROM pg_catalog.pg_roles r",
    "        JOIN pg_catalog.pg_db_role_setting dr",
    "          ON dr.setrole = r.oid AND dr.setdatabase = 0",
    "       CROSS JOIN LATERAL pg_catalog.unnest(dr.setconfig) AS cfg",
    `       WHERE r.rolname = ${sqlLit(role)}`,
    `         AND lower(cfg) = ${sqlLit(canonicalEntry.toLowerCase())}`,
    "    );",
    "    BEGIN",
    `      ALTER ROLE ${role} SET ${param} = ${valueSql};`,
    "      EXIT;",
    "    EXCEPTION",
    "      WHEN internal_error THEN",
    "        IF SQLERRM <> 'tuple concurrently updated' OR _attempt = 5 THEN",
    "          RAISE;",
    "        END IF;",
    "        PERFORM pg_catalog.pg_sleep(0.01 * _attempt);",
    "    END;",
    "  END LOOP;",
  ].join("\n");
}

function createPolicyIfNotExistsSql(
  schema: string,
  table: string,
  name: string,
  policyBody: string,
): string {
  return [
    "DO $$",
    "BEGIN",
    `  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname = ${sqlLit(schema)} AND tablename = ${sqlLit(table)} AND policyname = ${sqlLit(name)}) THEN`,
    `    CREATE POLICY ${sqlIdent(name)} ON ${sqlSchemaIdent(schema)}.${sqlTableIdent(table)} ${policyBody};`,
    "  END IF;",
    "END",
    "$$;",
  ].join("\n");
}

/**
 * Replaces a function owned by a definer role idempotently: creates as `migrator`
 * on a fresh database (where only `migrator` holds `CREATE` on `schema`), and
 * switches to `owner` on re-runs once ownership has already been transferred.
 */
function replaceOwnedFunctionSql(
  schema: string,
  name: string,
  identityArgs: string,
  owner: string,
  createFnSql: string,
): string {
  const qualifiedSig = `${schema}.${name}(${identityArgs})`;
  return [
    "DO $pgcanon_do$",
    "DECLARE",
    "  v_exists boolean;",
    "  v_owner text;",
    "  v_is_super boolean;",
    "BEGIN",
    "  SELECT pg_catalog.pg_get_userbyid(p.proowner)",
    "    INTO v_owner",
    "    FROM pg_catalog.pg_proc p",
    "    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace",
    `   WHERE n.nspname = ${sqlLit(schema)}`,
    `     AND p.proname = ${sqlLit(name)}`,
    `     AND pg_catalog.oidvectortypes(p.proargtypes) = ${sqlLit(identityArgs)};`,
    "  v_exists := FOUND;",
    "  IF NOT v_exists THEN",
    "    EXECUTE $pgcanon_fn$",
    createFnSql,
    "    $pgcanon_fn$;",
    "    RETURN;",
    "  END IF;",
    "  SELECT r.rolsuper INTO v_is_super FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;",
    "  IF v_is_super THEN",
    "    RESET ROLE;",
    "    EXECUTE $pgcanon_fn$",
    createFnSql,
    "    $pgcanon_fn$;",
    "    EXECUTE 'SET ROLE migrator';",
    "  ELSE",
    "    IF v_owner <> 'migrator' THEN",
    "      RESET ROLE;",
    `      EXECUTE 'ALTER FUNCTION ${qualifiedSig} OWNER TO migrator';`,
    "      EXECUTE 'SET ROLE migrator';",
    "    END IF;",
    "    EXECUTE $pgcanon_fn$",
    createFnSql,
    "    $pgcanon_fn$;",
    "    IF v_owner <> 'migrator' THEN",
    `      EXECUTE 'GRANT CREATE ON SCHEMA ${schema} TO ${owner}';`,
    "      RESET ROLE;",
    `      EXECUTE 'ALTER FUNCTION ${qualifiedSig} OWNER TO ${owner}';`,
    "      EXECUTE 'SET ROLE migrator';",
    `      EXECUTE 'REVOKE CREATE ON SCHEMA ${schema} FROM ${owner}';`,
    "    END IF;",
    "  END IF;",
    "END",
    "$pgcanon_do$;",
  ].join("\n");
}

function seedSecretIfMissingSql(s: string, table: string, owner: string): string {
  return [
    `GRANT CREATE ON SCHEMA ${s} TO ${owner};`,
    "RESET ROLE;",
    `ALTER TABLE ${s}.${table} OWNER TO ${owner};`,
    `SET ROLE ${owner};`,
    `REVOKE ALL ON TABLE ${s}.${table} FROM PUBLIC;`,
    // Defense in depth: non-forced RLS with zero policies lets the owning role and
    // its SECURITY DEFINER helpers read/rotate secrets normally while denying all
    // rows to non-owner roles including pg_read_all_data / pg_write_all_data holders.
    `ALTER TABLE ${s}.${table} ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${s}.${table} NO FORCE ROW LEVEL SECURITY;`,
    `INSERT INTO ${s}.${table} (id, secret) VALUES (1, ${randomSecretExpr()}) ON CONFLICT (id) DO NOTHING;`,
    "RESET ROLE;",
    "SET ROLE migrator;",
    `REVOKE CREATE ON SCHEMA ${s} FROM ${owner};`,
  ].join("\n");
}

interface PinnedRoleSettingSpec {
  readonly role: "app_web" | "app_worker" | "migrator";
  readonly param: string;
  readonly valueSql: string;
  readonly canonical: string;
  readonly expected: string;
  readonly kind: "string" | "duration";
}

const KERNEL_PINNED_ROLE_SETTINGS: readonly PinnedRoleSettingSpec[] = [
  {
    role: "app_web",
    param: "TimeZone",
    valueSql: "'UTC'",
    canonical: "TimeZone=UTC",
    expected: "utc",
    kind: "string",
  },
  {
    role: "app_web",
    param: "DateStyle",
    valueSql: "'ISO, YMD'",
    canonical: "DateStyle=ISO, YMD",
    expected: "iso, ymd",
    kind: "string",
  },
  {
    role: "app_web",
    param: "IntervalStyle",
    valueSql: "'iso_8601'",
    canonical: "IntervalStyle=iso_8601",
    expected: "iso_8601",
    kind: "string",
  },
  {
    role: "app_web",
    param: "bytea_output",
    valueSql: "'hex'",
    canonical: "bytea_output=hex",
    expected: "hex",
    kind: "string",
  },
  {
    role: "app_web",
    param: "standard_conforming_strings",
    valueSql: "on",
    canonical: "standard_conforming_strings=on",
    expected: "on",
    kind: "string",
  },
  {
    role: "app_web",
    param: "extra_float_digits",
    valueSql: "1",
    canonical: "extra_float_digits=1",
    expected: "1",
    kind: "string",
  },
  {
    role: "app_web",
    param: "lock_timeout",
    valueSql: "'3s'",
    canonical: "lock_timeout=3s",
    expected: "3s",
    kind: "duration",
  },
  {
    role: "app_web",
    param: "statement_timeout",
    valueSql: "'10s'",
    canonical: "statement_timeout=10s",
    expected: "10s",
    kind: "duration",
  },
  {
    role: "app_web",
    param: "transaction_timeout",
    valueSql: "'30s'",
    canonical: "transaction_timeout=30s",
    expected: "30s",
    kind: "duration",
  },
  {
    role: "app_web",
    param: "idle_in_transaction_session_timeout",
    valueSql: "'10s'",
    canonical: "idle_in_transaction_session_timeout=10s",
    expected: "10s",
    kind: "duration",
  },
  {
    role: "app_worker",
    param: "TimeZone",
    valueSql: "'UTC'",
    canonical: "TimeZone=UTC",
    expected: "utc",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "DateStyle",
    valueSql: "'ISO, YMD'",
    canonical: "DateStyle=ISO, YMD",
    expected: "iso, ymd",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "IntervalStyle",
    valueSql: "'iso_8601'",
    canonical: "IntervalStyle=iso_8601",
    expected: "iso_8601",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "bytea_output",
    valueSql: "'hex'",
    canonical: "bytea_output=hex",
    expected: "hex",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "standard_conforming_strings",
    valueSql: "on",
    canonical: "standard_conforming_strings=on",
    expected: "on",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "extra_float_digits",
    valueSql: "1",
    canonical: "extra_float_digits=1",
    expected: "1",
    kind: "string",
  },
  {
    role: "app_worker",
    param: "lock_timeout",
    valueSql: "'5s'",
    canonical: "lock_timeout=5s",
    expected: "5s",
    kind: "duration",
  },
  {
    role: "app_worker",
    param: "statement_timeout",
    valueSql: "'30s'",
    canonical: "statement_timeout=30s",
    expected: "30s",
    kind: "duration",
  },
  {
    role: "app_worker",
    param: "transaction_timeout",
    valueSql: "'60s'",
    canonical: "transaction_timeout=60s",
    expected: "60s",
    kind: "duration",
  },
  {
    role: "app_worker",
    param: "idle_in_transaction_session_timeout",
    valueSql: "'15s'",
    canonical: "idle_in_transaction_session_timeout=15s",
    expected: "15s",
    kind: "duration",
  },
  {
    role: "migrator",
    param: "TimeZone",
    valueSql: "'UTC'",
    canonical: "TimeZone=UTC",
    expected: "utc",
    kind: "string",
  },
  {
    role: "migrator",
    param: "DateStyle",
    valueSql: "'ISO, YMD'",
    canonical: "DateStyle=ISO, YMD",
    expected: "iso, ymd",
    kind: "string",
  },
  {
    role: "migrator",
    param: "IntervalStyle",
    valueSql: "'iso_8601'",
    canonical: "IntervalStyle=iso_8601",
    expected: "iso_8601",
    kind: "string",
  },
  {
    role: "migrator",
    param: "bytea_output",
    valueSql: "'hex'",
    canonical: "bytea_output=hex",
    expected: "hex",
    kind: "string",
  },
  {
    role: "migrator",
    param: "standard_conforming_strings",
    valueSql: "on",
    canonical: "standard_conforming_strings=on",
    expected: "on",
    kind: "string",
  },
  {
    role: "migrator",
    param: "extra_float_digits",
    valueSql: "1",
    canonical: "extra_float_digits=1",
    expected: "1",
    kind: "string",
  },
];

const PG_DURATION_UNIT_MS: Readonly<Record<string, number>> = {
  us: 0.001,
  ms: 1,
  s: 1_000,
  min: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

function parsePgDurationMs(raw: string): number | undefined {
  const trimmed = raw.trim().toLowerCase();
  const m = /^(\d+(?:\.\d+)?)\s*(us|ms|s|min|h|d)?$/.exec(trimmed);
  if (m === null || m[1] === undefined) return undefined;
  const num = Number(m[1]);
  if (!Number.isFinite(num)) return undefined;
  const unit = m[2] ?? "ms";
  const mult = PG_DURATION_UNIT_MS[unit];
  return mult === undefined ? undefined : num * mult;
}

function matchesPinnedRoleSetting(
  spec: PinnedRoleSettingSpec,
  actualRaw: string | undefined,
): boolean {
  if (actualRaw === undefined) return false;
  if (spec.kind === "duration") {
    const actualMs = parsePgDurationMs(actualRaw);
    const expectedMs = parsePgDurationMs(spec.expected);
    return actualMs !== undefined && expectedMs !== undefined && actualMs === expectedMs;
  }
  return actualRaw.trim().toLowerCase() === spec.expected;
}

function emitRolesAndSettingsSql(
  passwords: KernelBootstrapPasswords,
  searchBypass: boolean,
  createRoles: boolean,
  pinRoleSettings: boolean,
  rotatePasswords: boolean,
): string {
  const searchFlags = searchBypass ? "NOLOGIN BYPASSRLS" : "NOLOGIN NOBYPASSRLS";
  const parts = [
    "-- ---------------------------------------------------------------------------",
    "-- 1. Role Topology & Session/Timeout Pinning (PG 18+)",
    "-- ---------------------------------------------------------------------------",
  ];
  if (!createRoles && !pinRoleSettings) {
    parts.push(
      "-- Skipped role creation and ALTER ROLE ... SET pinning (createRoles=false, pinRoleSettings=false).",
    );
    return parts.join("\n");
  }
  if (createRoles) {
    parts.push(
      "DO $$",
      "BEGIN",
      "  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('pgcanon:bootstrap:roles', 0));",
      roleEnsureSql("migrator", "LOGIN BYPASSRLS", passwords.migrator, rotatePasswords),
      roleEnsureSql("app_web", "LOGIN NOBYPASSRLS", passwords.appWeb, rotatePasswords),
      roleEnsureSql("app_worker", "LOGIN NOBYPASSRLS", passwords.appWorker, rotatePasswords),
      roleEnsureSql("invariant_owner", "NOLOGIN NOBYPASSRLS"),
      roleEnsureSql("audit_writer", "NOLOGIN NOBYPASSRLS"),
      roleEnsureSql("retention_owner", "NOLOGIN NOBYPASSRLS"),
      roleEnsureSql("purge_owner", "NOLOGIN NOBYPASSRLS"),
      roleEnsureSql("search_owner", searchFlags),
      "END",
      "$$;",
    );
  } else {
    parts.push(
      "-- Skipped CREATE/ALTER ROLE flags (createRoles=false; expecting pre-provisioned roles).",
    );
    if (pinRoleSettings) {
      parts.push(
        "DO $$",
        "BEGIN",
        "  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('pgcanon:bootstrap:roles', 0));",
        "END",
        "$$;",
      );
    }
  }
  if (pinRoleSettings) {
    parts.push(
      "",
      "DO $$",
      "DECLARE",
      "  _attempt integer;",
      "BEGIN",
      ...KERNEL_PINNED_ROLE_SETTINGS.map(({ role, param, valueSql, canonical }) =>
        roleSettingEnsureSql(role, param, valueSql, canonical),
      ),
      "END",
      "$$;",
    );
  } else {
    parts.push("", "-- Skipped ALTER ROLE ... SET pinning (pinRoleSettings=false).");
  }
  return parts.join("\n");
}

function emitSchemaBlockSql(
  schema: string,
  allRoles: string,
  managePublicSchema: boolean,
): string[] {
  if (schema === "public" && !managePublicSchema) {
    return ["-- Skipping public schema ownership/ACL changes (managePublicSchema=false)."];
  }
  const qs = sqlSchemaIdent(schema);
  return [
    schema === "public"
      ? `ALTER SCHEMA public OWNER TO migrator;`
      : `CREATE SCHEMA IF NOT EXISTS ${qs} AUTHORIZATION migrator;`,
    `REVOKE ALL ON SCHEMA ${qs} FROM PUBLIC;`,
    `GRANT USAGE ON SCHEMA ${qs} TO ${allRoles};`,
    `GRANT CREATE ON SCHEMA ${qs} TO migrator;`,
  ];
}

function emitSchemasAndDefaultPrivilegesSql(
  s: string,
  ts: string,
  managePublicSchema: boolean,
  manageDatabaseTempAcl: boolean,
): string {
  const allRoles =
    "migrator, app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner";
  const schemaBlocks = emitSchemaBlockSql(ts, allRoles, managePublicSchema);
  if (s !== ts) {
    schemaBlocks.push("", ...emitSchemaBlockSql(s, allRoles, managePublicSchema));
  }
  const fnOwners = [
    "migrator",
    "invariant_owner",
    "audit_writer",
    "retention_owner",
    "purge_owner",
    "search_owner",
  ];
  const tempAclBlock = manageDatabaseTempAcl
    ? [
        "",
        "-- Prevent pooled runtime connections from creating session-scoped pg_temp tables",
        "-- that shadow real relations across tenant transactions (migrator retains TEMP for DDL backfills).",
        "DO $$",
        "BEGIN",
        "  EXECUTE pg_catalog.format(",
        "    'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, app_web, app_worker',",
        "    pg_catalog.current_database()",
        "  );",
        "  EXECUTE pg_catalog.format(",
        "    'GRANT TEMPORARY ON DATABASE %I TO migrator',",
        "    pg_catalog.current_database()",
        "  );",
        "END",
        "$$;",
      ]
    : ["", "-- Skipping database TEMPORARY ACL revocation (manageDatabaseTempAcl=false)."];
  return [
    "-- ---------------------------------------------------------------------------",
    "-- 2. Schema Hygiene, Database TEMP Lockdown & Default Function EXECUTE Lockdown",
    "-- ---------------------------------------------------------------------------",
    ...schemaBlocks,
    ...tempAclBlock,
    "",
    ...fnOwners.map(
      (owner) =>
        `ALTER DEFAULT PRIVILEGES FOR ROLE ${owner} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;`,
    ),
  ].join("\n");
}

function emitCoreHelpersSql(s: string): string {
  const accessorRoles =
    "app_web, app_worker, invariant_owner, audit_writer, retention_owner, purge_owner, search_owner";
  const accessor = (name: string, ret: string, guc: string, cast = ""): string =>
    [
      `CREATE OR REPLACE FUNCTION ${s}.${name}()`,
      `RETURNS ${ret}`,
      "LANGUAGE sql",
      "STABLE",
      `SET search_path = pg_catalog, ${s}, pg_temp`,
      "AS $$",
      `  SELECT nullif(pg_catalog.current_setting(${sqlLit(guc)}, true), '')${cast};`,
      "$$;",
    ].join("\n");

  return [
    "-- ---------------------------------------------------------------------------",
    "-- 3. Scope Accessors, Canonical Instant, SHA-256 & Append-Only Guard",
    "-- ---------------------------------------------------------------------------",
    "SET ROLE migrator;",
    "",
    accessor("scope_kind", "text", "app.scope_kind"),
    "",
    accessor("current_tenant_id", "uuid", "app.tenant_id", "::uuid"),
    "",
    accessor("current_user_id", "uuid", "app.user_id", "::uuid"),
    "",
    accessor("current_actor_id", "uuid", "app.actor_id", "::uuid"),
    "",
    accessor("actor_role", "text", "app.actor_role"),
    "",
    accessor("invite_id", "uuid", "app.invite_id", "::uuid"),
    "",
    accessor("share_resource_id", "uuid", "app.share_resource_id", "::uuid"),
    "",
    accessor("system_actor", "text", "app.system_actor"),
    "",
    accessor("system_audit_id", "uuid", "app.system_audit_id", "::uuid"),
    "",
    // Inlinable single-expression SQL function (no SET clause, no STRICT, STABLE):
    // preserves SQLSTATE 22007 on ±infinity and out-of-domain dates (BC or >= year 10000)
    // via an invalid timestamptz coercion so BC dates can never fold into AD years.
    `CREATE OR REPLACE FUNCTION ${s}.canonical_instant(p_ts timestamptz)`,
    "RETURNS text",
    "LANGUAGE sql",
    "STABLE",
    "AS $$",
    "  SELECT CASE",
    "    WHEN p_ts IS NULL THEN NULL::pg_catalog.text",
    "    WHEN pg_catalog.isfinite(p_ts)",
    "      AND p_ts >= '0001-01-01 00:00:00+00'::pg_catalog.timestamptz",
    "      AND p_ts < '10000-01-01 00:00:00+00'::pg_catalog.timestamptz",
    "      THEN pg_catalog.to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    "    ELSE CAST(",
    "      CAST(",
    "        pg_catalog.concat('pgcanon: out-of-range or non-finite timestamptz rejected by canonical PgInstant codec: ', p_ts)",
    "        AS pg_catalog.timestamptz",
    "      ) AS pg_catalog.text",
    "    )",
    "  END;",
    "$$;",
    "",
    `CREATE OR REPLACE FUNCTION ${s}.sha256_hex(p_input text)`,
    "RETURNS text",
    "LANGUAGE sql",
    "IMMUTABLE",
    "STRICT",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "  SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_input, 'UTF8')), 'hex');",
    "$$;",
    "",
    `CREATE OR REPLACE FUNCTION ${s}.forbid_mutation()`,
    "RETURNS trigger",
    "LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    "  IF current_user = 'purge_owner' THEN",
    "    IF TG_OP = 'DELETE' THEN",
    "      RETURN OLD;",
    "    ELSIF TG_OP = 'TRUNCATE' THEN",
    "      RETURN NULL;",
    "    ELSE",
    "      RETURN NEW;",
    "    END IF;",
    "  END IF;",
    "",
    "  RAISE EXCEPTION 'Table %.% is append-only; % is forbidden for role %',",
    "    TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP, current_user",
    "    USING ERRCODE = '23514',",
    "          CONSTRAINT = TG_TABLE_NAME || '_append_only',",
    "          SCHEMA = TG_TABLE_SCHEMA,",
    "          TABLE = TG_TABLE_NAME;",
    "END;",
    "$$;",
    "",
    ...[
      "scope_kind()",
      "current_tenant_id()",
      "current_user_id()",
      "current_actor_id()",
      "actor_role()",
      "invite_id()",
      "share_resource_id()",
      "system_actor()",
      "system_audit_id()",
      "canonical_instant(timestamptz)",
      "sha256_hex(text)",
      "forbid_mutation()",
    ].map((sig) => `REVOKE ALL ON FUNCTION ${s}.${sig} FROM PUBLIC;`),
    "",
    ...[
      "scope_kind()",
      "current_tenant_id()",
      "current_user_id()",
      "current_actor_id()",
      "actor_role()",
      "invite_id()",
      "share_resource_id()",
      "system_actor()",
      "system_audit_id()",
      "canonical_instant(timestamptz)",
    ].map((sig) => `GRANT EXECUTE ON FUNCTION ${s}.${sig} TO ${accessorRoles};`),
    `GRANT EXECUTE ON FUNCTION ${s}.sha256_hex(text) TO app_web, app_worker, invariant_owner, audit_writer;`,
  ].join("\n");
}

function randomSecretExpr(): string {
  return [
    "pg_catalog.sha256(pg_catalog.convert_to(",
    "  pg_catalog.concat(",
    "    pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid(),",
    "    pg_catalog.gen_random_uuid(), pg_catalog.gen_random_uuid()",
    "  ),",
    "  'UTF8'",
    "))",
  ].join("\n");
}

function emitSecretsAndProofsSql(s: string, ts: string, includeSystemTables: boolean): string {
  const qts = sqlSchemaIdent(ts);
  const systemAuditTableCheck = includeSystemTables
    ? [
        "    AND EXISTS (",
        "      SELECT 1",
        `        FROM ${qts}.system_access_log l`,
        `       WHERE l.tenant_id = ${s}.current_tenant_id()`,
        `         AND l.id = ${s}.system_audit_id()`,
        `         AND l.actor = ${s}.system_actor()`,
        "         AND pg_catalog.pg_xact_status(l.xid) = 'committed'",
        "         AND l.entered_at >= pg_catalog.now() - interval '15 minutes'",
        "    )",
      ].join("\n")
    : "    AND false";

  return [
    "-- ---------------------------------------------------------------------------",
    "-- 4. Owner-Only Secret Tables, Rotation & Keyed Scope Proofs",
    "-- ---------------------------------------------------------------------------",
    `CREATE TABLE IF NOT EXISTS ${s}._scope_secret (`,
    "  id smallint PRIMARY KEY",
    "    CONSTRAINT _scope_secret_singleton CHECK (id = 1),",
    "  secret bytea NOT NULL",
    "    CONSTRAINT _scope_secret_length CHECK (pg_catalog.octet_length(secret) = 32)",
    ");",
    seedSecretIfMissingSql(s, "_scope_secret", "invariant_owner"),
    "",
    `CREATE TABLE IF NOT EXISTS ${s}._system_audit_secret (`,
    "  id smallint PRIMARY KEY",
    "    CONSTRAINT _system_audit_secret_singleton CHECK (id = 1),",
    "  secret bytea NOT NULL",
    "    CONSTRAINT _system_audit_secret_length CHECK (pg_catalog.octet_length(secret) = 32)",
    ");",
    seedSecretIfMissingSql(s, "_system_audit_secret", "audit_writer"),
    "",
    replaceOwnedFunctionSql(
      s,
      "_rotate_web_scope_secret",
      "",
      "invariant_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}._rotate_web_scope_secret()`,
        "RETURNS void",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "BEGIN",
        `  UPDATE ${s}._scope_secret SET secret = ${randomSecretExpr()} WHERE id = 1;`,
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "_rotate_system_audit_secret",
      "",
      "audit_writer",
      [
        `CREATE OR REPLACE FUNCTION ${s}._rotate_system_audit_secret()`,
        "RETURNS void",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "BEGIN",
        `  UPDATE ${s}._system_audit_secret SET secret = ${randomSecretExpr()} WHERE id = 1;`,
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    "-- Rotates both signing secrets via owner-scoped SECURITY DEFINER helpers (usable by non-superuser migrator).",
    "-- NOTE: Run during a maintenance window; in-flight transactions see the rotated secret on their next statement.",
    `CREATE OR REPLACE FUNCTION ${s}.rotate_scope_secrets()`,
    "RETURNS void",
    "LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    `  PERFORM ${s}._rotate_web_scope_secret();`,
    `  PERFORM ${s}._rotate_system_audit_secret();`,
    "END;",
    "$$;",
    `REVOKE ALL ON FUNCTION ${s}.rotate_scope_secrets() FROM PUBLIC;`,
    "",
    replaceOwnedFunctionSql(
      s,
      "_web_scope_mac",
      "",
      "invariant_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}._web_scope_mac()`,
        "RETURNS text",
        "LANGUAGE sql",
        "STABLE",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "  SELECT pg_catalog.encode(",
        "           pg_catalog.sha256(",
        "             sec.secret || pg_catalog.sha256(",
        "               sec.secret || pg_catalog.convert_to(",
        "                 pg_catalog.json_build_array(",
        "                   'pgcanon:web-scope:v1',",
        "                   pg_catalog.pg_backend_pid(),",
        "                   EXTRACT(epoch FROM pg_catalog.transaction_timestamp()),",
        `                   ${s}.scope_kind(),`,
        `                   ${s}.current_tenant_id(),`,
        `                   ${s}.current_user_id(),`,
        `                   ${s}.current_actor_id(),`,
        `                   ${s}.actor_role(),`,
        `                   ${s}.invite_id(),`,
        `                   ${s}.share_resource_id()`,
        "                 )::text,",
        "                 'UTF8'",
        "               )",
        "             )",
        "           ),",
        "           'hex'",
        "         )",
        `    FROM ${s}._scope_secret sec`,
        "   WHERE sec.id = 1;",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "_system_audit_mac",
      "text, uuid, uuid, text",
      "audit_writer",
      [
        `CREATE OR REPLACE FUNCTION ${s}._system_audit_mac(`,
        "  p_kind text,",
        "  p_audit_id uuid,",
        "  p_tenant_id uuid,",
        "  p_actor text",
        ")",
        "RETURNS text",
        "LANGUAGE sql",
        "STABLE",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "  SELECT pg_catalog.encode(",
        "           pg_catalog.sha256(",
        "             sec.secret || pg_catalog.sha256(",
        "               sec.secret || pg_catalog.convert_to(",
        "                 CASE p_kind",
        "                   WHEN 'issue' THEN pg_catalog.json_build_array(",
        "                     'pgcanon:system-issue:v1', p_audit_id, p_tenant_id, p_actor",
        "                   )::text",
        "                   WHEN 'tx' THEN pg_catalog.json_build_array(",
        "                     'pgcanon:system-tx:v1',",
        "                     pg_catalog.pg_backend_pid(),",
        "                     EXTRACT(epoch FROM pg_catalog.transaction_timestamp()),",
        "                     p_audit_id, p_tenant_id, p_actor",
        "                   )::text",
        "                 END,",
        "                 'UTF8'",
        "               )",
        "             )",
        "           ),",
        "           'hex'",
        "         )",
        `    FROM ${s}._system_audit_secret sec`,
        "   WHERE sec.id = 1",
        "     AND p_kind IN ('issue', 'tx');",
        "$$;",
      ].join("\n"),
    ),
    "",
    "-- WARNING: Re-entry detector ONLY — any role can self-acquire this advisory lock.",
    "-- NEVER use web_scope_pinned() as an RLS security proof; always use web_scope_proven().",
    `CREATE OR REPLACE FUNCTION ${s}.web_scope_pinned()`,
    "RETURNS boolean",
    "LANGUAGE sql",
    "VOLATILE",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "  SELECT EXISTS (",
    "    SELECT 1",
    "      FROM pg_catalog.pg_locks lk",
    "     WHERE lk.locktype = 'advisory'",
    "       AND lk.pid = pg_catalog.pg_backend_pid()",
    `       AND lk.classid = ${WEB_PIN_CLASS_ID}::oid`,
    "       AND lk.objid = pg_catalog.pg_backend_pid()::oid",
    "       AND lk.objsubid = 2",
    "       AND lk.granted",
    "  );",
    "$$;",
    "",
    "-- WARNING: Re-entry detector ONLY — any role can self-acquire this advisory lock.",
    "-- NEVER use system_scope_pinned() as an RLS security proof; always use system_entry_proven().",
    `CREATE OR REPLACE FUNCTION ${s}.system_scope_pinned()`,
    "RETURNS boolean",
    "LANGUAGE sql",
    "VOLATILE",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "  SELECT EXISTS (",
    "    SELECT 1",
    "      FROM pg_catalog.pg_locks lk",
    "     WHERE lk.locktype = 'advisory'",
    "       AND lk.pid = pg_catalog.pg_backend_pid()",
    `       AND lk.classid = ${SYSTEM_PIN_CLASS_ID}::oid`,
    "       AND lk.objid = pg_catalog.pg_backend_pid()::oid",
    "       AND lk.objsubid = 2",
    "       AND lk.granted",
    "  );",
    "$$;",
    "",
    replaceOwnedFunctionSql(
      s,
      "web_scope_proven",
      "",
      "invariant_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}.web_scope_proven()`,
        "RETURNS boolean",
        "LANGUAGE sql",
        "STABLE",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "  SELECT coalesce(",
        `    ${s}.web_scope_pinned()`,
        `    AND ${s}.scope_kind() IN ('user', 'tenant', 'invite', 'share', 'guest', 'actor')`,
        `    AND nullif(pg_catalog.current_setting('app.web_scope_proof', true), '') = ${s}._web_scope_mac(),`,
        "    false",
        "  );",
        "$$;",
      ].join("\n"),
    ),
    "",
    ...(includeSystemTables
      ? []
      : [
          replaceOwnedFunctionSql(
            s,
            "system_entry_proven",
            "",
            "audit_writer",
            [
              `CREATE OR REPLACE FUNCTION ${s}.system_entry_proven()`,
              "RETURNS boolean",
              "LANGUAGE sql",
              "STABLE",
              "SECURITY DEFINER",
              `SET search_path = pg_catalog, ${s}, pg_temp`,
              "AS $$",
              "  SELECT coalesce(",
              `    ${s}.scope_kind() = 'system'`,
              "    AND nullif(pg_catalog.current_setting('app.system_tx_proof', true), '')",
              `        = ${s}._system_audit_mac('tx', ${s}.system_audit_id(), ${s}.current_tenant_id(), ${s}.system_actor())`,
              systemAuditTableCheck,
              "    ,",
              "    false",
              "  );",
              "$$;",
            ].join("\n"),
          ),
        ]),
  ].join("\n");
}

function emitSystemTablesSql(s: string, ts: string, tenantsTable?: string): string {
  const qts = sqlSchemaIdent(ts);
  const qTenantsTable = tenantsTable !== undefined ? sqlQualifiedTable(tenantsTable) : undefined;
  const tenantFk =
    qTenantsTable !== undefined
      ? `\n    CONSTRAINT system_access_log_tenant_fk REFERENCES ${qTenantsTable} (id) ON DELETE RESTRICT,`
      : ",";
  const receiptFk =
    qTenantsTable !== undefined
      ? `\n    CONSTRAINT command_receipts_tenant_fk REFERENCES ${qTenantsTable} (id) ON DELETE RESTRICT,`
      : ",";

  return [
    "-- ---------------------------------------------------------------------------",
    "-- 5. System Audit Log & Idempotent Command Receipts",
    "-- ---------------------------------------------------------------------------",
    `CREATE TABLE IF NOT EXISTS ${qts}.system_access_log (`,
    `  tenant_id uuid NOT NULL${tenantFk}`,
    "  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),",
    "  xid xid8 NOT NULL,",
    "  actor text NOT NULL",
    "    CONSTRAINT system_access_log_actor_nonempty CHECK (pg_catalog.btrim(actor) <> ''),",
    "  reason text NOT NULL",
    "    CONSTRAINT system_access_log_reason_nonempty CHECK (pg_catalog.btrim(reason) <> ''),",
    "  entered_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
    "  PRIMARY KEY (tenant_id, id)",
    ");",
    `CREATE INDEX IF NOT EXISTS idx_system_access_log_tenant_xid ON ${qts}.system_access_log (tenant_id, xid);`,
    `CREATE INDEX IF NOT EXISTS idx_system_access_log_entered_at ON ${qts}.system_access_log (entered_at, id);`,
    `COMMENT ON TABLE ${qts}.system_access_log IS 'pgcanon:scope=tenant lifecycle=appendOnlyWithRetention minAgeDays=365';`,
    "",
    `CREATE TABLE IF NOT EXISTS ${qts}.command_receipts (`,
    `  tenant_id uuid NOT NULL${receiptFk}`,
    "  id uuid NOT NULL DEFAULT pg_catalog.uuidv7(),",
    "  scope_kind text NOT NULL",
    "    CONSTRAINT command_receipts_scope_kind_check CHECK (scope_kind IN ('tenant', 'system')),",
    "  principal_key text",
    "    CONSTRAINT command_receipts_principal_nonempty CHECK (principal_key IS NULL OR pg_catalog.btrim(principal_key) <> ''),",
    "  transition_name text NOT NULL",
    "    CONSTRAINT command_receipts_transition_nonempty CHECK (pg_catalog.btrim(transition_name) <> ''),",
    "  idempotency_key text NOT NULL",
    "    CONSTRAINT command_receipts_key_nonempty CHECK (pg_catalog.btrim(idempotency_key) <> ''),",
    "  command_fingerprint text NOT NULL",
    "    CONSTRAINT command_receipts_fingerprint_hex CHECK (command_fingerprint ~ '^[0-9a-f]{64}$'),",
    "  fingerprint_version integer NOT NULL DEFAULT 1",
    "    CONSTRAINT command_receipts_fp_version_pos CHECK (fingerprint_version >= 1),",
    "  outcome_schema_version integer NOT NULL DEFAULT 1",
    "    CONSTRAINT command_receipts_schema_version_pos CHECK (outcome_schema_version >= 1),",
    "  outcome_json jsonb NOT NULL,",
    "  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
    "  PRIMARY KEY (tenant_id, id),",
    "  CONSTRAINT command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT (",
    "    tenant_id, scope_kind, principal_key, transition_name, idempotency_key",
    "  )",
    ");",
    `CREATE INDEX IF NOT EXISTS idx_command_receipts_created_at ON ${qts}.command_receipts (created_at, id);`,
    `COMMENT ON TABLE ${qts}.command_receipts IS 'pgcanon:scope=tenant lifecycle=appendOnlyWithRetention minAgeDays=30';`,
    "",
    `REVOKE ALL ON TABLE ${qts}.system_access_log, ${qts}.command_receipts FROM PUBLIC;`,
    `GRANT SELECT ON TABLE ${qts}.system_access_log TO app_worker;`,
    `GRANT SELECT, INSERT ON TABLE ${qts}.system_access_log TO audit_writer;`,
    `GRANT SELECT, DELETE ON TABLE ${qts}.system_access_log TO retention_owner, purge_owner;`,
    `GRANT SELECT, INSERT ON TABLE ${qts}.command_receipts TO app_web, app_worker;`,
    `GRANT SELECT, DELETE ON TABLE ${qts}.command_receipts TO retention_owner, purge_owner;`,
    "",
    `CREATE OR REPLACE FUNCTION ${s}.stamp_system_access_log_entered_at()`,
    "RETURNS trigger LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    "  IF current_user <> 'migrator' OR NEW.entered_at IS NULL THEN",
    "    NEW.entered_at := pg_catalog.now();",
    "  END IF;",
    "  RETURN NEW;",
    "END;",
    "$$;",
    "",
    `CREATE OR REPLACE FUNCTION ${s}.guard_system_access_log_retention_delete()`,
    "RETURNS trigger LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    "  IF current_user = 'purge_owner' THEN",
    "    RETURN OLD;",
    "  END IF;",
    "  IF current_user = 'retention_owner' AND OLD.entered_at < pg_catalog.now() - interval '365 days' THEN",
    "    RETURN OLD;",
    "  END IF;",
    "  RAISE EXCEPTION 'DELETE on system_access_log rejected (role %, entered_at %)', current_user, OLD.entered_at",
    "    USING ERRCODE = '23514', CONSTRAINT = 'system_access_log_retention_guard', SCHEMA = TG_TABLE_SCHEMA, TABLE = TG_TABLE_NAME;",
    "END;",
    "$$;",
    "",
    `CREATE OR REPLACE FUNCTION ${s}.stamp_command_receipt_created_at()`,
    "RETURNS trigger LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    "  IF current_user <> 'migrator' OR NEW.created_at IS NULL THEN",
    "    NEW.created_at := pg_catalog.now();",
    "  END IF;",
    "  RETURN NEW;",
    "END;",
    "$$;",
    "",
    `CREATE OR REPLACE FUNCTION ${s}.guard_command_receipts_retention_delete()`,
    "RETURNS trigger LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    "  IF current_user = 'purge_owner' THEN",
    "    RETURN OLD;",
    "  END IF;",
    "  IF current_user = 'retention_owner' AND OLD.created_at < pg_catalog.now() - interval '30 days' THEN",
    "    RETURN OLD;",
    "  END IF;",
    "  RAISE EXCEPTION 'DELETE on command_receipts rejected (role %, created_at %)', current_user, OLD.created_at",
    "    USING ERRCODE = '23514', CONSTRAINT = 'command_receipts_retention_guard', SCHEMA = TG_TABLE_SCHEMA, TABLE = TG_TABLE_NAME;",
    "END;",
    "$$;",
    "",
    `CREATE OR REPLACE TRIGGER system_access_log_stamp_entered_at BEFORE INSERT ON ${qts}.system_access_log FOR EACH ROW EXECUTE FUNCTION ${s}.stamp_system_access_log_entered_at();`,
    `CREATE OR REPLACE TRIGGER system_access_log_forbid_update BEFORE UPDATE ON ${qts}.system_access_log FOR EACH ROW EXECUTE FUNCTION ${s}.forbid_mutation();`,
    `CREATE OR REPLACE TRIGGER system_access_log_forbid_truncate BEFORE TRUNCATE ON ${qts}.system_access_log FOR EACH STATEMENT EXECUTE FUNCTION ${s}.forbid_mutation();`,
    `CREATE OR REPLACE TRIGGER system_access_log_retention_delete BEFORE DELETE ON ${qts}.system_access_log FOR EACH ROW EXECUTE FUNCTION ${s}.guard_system_access_log_retention_delete();`,
    `CREATE OR REPLACE TRIGGER command_receipts_stamp_created_at BEFORE INSERT ON ${qts}.command_receipts FOR EACH ROW EXECUTE FUNCTION ${s}.stamp_command_receipt_created_at();`,
    `CREATE OR REPLACE TRIGGER command_receipts_forbid_update BEFORE UPDATE ON ${qts}.command_receipts FOR EACH ROW EXECUTE FUNCTION ${s}.forbid_mutation();`,
    `CREATE OR REPLACE TRIGGER command_receipts_forbid_truncate BEFORE TRUNCATE ON ${qts}.command_receipts FOR EACH STATEMENT EXECUTE FUNCTION ${s}.forbid_mutation();`,
    `CREATE OR REPLACE TRIGGER command_receipts_retention_delete BEFORE DELETE ON ${qts}.command_receipts FOR EACH ROW EXECUTE FUNCTION ${s}.guard_command_receipts_retention_delete();`,
    "",
    replaceOwnedFunctionSql(
      s,
      "system_entry_proven",
      "",
      "audit_writer",
      [
        `CREATE OR REPLACE FUNCTION ${s}.system_entry_proven()`,
        "RETURNS boolean",
        "LANGUAGE sql",
        "STABLE",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "  SELECT coalesce(",
        `    ${s}.scope_kind() = 'system'`,
        "    AND nullif(pg_catalog.current_setting('app.system_tx_proof', true), '')",
        `        = ${s}._system_audit_mac('tx', ${s}.system_audit_id(), ${s}.current_tenant_id(), ${s}.system_actor())`,
        "    AND EXISTS (",
        "      SELECT 1",
        `        FROM ${qts}.system_access_log l`,
        `       WHERE l.tenant_id = ${s}.current_tenant_id()`,
        `         AND l.id = ${s}.system_audit_id()`,
        `         AND l.actor = ${s}.system_actor()`,
        "         AND pg_catalog.pg_xact_status(l.xid) = 'committed'",
        "         AND l.entered_at >= pg_catalog.now() - interval '15 minutes'",
        "    ),",
        "    false",
        "  );",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "prune_system_access_log",
      "integer",
      "retention_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}.prune_system_access_log(p_batch_limit integer DEFAULT 1000)`,
        "RETURNS integer LANGUAGE plpgsql SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "DECLARE v_deleted integer;",
        "BEGIN",
        "  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 10000 THEN",
        "    RAISE EXCEPTION 'p_batch_limit must be between 1 and 10000' USING ERRCODE = '22023';",
        "  END IF;",
        "  WITH doomed AS (",
        `    SELECT tenant_id, id FROM ${qts}.system_access_log`,
        "     WHERE entered_at < pg_catalog.now() - interval '365 days'",
        "     ORDER BY entered_at ASC, id ASC LIMIT p_batch_limit",
        "  )",
        `  DELETE FROM ${qts}.system_access_log l USING doomed`,
        "   WHERE l.tenant_id = doomed.tenant_id AND l.id = doomed.id;",
        "  GET DIAGNOSTICS v_deleted = ROW_COUNT;",
        "  RETURN v_deleted;",
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "prune_command_receipts",
      "integer",
      "retention_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}.prune_command_receipts(p_batch_limit integer DEFAULT 1000)`,
        "RETURNS integer LANGUAGE plpgsql SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "DECLARE v_deleted integer;",
        "BEGIN",
        "  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 10000 THEN",
        "    RAISE EXCEPTION 'p_batch_limit must be between 1 and 10000' USING ERRCODE = '22023';",
        "  END IF;",
        "  WITH doomed AS (",
        `    SELECT tenant_id, id FROM ${qts}.command_receipts`,
        "     WHERE created_at < pg_catalog.now() - interval '30 days'",
        "     ORDER BY created_at ASC, id ASC LIMIT p_batch_limit",
        "  )",
        `  DELETE FROM ${qts}.command_receipts r USING doomed`,
        "   WHERE r.tenant_id = doomed.tenant_id AND r.id = doomed.id;",
        "  GET DIAGNOSTICS v_deleted = ROW_COUNT;",
        "  RETURN v_deleted;",
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    `ALTER TABLE ${qts}.system_access_log ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${qts}.system_access_log FORCE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${qts}.command_receipts ENABLE ROW LEVEL SECURITY;`,
    `ALTER TABLE ${qts}.command_receipts FORCE ROW LEVEL SECURITY;`,
    "",
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_worker_select",
      `AS PERMISSIVE FOR SELECT TO app_worker USING ((SELECT ${s}.scope_kind()) = 'system' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_audit_select",
      "AS PERMISSIVE FOR SELECT TO audit_writer USING (true)",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_audit_insert",
      "AS PERMISSIVE FOR INSERT TO audit_writer WITH CHECK (true)",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_retention_select",
      "AS PERMISSIVE FOR SELECT TO retention_owner USING (entered_at < pg_catalog.now() - interval '365 days')",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_retention_delete",
      "AS PERMISSIVE FOR DELETE TO retention_owner USING (entered_at < pg_catalog.now() - interval '365 days')",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_purge_select",
      `AS PERMISSIVE FOR SELECT TO purge_owner USING (tenant_id = (SELECT ${s}.current_tenant_id()))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_purge_delete",
      `AS PERMISSIVE FOR DELETE TO purge_owner USING (tenant_id = (SELECT ${s}.current_tenant_id()))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_web_scope_ceiling",
      "AS RESTRICTIVE FOR ALL TO app_web USING (false) WITH CHECK (false)",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "system_access_log",
      "system_access_log_worker_scope_ceiling",
      `AS RESTRICTIVE FOR ALL TO app_worker USING (CASE (SELECT ${s}.scope_kind()) WHEN 'system' THEN tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()) ELSE false END) WITH CHECK (false)`,
    ),
    "",
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_web_tenant_select",
      `AS PERMISSIVE FOR SELECT TO app_web USING ((SELECT ${s}.scope_kind()) = 'tenant' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT ${s}.current_user_id())::text))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_web_tenant_insert",
      `AS PERMISSIVE FOR INSERT TO app_web WITH CHECK ((SELECT ${s}.scope_kind()) = 'tenant' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT ${s}.current_user_id())::text))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_worker_system_select",
      `AS PERMISSIVE FOR SELECT TO app_worker USING ((SELECT ${s}.scope_kind()) = 'system' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT ${s}.system_actor())))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_worker_system_insert",
      `AS PERMISSIVE FOR INSERT TO app_worker WITH CHECK ((SELECT ${s}.scope_kind()) = 'system' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT ${s}.system_actor())))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_retention_select",
      "AS PERMISSIVE FOR SELECT TO retention_owner USING (created_at < pg_catalog.now() - interval '30 days')",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_retention_delete",
      "AS PERMISSIVE FOR DELETE TO retention_owner USING (created_at < pg_catalog.now() - interval '30 days')",
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_purge_select",
      `AS PERMISSIVE FOR SELECT TO purge_owner USING (tenant_id = (SELECT ${s}.current_tenant_id()))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_purge_delete",
      `AS PERMISSIVE FOR DELETE TO purge_owner USING (tenant_id = (SELECT ${s}.current_tenant_id()))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_web_scope_ceiling",
      `AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT ${s}.web_scope_proven()) AND (SELECT ${s}.scope_kind()) = 'tenant' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT ${s}.current_user_id())::text)) WITH CHECK ((SELECT ${s}.web_scope_proven()) AND (SELECT ${s}.scope_kind()) = 'tenant' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND scope_kind = 'tenant' AND (principal_key IS NULL OR principal_key = 'user:' || (SELECT ${s}.current_user_id())::text))`,
    ),
    createPolicyIfNotExistsSql(
      ts,
      "command_receipts",
      "command_receipts_worker_scope_ceiling",
      `AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT ${s}.scope_kind()) = 'system' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT ${s}.system_actor()))) WITH CHECK ((SELECT ${s}.scope_kind()) = 'system' AND tenant_id = (SELECT ${s}.current_tenant_id()) AND (SELECT ${s}.system_entry_proven()) AND scope_kind = 'system' AND (principal_key IS NULL OR principal_key = 'actor:' || (SELECT ${s}.system_actor())))`,
    ),
  ].join("\n");
}

function runtimeRoleGuardSql(): string {
  return [
    "  IF EXISTS (",
    "    SELECT 1 FROM pg_catalog.pg_roles r",
    "     WHERE r.rolname = session_user",
    "       AND (r.rolsuper OR r.rolbypassrls)",
    "  ) THEN",
    "    RAISE EXCEPTION 'Runtime scope entry forbidden for SUPERUSER or BYPASSRLS role %', session_user",
    "      USING ERRCODE = 'PGC02';",
    "  END IF;",
  ].join("\n");
}

function emitEntryFunctionsSql(
  s: string,
  ts: string,
  includeSystemTables: boolean,
  tenantsTable?: string,
  actorsTable?: string,
): string {
  const qActorsTable = actorsTable !== undefined ? sqlQualifiedTable(actorsTable) : undefined;
  const actorExistsCheck =
    qActorsTable !== undefined
      ? [
          `  IF NOT EXISTS (SELECT 1 FROM ${qActorsTable} a WHERE a.id = enter_actor.p_actor_id) THEN`,
          "    RAISE EXCEPTION 'Actor not found' USING ERRCODE = 'P0002';",
          "  END IF;",
        ].join("\n")
      : "";

  const qTenantsTable = tenantsTable !== undefined ? sqlQualifiedTable(tenantsTable) : undefined;
  const tenantExistsCheck =
    qTenantsTable !== undefined
      ? `  IF issue_system_audit.p_tenant_id IS NULL OR NOT EXISTS (SELECT 1 FROM ${qTenantsTable} t WHERE t.id = issue_system_audit.p_tenant_id) THEN`
      : "  IF issue_system_audit.p_tenant_id IS NULL THEN";

  const qts = sqlSchemaIdent(ts);
  const issueBody = includeSystemTables
    ? [
        `  INSERT INTO ${qts}.system_access_log (tenant_id, xid, actor, reason)`,
        "  VALUES (p_tenant_id, pg_catalog.pg_current_xact_id(), v_actor, v_reason)",
        "  RETURNING id INTO v_audit_id;",
        "  RETURN QUERY",
        `  SELECT v_audit_id, ${s}._system_audit_mac('issue', v_audit_id, p_tenant_id, v_actor);`,
      ].join("\n")
    : "  RAISE EXCEPTION 'system_access_log is not provisioned in this bootstrap' USING ERRCODE = '42501';";

  const attachAuditCheck = includeSystemTables
    ? [
        "  SELECT l.xid",
        "    INTO v_xid",
        `    FROM ${qts}.system_access_log l`,
        "   WHERE l.tenant_id = p_tenant_id",
        "     AND l.id = p_audit_id",
        "     AND l.actor = v_actor",
        "     AND l.entered_at >= pg_catalog.now() - interval '15 minutes';",
        "  IF NOT FOUND OR pg_catalog.pg_xact_status(v_xid) IS DISTINCT FROM 'committed' THEN",
        "    RAISE EXCEPTION 'System audit record is missing, expired, or not committed by an earlier transaction' USING ERRCODE = '42501';",
        "  END IF;",
      ].join("\n")
    : "  RAISE EXCEPTION 'system_access_log is not provisioned in this bootstrap' USING ERRCODE = '42501';";

  const customSchemaGrants: string[] = [];
  const customOwnerSchemas = new Map<string, Set<string>>();
  const recordCustomSchemaGrant = (fq: string | undefined, roles: readonly string[]): void => {
    if (fq === undefined) return;
    const dot = fq.indexOf(".");
    const sch = dot === -1 ? "public" : fq.slice(0, dot);
    if (sch === s || sch === ts || sch === "public") return;
    const set = customOwnerSchemas.get(sch) ?? new Set<string>();
    for (const r of roles) set.add(r);
    customOwnerSchemas.set(sch, set);
  };
  recordCustomSchemaGrant(tenantsTable, ["invariant_owner", "audit_writer"]);
  recordCustomSchemaGrant(actorsTable, ["invariant_owner"]);
  if (customOwnerSchemas.size > 0) {
    customSchemaGrants.push("SET ROLE migrator;");
    for (const [sch, roles] of [...customOwnerSchemas.entries()].sort((a, b) =>
      a[0].localeCompare(b[0]),
    )) {
      customSchemaGrants.push(
        `GRANT USAGE ON SCHEMA ${sqlSchemaIdent(sch)} TO ${[...roles].sort().join(", ")};`,
      );
    }
    customSchemaGrants.push("RESET ROLE;", "");
  }

  return [
    "-- ---------------------------------------------------------------------------",
    "-- 6. World/Guest/Actor, Worker & Rollback-Proof System Entry Functions",
    "-- ---------------------------------------------------------------------------",
    ...customSchemaGrants,
    replaceOwnedFunctionSql(
      s,
      "enter_guest",
      "",
      "invariant_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}.enter_guest()`,
        "RETURNS TABLE (now_utc text)",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "BEGIN",
        runtimeRoleGuardSql(),
        `  IF ${s}.web_scope_pinned() OR ${s}.system_scope_pinned() OR ${s}.web_scope_proven() OR ${s}.scope_kind() = 'system' THEN`,
        "    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';",
        "  END IF;",
        `  PERFORM pg_catalog.pg_advisory_xact_lock_shared(${WEB_PIN_CLASS_ID}, pg_catalog.pg_backend_pid());`,
        "  PERFORM pg_catalog.set_config('app.scope_kind', 'guest', true);",
        "  PERFORM pg_catalog.set_config('app.tenant_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.user_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.actor_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.actor_role', '', true);",
        "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_actor', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);",
        `  PERFORM pg_catalog.set_config('app.web_scope_proof', ${s}._web_scope_mac(), true);`,
        "  RETURN QUERY",
        `  SELECT ${s}.canonical_instant(pg_catalog.transaction_timestamp());`,
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "enter_actor",
      "uuid",
      "invariant_owner",
      [
        `CREATE OR REPLACE FUNCTION ${s}.enter_actor(p_actor_id uuid)`,
        "RETURNS TABLE (now_utc text)",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "BEGIN",
        runtimeRoleGuardSql(),
        `  IF ${s}.web_scope_pinned() OR ${s}.system_scope_pinned() OR ${s}.web_scope_proven() OR ${s}.scope_kind() = 'system' THEN`,
        "    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';",
        "  END IF;",
        "  IF p_actor_id IS NULL THEN",
        "    RAISE EXCEPTION 'Actor id must be non-null' USING ERRCODE = '22023';",
        "  END IF;",
        ...(actorExistsCheck !== "" ? [actorExistsCheck] : []),
        `  PERFORM pg_catalog.pg_advisory_xact_lock_shared(${WEB_PIN_CLASS_ID}, pg_catalog.pg_backend_pid());`,
        "  PERFORM pg_catalog.set_config('app.scope_kind', 'actor', true);",
        "  PERFORM pg_catalog.set_config('app.actor_id', p_actor_id::text, true);",
        "  PERFORM pg_catalog.set_config('app.tenant_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.user_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.actor_role', '', true);",
        "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_actor', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);",
        `  PERFORM pg_catalog.set_config('app.web_scope_proof', ${s}._web_scope_mac(), true);`,
        "  RETURN QUERY",
        `  SELECT ${s}.canonical_instant(pg_catalog.transaction_timestamp());`,
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    `CREATE OR REPLACE FUNCTION ${s}.enter_worker(p_actor text)`,
    "RETURNS TABLE (now_utc text)",
    "LANGUAGE plpgsql",
    `SET search_path = pg_catalog, ${s}, pg_temp`,
    "AS $$",
    "BEGIN",
    runtimeRoleGuardSql(),
    "  IF p_actor IS NULL OR pg_catalog.btrim(p_actor) = '' THEN",
    "    RAISE EXCEPTION 'Worker actor must be non-empty' USING ERRCODE = '22023';",
    "  END IF;",
    `  IF ${s}.scope_kind() = 'system' OR ${s}.system_scope_pinned() OR ${s}.web_scope_pinned() THEN`,
    "    RAISE EXCEPTION 'Scope already entered in this transaction' USING ERRCODE = 'PGC01';",
    "  END IF;",
    "  PERFORM pg_catalog.set_config('app.scope_kind', 'worker', true);",
    "  PERFORM pg_catalog.set_config('app.system_actor', pg_catalog.btrim(p_actor), true);",
    "  PERFORM pg_catalog.set_config('app.tenant_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.user_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.actor_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.actor_role', '', true);",
    "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);",
    "  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);",
    "  PERFORM pg_catalog.set_config('app.web_scope_proof', '', true);",
    "  RETURN QUERY",
    `  SELECT ${s}.canonical_instant(pg_catalog.transaction_timestamp());`,
    "END;",
    "$$;",
    "",
    replaceOwnedFunctionSql(
      s,
      "issue_system_audit",
      "uuid, text, text",
      "audit_writer",
      [
        `CREATE OR REPLACE FUNCTION ${s}.issue_system_audit(`,
        "  p_tenant_id uuid,",
        "  p_actor text,",
        "  p_reason text",
        ")",
        "RETURNS TABLE (audit_id uuid, proof text)",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "#variable_conflict use_column",
        "DECLARE",
        "  v_actor text := pg_catalog.btrim(p_actor);",
        "  v_reason text := pg_catalog.btrim(p_reason);",
        "  v_audit_id uuid;",
        "BEGIN",
        runtimeRoleGuardSql(),
        "  IF v_actor IS NULL OR v_actor = '' THEN",
        "    RAISE EXCEPTION 'System actor must be non-empty' USING ERRCODE = '22023';",
        "  END IF;",
        "  IF v_reason IS NULL OR v_reason = '' THEN",
        "    RAISE EXCEPTION 'System reason must be non-empty' USING ERRCODE = '22023';",
        "  END IF;",
        tenantExistsCheck,
        "    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';",
        "  END IF;",
        issueBody,
        "END;",
        "$$;",
      ].join("\n"),
    ),
    "",
    replaceOwnedFunctionSql(
      s,
      "attach_system_audit",
      "uuid, text, uuid, text",
      "audit_writer",
      [
        `CREATE OR REPLACE FUNCTION ${s}.attach_system_audit(`,
        "  p_tenant_id uuid,",
        "  p_actor text,",
        "  p_audit_id uuid,",
        "  p_proof text",
        ")",
        "RETURNS TABLE (tenant_id uuid, actor text, audit_id uuid)",
        "LANGUAGE plpgsql",
        "SECURITY DEFINER",
        `SET search_path = pg_catalog, ${s}, pg_temp`,
        "AS $$",
        "#variable_conflict use_column",
        "DECLARE",
        "  v_actor text := pg_catalog.btrim(p_actor);",
        "  v_xid xid8;",
        "BEGIN",
        runtimeRoleGuardSql(),
        `  IF ${s}.scope_kind() = 'system' OR ${s}.system_scope_pinned() OR ${s}.web_scope_pinned() THEN`,
        "    RAISE EXCEPTION 'TENANT_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';",
        "  END IF;",
        "  IF p_tenant_id IS NULL OR p_audit_id IS NULL OR v_actor IS NULL OR v_actor = ''",
        "     OR p_proof IS NULL",
        `     OR p_proof IS DISTINCT FROM ${s}._system_audit_mac('issue', p_audit_id, p_tenant_id, v_actor) THEN`,
        "    RAISE EXCEPTION 'System audit proof rejected' USING ERRCODE = '42501';",
        "  END IF;",
        attachAuditCheck,
        `  PERFORM pg_catalog.pg_advisory_xact_lock_shared(${SYSTEM_PIN_CLASS_ID}, pg_catalog.pg_backend_pid());`,
        "  PERFORM pg_catalog.set_config('app.scope_kind', 'system', true);",
        "  PERFORM pg_catalog.set_config('app.tenant_id', p_tenant_id::text, true);",
        "  PERFORM pg_catalog.set_config('app.system_actor', v_actor, true);",
        "  PERFORM pg_catalog.set_config('app.system_audit_id', p_audit_id::text, true);",
        "  PERFORM pg_catalog.set_config('app.user_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.actor_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.actor_role', '', true);",
        "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
        "  PERFORM pg_catalog.set_config('app.web_scope_proof', '', true);",
        `  PERFORM pg_catalog.set_config('app.system_tx_proof', ${s}._system_audit_mac('tx', p_audit_id, p_tenant_id, v_actor), true);`,
        "  RETURN QUERY SELECT p_tenant_id, v_actor, p_audit_id;",
        "END;",
        "$$;",
      ].join("\n"),
    ),
  ].join("\n");
}

function emitOwnershipAndGrantsSql(s: string, includeSystemTables: boolean): string {
  const sysRevokes = includeSystemTables
    ? [
        `ALTER FUNCTION ${s}.prune_system_access_log(integer) OWNER TO retention_owner;`,
        `ALTER FUNCTION ${s}.prune_command_receipts(integer) OWNER TO retention_owner;`,
        `REVOKE ALL ON FUNCTION ${s}.stamp_system_access_log_entered_at() FROM PUBLIC;`,
        `REVOKE ALL ON FUNCTION ${s}.guard_system_access_log_retention_delete() FROM PUBLIC;`,
        `REVOKE ALL ON FUNCTION ${s}.stamp_command_receipt_created_at() FROM PUBLIC;`,
        `REVOKE ALL ON FUNCTION ${s}.guard_command_receipts_retention_delete() FROM PUBLIC;`,
        `REVOKE ALL ON FUNCTION ${s}.prune_system_access_log(integer) FROM PUBLIC;`,
        `REVOKE ALL ON FUNCTION ${s}.prune_command_receipts(integer) FROM PUBLIC;`,
        `GRANT EXECUTE ON FUNCTION ${s}.prune_system_access_log(integer) TO app_worker;`,
        `GRANT EXECUTE ON FUNCTION ${s}.prune_command_receipts(integer) TO app_worker;`,
      ]
    : [];

  const definerRoles = includeSystemTables
    ? "invariant_owner, audit_writer, retention_owner"
    : "invariant_owner, audit_writer";
  return [
    "-- ---------------------------------------------------------------------------",
    "-- 7. Ownership Transfer & Strict Minimal EXECUTE Grants",
    "-- ---------------------------------------------------------------------------",
    "-- PostgreSQL requires target function/table owners to hold CREATE on the schema",
    "-- when ownership is transferred by a non-superuser admin; grant transiently and",
    "-- revoke immediately afterward to preserve strict least-privilege schema ACLs.",
    `GRANT CREATE ON SCHEMA ${s} TO ${definerRoles};`,
    "RESET ROLE;",
    "",
    `ALTER TABLE ${s}._scope_secret OWNER TO invariant_owner;`,
    `ALTER TABLE ${s}._system_audit_secret OWNER TO audit_writer;`,
    `REVOKE ALL ON TABLE ${s}._scope_secret FROM PUBLIC;`,
    `REVOKE ALL ON TABLE ${s}._system_audit_secret FROM PUBLIC;`,
    "",
    `ALTER FUNCTION ${s}._rotate_web_scope_secret() OWNER TO invariant_owner;`,
    `ALTER FUNCTION ${s}._web_scope_mac() OWNER TO invariant_owner;`,
    `ALTER FUNCTION ${s}.web_scope_proven() OWNER TO invariant_owner;`,
    `ALTER FUNCTION ${s}.enter_guest() OWNER TO invariant_owner;`,
    `ALTER FUNCTION ${s}.enter_actor(uuid) OWNER TO invariant_owner;`,
    `ALTER FUNCTION ${s}._rotate_system_audit_secret() OWNER TO audit_writer;`,
    `ALTER FUNCTION ${s}._system_audit_mac(text, uuid, uuid, text) OWNER TO audit_writer;`,
    `ALTER FUNCTION ${s}.system_entry_proven() OWNER TO audit_writer;`,
    `ALTER FUNCTION ${s}.issue_system_audit(uuid, text, text) OWNER TO audit_writer;`,
    `ALTER FUNCTION ${s}.attach_system_audit(uuid, text, uuid, text) OWNER TO audit_writer;`,
    "",
    `REVOKE ALL ON FUNCTION ${s}._rotate_web_scope_secret() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}._rotate_system_audit_secret() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}._web_scope_mac() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.web_scope_pinned() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.web_scope_proven() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.enter_guest() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.enter_actor(uuid) FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.enter_worker(text) FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}._system_audit_mac(text, uuid, uuid, text) FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.system_entry_proven() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.system_scope_pinned() FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.issue_system_audit(uuid, text, text) FROM PUBLIC;`,
    `REVOKE ALL ON FUNCTION ${s}.attach_system_audit(uuid, text, uuid, text) FROM PUBLIC;`,
    "",
    `GRANT EXECUTE ON FUNCTION ${s}._rotate_web_scope_secret() TO migrator;`,
    `GRANT EXECUTE ON FUNCTION ${s}._rotate_system_audit_secret() TO migrator;`,
    `GRANT EXECUTE ON FUNCTION ${s}.web_scope_proven() TO app_web, search_owner;`,
    `GRANT EXECUTE ON FUNCTION ${s}.web_scope_pinned() TO app_worker, audit_writer, invariant_owner;`,
    `GRANT EXECUTE ON FUNCTION ${s}.enter_guest() TO app_web;`,
    `GRANT EXECUTE ON FUNCTION ${s}.enter_actor(uuid) TO app_web;`,
    `GRANT EXECUTE ON FUNCTION ${s}.enter_worker(text) TO app_worker;`,
    `GRANT EXECUTE ON FUNCTION ${s}.system_entry_proven() TO app_worker, audit_writer;`,
    `GRANT EXECUTE ON FUNCTION ${s}.system_scope_pinned() TO app_worker, audit_writer, invariant_owner;`,
    `GRANT EXECUTE ON FUNCTION ${s}.issue_system_audit(uuid, text, text) TO app_worker;`,
    `GRANT EXECUTE ON FUNCTION ${s}.attach_system_audit(uuid, text, uuid, text) TO app_worker;`,
    ...sysRevokes,
    "",
    "SET ROLE migrator;",
    `REVOKE CREATE ON SCHEMA ${s} FROM ${definerRoles};`,
    "RESET ROLE;",
  ].join("\n");
}

/**
 * Emits self-contained, zero-extension PostgreSQL 18+ bootstrap SQL for any
 * `pgcanon` application. Run as cluster admin on a fresh database before
 * applying domain migrations.
 */
export function emitKernelBootstrapSql(options?: KernelBootstrapOptions): string {
  const s = assertCanonicalHelperSchema(options?.schema, "bootstrap.schema");
  const ts = assertSqlIdentifier(options?.tableSchema ?? "public", "bootstrap.tableSchema");
  const includeSystemTables = options?.includeSystemTables ?? true;
  const allowSearchOwnerBypassRls = options?.allowSearchOwnerBypassRls ?? true;
  const managePublicSchema = options?.managePublicSchema ?? true;
  const manageDatabaseTempAcl = options?.manageDatabaseTempAcl ?? true;
  const createRoles = options?.createRoles ?? true;
  const pinRoleSettings = options?.pinRoleSettings ?? true;
  const rotatePasswords = options?.rotatePasswords ?? false;
  const tenantsTable =
    options?.tenantsTable !== undefined
      ? assertQualifiedTable(options.tenantsTable, "bootstrap.tenantsTable")
      : undefined;
  const actorsTable =
    options?.actorsTable !== undefined
      ? assertQualifiedTable(options.actorsTable, "bootstrap.actorsTable")
      : undefined;
  const migratorPw =
    options?.passwords?.migrator !== undefined && options.passwords.migrator !== ""
      ? options.passwords.migrator
      : undefined;
  const appWebPw =
    options?.passwords?.appWeb !== undefined && options.passwords.appWeb !== ""
      ? options.passwords.appWeb
      : undefined;
  const appWorkerPw =
    options?.passwords?.appWorker !== undefined && options.passwords.appWorker !== ""
      ? options.passwords.appWorker
      : undefined;
  if (rotatePasswords && !createRoles) {
    throw new PgCanonInvariantError(
      "PGCANON_CONFLICTING_BOOTSTRAP_OPTIONS",
      "rotatePasswords: true cannot be combined with createRoles: false; role DDL is disabled so password rotation statements would not be emitted.",
    );
  }
  if (
    rotatePasswords &&
    migratorPw === undefined &&
    appWebPw === undefined &&
    appWorkerPw === undefined
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_ROTATE_REQUIRES_PASSWORDS",
      "rotatePasswords: true requires explicit non-empty passwords; refusing to rotate without credentials.",
    );
  }
  const passwords: KernelBootstrapPasswords = {
    ...(migratorPw !== undefined ? { migrator: migratorPw } : {}),
    ...(appWebPw !== undefined ? { appWeb: appWebPw } : {}),
    ...(appWorkerPw !== undefined ? { appWorker: appWorkerPw } : {}),
  };

  const parts = [
    "-- pgcanon kernel bootstrap SQL (PostgreSQL 18+, zero extensions)",
    "-- Execute as cluster admin before applying application migrations.",
    "",
    "DO $$",
    "BEGIN",
    "  IF current_setting('server_version_num')::int < 180000 THEN",
    "    RAISE EXCEPTION 'pgcanon requires PostgreSQL 18+, found %', current_setting('server_version');",
    "  END IF;",
    "END",
    "$$;",
    "",
    emitRolesAndSettingsSql(
      passwords,
      allowSearchOwnerBypassRls,
      createRoles,
      pinRoleSettings,
      rotatePasswords,
    ),
    "",
    emitSchemasAndDefaultPrivilegesSql(s, ts, managePublicSchema, manageDatabaseTempAcl),
    "",
    emitCoreHelpersSql(s),
    "",
    emitSecretsAndProofsSql(s, ts, includeSystemTables),
  ];
  if (includeSystemTables) {
    parts.push("", emitSystemTablesSql(s, ts, tenantsTable));
  }
  parts.push(
    "",
    emitEntryFunctionsSql(s, ts, includeSystemTables, tenantsTable, actorsTable),
    "",
    emitOwnershipAndGrantsSql(s, includeSystemTables),
    "",
  );
  return parts.join("\n");
}

/**
 * Emits idempotent, `invariant_owner`-owned `app.enter_user(uuid)` and/or
 * `app.enter_tenant_user(uuid, uuid, text[])` entry functions along with the
 * `SELECT` grants and permissive RLS policies required under `FORCE ROW LEVEL SECURITY`.
 */
export function emitTenantEntrySql(options: TenantEntrySqlOptions): string {
  const s = assertCanonicalHelperSchema(options.schema, "tenantEntry.schema");
  const usersTable =
    options.usersTable !== undefined
      ? assertQualifiedTable(options.usersTable, "tenantEntry.usersTable")
      : undefined;
  const membersTable =
    options.membersTable !== undefined
      ? assertQualifiedTable(options.membersTable, "tenantEntry.membersTable")
      : undefined;
  const tenantsTable =
    options.tenantsTable !== undefined
      ? assertQualifiedTable(options.tenantsTable, "tenantEntry.tenantsTable")
      : undefined;
  const actorsTable =
    options.actorsTable !== undefined
      ? assertQualifiedTable(options.actorsTable, "tenantEntry.actorsTable")
      : undefined;
  if (
    usersTable === undefined &&
    membersTable === undefined &&
    tenantsTable === undefined &&
    actorsTable === undefined
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_TENANT_ENTRY_SPEC",
      "emitTenantEntrySql requires at least one of usersTable, membersTable, tenantsTable, or actorsTable",
    );
  }
  const userIdColSql = sqlEntryColIdent(
    assertSqlIdentifier(options.userIdColumn ?? "id", "tenantEntry.userIdColumn"),
  );
  const memberTenantColSql = sqlEntryColIdent(
    assertSqlIdentifier(
      options.memberTenantIdColumn ?? "tenant_id",
      "tenantEntry.memberTenantIdColumn",
    ),
  );
  const memberUserColSql = sqlEntryColIdent(
    assertSqlIdentifier(options.memberUserIdColumn ?? "user_id", "tenantEntry.memberUserIdColumn"),
  );
  const memberRoleColSql = sqlEntryColIdent(
    assertSqlIdentifier(options.memberRoleColumn ?? "role", "tenantEntry.memberRoleColumn"),
  );

  const splitQualified = (fq: string): readonly [string, string] => {
    const dot = fq.indexOf(".");
    return [fq.slice(0, dot), fq.slice(dot + 1)];
  };

  const parts: string[] = [
    "-- pgcanon tenant/user scope entrypoints (PostgreSQL 18+, zero extensions)",
    "-- Execute after domain users/tenants/members tables exist.",
    "",
    "SET ROLE migrator;",
    "",
  ];

  // Ensure definer owners hold schema USAGE on custom non-public domain schemas so
  // SECURITY DEFINER entry functions can resolve relations in private schemas.
  const entrySchemaGrants = new Map<string, Set<string>>();
  const addEntrySchemaGrant = (fq: string | undefined, roles: readonly string[]): void => {
    if (fq === undefined) return;
    const [sch] = splitQualified(fq);
    if (sch === s || sch === "public") return;
    const set = entrySchemaGrants.get(sch) ?? new Set<string>();
    for (const r of roles) set.add(r);
    entrySchemaGrants.set(sch, set);
  };
  addEntrySchemaGrant(tenantsTable, ["invariant_owner", "audit_writer"]);
  addEntrySchemaGrant(actorsTable, ["invariant_owner"]);
  addEntrySchemaGrant(usersTable, ["invariant_owner"]);
  addEntrySchemaGrant(membersTable, ["invariant_owner"]);
  if (entrySchemaGrants.size > 0) {
    for (const [sch, roles] of [...entrySchemaGrants.entries()].sort((a, b) =>
      a[0].localeCompare(b[0]),
    )) {
      parts.push(
        `GRANT USAGE ON SCHEMA ${sqlSchemaIdent(sch)} TO ${[...roles].sort().join(", ")};`,
      );
    }
    parts.push("");
  }

  if (tenantsTable !== undefined) {
    const [tSchema, tName] = splitQualified(tenantsTable);
    const qTenants = sqlQualifiedTable(tenantsTable);
    parts.push(
      `GRANT SELECT ON TABLE ${qTenants} TO invariant_owner, audit_writer;`,
      createPolicyIfNotExistsSql(
        tSchema,
        tName,
        boundedBootstrapPolicyName(tName, "invariant_select"),
        "AS PERMISSIVE FOR SELECT TO invariant_owner USING (true)",
      ),
      createPolicyIfNotExistsSql(
        tSchema,
        tName,
        boundedBootstrapPolicyName(tName, "audit_select"),
        "AS PERMISSIVE FOR SELECT TO audit_writer USING (true)",
      ),
      "",
    );
  }

  if (actorsTable !== undefined) {
    const [aSchema, aName] = splitQualified(actorsTable);
    const qActors = sqlQualifiedTable(actorsTable);
    parts.push(
      `GRANT SELECT ON TABLE ${qActors} TO invariant_owner;`,
      createPolicyIfNotExistsSql(
        aSchema,
        aName,
        boundedBootstrapPolicyName(aName, "invariant_select"),
        "AS PERMISSIVE FOR SELECT TO invariant_owner USING (true)",
      ),
      "",
    );
  }

  if (usersTable !== undefined) {
    const [uSchema, uName] = splitQualified(usersTable);
    const qUsers = sqlQualifiedTable(usersTable);
    parts.push(
      `GRANT SELECT ON TABLE ${qUsers} TO invariant_owner;`,
      createPolicyIfNotExistsSql(
        uSchema,
        uName,
        boundedBootstrapPolicyName(uName, "invariant_select"),
        "AS PERMISSIVE FOR SELECT TO invariant_owner USING (true)",
      ),
      "",
      replaceOwnedFunctionSql(
        s,
        "enter_user",
        "uuid",
        "invariant_owner",
        [
          `CREATE OR REPLACE FUNCTION ${s}.enter_user(p_user_id uuid)`,
          "RETURNS TABLE (now_utc text, user_id uuid)",
          "LANGUAGE plpgsql",
          "SECURITY DEFINER",
          `SET search_path = pg_catalog, ${s}, pg_temp`,
          "AS $$",
          "BEGIN",
          runtimeRoleGuardSql(),
          `  IF ${s}.web_scope_pinned() OR ${s}.system_scope_pinned() OR ${s}.web_scope_proven() OR ${s}.scope_kind() = 'system' THEN`,
          "    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';",
          "  END IF;",
          "  IF enter_user.p_user_id IS NULL THEN",
          "    RAISE EXCEPTION 'User id must be non-null' USING ERRCODE = '22023';",
          "  END IF;",
          `  IF NOT EXISTS (SELECT 1 FROM ${qUsers} u WHERE u.${userIdColSql} = enter_user.p_user_id) THEN`,
          "    RAISE EXCEPTION 'User not found' USING ERRCODE = 'P0002';",
          "  END IF;",
          `  PERFORM pg_catalog.pg_advisory_xact_lock_shared(${WEB_PIN_CLASS_ID}, pg_catalog.pg_backend_pid());`,
          "  PERFORM pg_catalog.set_config('app.scope_kind', 'user', true);",
          "  PERFORM pg_catalog.set_config('app.user_id', enter_user.p_user_id::text, true);",
          "  PERFORM pg_catalog.set_config('app.tenant_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.actor_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.actor_role', '', true);",
          "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_actor', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);",
          `  PERFORM pg_catalog.set_config('app.web_scope_proof', ${s}._web_scope_mac(), true);`,
          "  RETURN QUERY",
          `  SELECT ${s}.canonical_instant(pg_catalog.transaction_timestamp()), enter_user.p_user_id;`,
          "END;",
          "$$;",
        ].join("\n"),
      ),
      "",
    );
  }

  if (membersTable !== undefined) {
    const [mSchema, mName] = splitQualified(membersTable);
    const qMembers = sqlQualifiedTable(membersTable);
    parts.push(
      `GRANT SELECT ON TABLE ${qMembers} TO invariant_owner;`,
      createPolicyIfNotExistsSql(
        mSchema,
        mName,
        boundedBootstrapPolicyName(mName, "invariant_select"),
        "AS PERMISSIVE FOR SELECT TO invariant_owner USING (true)",
      ),
      "",
      replaceOwnedFunctionSql(
        s,
        "enter_tenant_user",
        "uuid, uuid, text[]",
        "invariant_owner",
        [
          `CREATE OR REPLACE FUNCTION ${s}.enter_tenant_user(`,
          "  p_tenant_id uuid,",
          "  p_user_id uuid,",
          "  p_required_roles text[] DEFAULT NULL",
          ")",
          "RETURNS TABLE (now_utc text, actor_role text)",
          "LANGUAGE plpgsql",
          "SECURITY DEFINER",
          `SET search_path = pg_catalog, ${s}, pg_temp`,
          "AS $$",
          "DECLARE",
          "  v_role text;",
          "BEGIN",
          runtimeRoleGuardSql(),
          `  IF ${s}.web_scope_pinned() OR ${s}.system_scope_pinned() OR ${s}.web_scope_proven() OR ${s}.scope_kind() = 'system' THEN`,
          "    RAISE EXCEPTION 'SCOPE_ALREADY_ENTERED: transaction already pinned to a verified scope' USING ERRCODE = 'PGC01';",
          "  END IF;",
          "  IF enter_tenant_user.p_tenant_id IS NULL OR enter_tenant_user.p_user_id IS NULL THEN",
          "    RAISE EXCEPTION 'Tenant and user ids must be non-null' USING ERRCODE = '22023';",
          "  END IF;",
          `  SELECT tm.${memberRoleColSql}`,
          "    INTO v_role",
          `    FROM ${qMembers} tm`,
          `   WHERE tm.${memberTenantColSql} = enter_tenant_user.p_tenant_id`,
          `     AND tm.${memberUserColSql} = enter_tenant_user.p_user_id;`,
          "  IF NOT FOUND THEN",
          "    RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';",
          "  END IF;",
          "  IF enter_tenant_user.p_required_roles IS NOT NULL AND NOT coalesce(v_role = ANY(enter_tenant_user.p_required_roles), false) THEN",
          "    RAISE EXCEPTION 'Role % does not satisfy required roles', v_role USING ERRCODE = '42501';",
          "  END IF;",
          `  PERFORM pg_catalog.pg_advisory_xact_lock_shared(${WEB_PIN_CLASS_ID}, pg_catalog.pg_backend_pid());`,
          "  PERFORM pg_catalog.set_config('app.scope_kind', 'tenant', true);",
          "  PERFORM pg_catalog.set_config('app.tenant_id', enter_tenant_user.p_tenant_id::text, true);",
          "  PERFORM pg_catalog.set_config('app.user_id', enter_tenant_user.p_user_id::text, true);",
          "  PERFORM pg_catalog.set_config('app.actor_role', v_role, true);",
          "  PERFORM pg_catalog.set_config('app.actor_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.invite_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.share_resource_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_actor', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_audit_id', '', true);",
          "  PERFORM pg_catalog.set_config('app.system_tx_proof', '', true);",
          `  PERFORM pg_catalog.set_config('app.web_scope_proof', ${s}._web_scope_mac(), true);`,
          "  RETURN QUERY",
          `  SELECT ${s}.canonical_instant(pg_catalog.transaction_timestamp()), v_role;`,
          "END;",
          "$$;",
        ].join("\n"),
      ),
      "",
    );
  }

  if (usersTable !== undefined || membersTable !== undefined) {
    parts.push(`GRANT CREATE ON SCHEMA ${s} TO invariant_owner;`);
  }
  parts.push("RESET ROLE;", "");
  if (usersTable !== undefined) {
    parts.push(
      `ALTER FUNCTION ${s}.enter_user(uuid) OWNER TO invariant_owner;`,
      `REVOKE ALL ON FUNCTION ${s}.enter_user(uuid) FROM PUBLIC;`,
      `GRANT EXECUTE ON FUNCTION ${s}.enter_user(uuid) TO app_web;`,
    );
  }
  if (membersTable !== undefined) {
    parts.push(
      `ALTER FUNCTION ${s}.enter_tenant_user(uuid, uuid, text[]) OWNER TO invariant_owner;`,
      `REVOKE ALL ON FUNCTION ${s}.enter_tenant_user(uuid, uuid, text[]) FROM PUBLIC;`,
      `GRANT EXECUTE ON FUNCTION ${s}.enter_tenant_user(uuid, uuid, text[]) TO app_web;`,
    );
  }
  if (usersTable !== undefined || membersTable !== undefined) {
    parts.push(
      "",
      "SET ROLE migrator;",
      `REVOKE CREATE ON SCHEMA ${s} FROM invariant_owner;`,
      "RESET ROLE;",
    );
  }
  parts.push("");
  return parts.join("\n");
}

// ---------------------------------------------------------------------------
// Live Runtime Contract Verification
// ---------------------------------------------------------------------------

interface ExpectedBootstrapFunction {
  readonly name: string;
  readonly argTypes: string;
  readonly owner: string;
  readonly securityDefiner: boolean;
  readonly checkSearchPath: boolean;
  readonly appWebExec?: boolean;
  readonly appWorkerExec?: boolean;
}

function parseRoleConfig(raw: string | null): Readonly<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const entry of parsePgTextArray(raw)) {
    const eq = entry.indexOf("=");
    if (eq > 0) {
      out[entry.slice(0, eq).toLowerCase()] = entry.slice(eq + 1);
    }
  }
  return out;
}

function safeSearchPath(rawConfig: string | null, schema: string): boolean {
  const entry = parsePgTextArray(rawConfig).find((c) => c.startsWith("search_path="));
  if (entry === undefined) return false;
  const parts = entry
    .slice("search_path=".length)
    .split(",")
    .map((p) => p.trim().replaceAll('"', ""))
    .filter((p) => p.length > 0);
  if (!parts.includes("pg_catalog")) return false;
  if (parts[parts.length - 1] !== "pg_temp") return false;
  if (parts.includes("public") && schema !== "public") return false;
  if (parts.includes("$user")) return false;
  return true;
}

// ---------------------------------------------------------------------------
// PostgreSQL pg_node_tree AST walker for system-table RLS ceiling verification
// ---------------------------------------------------------------------------

type PgNodeTreeValue =
  | null
  | string
  | readonly PgNodeTreeValue[]
  | { readonly kind: "bytes"; readonly length: string; readonly bytes: readonly string[] }
  | {
      readonly kind: "node";
      readonly type: string;
      readonly fields: ReadonlyMap<string, PgNodeTreeValue>;
    };

const MAX_PG_NODE_TREE_DEPTH = 64;
const KERNEL_TRACKED_ROLES = new Set([
  "migrator",
  "app_web",
  "app_worker",
  "invariant_owner",
  "audit_writer",
  "retention_owner",
  "purge_owner",
  "search_owner",
]);

function parsePgNodeTree(raw: string | null): PgNodeTreeValue | undefined {
  if (raw === null) return undefined;
  const len = raw.length;
  let pos = 0;

  const skipWs = (): void => {
    while (pos < len) {
      const ch = raw[pos];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
        pos += 1;
      } else {
        break;
      }
    }
  };

  const readToken = (): string | undefined => {
    skipWs();
    if (pos >= len) return undefined;
    if (raw[pos] === '"' && raw[pos + 1] === '"') {
      pos += 2;
      return "";
    }
    let out = "";
    while (pos < len) {
      const ch = raw[pos];
      if (
        ch === undefined ||
        ch === " " ||
        ch === "\t" ||
        ch === "\n" ||
        ch === "\r" ||
        ch === "{" ||
        ch === "}" ||
        ch === "(" ||
        ch === ")" ||
        ch === "[" ||
        ch === "]"
      ) {
        break;
      }
      if (ch === "\\") {
        pos += 1;
        if (pos >= len) return undefined;
        out += raw[pos];
        pos += 1;
        continue;
      }
      out += ch;
      pos += 1;
    }
    return out.length > 0 ? out : undefined;
  };

  const readValue = (depth: number): PgNodeTreeValue | undefined => {
    if (depth > MAX_PG_NODE_TREE_DEPTH) return undefined;
    skipWs();
    if (pos >= len) return undefined;
    const ch = raw[pos];
    if (ch === "{") {
      pos += 1;
      const type = readToken();
      if (type === undefined || type.startsWith(":")) return undefined;
      const fields = new Map<string, PgNodeTreeValue>();
      while (true) {
        skipWs();
        if (pos >= len) return undefined;
        if (raw[pos] === "}") {
          pos += 1;
          return { kind: "node", type, fields };
        }
        const keyTok = readToken();
        if (keyTok === undefined || !keyTok.startsWith(":") || keyTok.length < 2) {
          return undefined;
        }
        const fieldName = keyTok.slice(1);
        const val = readValue(depth + 1);
        if (val === undefined) return undefined;
        skipWs();
        if (typeof val === "string" && raw[pos] === "[") {
          pos += 1;
          const bytes: string[] = [];
          while (true) {
            skipWs();
            if (pos >= len) return undefined;
            if (raw[pos] === "]") {
              pos += 1;
              break;
            }
            const b = readToken();
            if (b === undefined) return undefined;
            bytes.push(b);
          }
          fields.set(fieldName, { kind: "bytes", length: val, bytes });
        } else {
          fields.set(fieldName, val);
        }
      }
    }
    if (ch === "(") {
      pos += 1;
      const items: PgNodeTreeValue[] = [];
      while (true) {
        skipWs();
        if (pos >= len) return undefined;
        if (raw[pos] === ")") {
          pos += 1;
          return items;
        }
        const item = readValue(depth + 1);
        if (item === undefined) return undefined;
        items.push(item);
      }
    }
    if (ch === "<" && raw[pos + 1] === ">") {
      pos += 2;
      return null;
    }
    return readToken();
  };

  const parsed = readValue(0);
  if (parsed === undefined) return undefined;
  skipWs();
  return pos === len ? parsed : undefined;
}

function isPgNode(
  value: PgNodeTreeValue | undefined,
  type: string,
): value is {
  readonly kind: "node";
  readonly type: string;
  readonly fields: ReadonlyMap<string, PgNodeTreeValue>;
} {
  return (
    value !== undefined &&
    value !== null &&
    typeof value === "object" &&
    "kind" in value &&
    value.kind === "node" &&
    value.type === type
  );
}

function isConstFalseNode(value: PgNodeTreeValue | undefined): boolean {
  if (!isPgNode(value, "CONST")) return false;
  if (value.fields.get("consttype") !== "16") return false;
  if (value.fields.get("constisnull") !== "false") return false;
  const constVal = value.fields.get("constvalue");
  if (
    constVal === null ||
    constVal === undefined ||
    typeof constVal !== "object" ||
    !("kind" in constVal) ||
    constVal.kind !== "bytes"
  ) {
    return false;
  }
  return constVal.bytes.length > 0 && constVal.bytes.every((b) => b === "0");
}

function isExactProofCallNode(value: PgNodeTreeValue | undefined, proofOid: string): boolean {
  if (isPgNode(value, "FUNCEXPR")) {
    return value.fields.get("funcid") === proofOid && value.fields.get("args") === null;
  }
  // Canonical InitPlan scalar subquery: `(SELECT app.web_scope_proven())`
  if (isPgNode(value, "SUBLINK")) {
    if (value.fields.get("subLinkType") !== "4") return false;
    if (value.fields.get("testexpr") !== null) return false;
    const sub = value.fields.get("subselect");
    if (!isPgNode(sub, "QUERY")) return false;
    if (sub.fields.get("commandType") !== "1") return false;
    if (sub.fields.get("rtable") !== null) return false;
    if (sub.fields.get("cteList") !== null) return false;
    if (sub.fields.get("groupClause") !== null) return false;
    if (sub.fields.get("groupingSets") !== null) return false;
    if (sub.fields.get("havingQual") !== null) return false;
    if (sub.fields.get("windowClause") !== null) return false;
    if (sub.fields.get("distinctClause") !== null) return false;
    if (sub.fields.get("limitOffset") !== null) return false;
    if (sub.fields.get("limitCount") !== null) return false;
    if (sub.fields.get("setOperations") !== null) return false;
    if (sub.fields.get("hasAggs") !== "false") return false;
    if (sub.fields.get("hasWindowFuncs") !== "false") return false;
    if (sub.fields.get("hasTargetSRFs") !== "false") return false;
    if (sub.fields.get("hasSubLinks") !== "false") return false;
    const jointree = sub.fields.get("jointree");
    if (!isPgNode(jointree, "FROMEXPR")) return false;
    if (jointree.fields.get("fromlist") !== null || jointree.fields.get("quals") !== null) {
      return false;
    }
    const targetList = sub.fields.get("targetList");
    if (!Array.isArray(targetList) || targetList.length !== 1) return false;
    const entry = targetList[0];
    if (!isPgNode(entry, "TARGETENTRY") || entry.fields.get("resjunk") !== "false") return false;
    return isExactProofCallNode(entry.fields.get("expr"), proofOid);
  }
  return false;
}

function nodeEnforcesProof(
  value: PgNodeTreeValue | undefined,
  proofOid: string | undefined,
): boolean {
  if (isConstFalseNode(value)) return true;
  if (proofOid === undefined) return false;
  if (isExactProofCallNode(value, proofOid)) return true;
  if (isPgNode(value, "BOOLEXPR") && value.fields.get("boolop") === "and") {
    const args = value.fields.get("args");
    return (
      Array.isArray(args) && args.length > 0 && args.some((a) => nodeEnforcesProof(a, proofOid))
    );
  }
  if (isPgNode(value, "CASEEXPR")) {
    const args = value.fields.get("args");
    if (!Array.isArray(args) || args.length === 0) return false;
    for (const branch of args) {
      if (!isPgNode(branch, "CASEWHEN")) return false;
      if (!nodeEnforcesProof(branch.fields.get("result"), proofOid)) return false;
    }
    const defResult = value.fields.get("defresult");
    return defResult === null || nodeEnforcesProof(defResult, proofOid);
  }
  return false;
}

function isSoundSystemRestrictiveCeiling(
  pol: {
    readonly cmd: string;
    readonly qualTree: string | null;
    readonly withCheckTree: string | null;
    readonly referencedFunctions: readonly string[];
  },
  expectedProofFn: string,
  expectedProofOid: string | undefined,
  weakPinnedFns: ReadonlySet<string>,
): boolean {
  if (pol.referencedFunctions.some((fn) => weakPinnedFns.has(fn))) return false;
  const qualNode = parsePgNodeTree(pol.qualTree);
  const withCheckNode = pol.withCheckTree !== null ? parsePgNodeTree(pol.withCheckTree) : qualNode;

  const qualOk = nodeEnforcesProof(qualNode, expectedProofOid);
  const withCheckOk = nodeEnforcesProof(withCheckNode, expectedProofOid);

  // Confirm pg_depend matches when proof function is not satisfied by pure constant `false`.
  const pureDeny =
    pol.cmd === "a"
      ? isConstFalseNode(withCheckNode)
      : pol.cmd === "r" || pol.cmd === "d"
        ? isConstFalseNode(qualNode)
        : isConstFalseNode(qualNode) && isConstFalseNode(withCheckNode);
  if (pureDeny) return true;
  if (!pol.referencedFunctions.includes(expectedProofFn)) return false;

  if (pol.cmd === "a") return withCheckOk;
  if (pol.cmd === "r" || pol.cmd === "d") return qualOk;
  return qualOk && withCheckOk;
}

/**
 * Verifies a live PostgreSQL 18+ database carries the required `pgcanon`
 * bootstrap roles, session defaults, default ACLs, owner-only secret tables,
 * scope/audit functions, and (when enabled) `system_access_log` & `command_receipts`.
 */
export async function verifyKernelRuntimeContract(
  driverOrConn: PgDriver | PgConnection,
  options?: VerifyKernelContractOptions,
): Promise<VerifyKernelContractReport> {
  const s = assertCanonicalHelperSchema(options?.schema, "contract.schema");
  const ts = assertSqlIdentifier(options?.tableSchema ?? "public", "contract.tableSchema");
  const includeSystemTables = options?.includeSystemTables ?? true;
  const allowSearchOwnerBypassRls = options?.allowSearchOwnerBypassRls ?? true;
  const allowMigratorBypassRls = options?.allowMigratorBypassRls ?? true;
  const pinRoleSettings = options?.pinRoleSettings ?? true;
  const allowRuntimeTempTables = options?.allowRuntimeTempTables ?? false;
  const allowedRoleMembers = new Set(options?.allowedRoleMembers ?? []);

  const allowNonRepeatableSnapshot = options?.allowNonRepeatableSnapshot === true;
  const qts = sqlSchemaIdent(ts);

  const diagnostics: VerifyDiagnostic[] = [];
  const push = (
    code: string,
    object: string,
    message: string,
    remediationSql: string,
    category: "security" | "integrity" = "security",
  ): void => {
    diagnostics.push({ severity: "error", category, code, object, message, remediationSql });
  };

  await withCatalogSession(
    driverOrConn,
    async (conn) => {
      const verRes = await conn.query<{ readonly version_num: string }>(
        "SELECT pg_catalog.current_setting('server_version_num') AS version_num",
      );
      const verNum = Number.parseInt(verRes.rows[0]?.version_num ?? "0", 10);
      if (!Number.isFinite(verNum) || verNum < 180_000) {
        push(
          "KERNEL_PG_VERSION",
          "server:version",
          `pgcanon requires PostgreSQL 18+, found server_version_num=${verNum}`,
          "-- Upgrade cluster to PostgreSQL 18+",
          "integrity",
        );
        return;
      }

      const expectedRoles = [
        {
          name: "migrator",
          login: true,
          bypassRls: allowMigratorBypassRls,
          pinned: pinRoleSettings,
        },
        { name: "app_web", login: true, bypassRls: false, pinned: pinRoleSettings },
        { name: "app_worker", login: true, bypassRls: false, pinned: pinRoleSettings },
        { name: "invariant_owner", login: false, bypassRls: false, pinned: false },
        { name: "audit_writer", login: false, bypassRls: false, pinned: false },
        { name: "retention_owner", login: false, bypassRls: false, pinned: false },
        { name: "purge_owner", login: false, bypassRls: false, pinned: false },
        { name: "search_owner", login: false, bypassRls: allowSearchOwnerBypassRls, pinned: false },
      ] as const;

      const rolesRes = await conn.query<{
        readonly rolname: string;
        readonly rolcanlogin: string;
        readonly rolbypassrls: string;
        readonly rolsuper: string;
        readonly rolcreaterole: string;
        readonly rolreplication: string;
        readonly role_config: string | null;
        readonly db_config: string | null;
        readonly current_db: string;
      }>(
        `SELECT r.rolname,
              r.rolcanlogin::text AS rolcanlogin,
              r.rolbypassrls::text AS rolbypassrls,
              r.rolsuper::text AS rolsuper,
              r.rolcreaterole::text AS rolcreaterole,
              r.rolreplication::text AS rolreplication,
              s0.setconfig::text AS role_config,
              s1.setconfig::text AS db_config,
              pg_catalog.current_database() AS current_db
         FROM pg_catalog.pg_roles r
         LEFT JOIN pg_catalog.pg_db_role_setting s0
           ON s0.setrole = r.oid AND s0.setdatabase = 0
         LEFT JOIN pg_catalog.pg_db_role_setting s1
           ON s1.setrole = r.oid
          AND s1.setdatabase = (SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database())
        WHERE r.rolname = ANY($1::text[])`,
        [expectedRoles.map((r) => r.name)],
      );
      const liveRoles = new Map(rolesRes.rows.map((r) => [r.rolname, r]));
      for (const want of expectedRoles) {
        const have = liveRoles.get(want.name);
        if (have === undefined) {
          push(
            "KERNEL_MISSING_ROLE",
            `role:${want.name}`,
            `Required kernel role "${want.name}" is missing`,
            "-- Re-run emitKernelBootstrapSql()",
          );
          continue;
        }
        const login = parsePgBool(have.rolcanlogin);
        const bypassRls = parsePgBool(have.rolbypassrls);
        const isSuper = parsePgBool(have.rolsuper);
        const createRole = parsePgBool(have.rolcreaterole);
        const replication = parsePgBool(have.rolreplication);
        if (
          login !== want.login ||
          bypassRls !== want.bypassRls ||
          isSuper ||
          createRole ||
          replication
        ) {
          push(
            "KERNEL_ROLE_FLAGS",
            `role:${want.name}`,
            `Kernel role "${want.name}" flags mismatch (login=${login}, bypassrls=${bypassRls}, super=${isSuper})`,
            `ALTER ROLE ${want.name} WITH NOSUPERUSER NOCREATEROLE NOREPLICATION ${want.login ? "LOGIN" : "NOLOGIN"} ${want.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
          );
        }
        if (want.pinned) {
          // Per-database ALTER ROLE ... IN DATABASE ... SET overrides cluster-wide settings.
          const globalCfg = parseRoleConfig(have.role_config);
          const dbCfg = parseRoleConfig(have.db_config);
          const cfg: Readonly<Record<string, string>> = {
            ...globalCfg,
            ...dbCfg,
          };
          const qDb = quoteIdent(have.current_db);
          for (const spec of KERNEL_PINNED_ROLE_SETTINGS) {
            if (spec.role !== want.name) continue;
            const k = spec.param.toLowerCase();
            if (!matchesPinnedRoleSetting(spec, cfg[k])) {
              const hasDbOverride = dbCfg[k] !== undefined;
              const globalMatches = matchesPinnedRoleSetting(spec, globalCfg[k]);
              const remediation = hasDbOverride
                ? globalMatches
                  ? `ALTER ROLE ${want.name} IN DATABASE ${qDb} RESET ${spec.param};`
                  : `ALTER ROLE ${want.name} IN DATABASE ${qDb} RESET ${spec.param}; ALTER ROLE ${want.name} SET ${spec.param} = ${spec.valueSql};`
                : `ALTER ROLE ${want.name} SET ${spec.param} = ${spec.valueSql};`;
              push(
                "KERNEL_ROLE_SETTING",
                `role:${want.name}.${k}`,
                `Role "${want.name}" expected ${spec.param}=${spec.valueSql}, got ${JSON.stringify(cfg[k] ?? null)}${hasDbOverride ? ` (overridden in database "${have.current_db}")` : ""}`,
                remediation,
              );
            }
          }
        }
      }

      if (!allowRuntimeTempTables) {
        const tempPrivRes = await conn.query<{
          readonly public_temp: string;
          readonly web_temp: string;
          readonly worker_temp: string;
        }>(
          `SELECT pg_catalog.has_database_privilege('public', pg_catalog.current_database(), 'TEMP')::text AS public_temp,
                CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_web')
                  THEN pg_catalog.has_database_privilege('app_web', pg_catalog.current_database(), 'TEMP')::text
                  ELSE 'false' END AS web_temp,
                CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_worker')
                  THEN pg_catalog.has_database_privilege('app_worker', pg_catalog.current_database(), 'TEMP')::text
                  ELSE 'false' END AS worker_temp`,
        );
        const tRow = tempPrivRes.rows[0];
        if (parsePgBool(tRow?.public_temp ?? "f")) {
          push(
            "KERNEL_DATABASE_TEMP_GRANT",
            "database:temp:public",
            "Database grants TEMPORARY privilege to PUBLIC; pooled connections can create pg_temp tables that shadow real tables across tenant transactions",
            "DO $$ BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', pg_catalog.current_database()); END $$;",
          );
        }
        if (parsePgBool(tRow?.web_temp ?? "f")) {
          push(
            "KERNEL_DATABASE_TEMP_GRANT",
            "database:temp:app_web",
            "Runtime role app_web holds database TEMPORARY privilege; pg_temp tables can shadow real tables across pooled tenant transactions",
            "DO $$ BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, app_web', pg_catalog.current_database()); END $$;",
          );
        }
        if (parsePgBool(tRow?.worker_temp ?? "f")) {
          push(
            "KERNEL_DATABASE_TEMP_GRANT",
            "database:temp:app_worker",
            "Runtime role app_worker holds database TEMPORARY privilege; pg_temp tables can shadow real tables across pooled transactions",
            "DO $$ BEGIN EXECUTE pg_catalog.format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC, app_worker', pg_catalog.current_database()); END $$;",
          );
        }
      }

      const runtimeMembersRes = await conn.query<{
        readonly member: string;
        readonly granted: string;
      }>(
        `SELECT m.rolname AS member, g.rolname AS granted
         FROM pg_catalog.pg_auth_members am
         JOIN pg_catalog.pg_roles m ON m.oid = am.member
         JOIN pg_catalog.pg_roles g ON g.oid = am.roleid
        WHERE m.rolname IN ('app_web', 'app_worker')
        ORDER BY m.rolname, g.rolname`,
      );
      for (const row of runtimeMembersRes.rows) {
        push(
          "KERNEL_RUNTIME_ROLE_MEMBERSHIP",
          `role_membership:${row.member}->${row.granted}`,
          `Runtime role "${row.member}" must hold zero role memberships (member of "${row.granted}")`,
          `REVOKE ${sqlIdent(row.granted)} FROM ${sqlIdent(row.member)};`,
        );
      }

      // Tracked kernel roles (runtime roles, migrator, and definer owners) can NEVER be
      // allowlisted, and allowlisting an external managed-host admin role never exempts
      // roles that hold membership in it (even ADMIN-only WITH INHERIT FALSE, SET FALSE).
      const effectiveAllowedMembers = new Set(
        [...allowedRoleMembers].filter((r) => !KERNEL_TRACKED_ROLES.has(r)),
      );
      const secretOwnerMembersRes = await conn.query<{
        readonly member: string;
        readonly granted: string;
      }>(
        `SELECT r.rolname AS member, g.rolname AS granted
         FROM pg_catalog.pg_roles r
         JOIN pg_catalog.pg_roles g
           ON (
             g.rolname IN ('invariant_owner', 'audit_writer')
             OR (g.rolname IN ('migrator', 'search_owner') AND g.rolbypassrls)
           )
        WHERE NOT r.rolsuper
          AND r.rolname !~ '^pg_'
          AND r.oid <> g.oid
          AND pg_catalog.pg_has_role(r.oid, g.oid, 'MEMBER')
        ORDER BY r.rolname, g.rolname`,
      );
      for (const row of secretOwnerMembersRes.rows) {
        if (!effectiveAllowedMembers.has(row.member)) {
          push(
            "KERNEL_SECRET_OWNER_MEMBERSHIP",
            `role_membership:${row.member}->${row.granted}`,
            `Role "${row.member}" holds direct or transitive membership (including ADMIN-only membership) in privileged role "${row.granted}" (can acquire secret custody or BYPASSRLS)`,
            `REVOKE ${sqlIdent(row.granted)} FROM ${sqlIdent(row.member)};`,
          );
        }
      }

      const aclRes = await conn.query<{ readonly public_exec: string }>(
        `SELECT EXISTS (
         SELECT 1
           FROM pg_catalog.pg_default_acl d
           JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
           CROSS JOIN LATERAL pg_catalog.aclexplode(
             CASE WHEN pg_catalog.array_ndims(d.defaclacl) = 1 THEN d.defaclacl ELSE NULL::aclitem[] END
           ) a
          WHERE r.rolname = 'migrator'
            AND d.defaclobjtype = 'f'
            AND a.grantee = 0
            AND a.privilege_type = 'EXECUTE'
       )::text AS public_exec`,
      );
      const hasMigratorAclRes = await conn.query<{ readonly exists: string }>(
        `SELECT EXISTS (
         SELECT 1 FROM pg_catalog.pg_default_acl d
           JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
          WHERE r.rolname = 'migrator' AND d.defaclobjtype = 'f'
       )::text AS exists`,
      );
      if (
        !parsePgBool(hasMigratorAclRes.rows[0]?.exists ?? "f") ||
        parsePgBool(aclRes.rows[0]?.public_exec ?? "f")
      ) {
        push(
          "KERNEL_DEFAULT_ACL",
          "default_acl:migrator.functions",
          "Default privileges for migrator must revoke EXECUTE on functions from PUBLIC",
          "ALTER DEFAULT PRIVILEGES FOR ROLE migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
        );
      }

      const secretsRes = await conn.query<{
        readonly relname: string;
        readonly owner: string;
        readonly relrowsecurity: string;
        readonly relforcerowsecurity: string;
        readonly policy_count: string;
        readonly public_priv: string;
        readonly exposed_roles: string | null;
      }>(
        `SELECT c.relname,
              pg_catalog.pg_get_userbyid(c.relowner) AS owner,
              c.relrowsecurity::text AS relrowsecurity,
              c.relforcerowsecurity::text AS relforcerowsecurity,
              (SELECT count(*)::text FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid) AS policy_count,
              (
                EXISTS (
                  SELECT 1
                    FROM pg_catalog.aclexplode(
                      CASE WHEN pg_catalog.array_ndims(c.relacl) = 1 THEN c.relacl ELSE NULL::aclitem[] END
                    ) a
                   WHERE a.grantee = 0
                )
                OR EXISTS (
                  SELECT 1
                    FROM pg_catalog.pg_attribute pa
                   WHERE pa.attrelid = c.oid
                     AND pa.attnum > 0
                     AND NOT pa.attisdropped
                     AND pa.attacl IS NOT NULL
                     AND EXISTS (
                       SELECT 1
                         FROM pg_catalog.aclexplode(
                           CASE WHEN pg_catalog.array_ndims(pa.attacl) = 1 THEN pa.attacl ELSE NULL::aclitem[] END
                         ) ac
                        WHERE ac.grantee = 0
                     )
                )
              )::text AS public_priv,
              (
                SELECT pg_catalog.array_agg(DISTINCT r.rolname ORDER BY r.rolname)::text
                  FROM pg_catalog.pg_roles r
                 WHERE NOT r.rolsuper
                   AND r.rolname !~ '^pg_'
                   AND r.oid <> c.relowner
                   AND (
                     pg_catalog.has_table_privilege(
                       r.oid, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'
                     )
                     OR pg_catalog.has_any_column_privilege(
                       r.oid, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'
                     )
                   )
              ) AS exposed_roles
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1::text
          AND c.relname = ANY($2::text[])`,
        [s, ["_scope_secret", "_system_audit_secret"]],
      );
      const liveSecrets = new Map(secretsRes.rows.map((r) => [r.relname, r]));
      for (const [tbl, expectedOwner] of [
        ["_scope_secret", "invariant_owner"],
        ["_system_audit_secret", "audit_writer"],
      ] as const) {
        const row = liveSecrets.get(tbl);
        if (row === undefined) {
          push(
            "KERNEL_MISSING_SECRET_TABLE",
            `table:${s}.${tbl}`,
            `Missing owner-only secret table ${s}.${tbl}`,
            "-- Re-run emitKernelBootstrapSql()",
          );
        } else {
          const pubPriv = parsePgBool(row.public_priv);
          const rlsEnabled = parsePgBool(row.relrowsecurity);
          const rlsForced = parsePgBool(row.relforcerowsecurity);
          const policyCount = Number.parseInt(row.policy_count, 10);
          const exposedRoles = parsePgTextArray(row.exposed_roles).filter(
            (role) => !effectiveAllowedMembers.has(role),
          );
          if (row.owner !== expectedOwner || pubPriv || exposedRoles.length > 0) {
            push(
              "KERNEL_SECRET_TABLE_EXPOSED",
              `table:${s}.${tbl}`,
              `Secret table ${s}.${tbl} violated custody (owner=${row.owner}, public=${pubPriv}, exposedRoles=[${exposedRoles.join(", ")}])`,
              `ALTER TABLE ${s}.${tbl} OWNER TO ${expectedOwner}; REVOKE ALL ON TABLE ${s}.${tbl} FROM PUBLIC${exposedRoles.length > 0 ? `, ${exposedRoles.map(sqlIdent).join(", ")}` : ""};`,
            );
          }
          if (!rlsEnabled || rlsForced || policyCount !== 0) {
            push(
              "KERNEL_SECRET_TABLE_RLS",
              `table:${s}.${tbl}`,
              `Secret table ${s}.${tbl} must have non-forced RLS enabled with zero policies (rlsEnabled=${rlsEnabled}, rlsForced=${rlsForced}, policyCount=${policyCount}) so pg_read_all_data/pg_write_all_data holders see zero rows`,
              `ALTER TABLE ${s}.${tbl} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${s}.${tbl} NO FORCE ROW LEVEL SECURITY;`,
            );
          }
        }
      }

      const expectedFns: ExpectedBootstrapFunction[] = [
        {
          name: "scope_kind",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "current_tenant_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "current_user_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "current_actor_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "actor_role",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "invite_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "share_resource_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "system_actor",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "system_audit_id",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "canonical_instant",
          argTypes: "timestamp with time zone",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "sha256_hex",
          argTypes: "text",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: true,
          appWorkerExec: true,
        },
        {
          name: "forbid_mutation",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "rotate_scope_secrets",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "_rotate_web_scope_secret",
          argTypes: "",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "_rotate_system_audit_secret",
          argTypes: "",
          owner: "audit_writer",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "_web_scope_mac",
          argTypes: "",
          owner: "invariant_owner",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "_system_audit_mac",
          argTypes: "text, uuid, uuid, text",
          owner: "audit_writer",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: false,
        },
        {
          name: "web_scope_pinned",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: true,
        },
        {
          name: "web_scope_proven",
          argTypes: "",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: true,
          appWorkerExec: false,
        },
        {
          name: "system_entry_proven",
          argTypes: "",
          owner: "audit_writer",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: false,
          appWorkerExec: true,
        },
        {
          name: "system_scope_pinned",
          argTypes: "",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: true,
        },
        {
          name: "enter_guest",
          argTypes: "",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: true,
          appWorkerExec: false,
        },
        {
          name: "enter_actor",
          argTypes: "uuid",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: true,
          appWorkerExec: false,
        },
        {
          name: "enter_worker",
          argTypes: "text",
          owner: "migrator",
          securityDefiner: false,
          checkSearchPath: false,
          appWebExec: false,
          appWorkerExec: true,
        },
        {
          name: "issue_system_audit",
          argTypes: "uuid, text, text",
          owner: "audit_writer",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: false,
          appWorkerExec: true,
        },
        {
          name: "attach_system_audit",
          argTypes: "uuid, text, uuid, text",
          owner: "audit_writer",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: false,
          appWorkerExec: true,
        },
      ];
      if (includeSystemTables) {
        expectedFns.push(
          {
            name: "prune_system_access_log",
            argTypes: "integer",
            owner: "retention_owner",
            securityDefiner: true,
            checkSearchPath: true,
            appWebExec: false,
            appWorkerExec: true,
          },
          {
            name: "prune_command_receipts",
            argTypes: "integer",
            owner: "retention_owner",
            securityDefiner: true,
            checkSearchPath: true,
            appWebExec: false,
            appWorkerExec: true,
          },
        );
      }

      const fnRes = await conn.query<{
        readonly oid: string;
        readonly proname: string;
        readonly identity_args: string;
        readonly owner: string;
        readonly prosecdef: string;
        readonly proconfig: string | null;
        readonly public_exec: string;
        readonly web_exec: string;
        readonly worker_exec: string;
      }>(
        `SELECT p.oid::text AS oid,
              p.proname,
              pg_catalog.oidvectortypes(p.proargtypes) AS identity_args,
              pg_catalog.pg_get_userbyid(p.proowner) AS owner,
              p.prosecdef::text AS prosecdef,
              p.proconfig::text AS proconfig,
              pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')::text AS public_exec,
              pg_catalog.has_function_privilege('app_web', p.oid, 'EXECUTE')::text AS web_exec,
              pg_catalog.has_function_privilege('app_worker', p.oid, 'EXECUTE')::text AS worker_exec
         FROM pg_catalog.pg_proc p
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = $1::text`,
        [s],
      );
      const liveFns = new Map(fnRes.rows.map((f) => [`${f.proname}(${f.identity_args})`, f]));
      // Validate optional tenant/user entrypoints whenever present on the live database.
      for (const optionalEntry of [
        {
          name: "enter_user",
          argTypes: "uuid",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: true,
          appWorkerExec: false,
        },
        {
          name: "enter_tenant_user",
          argTypes: "uuid, uuid, text[]",
          owner: "invariant_owner",
          securityDefiner: true,
          checkSearchPath: true,
          appWebExec: true,
          appWorkerExec: false,
        },
      ] satisfies ExpectedBootstrapFunction[]) {
        if (liveFns.has(`${optionalEntry.name}(${optionalEntry.argTypes})`)) {
          expectedFns.push(optionalEntry);
        }
      }
      for (const want of expectedFns) {
        const sig = `${want.name}(${want.argTypes})`;
        const have = liveFns.get(sig);
        if (have === undefined) {
          push(
            "KERNEL_MISSING_FUNCTION",
            `function:${s}.${sig}`,
            `Required kernel function ${s}.${sig} is missing`,
            "-- Re-run emitKernelBootstrapSql()",
            "integrity",
          );
          continue;
        }
        const pubExec = parsePgBool(have.public_exec);
        const secDef = parsePgBool(have.prosecdef);
        const webExec = parsePgBool(have.web_exec);
        const workerExec = parsePgBool(have.worker_exec);
        if (pubExec) {
          push(
            "KERNEL_PUBLIC_EXECUTE",
            `function:${s}.${sig}`,
            `Kernel function ${s}.${sig} grants EXECUTE to PUBLIC`,
            `REVOKE ALL ON FUNCTION ${s}.${sig} FROM PUBLIC;`,
          );
        }
        if (have.owner !== want.owner || secDef !== want.securityDefiner) {
          push(
            "KERNEL_FUNCTION_SECURITY",
            `function:${s}.${sig}`,
            `Kernel function ${s}.${sig} expected owner=${want.owner}/secdef=${want.securityDefiner}, got owner=${have.owner}/secdef=${secDef}`,
            `ALTER FUNCTION ${s}.${sig} OWNER TO ${want.owner};`,
          );
        }
        if (want.checkSearchPath && !safeSearchPath(have.proconfig, s)) {
          push(
            "KERNEL_FUNCTION_SEARCH_PATH",
            `function:${s}.${sig}`,
            `SECURITY DEFINER function ${s}.${sig} has an unsafe search_path`,
            `ALTER FUNCTION ${s}.${sig} SET search_path = pg_catalog, ${s}, pg_temp;`,
          );
        }
        if (want.appWebExec !== undefined && webExec !== want.appWebExec) {
          push(
            "KERNEL_FUNCTION_GRANT",
            `function:${s}.${sig}:app_web`,
            `Kernel function ${s}.${sig} app_web EXECUTE expected ${want.appWebExec}, got ${webExec}`,
            `${want.appWebExec ? "GRANT" : "REVOKE"} EXECUTE ON FUNCTION ${s}.${sig} ${want.appWebExec ? "TO" : "FROM"} app_web;`,
          );
        }
        if (want.appWorkerExec !== undefined && workerExec !== want.appWorkerExec) {
          push(
            "KERNEL_FUNCTION_GRANT",
            `function:${s}.${sig}:app_worker`,
            `Kernel function ${s}.${sig} app_worker EXECUTE expected ${want.appWorkerExec}, got ${workerExec}`,
            `${want.appWorkerExec ? "GRANT" : "REVOKE"} EXECUTE ON FUNCTION ${s}.${sig} ${want.appWorkerExec ? "TO" : "FROM"} app_worker;`,
          );
        }
      }

      // Verify every schema holding a table explicitly granted to invariant_owner or
      // audit_writer also grants USAGE on that schema (required for custom-schema
      // tenant/user/member/actor entrypoints to resolve relations at runtime).
      const missingSchemaUsageRes = await conn.query<{
        readonly schema_name: string;
        readonly role_name: string;
      }>(
        `SELECT DISTINCT n.nspname AS schema_name, r.rolname AS role_name
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           JOIN pg_catalog.pg_roles r ON r.rolname IN ('invariant_owner', 'audit_writer')
          WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
            AND n.nspname !~ '^pg_toast'
            AND n.nspname !~ '^pg_temp_'
            AND c.relkind IN ('r', 'p', 'v', 'm')
            AND c.relowner <> r.oid
            AND EXISTS (
              SELECT 1
                FROM pg_catalog.aclexplode(
                  CASE WHEN pg_catalog.array_ndims(c.relacl) = 1 THEN c.relacl ELSE NULL::aclitem[] END
                ) a
               WHERE a.grantee = r.oid
                 AND a.privilege_type = 'SELECT'
            )
            AND NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
          ORDER BY n.nspname, r.rolname`,
      );
      for (const row of missingSchemaUsageRes.rows) {
        push(
          "KERNEL_MISSING_SCHEMA_USAGE",
          `schema:${row.schema_name}:${row.role_name}`,
          `Definer role "${row.role_name}" holds explicit table SELECT grants in schema "${row.schema_name}" but lacks USAGE on that schema; SECURITY DEFINER entry functions will fail with 42501`,
          `GRANT USAGE ON SCHEMA ${sqlSchemaIdent(row.schema_name)} TO ${row.role_name};`,
          "integrity",
        );
      }

      if (includeSystemTables) {
        const sysTblRes = await conn.query<{
          readonly relname: string;
          readonly relrowsecurity: string;
          readonly relforcerowsecurity: string;
          readonly public_priv: string;
        }>(
          `SELECT c.relname,
                c.relrowsecurity::text AS relrowsecurity,
                c.relforcerowsecurity::text AS relforcerowsecurity,
                EXISTS (
                  SELECT 1
                    FROM pg_catalog.aclexplode(
                      CASE WHEN pg_catalog.array_ndims(c.relacl) = 1 THEN c.relacl ELSE NULL::aclitem[] END
                    ) a
                   WHERE a.grantee = 0
                )::text AS public_priv
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = $1::text
            AND c.relname = ANY($2::text[])`,
          [ts, ["system_access_log", "command_receipts"]],
        );
        const liveSys = new Map(sysTblRes.rows.map((r) => [r.relname, r]));
        for (const tbl of ["system_access_log", "command_receipts"] as const) {
          const row = liveSys.get(tbl);
          if (row === undefined) {
            push(
              "KERNEL_MISSING_SYSTEM_TABLE",
              `table:${ts}.${tbl}`,
              `Required kernel table ${ts}.${tbl} is missing`,
              "-- Re-run emitKernelBootstrapSql()",
              "integrity",
            );
          } else {
            const rls = parsePgBool(row.relrowsecurity);
            const forced = parsePgBool(row.relforcerowsecurity);
            const pubPriv = parsePgBool(row.public_priv);
            if (!rls || !forced || pubPriv) {
              push(
                "KERNEL_SYSTEM_TABLE_RLS",
                `table:${ts}.${tbl}`,
                `Kernel table ${ts}.${tbl} must enforce FORCE RLS with zero PUBLIC grants`,
                `ALTER TABLE ${qts}.${tbl} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qts}.${tbl} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${qts}.${tbl} FROM PUBLIC;`,
              );
            }
          }
        }

        const sysPolRes = await conn.query<{
          readonly relname: string;
          readonly polname: string;
          readonly polpermissive: string;
          readonly polcmd: string;
          readonly roles: string | null;
          readonly qual_tree: string | null;
          readonly with_check_tree: string | null;
          readonly referenced_functions: string | null;
        }>(
          `SELECT c.relname,
                p.polname,
                p.polpermissive::text AS polpermissive,
                p.polcmd::text AS polcmd,
                (
                  SELECT pg_catalog.array_agg(
                    CASE WHEN r_oid = 0 THEN 'public' ELSE r.rolname END
                    ORDER BY CASE WHEN r_oid = 0 THEN 'public' ELSE r.rolname END
                  )::text
                    FROM unnest(p.polroles) AS r_oid
                    LEFT JOIN pg_catalog.pg_roles r ON r.oid = r_oid
                ) AS roles,
                p.polqual::text AS qual_tree,
                p.polwithcheck::text AS with_check_tree,
                (
                  SELECT pg_catalog.array_agg(DISTINCT pn.nspname || '.' || pr.proname ORDER BY pn.nspname || '.' || pr.proname)::text
                    FROM pg_catalog.pg_depend d
                    JOIN pg_catalog.pg_proc pr ON pr.oid = d.refobjid
                    JOIN pg_catalog.pg_namespace pn ON pn.oid = pr.pronamespace
                   WHERE d.classid = 'pg_catalog.pg_policy'::regclass
                     AND d.objid = p.oid
                     AND d.refclassid = 'pg_catalog.pg_proc'::regclass
                ) AS referenced_functions
           FROM pg_catalog.pg_policy p
           JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = $1::text
            AND c.relname = ANY($2::text[])`,
          [ts, ["system_access_log", "command_receipts"]],
        );
        const polsBySysTbl = new Map<
          string,
          {
            readonly permissive: boolean;
            readonly cmd: string;
            readonly roles: readonly string[];
            readonly qualTree: string | null;
            readonly withCheckTree: string | null;
            readonly referencedFunctions: readonly string[];
          }[]
        >();
        for (const row of sysPolRes.rows) {
          const list = polsBySysTbl.get(row.relname) ?? [];
          list.push({
            permissive: parsePgBool(row.polpermissive),
            cmd: row.polcmd,
            roles: parsePgTextArray(row.roles),
            qualTree: row.qual_tree,
            withCheckTree: row.with_check_tree,
            referencedFunctions: parsePgTextArray(row.referenced_functions),
          });
          polsBySysTbl.set(row.relname, list);
        }
        const weakPinnedFns = new Set([`${s}.web_scope_pinned`, `${s}.system_scope_pinned`]);
        const webProofOid = liveFns.get("web_scope_proven()")?.oid;
        const sysProofOid = liveFns.get("system_entry_proven()")?.oid;
        for (const tbl of ["system_access_log", "command_receipts"] as const) {
          if (!liveSys.has(tbl)) continue;
          const tblPols = polsBySysTbl.get(tbl) ?? [];
          if (!tblPols.some((p) => p.permissive)) {
            push(
              "KERNEL_SYSTEM_TABLE_RLS",
              `table:${ts}.${tbl}`,
              `Kernel table ${ts}.${tbl} has zero permissive RLS policies`,
              "-- Re-run emitKernelBootstrapSql() to restore RLS policies",
            );
          }
          const requiredCmds =
            tbl === "command_receipts" ? (["r", "a"] as const) : (["r", "a", "w", "d"] as const);
          for (const role of ["app_web", "app_worker"] as const) {
            const expectedProofFn =
              role === "app_web" ? `${s}.web_scope_proven` : `${s}.system_entry_proven`;
            const expectedProofOid = role === "app_web" ? webProofOid : sysProofOid;
            const roleRestrictive = tblPols.filter(
              (p) =>
                !p.permissive &&
                (p.roles.includes(role) || p.roles.includes("public")) &&
                isSoundSystemRestrictiveCeiling(
                  p,
                  expectedProofFn,
                  expectedProofOid,
                  weakPinnedFns,
                ),
            );
            const coversAll =
              roleRestrictive.some((p) => p.cmd === "*") ||
              requiredCmds.every((cmd) => roleRestrictive.some((p) => p.cmd === cmd));
            if (!coversAll) {
              push(
                "KERNEL_SYSTEM_TABLE_RLS",
                `policy:${ts}.${tbl}:${role}`,
                `Kernel table ${ts}.${tbl} is missing a proof-verified (or deny-all) AS RESTRICTIVE scope ceiling policy covering role "${role}"`,
                `-- Re-run emitKernelBootstrapSql() to restore AS RESTRICTIVE scope ceiling policy for ${role} on ${qts}.${tbl}`,
              );
            }
          }
        }

        const uqRes = await conn.query<{
          readonly def: string;
          readonly cols: string | null;
          readonly validated: string;
          readonly enforced: string;
        }>(
          `SELECT pg_catalog.pg_get_constraintdef(con.oid) AS def,
                (
                  SELECT pg_catalog.array_agg(a.attname ORDER BY u.ord)::text
                    FROM unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_catalog.pg_attribute a
                      ON a.attrelid = con.conrelid AND a.attnum = u.attnum
                ) AS cols,
                con.convalidated::text AS validated,
                con.conenforced::text AS enforced
           FROM pg_catalog.pg_constraint con
           JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = $1::text
            AND c.relname = 'command_receipts'
            AND con.conname = 'command_receipts_idempotency_unique'
            AND con.contype = 'u'`,
          [ts],
        );
        const uqRow = uqRes.rows[0];
        const def = uqRow?.def ?? "";
        const cols = parsePgTextArray(uqRow?.cols ?? null);
        const expectedReceiptCols = [
          "tenant_id",
          "scope_kind",
          "principal_key",
          "transition_name",
          "idempotency_key",
        ];
        const colsOk =
          cols.length === expectedReceiptCols.length &&
          expectedReceiptCols.every((c) => cols.includes(c));
        const validOk =
          uqRow !== undefined && parsePgBool(uqRow.validated) && parsePgBool(uqRow.enforced);
        if (!validOk || !colsOk || !/UNIQUE\s+NULLS\s+NOT\s+DISTINCT/i.test(def)) {
          push(
            "KERNEL_RECEIPT_UNIQUE",
            `constraint:${ts}.command_receipts_idempotency_unique`,
            `command_receipts_idempotency_unique must be a validated, enforced UNIQUE NULLS NOT DISTINCT over (${expectedReceiptCols.join(", ")}) (got cols=[${cols.join(", ")}], def=${JSON.stringify(def)})`,
            "-- Re-create command_receipts_idempotency_unique with NULLS NOT DISTINCT over all 5 identity columns",
            "integrity",
          );
        }

        const receiptColRes = await conn.query<{
          readonly attname: string;
          readonly pg_type: string;
          readonly attnotnull: string;
          readonly atthasdef: string;
          readonly attgenerated: string;
          readonly attidentity: string;
        }>(
          `SELECT a.attname,
                  pg_catalog.format_type(a.atttypid, a.atttypmod) AS pg_type,
                  a.attnotnull::text AS attnotnull,
                  a.atthasdef::text AS atthasdef,
                  a.attgenerated::text AS attgenerated,
                  a.attidentity::text AS attidentity
             FROM pg_catalog.pg_attribute a
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1::text
              AND c.relname = 'command_receipts'
              AND a.attnum > 0
              AND NOT a.attisdropped
            ORDER BY a.attnum`,
          [ts],
        );
        const receiptIssues = validateReceiptTableColumns(
          receiptColRes.rows.map((r) => ({
            name: r.attname,
            pgType: r.pg_type,
            notNull: parsePgBool(r.attnotnull),
            hasDefault: parsePgBool(r.atthasdef),
            generated: r.attgenerated !== "",
            identity: r.attidentity === "a" || r.attidentity === "d" ? r.attidentity : "",
          })),
        );
        for (const issue of receiptIssues) {
          push(
            "KERNEL_RECEIPT_COLUMN",
            `column:${ts}.command_receipts.${issue.column}`,
            `Kernel table ${ts}.command_receipts: ${issue.reason}`,
            `-- Re-run emitKernelBootstrapSql() to restore the command_receipts column contract on ${qts}.command_receipts`,
            "integrity",
          );
        }
      }
    },
    allowNonRepeatableSnapshot ? { allowNonRepeatableSnapshot: true } : undefined,
  );

  return { ok: diagnostics.length === 0, diagnostics };
}
