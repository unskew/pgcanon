/**
 * Core invariant: Self-contained, zero-extension PostgreSQL 15+ bootstrap DDL
 * (`emitBootstrapSql`) for any `pgcanon` application — emitting the full
 * role topology, session/timeout pinning, schema & default-ACL lockdown,
 * owner-only secret tables with nested SHA-256 keyed digests, secret rotation,
 * unforgeable scope accessors & proof verifiers, guest/actor/worker entrypoints,
 * rollback-proof 2-step system audit custody, canonical instant / SHA-256 /
 * append-only helpers, `system_access_log`, and `command_receipts`. Also exports
 * `verifyRuntimeContract` to verify live catalogs match the contract.
 */

import { PgCanonInvariantError } from "@pgcanon/core";
import {
  assertSqlIdentifier,
  CANONICAL_APP_SCHEMA,
  MAX_PG_IDENT_BYTES,
  MIN_SUPPORTED_PG_MAJOR,
  sha256Hex,
  UTF8,
} from "@pgcanon/core/internal";
import { quoteIdent } from "./catalog-types.js";

export interface BootstrapPasswords {
  readonly migrator?: string;
  readonly appWeb?: string;
  readonly appWorker?: string;
}

export interface BootstrapOptions {
  /** Schema holding `system_access_log` and `command_receipts` (default `"public"`). */
  readonly tableSchema?: string;
  /**
   * Optional passwords for the three `LOGIN` roles. When omitted (or empty),
   * `CREATE ROLE` emits no `PASSWORD` clause (for IAM/peer/cert or external
   * secret provisioning). Never falls back to hardcoded defaults.
   */
  readonly passwords?: BootstrapPasswords;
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
  /**
   * Manage ownership, `PUBLIC` revokes, and `migrator` `CREATE` on schema `public` (default
   * `true`). With `false`, the only change ever made to `public` is `USAGE` for the roles
   * that need a table named in these options, and only where they lack it.
   */
  readonly managePublicSchema?: boolean;
  /** Revoke database-level `TEMPORARY` privilege from `PUBLIC`, `app_web`, and `app_worker` (default `true`). */
  readonly manageDatabaseTempAcl?: boolean;
  /** Emit `CREATE ROLE` / `ALTER ROLE ... WITH ...` blocks (default `true`; `false` for pre-provisioned roles). */
  readonly createRoles?: boolean;
  /** Emit `ALTER ROLE ... SET` session and timeout pinning (default `true`). */
  readonly pinRoleSettings?: boolean;
}

export interface TenantEntrySqlOptions {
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

const SYSTEM_PIN_CLASS_ID = 1885823793; // 0x70676331 ('pgc1')
const WEB_PIN_CLASS_ID = 1885823794; // 0x70676332 ('pgc2')

const LOWER_UNQUOTED_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const UNQUOTED_KERNEL_SCHEMAS = new Set(["public", "app"]);
const DEFAULT_ENTRY_COLUMNS = new Set(["id", "tenant_id", "user_id", "role"]);
/** PostgreSQL 18 kwlist.h categories other than UNRESERVED_KEYWORD. A name must also work as a function name. */
const PG_RESTRICTED_KEYWORDS = new Set([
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
  "between",
  "bigint",
  "binary",
  "bit",
  "boolean",
  "both",
  "case",
  "cast",
  "char",
  "character",
  "check",
  "coalesce",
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
  "dec",
  "decimal",
  "default",
  "deferrable",
  "desc",
  "distinct",
  "do",
  "else",
  "end",
  "except",
  "exists",
  "extract",
  "false",
  "fetch",
  "float",
  "for",
  "foreign",
  "freeze",
  "from",
  "full",
  "grant",
  "greatest",
  "group",
  "grouping",
  "having",
  "ilike",
  "in",
  "initially",
  "inner",
  "inout",
  "int",
  "integer",
  "intersect",
  "interval",
  "into",
  "is",
  "isnull",
  "join",
  "json",
  "json_array",
  "json_arrayagg",
  "json_exists",
  "json_object",
  "json_objectagg",
  "json_query",
  "json_scalar",
  "json_serialize",
  "json_table",
  "json_value",
  "lateral",
  "leading",
  "least",
  "left",
  "like",
  "limit",
  "localtime",
  "localtimestamp",
  "merge_action",
  "national",
  "natural",
  "nchar",
  "none",
  "normalize",
  "not",
  "notnull",
  "null",
  "nullif",
  "numeric",
  "offset",
  "on",
  "only",
  "or",
  "order",
  "out",
  "outer",
  "overlaps",
  "overlay",
  "placing",
  "position",
  "precision",
  "primary",
  "real",
  "references",
  "returning",
  "right",
  "row",
  "select",
  "session_user",
  "setof",
  "similar",
  "smallint",
  "some",
  "substring",
  "symmetric",
  "system_user",
  "table",
  "tablesample",
  "then",
  "time",
  "timestamp",
  "to",
  "trailing",
  "treat",
  "trim",
  "true",
  "union",
  "unique",
  "user",
  "using",
  "values",
  "varchar",
  "variadic",
  "verbose",
  "when",
  "where",
  "window",
  "with",
  "xmlattributes",
  "xmlconcat",
  "xmlelement",
  "xmlexists",
  "xmlforest",
  "xmlnamespaces",
  "xmlparse",
  "xmlpi",
  "xmlroot",
  "xmlserialize",
  "xmltable",
]);

export function sqlSchemaIdent(ident: string): string {
  return UNQUOTED_KERNEL_SCHEMAS.has(ident) ? ident : `"${ident.replaceAll('"', '""')}"`;
}

export function sqlIdent(ident: string): string {
  return LOWER_UNQUOTED_IDENT_RE.test(ident) && !PG_RESTRICTED_KEYWORDS.has(ident)
    ? ident
    : quoteIdent(ident);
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

function selectDollarQuoteTag(body: string, prefix = "pgcanon_do"): string {
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(prefix)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENTIFIER",
      `Invalid dollar-quote tag prefix: ${JSON.stringify(prefix)}`,
    );
  }
  const lowerBody = body.toLowerCase();
  let tag = `$${prefix}$`;
  let suffix = 1;
  while (lowerBody.includes(tag.toLowerCase())) {
    tag = `$${prefix}_${suffix}$`;
    suffix += 1;
  }
  return tag;
}

function dollarQuoteDoBlock(lines: readonly string[], prefix = "pgcanon_do"): readonly string[] {
  const tag = selectDollarQuoteTag(lines.join("\n"), prefix);
  return [`DO ${tag}`, ...lines, `${tag};`];
}

function sqlLit(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function sqlPasswordLit(value: string): string {
  if (value.includes("\0")) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_PASSWORD",
      "Bootstrap role password must not contain NUL bytes",
    );
  }
  return `E'${value.replaceAll("\\", "\\\\").replaceAll("'", "''")}'`;
}

function assertQualifiedTable(value: string, label: string): string {
  const dot = value.indexOf(".");
  if (dot <= 0 || dot === value.length - 1 || value.indexOf(".", dot + 1) !== -1) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENTIFIER",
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
  const pwClause = password !== undefined ? ` PASSWORD ${sqlPasswordLit(password)}` : "";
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

/** `NOLOGIN` definer owners plus `migrator`: the roles bootstrap must be able to act as. */
const OWNER_ROLES = [
  "migrator",
  "invariant_owner",
  "audit_writer",
  "retention_owner",
  "purge_owner",
  "search_owner",
] as const;

/**
 * Creating a role does not let a non-superuser act as it: PostgreSQL 16+ grants the
 * creator only `ADMIN`, and 15 grants nothing. So let the bootstrap admin act as each
 * owner role. Runs on re-runs too, which repairs roles left by an earlier failed attempt.
 */
function ownerMembershipEnsureSql(): string {
  return [
    "  IF NOT (SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user) THEN",
    `    FOREACH _owner IN ARRAY ARRAY[${OWNER_ROLES.map(sqlLit).join(", ")}]::text[] LOOP`,
    // This setting arrived together with the per-grant SET/INHERIT options (16).
    "      IF current_setting('createrole_self_grant', true) IS NULL THEN",
    "        IF NOT pg_catalog.pg_has_role(_owner, 'MEMBER') THEN",
    "          EXECUTE pg_catalog.format('GRANT %I TO %I', _owner, current_user);",
    "        END IF;",
    "      ELSIF NOT (pg_catalog.pg_has_role(_owner, 'SET') AND pg_catalog.pg_has_role(_owner, 'USAGE')) THEN",
    "        EXECUTE pg_catalog.format('GRANT %I TO %I WITH INHERIT TRUE, SET TRUE', _owner, current_user);",
    "      END IF;",
    "    END LOOP;",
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

/** PL/pgSQL statement that adds a policy unless one with that name exists. */
function policyIfMissingSql(
  schema: string,
  table: string,
  name: string,
  policyBody: string,
): readonly string[] {
  return [
    `  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policies WHERE schemaname = ${sqlLit(schema)} AND tablename = ${sqlLit(table)} AND policyname = ${sqlLit(name)}) THEN`,
    `    CREATE POLICY ${sqlIdent(name)} ON ${sqlSchemaIdent(schema)}.${sqlTableIdent(table)} ${policyBody};`,
    "  END IF;",
  ];
}

function createPolicyIfNotExistsSql(
  schema: string,
  table: string,
  name: string,
  policyBody: string,
): string {
  return dollarQuoteDoBlock([
    "BEGIN",
    ...policyIfMissingSql(schema, table, name, policyBody),
    "END",
  ]).join("\n");
}

function splitQualified(fq: string): readonly [schema: string, name: string] {
  const dot = fq.indexOf(".");
  return [fq.slice(0, dot), fq.slice(dot + 1)];
}

/** PL/pgSQL that switches to `v_owner`, or says which membership the admin is missing. */
function becomeOwnerSql(object: string): readonly string[] {
  return [
    "  IF NOT pg_catalog.pg_has_role(session_user, v_owner, 'MEMBER') THEN",
    `    RAISE EXCEPTION 'pgcanon bootstrap must act as role %, which owns %, but % is not a member of it', pg_catalog.quote_ident(v_owner), ${sqlLit(object)}, pg_catalog.quote_ident(session_user)`,
    "      USING ERRCODE = '42501',",
    "            HINT = pg_catalog.format('Run GRANT %I TO %I, or run the bootstrap as a superuser.', v_owner, session_user);",
    "  END IF;",
    "  EXECUTE pg_catalog.format('SET ROLE %I', v_owner);",
  ];
}

/**
 * Runs `statements` as whichever role owns the application's table. Only the owner may
 * grant on a table or add a policy to it, and in a database that existed before pgcanon
 * that is rarely `migrator`. Leaves the session as `migrator`.
 */
function asTableOwnerSql(fq: string, statements: readonly string[]): string {
  const [schema, table] = splitQualified(fq);
  return dollarQuoteDoBlock([
    "DECLARE",
    "  v_owner name;",
    "  v_schema oid;",
    "  v_schema_owner name;",
    "BEGIN",
    "  SELECT pg_catalog.pg_get_userbyid(c.relowner), c.relnamespace, pg_catalog.pg_get_userbyid(n.nspowner)",
    "    INTO v_owner, v_schema, v_schema_owner",
    "    FROM pg_catalog.pg_class c",
    "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
    `   WHERE n.nspname = ${sqlLit(schema)} AND c.relname = ${sqlLit(table)};`,
    "  IF NOT FOUND THEN",
    `    RAISE EXCEPTION 'Table % does not exist', ${sqlLit(fq)}`,
    "      USING ERRCODE = '42P01', HINT = 'Create the application tables named in the bootstrap options first.';",
    "  END IF;",
    "  IF NOT pg_catalog.pg_has_role(session_user, v_owner, 'MEMBER') THEN",
    `    RAISE EXCEPTION 'pgcanon bootstrap must act as role %, which owns %, but % is not a member of it', pg_catalog.quote_ident(v_owner), ${sqlLit(`table ${fq}`)}, pg_catalog.quote_ident(session_user)`,
    "      USING ERRCODE = '42501',",
    "            HINT = pg_catalog.format('Run GRANT %I TO %I, or run the bootstrap as a superuser.', v_owner, session_user);",
    "  END IF;",
    "  IF NOT pg_catalog.has_schema_privilege(v_owner, v_schema, 'USAGE') THEN",
    "    IF NOT pg_catalog.pg_has_role(session_user, v_schema_owner, 'MEMBER') THEN",
    `      RAISE EXCEPTION 'pgcanon bootstrap must act as role %, which owns schema %, to grant USAGE to table owner %, but % is not a member of it', pg_catalog.quote_ident(v_schema_owner), ${sqlLit(schema)}, pg_catalog.quote_ident(v_owner), pg_catalog.quote_ident(session_user)`,
    "        USING ERRCODE = '42501',",
    "              HINT = pg_catalog.format('Run GRANT %I TO %I, or run the bootstrap as a superuser.', v_schema_owner, session_user);",
    "    END IF;",
    "    IF v_schema_owner = 'pg_database_owner' THEN",
    "      EXECUTE 'RESET ROLE';",
    "    ELSE",
    "      EXECUTE pg_catalog.format('SET ROLE %I', v_schema_owner);",
    "    END IF;",
    `    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', ${sqlLit(schema)}, v_owner);`,
    "    EXECUTE 'SET ROLE migrator';",
    "  END IF;",
    "  EXECUTE pg_catalog.format('SET ROLE %I', v_owner);",
    ...statements,
    "  EXECUTE 'SET ROLE migrator';",
    "END",
  ]).join("\n");
}

/**
 * Gives `roles` `USAGE` on a schema holding the application's tables, as the schema's
 * owner. `public` is granted only where it is missing: normally `PUBLIC` has it, or the
 * bootstrap manages the schema. Leaves the session as `migrator`.
 */
function schemaUsageSql(schema: string, roles: Iterable<string>): string {
  const names = [...roles].sort();
  const grant = `GRANT USAGE ON SCHEMA ${sqlSchemaIdent(schema)} TO ${names.join(", ")};`;
  const present = names
    .map((role) => `pg_catalog.has_schema_privilege('${role}', v_schema, 'USAGE')`)
    .join(" AND ");
  return dollarQuoteDoBlock([
    "DECLARE",
    `  v_schema oid := ${sqlLit(sqlSchemaIdent(schema))}::pg_catalog.regnamespace;`,
    "  v_owner name;",
    "BEGIN",
    ...(schema === "public" ? [`  IF ${present} THEN`, "    RETURN;", "  END IF;"] : []),
    "  SELECT pg_catalog.pg_get_userbyid(n.nspowner) INTO v_owner",
    "    FROM pg_catalog.pg_namespace n WHERE n.oid = v_schema;",
    ...becomeOwnerSql(`schema ${schema}`),
    `  ${grant}`,
    "  EXECUTE 'SET ROLE migrator';",
    "END",
  ]).join("\n");
}

/** One `schemaUsageSql` per schema that holds a named table, leaving out `exceptSchemas`. */
function tableSchemaUsageSql(
  tables: ReadonlyArray<readonly [fq: string | undefined, roles: readonly string[]]>,
  exceptSchemas: readonly string[],
): readonly string[] {
  const rolesBySchema = new Map<string, Set<string>>();
  for (const [fq, roles] of tables) {
    if (fq === undefined) continue;
    const [schema] = splitQualified(fq);
    if (exceptSchemas.includes(schema)) continue;
    const set = rolesBySchema.get(schema) ?? new Set<string>();
    for (const role of roles) set.add(role);
    rolesBySchema.set(schema, set);
  }
  return [...rolesBySchema.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([schema, roles]) => schemaUsageSql(schema, roles));
}

/** `SELECT` for a definer owner on an application table: the grant plus its RLS policy. */
function ownerSelectSql(
  fq: string,
  role: "invariant_owner" | "audit_writer",
  policySuffix: "invariant_select" | "audit_select",
): readonly string[] {
  const [schema, table] = splitQualified(fq);
  return [
    `  GRANT SELECT ON TABLE ${sqlQualifiedTable(fq)} TO ${role};`,
    ...policyIfMissingSql(
      schema,
      table,
      boundedBootstrapPolicyName(table, policySuffix),
      `AS PERMISSIVE FOR SELECT TO ${role} USING (true)`,
    ),
  ];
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
  const fnTag = selectDollarQuoteTag(createFnSql, "pgcanon_fn");
  return dollarQuoteDoBlock([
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
    `    EXECUTE ${fnTag}`,
    createFnSql,
    `    ${fnTag};`,
    "    RETURN;",
    "  END IF;",
    "  SELECT r.rolsuper INTO v_is_super FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;",
    "  IF v_is_super THEN",
    "    RESET ROLE;",
    `    EXECUTE ${fnTag}`,
    createFnSql,
    `    ${fnTag};`,
    "    EXECUTE 'SET ROLE migrator';",
    "  ELSE",
    "    IF v_owner <> 'migrator' THEN",
    "      RESET ROLE;",
    `      EXECUTE 'ALTER FUNCTION ${qualifiedSig} OWNER TO migrator';`,
    "      EXECUTE 'SET ROLE migrator';",
    "    END IF;",
    `    EXECUTE ${fnTag}`,
    createFnSql,
    `    ${fnTag};`,
    "    IF v_owner <> 'migrator' THEN",
    "      RESET ROLE;",
    `      EXECUTE 'GRANT CREATE ON SCHEMA ${schema} TO ${owner}';`,
    `      EXECUTE 'ALTER FUNCTION ${qualifiedSig} OWNER TO ${owner}';`,
    `      EXECUTE 'REVOKE CREATE ON SCHEMA ${schema} FROM ${owner}';`,
    "      EXECUTE 'SET ROLE migrator';",
    "    END IF;",
    "  END IF;",
    "END",
  ]).join("\n");
}

function seedSecretIfMissingSql(s: string, table: string, owner: string): string {
  return [
    // As the admin, not `migrator`: an existing `app` schema may belong to another role.
    "RESET ROLE;",
    `GRANT CREATE ON SCHEMA ${s} TO ${owner};`,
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
    `REVOKE CREATE ON SCHEMA ${s} FROM ${owner};`,
    "SET ROLE migrator;",
  ].join("\n");
}

export interface PinnedRoleSettingSpec {
  readonly role: "app_web" | "app_worker" | "migrator";
  readonly param: string;
  readonly valueSql: string;
  readonly canonical: string;
  readonly expected: string;
  readonly kind: "string" | "duration";
  /** Only pinned on servers with this capability (older servers reject the parameter). */
  readonly requires?: "transactionTimeout" | undefined;
}

export const KERNEL_PINNED_ROLE_SETTINGS: readonly PinnedRoleSettingSpec[] = [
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
    requires: "transactionTimeout",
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
    requires: "transactionTimeout",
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

export function matchesPinnedRoleSetting(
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
  passwords: BootstrapPasswords,
  searchBypass: boolean,
  createRoles: boolean,
  pinRoleSettings: boolean,
  rotatePasswords: boolean,
): string {
  const searchFlags = searchBypass ? "NOLOGIN BYPASSRLS" : "NOLOGIN NOBYPASSRLS";
  const parts = [
    "-- ---------------------------------------------------------------------------",
    "-- 1. Role Topology & Session/Timeout Pinning",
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
      ...dollarQuoteDoBlock([
        "DECLARE",
        "  _owner text;",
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
        ownerMembershipEnsureSql(),
        "END",
      ]),
    );
  } else {
    parts.push(
      "-- Skipped CREATE/ALTER ROLE flags (createRoles=false; expecting pre-provisioned roles).",
    );
    if (pinRoleSettings) {
      parts.push(
        ...dollarQuoteDoBlock([
          "BEGIN",
          "  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('pgcanon:bootstrap:roles', 0));",
          "END",
        ]),
      );
    }
  }
  if (pinRoleSettings) {
    parts.push(
      "",
      ...dollarQuoteDoBlock([
        "DECLARE",
        "  _attempt integer;",
        "BEGIN",
        ...KERNEL_PINNED_ROLE_SETTINGS.map(({ role, param, valueSql, canonical, requires }) => {
          const ensureSql = roleSettingEnsureSql(role, param, valueSql, canonical);
          // Decided by the server at run time, so emitted SQL is identical for every major.
          return requires === undefined
            ? ensureSql
            : `  IF current_setting('${param}', true) IS NOT NULL THEN\n${ensureSql}\n  END IF;`;
        }),
        "END",
      ]),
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
    // Preserve USAGE for non-superuser owners of pre-existing relations in this schema
    // so revoking PUBLIC USAGE never locks an existing table owner out of its own tables
    // (or breaks subsequent asTableOwnerSql steps).
    ...dollarQuoteDoBlock([
      "DECLARE",
      "  v_owner name;",
      "BEGIN",
      "  FOR v_owner IN",
      "    SELECT DISTINCT r.rolname",
      "      FROM pg_catalog.pg_class c",
      "      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      "      JOIN pg_catalog.pg_roles r ON r.oid = c.relowner",
      `     WHERE n.nspname = ${sqlLit(schema)}`,
      "       AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')",
      "       AND NOT r.rolsuper",
      "       AND NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')",
      "     ORDER BY r.rolname",
      "  LOOP",
      `    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %I TO %I', ${sqlLit(schema)}, v_owner);`,
      "  END LOOP;",
      "END",
    ]),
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
  const tempAclBlock = manageDatabaseTempAcl
    ? [
        "",
        "-- Prevent pooled runtime connections from creating session-scoped pg_temp tables",
        "-- that shadow real relations across tenant transactions (migrator retains TEMP for DDL backfills).",
        ...dollarQuoteDoBlock([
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
        ]),
      ]
    : ["", "-- Skipping database TEMPORARY ACL revocation (manageDatabaseTempAcl=false)."];
  return [
    "-- ---------------------------------------------------------------------------",
    "-- 2. Schema Hygiene, Database TEMP Lockdown & Default Function EXECUTE Lockdown",
    "-- ---------------------------------------------------------------------------",
    ...schemaBlocks,
    ...tempAclBlock,
    "",
    ...OWNER_ROLES.map(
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

/**
 * `0.1.0` created both tables with `DEFAULT uuidv7()`, which `CREATE TABLE IF NOT EXISTS`
 * keeps on a re-run, so `pgcanon diff` against a fresh bootstrap would report drift forever.
 * Only that default is replaced, never one the application chose.
 */
function replaceUuidv7IdDefaultsSql(qts: string): readonly string[] {
  return dollarQuoteDoBlock([
    "DECLARE",
    "  _table regclass;",
    "BEGIN",
    "  FOR _table IN",
    "    SELECT d.adrelid",
    "      FROM pg_catalog.pg_attrdef d",
    "      JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum",
    "     WHERE a.attname = 'id'",
    `       AND d.adrelid IN (${sqlLit(`${qts}.system_access_log`)}::regclass, ${sqlLit(`${qts}.command_receipts`)}::regclass)`,
    "       AND pg_catalog.pg_get_expr(d.adbin, d.adrelid) IN ('uuidv7()', 'pg_catalog.uuidv7()')",
    "  LOOP",
    "    EXECUTE pg_catalog.format('ALTER TABLE %s ALTER COLUMN id SET DEFAULT pg_catalog.gen_random_uuid()', _table);",
    "  END LOOP;",
    "END",
  ]);
}

/** Columns pgcanon reads or writes, as `format_type` prints them. */
const SYSTEM_TABLE_COLUMNS: ReadonlyArray<
  readonly [table: string, columns: Readonly<Record<string, string>>]
> = [
  [
    "system_access_log",
    {
      tenant_id: "uuid",
      id: "uuid",
      xid: "xid8",
      actor: "text",
      reason: "text",
      entered_at: "timestamp with time zone",
    },
  ],
  [
    "command_receipts",
    {
      tenant_id: "uuid",
      id: "uuid",
      scope_kind: "text",
      principal_key: "text",
      operation: "text",
      idempotency_key: "text",
      command_fingerprint: "text",
      fingerprint_version: "integer",
      outcome_schema_version: "integer",
      outcome_json: "jsonb",
      created_at: "timestamp with time zone",
    },
  ],
];

/**
 * Stops before anything is created when the application already has a relation with the
 * name of a system table. `CREATE TABLE IF NOT EXISTS` would skip it, and the statements
 * after it would fail with an unrelated error or change the application's table.
 */
function refuseForeignSystemTablesSql(ts: string): string {
  const expected = SYSTEM_TABLE_COLUMNS.flatMap(([table, columns]) =>
    Object.entries(columns).map(
      ([column, type]) => `(${sqlLit(table)}, ${sqlLit(column)}, ${sqlLit(type)})`,
    ),
  );
  const schemaLit = sqlLit(ts);
  const schemaHintLit = sqlLit(
    `Put the pgcanon tables in another schema: pgcanon bootstrap --table-schema ${ts === CANONICAL_APP_SCHEMA ? "<name>" : CANONICAL_APP_SCHEMA}, or tableSchema in emitBootstrapSql.`,
  );
  const schemaIdentLit = sqlLit(sqlSchemaIdent(ts));
  return [
    "-- Refuse a table of the application's own that has the name of a pgcanon system table.",
    ...dollarQuoteDoBlock([
      "DECLARE",
      "  v_found record;",
      "BEGIN",
      "  SELECT c.relname, c.relkind::text AS relkind",
      "    INTO v_found",
      "    FROM pg_catalog.pg_class c",
      "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      `   WHERE n.nspname = ${schemaLit}`,
      "     AND c.relname IN ('system_access_log', 'command_receipts')",
      "     AND c.relkind <> 'r'",
      "   ORDER BY c.relname DESC",
      "   LIMIT 1;",
      "  IF FOUND THEN",
      `    RAISE EXCEPTION '%.% already exists and is not a regular table (relkind=%)', ${schemaIdentLit}, v_found.relname, v_found.relkind`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  SELECT c.relname, pg_catalog.string_agg(e.col, ', ' ORDER BY e.col) AS missing",
      "    INTO v_found",
      `    FROM (VALUES ${expected.join(", ")}) AS e(tbl, col, typ)`,
      "    JOIN pg_catalog.pg_class c ON c.relname = e.tbl",
      "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      `   WHERE n.nspname = ${schemaLit}`,
      "     AND NOT EXISTS (",
      "       SELECT 1 FROM pg_catalog.pg_attribute a",
      "        WHERE a.attrelid = c.oid AND a.attname = e.col AND NOT a.attisdropped",
      "          AND pg_catalog.format_type(a.atttypid, a.atttypmod) = e.typ)",
      "   GROUP BY c.relname",
      "   ORDER BY c.relname DESC",
      "   LIMIT 1;",
      "  IF FOUND THEN",
      `    RAISE EXCEPTION '%.% already exists and is not a pgcanon table (missing or different columns: %)', ${schemaIdentLit}, v_found.relname, v_found.missing`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  SELECT c.relname, pg_catalog.string_agg(a.attname, ', ' ORDER BY a.attname) AS bad_cols",
      "    INTO v_found",
      "    FROM pg_catalog.pg_class c",
      "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      "    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid",
      `   WHERE n.nspname = ${schemaLit}`,
      "     AND c.relname IN ('system_access_log', 'command_receipts')",
      "     AND a.attnum > 0",
      "     AND NOT a.attisdropped",
      "     AND a.attnotnull",
      "     AND NOT a.atthasdef",
      "     AND a.attidentity = ''",
      "     AND a.attgenerated = ''",
      "     AND NOT EXISTS (",
      `       SELECT 1 FROM (VALUES ${expected.join(", ")}) AS e(tbl, col, typ)`,
      "        WHERE e.tbl = c.relname AND e.col = a.attname)",
      "   GROUP BY c.relname",
      "   ORDER BY c.relname DESC",
      "   LIMIT 1;",
      "  IF FOUND THEN",
      `    RAISE EXCEPTION '%.% already exists and is not a pgcanon table (unexpected NOT NULL column(s) without default: %)', ${schemaIdentLit}, v_found.relname, v_found.bad_cols`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  SELECT c.relname",
      "    INTO v_found",
      "    FROM pg_catalog.pg_class c",
      "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      "    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attname = 'id' AND NOT a.attisdropped",
      `   WHERE n.nspname = ${schemaLit}`,
      "     AND c.relname IN ('system_access_log', 'command_receipts')",
      "     AND a.attnotnull",
      "     AND NOT a.atthasdef",
      "     AND a.attidentity = ''",
      "     AND a.attgenerated = ''",
      "   ORDER BY c.relname DESC",
      "   LIMIT 1;",
      "  IF FOUND THEN",
      `    RAISE EXCEPTION '%.% already exists and is not a pgcanon table (required id column is NOT NULL without default/identity)', ${schemaIdentLit}, v_found.relname`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  IF EXISTS (",
      "    SELECT 1",
      "      FROM pg_catalog.pg_class c",
      "      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      "      JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attname = 'principal_key' AND NOT a.attisdropped",
      `     WHERE n.nspname = ${schemaLit}`,
      "       AND c.relname = 'command_receipts'",
      "       AND a.attnotnull",
      "  ) THEN",
      `    RAISE EXCEPTION '%.command_receipts already exists and is not a pgcanon table (principal_key must allow NULL for shared-scope receipts)', ${schemaIdentLit}`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  SELECT c.relname",
      "    INTO v_found",
      "    FROM pg_catalog.pg_class c",
      "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      `   WHERE n.nspname = ${schemaLit}`,
      "     AND c.relname IN ('system_access_log', 'command_receipts')",
      "     AND NOT EXISTS (",
      "       SELECT 1",
      "         FROM pg_catalog.pg_constraint con",
      "         JOIN pg_catalog.pg_index i ON i.indexrelid = con.conindid",
      "        WHERE con.conrelid = c.oid",
      "          AND con.contype = 'p'",
      "          AND con.convalidated",
      "          AND i.indisvalid",
      "          AND i.indisready",
      "          AND i.indimmediate",
      "          AND i.indpred IS NULL",
      "          AND i.indexprs IS NULL",
      "          AND (",
      '            SELECT pg_catalog.array_agg(a.attname::text ORDER BY a.attname::text COLLATE "C")',
      "              FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)",
      "              JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum",
      "             WHERE k.ord <= i.indnkeyatts",
      "          ) = ARRAY['id', 'tenant_id']::text[]",
      "     )",
      "   ORDER BY c.relname DESC",
      "   LIMIT 1;",
      "  IF FOUND THEN",
      `    RAISE EXCEPTION '%.% already exists and is not a pgcanon table (missing valid PRIMARY KEY on (tenant_id, id))', ${schemaIdentLit}, v_found.relname`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "  IF EXISTS (",
      "    SELECT 1",
      "      FROM pg_catalog.pg_class c",
      "      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
      `     WHERE n.nspname = ${schemaLit}`,
      "       AND c.relname = 'command_receipts'",
      "       AND NOT EXISTS (",
      "         SELECT 1",
      "           FROM pg_catalog.pg_constraint con",
      "           JOIN pg_catalog.pg_index i ON i.indexrelid = con.conindid",
      "          WHERE con.conrelid = c.oid",
      "            AND con.contype = 'u'",
      "            AND con.conname = 'command_receipts_idempotency_unique'",
      "            AND con.convalidated",
      "            AND i.indisvalid",
      "            AND i.indisready",
      "            AND i.indimmediate",
      "            AND i.indnullsnotdistinct",
      "            AND i.indpred IS NULL",
      "            AND i.indexprs IS NULL",
      "            AND (",
      '              SELECT pg_catalog.array_agg(a.attname::text ORDER BY a.attname::text COLLATE "C")',
      "                FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)",
      "                JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum",
      "               WHERE k.ord <= i.indnkeyatts",
      "            ) = ARRAY['idempotency_key', 'operation', 'principal_key', 'scope_kind', 'tenant_id']::text[]",
      "       )",
      "  ) THEN",
      `    RAISE EXCEPTION '%.command_receipts already exists and is not a pgcanon table (missing valid command_receipts_idempotency_unique UNIQUE NULLS NOT DISTINCT constraint on (tenant_id, scope_kind, principal_key, operation, idempotency_key))', ${schemaIdentLit}`,
      "      USING ERRCODE = '42P07',",
      `            HINT = ${schemaHintLit};`,
      "  END IF;",
      "END",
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
    ...(tenantsTable !== undefined
      ? [
          // `migrator` owns both tables, and their foreign keys point at the tenants table.
          ...tableSchemaUsageSql([[tenantsTable, ["migrator"]]], [s, ts]),
          asTableOwnerSql(tenantsTable, [
            `  IF NOT pg_catalog.has_table_privilege('migrator', ${sqlLit(qTenantsTable ?? "")}, 'REFERENCES') THEN`,
            `    GRANT REFERENCES ON TABLE ${qTenantsTable} TO migrator;`,
            "  END IF;",
          ]),
          "",
        ]
      : []),
    `CREATE TABLE IF NOT EXISTS ${qts}.system_access_log (`,
    `  tenant_id uuid NOT NULL${tenantFk}`,
    "  id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),",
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
    "  id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),",
    "  scope_kind text NOT NULL",
    "    CONSTRAINT command_receipts_scope_kind_check CHECK (scope_kind IN ('tenant', 'system')),",
    "  principal_key text",
    "    CONSTRAINT command_receipts_principal_nonempty CHECK (principal_key IS NULL OR pg_catalog.btrim(principal_key) <> ''),",
    "  operation text NOT NULL",
    "    CONSTRAINT command_receipts_operation_nonempty CHECK (pg_catalog.btrim(operation) <> ''),",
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
    "    tenant_id, scope_kind, principal_key, operation, idempotency_key",
    "  )",
    ");",
    `CREATE INDEX IF NOT EXISTS idx_command_receipts_created_at ON ${qts}.command_receipts (created_at, id);`,
    `COMMENT ON TABLE ${qts}.command_receipts IS 'pgcanon:scope=tenant lifecycle=appendOnlyWithRetention minAgeDays=30';`,
    "",
    ...replaceUuidv7IdDefaultsSql(qts),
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

/**
 * Up to 0.2.2, a tenants or actors table in a schema of its own left `enter_worker` owned by
 * the admin that ran the bootstrap, and `migrator` cannot replace a function it does not own.
 */
function repairEnterWorkerOwnerSql(s: string): string {
  return dollarQuoteDoBlock([
    "BEGIN",
    "  IF EXISTS (",
    "    SELECT 1 FROM pg_catalog.pg_proc p",
    `     WHERE p.oid = pg_catalog.to_regprocedure('${s}.enter_worker(text)')`,
    "       AND pg_catalog.pg_get_userbyid(p.proowner) <> 'migrator'",
    "  ) THEN",
    "    RESET ROLE;",
    `    ALTER FUNCTION ${s}.enter_worker(text) OWNER TO migrator;`,
    "    SET ROLE migrator;",
    "  END IF;",
    "END",
  ]).join("\n");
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

  const schemaGrants = tableSchemaUsageSql(
    [
      [tenantsTable, ["invariant_owner", "audit_writer"]],
      [actorsTable, ["invariant_owner"]],
    ],
    [s, ts],
  );

  return [
    "-- ---------------------------------------------------------------------------",
    "-- 6. World/Guest/Actor, Worker & Rollback-Proof System Entry Functions",
    "-- ---------------------------------------------------------------------------",
    ...(schemaGrants.length > 0 ? [...schemaGrants, ""] : []),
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
    repairEnterWorkerOwnerSql(s),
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
    "RESET ROLE;",
    `GRANT CREATE ON SCHEMA ${s} TO ${definerRoles};`,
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
    `REVOKE CREATE ON SCHEMA ${s} FROM ${definerRoles};`,
  ].join("\n");
}

/**
 * Emits self-contained, zero-extension PostgreSQL 15+ bootstrap SQL for any
 * `pgcanon` application. Run as cluster admin on a fresh database before
 * applying domain migrations.
 */
export function emitBootstrapSql(options?: BootstrapOptions): string {
  const s = CANONICAL_APP_SCHEMA;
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
  const passwords: BootstrapPasswords = {
    ...(migratorPw !== undefined ? { migrator: migratorPw } : {}),
    ...(appWebPw !== undefined ? { appWeb: appWebPw } : {}),
    ...(appWorkerPw !== undefined ? { appWorker: appWorkerPw } : {}),
  };

  const parts = [
    "-- pgcanon kernel bootstrap SQL (PostgreSQL 15+, zero extensions)",
    "-- Execute as cluster admin before applying application migrations.",
    "",
    ...dollarQuoteDoBlock([
      "BEGIN",
      `  IF current_setting('server_version_num')::int < ${MIN_SUPPORTED_PG_MAJOR}0000 THEN`,
      `    RAISE EXCEPTION 'pgcanon requires PostgreSQL ${MIN_SUPPORTED_PG_MAJOR}+, found %', current_setting('server_version');`,
      "  END IF;",
      "END",
    ]),
    "",
    ...(includeSystemTables ? [refuseForeignSystemTablesSql(ts), ""] : []),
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
  const s = CANONICAL_APP_SCHEMA;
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
  const memberTenantCol = assertSqlIdentifier(
    options.memberTenantIdColumn ?? "tenant_id",
    "tenantEntry.memberTenantIdColumn",
  );
  const memberUserCol = assertSqlIdentifier(
    options.memberUserIdColumn ?? "user_id",
    "tenantEntry.memberUserIdColumn",
  );
  const memberTenantColSql = sqlEntryColIdent(memberTenantCol);
  const memberUserColSql = sqlEntryColIdent(memberUserCol);
  const memberRoleColSql = sqlEntryColIdent(
    assertSqlIdentifier(options.memberRoleColumn ?? "role", "tenantEntry.memberRoleColumn"),
  );

  const parts: string[] = [
    "-- pgcanon tenant/user scope entrypoints (PostgreSQL 15+, zero extensions)",
    "-- Execute after domain users/tenants/members tables exist.",
    "",
  ];

  if (membersTable !== undefined) {
    const [membersSchema, membersName] = splitQualified(membersTable);
    parts.push(
      "-- Preflight: membership table must enforce uniqueness on (tenant_id, user_id).",
      ...dollarQuoteDoBlock([
        "DECLARE",
        "  v_members_oid oid;",
        "BEGIN",
        "  SELECT c.oid",
        "    INTO v_members_oid",
        "    FROM pg_catalog.pg_class c",
        "    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace",
        `   WHERE n.nspname = ${sqlLit(membersSchema)} AND c.relname = ${sqlLit(membersName)};`,
        "  IF NOT FOUND THEN",
        `    RAISE EXCEPTION 'Table % does not exist', ${sqlLit(membersTable)}`,
        "      USING ERRCODE = '42P01', HINT = 'Create the application tables named in the bootstrap options first.';",
        "  END IF;",
        "  IF NOT EXISTS (",
        "    SELECT 1",
        "      FROM pg_catalog.pg_index i",
        "     WHERE i.indrelid = v_members_oid",
        "       AND i.indisunique",
        "       AND i.indisvalid",
        "       AND i.indisready",
        "       AND i.indimmediate",
        "       AND i.indpred IS NULL",
        "       AND i.indexprs IS NULL",
        "       -- Unique on one of the two columns is unique on both.",
        "       AND (",
        "         SELECT pg_catalog.array_agg(a.attname::text)",
        "           FROM pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)",
        "           JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum",
        "          WHERE k.ord <= i.indnkeyatts",
        `       ) <@ ARRAY[${sqlLit(memberTenantCol)}, ${sqlLit(memberUserCol)}]::text[]`,
        "  ) THEN",
        `    RAISE EXCEPTION 'Membership table % must have a valid, non-partial UNIQUE constraint or index on (%, %) so enter_tenant_user cannot resolve an ambiguous role', ${sqlLit(membersTable)}, ${sqlLit(memberTenantCol)}, ${sqlLit(memberUserCol)}`,
        "      USING ERRCODE = '42P16',",
        `            HINT = ${sqlLit(`Add PRIMARY KEY (${memberTenantCol}, ${memberUserCol}) or UNIQUE (${memberTenantCol}, ${memberUserCol}) to ${membersTable}.`)};`,
        "  END IF;",
        "END",
      ]),
      "",
    );
  }

  parts.push("SET ROLE migrator;", "");

  // The SECURITY DEFINER entry functions read these tables as their own owner role.
  const schemaGrants = tableSchemaUsageSql(
    [
      [tenantsTable, ["invariant_owner", "audit_writer"]],
      [actorsTable, ["invariant_owner"]],
      [usersTable, ["invariant_owner"]],
      [membersTable, ["invariant_owner"]],
    ],
    [s],
  );
  if (schemaGrants.length > 0) parts.push(...schemaGrants, "");

  if (tenantsTable !== undefined) {
    parts.push(
      asTableOwnerSql(tenantsTable, [
        ...ownerSelectSql(tenantsTable, "invariant_owner", "invariant_select"),
        ...ownerSelectSql(tenantsTable, "audit_writer", "audit_select"),
      ]),
      "",
    );
  }

  if (actorsTable !== undefined) {
    parts.push(
      asTableOwnerSql(
        actorsTable,
        ownerSelectSql(actorsTable, "invariant_owner", "invariant_select"),
      ),
      "",
    );
  }

  if (usersTable !== undefined) {
    const qUsers = sqlQualifiedTable(usersTable);
    parts.push(
      asTableOwnerSql(
        usersTable,
        ownerSelectSql(usersTable, "invariant_owner", "invariant_select"),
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
    const qMembers = sqlQualifiedTable(membersTable);
    parts.push(
      asTableOwnerSql(
        membersTable,
        ownerSelectSql(membersTable, "invariant_owner", "invariant_select"),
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
          "  BEGIN",
          `    SELECT tm.${memberRoleColSql}`,
          "      INTO STRICT v_role",
          `      FROM ${qMembers} tm`,
          `     WHERE tm.${memberTenantColSql} = enter_tenant_user.p_tenant_id`,
          `       AND tm.${memberUserColSql} = enter_tenant_user.p_user_id;`,
          "  EXCEPTION",
          "    WHEN no_data_found THEN",
          "      RAISE EXCEPTION 'Tenant not found' USING ERRCODE = 'P0002';",
          "  END;",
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

  parts.push("RESET ROLE;");
  if (usersTable !== undefined || membersTable !== undefined) {
    parts.push(`GRANT CREATE ON SCHEMA ${s} TO invariant_owner;`);
  }
  parts.push("");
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
    parts.push("", `REVOKE CREATE ON SCHEMA ${s} FROM invariant_owner;`);
  }
  parts.push("");
  return parts.join("\n");
}
