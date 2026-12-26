/**
 * Core invariant: Live PostgreSQL 15+ runtime bootstrap contract verifier
 * (`verifyRuntimeContract` / `verifyRuntimeContractOnConn`), including
 * `pg_node_tree` AST verification for proof-pinned restrictive RLS ceilings.
 */

import {
  isPgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type VerifyDiagnostic,
} from "@pgcanon/core";
import {
  assertSqlIdentifier,
  CANONICAL_APP_SCHEMA,
  DEFAULT_TRACKED_ROLES,
  MIN_SUPPORTED_PG_MAJOR,
  type PgServerCapabilities,
  readPgCapabilities,
  validateReceiptTableColumns,
} from "@pgcanon/core/internal";
import {
  KERNEL_PINNED_ROLE_SETTINGS,
  matchesPinnedRoleSetting,
  sqlIdent,
  sqlSchemaIdent,
} from "./bootstrap-sql.js";
import { type CatalogSessionRoleFacts, withCatalogSession } from "./catalog-introspect-raw.js";
import { parsePgBool, parsePgTextArray, qualifiedNameSql, quoteIdent } from "./catalog-types.js";
import { parsePinnedSearchPath, searchesTempLast } from "./search-path.js";

export interface VerifyRuntimeContractOptions {
  readonly tableSchema?: string;
  readonly includeSystemTables?: boolean;
  /** Expect `search_owner` to have `BYPASSRLS` (default `true`; set `false` when provisioned with `--no-search-bypass-rls`). */
  readonly expectSearchOwnerBypassRls?: boolean;
  /** Expect `migrator` to have `BYPASSRLS` (default `true`; set `false` on managed hosts forbidding `BYPASSRLS`). */
  readonly expectMigratorBypassRls?: boolean;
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

export interface VerifyRuntimeContractReport {
  readonly ok: boolean;
  readonly diagnostics: readonly VerifyDiagnostic[];
  /** Present and equal to `tableSchema` only when `includeSystemTables` was enabled and verification succeeded with zero errors. */
  readonly verifiedSystemTableSchema?: string | undefined;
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
  const path = parsePinnedSearchPath(parsePgTextArray(rawConfig));
  return (
    path?.includes("pg_catalog") === true &&
    searchesTempLast(path) &&
    !(path.includes("public") && schema !== "public") &&
    !path.includes("$user")
  );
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
const KERNEL_TRACKED_ROLES = new Set<string>(DEFAULT_TRACKED_ROLES);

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
 * Verifies a live PostgreSQL 15+ database carries the required `pgcanon`
 * bootstrap roles, session defaults, default ACLs, owner-only secret tables,
 * scope/audit functions, and (when enabled) `system_access_log` & `command_receipts`.
 */
/**
 * Facts already read on the same catalog session connection, so the contract need not read
 * them again. Never carry them across leases or snapshots.
 */
export interface RuntimeContractSessionFacts {
  readonly caps: PgServerCapabilities;
  /**
   * Role and `TEMP` facts introspection read in this same `REPEATABLE READ` snapshot; used only
   * when they cover every kernel role (and both runtime login roles for `TEMP`).
   */
  readonly roleFacts?: CatalogSessionRoleFacts | undefined;
}

const KERNEL_RUNTIME_LOGIN_ROLES = ["app_web", "app_worker"] as const;

/** Whether introspection was asked for every role and `TEMP` grant the contract reads. */
function coversKernelRoleFacts(facts: CatalogSessionRoleFacts, roles: readonly string[]): boolean {
  return (
    roles.every((r) => facts.requestedTracked.includes(r)) &&
    KERNEL_RUNTIME_LOGIN_ROLES.every(
      (r) => facts.requestedRuntime.includes(r) && facts.requestedTracked.includes(r),
    ) &&
    facts.currentDatabase !== undefined
  );
}

/**
 * Verifies the live pgcanon runtime contract on an already-open, search_path-pinned
 * `REPEATABLE READ READ ONLY` catalog session connection. Used by both
 * `verifyRuntimeContract` and `verifyAgainstReference` (single MVCC snapshot).
 */
export async function verifyRuntimeContractOnConn(
  conn: PgConnection,
  options?: VerifyRuntimeContractOptions,
  sessionFacts?: RuntimeContractSessionFacts,
): Promise<VerifyRuntimeContractReport> {
  const s = CANONICAL_APP_SCHEMA;
  const ts = assertSqlIdentifier(options?.tableSchema ?? "public", "contract.tableSchema");
  const includeSystemTables = options?.includeSystemTables ?? true;
  const expectSearchOwnerBypassRls = options?.expectSearchOwnerBypassRls ?? true;
  const expectMigratorBypassRls = options?.expectMigratorBypassRls ?? true;
  const pinRoleSettings = options?.pinRoleSettings ?? true;
  const allowRuntimeTempTables = options?.allowRuntimeTempTables ?? false;
  const allowedRoleMembers = new Set(options?.allowedRoleMembers ?? []);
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

  let caps: PgServerCapabilities;
  try {
    caps = sessionFacts?.caps ?? (await readPgCapabilities(conn));
  } catch (err) {
    if (!isPgCanonInvariantError(err) || err.code !== "PGCANON_PG_VERSION") throw err;
    push(
      "KERNEL_PG_VERSION",
      "server:version",
      err.message,
      `-- Upgrade cluster to PostgreSQL ${MIN_SUPPORTED_PG_MAJOR}+`,
      "integrity",
    );
    return { ok: false, diagnostics };
  }
  if (pinRoleSettings && !caps.transactionTimeout) {
    diagnostics.push({
      severity: "warning",
      category: "integrity",
      code: "KERNEL_TRANSACTION_TIMEOUT_UNAVAILABLE",
      object: "server:transaction_timeout",
      message: `PostgreSQL ${caps.major} has no transaction_timeout (added in 17): statement_timeout, lock_timeout, and idle_in_transaction_session_timeout still apply, but nothing bounds the total duration of a runtime transaction`,
      remediationSql:
        "-- Upgrade to PostgreSQL 17+ and re-run emitBootstrapSql() to bound total transaction duration",
    });
  }

  const expectedRoles = [
    {
      name: "migrator",
      login: true,
      bypassRls: expectMigratorBypassRls,
      pinned: pinRoleSettings,
    },
    { name: "app_web", login: true, bypassRls: false, pinned: pinRoleSettings },
    { name: "app_worker", login: true, bypassRls: false, pinned: pinRoleSettings },
    { name: "invariant_owner", login: false, bypassRls: false, pinned: false },
    { name: "audit_writer", login: false, bypassRls: false, pinned: false },
    { name: "retention_owner", login: false, bypassRls: false, pinned: false },
    { name: "purge_owner", login: false, bypassRls: false, pinned: false },
    { name: "search_owner", login: false, bypassRls: expectSearchOwnerBypassRls, pinned: false },
  ] as const;

  interface KernelRoleRow {
    readonly rolname: string;
    readonly rolcanlogin: string;
    readonly rolbypassrls: string;
    readonly rolsuper: string;
    readonly rolcreaterole: string;
    readonly rolreplication: string;
    readonly role_config: string | null;
    readonly db_config: string | null;
    readonly current_db: string;
  }
  const roleFacts =
    sessionFacts?.roleFacts !== undefined &&
    coversKernelRoleFacts(
      sessionFacts.roleFacts,
      expectedRoles.map((r) => r.name),
    )
      ? sessionFacts.roleFacts
      : undefined;
  const kernelRoleNames = new Set<string>(expectedRoles.map((r) => r.name));
  const roleRows: readonly KernelRoleRow[] =
    roleFacts !== undefined
      ? roleFacts.roles
          .filter((r) => kernelRoleNames.has(r.rolname))
          .map((r) => ({
            rolname: r.rolname,
            rolcanlogin: r.rolcanlogin,
            rolbypassrls: r.rolbypassrls,
            rolsuper: r.rolsuper,
            rolcreaterole: r.rolcreaterole,
            rolreplication: r.rolreplication,
            role_config: r.role_settings,
            db_config: r.db_settings,
            current_db: roleFacts.currentDatabase ?? "",
          }))
      : (
          await conn.query<KernelRoleRow>(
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
          )
        ).rows;
  const liveRoles = new Map(roleRows.map((r) => [r.rolname, r]));
  for (const want of expectedRoles) {
    const have = liveRoles.get(want.name);
    if (have === undefined) {
      push(
        "KERNEL_MISSING_ROLE",
        `role:${want.name}`,
        `Required kernel role "${want.name}" is missing`,
        "-- Re-run emitBootstrapSql()",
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
        if (spec.requires !== undefined && !caps[spec.requires]) continue;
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
    const tRow =
      roleFacts !== undefined
        ? {
            public_temp: String(roleFacts.publicTemp),
            web_temp: String(roleFacts.tempRoles.has("app_web")),
            worker_temp: String(roleFacts.tempRoles.has("app_worker")),
          }
        : (
            await conn.query<{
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
            )
          ).rows[0];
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
    readonly triggers: string | null;
    readonly rules: string | null;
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
                       r.oid, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER${caps.maintainPrivilege ? ",MAINTAIN" : ""}'
                     )
                     OR pg_catalog.has_any_column_privilege(
                       r.oid, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'
                     )
                   )
              ) AS exposed_roles,
              (
                SELECT pg_catalog.array_agg(t.tgname ORDER BY t.tgname)::text
                  FROM pg_catalog.pg_trigger t
                 WHERE t.tgrelid = c.oid AND NOT t.tgisinternal
              ) AS triggers,
              (
                SELECT pg_catalog.array_agg(rw.rulename ORDER BY rw.rulename)::text
                  FROM pg_catalog.pg_rewrite rw
                 WHERE rw.ev_class = c.oid
              ) AS rules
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
        "-- Re-run emitBootstrapSql()",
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
      for (const [kind, names] of [
        ["TRIGGER", parsePgTextArray(row.triggers)],
        ["RULE", parsePgTextArray(row.rules)],
      ] as const) {
        for (const name of names) {
          push(
            "KERNEL_SECRET_TABLE_EXPOSED",
            `table:${s}.${tbl}`,
            `Secret table ${s}.${tbl} has a ${kind.toLowerCase()} "${name}", which can copy the secret out when it rotates`,
            `DROP ${kind} ${quoteIdent(name)} ON ${s}.${tbl};`,
          );
        }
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
              CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_web')
                THEN pg_catalog.has_function_privilege('app_web', p.oid, 'EXECUTE')::text
                ELSE 'false' END AS web_exec,
              CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_worker')
                THEN pg_catalog.has_function_privilege('app_worker', p.oid, 'EXECUTE')::text
                ELSE 'false' END AS worker_exec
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
        "-- Re-run emitBootstrapSql()",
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
          "-- Re-run emitBootstrapSql()",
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
                  SELECT pg_catalog.array_agg(DISTINCT ${qualifiedNameSql("pn.nspname", "pr.proname")} ORDER BY ${qualifiedNameSql("pn.nspname", "pr.proname")})::text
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
          "-- Re-run emitBootstrapSql() to restore RLS policies",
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
            isSoundSystemRestrictiveCeiling(p, expectedProofFn, expectedProofOid, weakPinnedFns),
        );
        const coversAll =
          roleRestrictive.some((p) => p.cmd === "*") ||
          requiredCmds.every((cmd) => roleRestrictive.some((p) => p.cmd === cmd));
        if (!coversAll) {
          push(
            "KERNEL_SYSTEM_TABLE_RLS",
            `policy:${ts}.${tbl}:${role}`,
            `Kernel table ${ts}.${tbl} is missing a proof-verified (or deny-all) AS RESTRICTIVE scope ceiling policy covering role "${role}"`,
            `-- Re-run emitBootstrapSql() to restore AS RESTRICTIVE scope ceiling policy for ${role} on ${qts}.${tbl}`,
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
                ${caps.constraintEnforcement ? "con.conenforced::text" : "'true'"} AS enforced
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
      "operation",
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
        `-- Re-run emitBootstrapSql() to restore the command_receipts column contract on ${qts}.command_receipts`,
        "integrity",
      );
    }
  }
  const ok = diagnostics.every((d) => d.severity !== "error");
  return {
    ok,
    diagnostics,
    ...(ok && includeSystemTables ? { verifiedSystemTableSchema: ts } : {}),
  };
}

/**
 * Verifies a live PostgreSQL 15+ database carries the required `pgcanon`
 * bootstrap roles, session defaults, default ACLs, owner-only secret tables,
 * scope/audit functions, and (when enabled) `system_access_log` & `command_receipts`.
 */
export async function verifyRuntimeContract(
  driverOrConn: PgDriver | PgConnection,
  options?: VerifyRuntimeContractOptions,
): Promise<VerifyRuntimeContractReport> {
  const allowNonRepeatableSnapshot = options?.allowNonRepeatableSnapshot === true;
  return withCatalogSession(
    driverOrConn,
    (conn) => verifyRuntimeContractOnConn(conn, options),
    allowNonRepeatableSnapshot ? { allowNonRepeatableSnapshot: true } : undefined,
  );
}
