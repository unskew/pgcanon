/**
 * Core invariant: Pure security diagnostic checks over a PG 18 `CatalogSnapshot`
 * for `verifySchema` — covering role flags (allow-listed definer owners:
 * NOLOGIN, NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE, NOREPLICATION), session
 * settings, memberships, schema `CREATE` leaks across every non-system schema,
 * `pg_default_acl`, `pg_parameter_acl`, exact table/column privilege matrices for
 * every graph-declared role (incl. `TRIGGER`/`REFERENCES`), and `SECURITY DEFINER`
 * function hygiene (pinned trusted `search_path`, undeclared definers).
 */

import { createHash } from "node:crypto";
import { graphRoleSets } from "./catalog-introspect.js";
import { type CatalogSnapshot, qualifiedName } from "./catalog-types.js";
import type { AnyTableDef, Graph, RoleTableGrant } from "./types/graph-types.js";

export type VerifySeverity = "error" | "warning";
export type VerifyCategory = "security" | "integrity" | "drift";

export interface VerifyDiagnostic {
  readonly severity: VerifySeverity;
  readonly category: VerifyCategory;
  readonly code: string;
  readonly object: string;
  readonly message: string;
  readonly remediationSql: string;
}

/** Expected effective column set for one privilege of a `RoleTableGrant`. */
export function expectedColumns(
  grant: boolean | readonly string[] | undefined,
  allColumns: readonly string[],
): ReadonlySet<string> {
  if (grant === true) return new Set(allColumns);
  if (Array.isArray(grant)) return new Set(grant);
  return new Set();
}

/**
 * Owner roles allowed to own `SECURITY DEFINER` functions: graph-declared `NOLOGIN`
 * roles (with `NOBYPASSRLS` enforced against each role's declared `bypassRls`, so only
 * an explicitly declared `NOLOGIN BYPASSRLS` helper like `search_owner` may bypass RLS).
 */
export function allowedDefinerOwners(graph: Graph): ReadonlySet<string> {
  if (graph.spec.roles.length === 0) {
    return new Set([
      "invariant_owner",
      "audit_writer",
      "retention_owner",
      "purge_owner",
      "search_owner",
    ]);
  }
  return new Set(graph.spec.roles.filter((r) => !r.login).map((r) => r.name));
}

/** True when a `search_path=` proconfig entry pins pg_catalog, trusts no writable/`$user`/public schema, and ends with pg_temp. */
export function definerSearchPathProblem(spEntry: string | undefined): string | null {
  if (spEntry === undefined) return "search_path is not pinned";
  const parts = spEntry
    .slice("search_path=".length)
    .split(",")
    .map((s) => s.trim().replaceAll('"', ""))
    .filter((s) => s.length > 0);
  if (!parts.includes("pg_catalog")) return "search_path must include pg_catalog";
  if (parts[parts.length - 1] !== "pg_temp") return "pg_temp must be the last search_path entry";
  if (parts.includes("public")) return "public must not appear in a definer search_path";
  if (parts.includes("$user")) return '"$user" must not appear in a definer search_path';
  return null;
}

const TABLE_ONLY_PRIVS = ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"] as const;
const COLUMN_PRIVS = [
  ["SELECT", "select"],
  ["INSERT", "insert"],
  ["UPDATE", "update"],
] as const;

function checkTablePrivilegeMatrix(
  snap: CatalogSnapshot,
  graph: Graph,
  tbl: AnyTableDef,
  out: VerifyDiagnostic[],
): void {
  const key = qualifiedName(tbl.schema, tbl.name);
  const liveTable = snap.tables.find((t) => t.schema === tbl.schema && t.name === tbl.name);
  if (liveTable === undefined) return;
  const liveCols = snap.columns
    .filter((c) => c.schema === tbl.schema && c.table === tbl.name)
    .map((c) => c.name);
  const { tracked } = graphRoleSets(graph);
  const liveRoleNames = new Set(snap.roles.map((r) => r.name));

  for (const role of tracked) {
    if (role === liveTable.owner || !liveRoleNames.has(role)) continue;
    const expected: RoleTableGrant = tbl.grants[role] ?? {};
    const liveTbl = snap.privileges.tablePrivs[key]?.[role];
    const liveColPrivs = snap.privileges.columnPrivs[key]?.[role];

    for (const priv of TABLE_ONLY_PRIVS) {
      const allowed = priv === "DELETE" && expected.delete === true;
      const held = liveTbl?.[priv] === true;
      if (held && !allowed) {
        out.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" holds ${priv === "DELETE" ? "undeclared" : "forbidden"} ${priv} privilege on ${tbl.name}`,
          remediationSql: `REVOKE ${priv} ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      } else if (allowed && !held) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" is missing declared ${priv} privilege on ${tbl.name}`,
          remediationSql: `GRANT ${priv} ON TABLE ${tbl.schema}.${tbl.name} TO ${role};`,
        });
      }
    }

    for (const [priv, field] of COLUMN_PRIVS) {
      const want = expectedColumns(expected[field], liveCols);
      const have = new Set(liveColPrivs?.[priv] ?? []);
      const excess = [...have].filter((c) => !want.has(c));
      const missing = [...want].filter((c) => !have.has(c) && liveCols.includes(c));
      if (excess.length > 0) {
        const wholeTable = liveTbl?.[priv] === true;
        out.push({
          severity: "error",
          category: "security",
          code: wholeTable ? "FORBIDDEN_TABLE_PRIVILEGE" : "FORBIDDEN_COLUMN_PRIVILEGE",
          object: wholeTable
            ? `table:${tbl.name}:${role}`
            : `column:${tbl.name}.${excess.join(",")}:${role}`,
          message: wholeTable
            ? `Role "${role}" holds forbidden ${priv} privilege on ${tbl.name} (columns: ${excess.join(", ")})`
            : `Role "${role}" holds forbidden ${priv} privilege on ${tbl.name}.${excess.join(", ")}`,
          remediationSql: `REVOKE ${priv} ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};${
            want.size > 0
              ? ` GRANT ${priv} (${[...want].join(", ")}) ON TABLE ${tbl.schema}.${tbl.name} TO ${role};`
              : ""
          }`,
        });
      }
      if (missing.length > 0) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" is missing declared ${priv} privilege on ${tbl.name} (columns: ${missing.join(", ")})`,
          remediationSql: `GRANT ${priv} (${missing.join(", ")}) ON TABLE ${tbl.schema}.${tbl.name} TO ${role};`,
        });
      }
    }

    if (tbl.definerOnly === true && role === "app_web") {
      const anyDml =
        (liveColPrivs?.INSERT.length ?? 0) > 0 ||
        (liveColPrivs?.UPDATE.length ?? 0) > 0 ||
        liveTbl?.["DELETE"] === true;
      if (anyDml) {
        out.push({
          severity: "error",
          category: "security",
          code: "DEFINER_ONLY_DML_LEAK",
          object: `table:${tbl.name}:${role}`,
          message: `definerOnly table ${tbl.name} grants direct DML to ${role}`,
          remediationSql: `REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      }
    }

    if (
      tbl.lifecycle.kind === "queue" &&
      tbl.lifecycle.mode === "coalescing" &&
      tbl.lifecycle.revColumn !== undefined &&
      snap.runtimeRoles.includes(role) &&
      (liveColPrivs?.UPDATE ?? []).includes(tbl.lifecycle.revColumn)
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "COALESCING_REV_COLUMN_GRANT",
        object: `column:${tbl.name}.${tbl.lifecycle.revColumn}:${role}`,
        message: `Coalescing queue ${tbl.name} must not grant UPDATE on ${tbl.lifecycle.revColumn} to ${role}`,
        remediationSql: `REVOKE UPDATE (${tbl.lifecycle.revColumn}) ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
      });
    }
  }
}

export function checkRolesAndPrivileges(
  snap: CatalogSnapshot,
  graph: Graph,
  out: VerifyDiagnostic[],
): void {
  const liveRoles = new Map(snap.roles.map((r) => [r.name, r]));
  const definerOwners = allowedDefinerOwners(graph);

  for (const spec of graph.spec.roles) {
    const live = liveRoles.get(spec.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_ROLE",
        object: `role:${spec.name}`,
        message: `Declared role "${spec.name}" does not exist`,
        remediationSql: `CREATE ROLE ${spec.name} ${spec.login ? "LOGIN" : "NOLOGIN"} ${spec.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
      });
      continue;
    }
    // Allow-list: declared login/bypass flags must match; every other escalation flag must be off.
    if (
      live.login !== spec.login ||
      live.bypassRls !== spec.bypassRls ||
      live.superuser ||
      live.createRole ||
      live.replication ||
      (definerOwners.has(spec.name) && live.createDb)
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "ROLE_FLAGS",
        object: `role:${spec.name}`,
        message: `Role "${spec.name}" flags drifted (login=${live.login}, bypassrls=${live.bypassRls}, super=${live.superuser}, createrole=${live.createRole}, replication=${live.replication}, createdb=${live.createDb})`,
        remediationSql: `ALTER ROLE ${spec.name} WITH NOSUPERUSER NOCREATEROLE NOREPLICATION ${spec.login ? "LOGIN" : "NOLOGIN"} ${spec.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
      });
    }
    if (spec.settings !== undefined) {
      for (const [key, expectedVal] of Object.entries(spec.settings)) {
        const liveVal = live.settings[key] ?? live.settings[key.toLowerCase()];
        if (liveVal === undefined || liveVal.toLowerCase() !== expectedVal.toLowerCase()) {
          out.push({
            severity: "error",
            category: "security",
            code: "ROLE_SESSION_SETTING",
            object: `role:${spec.name}.${key}`,
            message: `Role "${spec.name}" setting ${key} expected "${expectedVal}", got "${liveVal ?? "<unset>"}"`,
            remediationSql: `ALTER ROLE ${spec.name} SET ${key} = '${expectedVal}';`,
          });
        }
      }
    }
  }

  for (const m of snap.runtimeMemberships) {
    out.push({
      severity: "error",
      category: "security",
      code: "RUNTIME_ROLE_MEMBERSHIP",
      object: `role:${m.member}`,
      message: `Runtime role "${m.member}" must not inherit membership in "${m.granted}"`,
      remediationSql: `REVOKE ${m.granted} FROM ${m.member};`,
    });
  }

  for (const role of snap.runtimeRoles) {
    const bySchema = snap.privileges.schemaCreate[role] ?? {};
    for (const [schema, hasCreate] of Object.entries(bySchema)) {
      if (hasCreate) {
        out.push({
          severity: "error",
          category: "security",
          code: "SCHEMA_CREATE_LEAK",
          object: `schema:${schema}`,
          message: `Runtime role "${role}" holds forbidden CREATE privilege on schema "${schema}"`,
          remediationSql: `REVOKE CREATE ON SCHEMA ${schema} FROM ${role};`,
        });
      }
    }
  }

  // pg_default_acl: verify migrator revokes PUBLIC EXECUTE on functions
  const migratorFnAcl = snap.defaultAcls.find((d) => d.role === "migrator" && d.objType === "f");
  if (migratorFnAcl === undefined || migratorFnAcl.grantsPublicExecute) {
    out.push({
      severity: "error",
      category: "security",
      code: "DEFAULT_ACL_PUBLIC_EXEC",
      object: "default_acl:migrator.functions",
      message: "Default privileges for role migrator must revoke EXECUTE on functions from PUBLIC",
      remediationSql:
        "ALTER DEFAULT PRIVILEGES FOR ROLE migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
    });
  }

  // pg_parameter_acl: block session_replication_role escalation
  for (const param of snap.parameterAcls) {
    if (param.name === "session_replication_role" && param.acl !== "" && param.acl !== "{}") {
      out.push({
        severity: "error",
        category: "security",
        code: "PARAMETER_ACL_ESCALATION",
        object: `parameter:${param.name}`,
        message: `Forbidden pg_parameter_acl grant detected on ${param.name}: ${param.acl}`,
        remediationSql: `REVOKE ALL ON PARAMETER session_replication_role FROM ${[...snap.runtimeRoles, "PUBLIC"].join(", ")};`,
      });
    }
  }

  // Per-table PUBLIC grants + exact table/column privilege matrix for every graph-declared role
  for (const tbl of Object.values(graph.tables)) {
    const liveTableInfo = snap.tables.find((t) => t.schema === tbl.schema && t.name === tbl.name);
    if (liveTableInfo === undefined) continue;
    if (liveTableInfo.hasPublicGrants) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${tbl.name}:public`,
        message: `Table ${tbl.name} grants direct privileges to PUBLIC (detected via pg_get_acl)`,
        remediationSql: `REVOKE ALL ON TABLE ${tbl.schema}.${tbl.name} FROM PUBLIC;`,
      });
    }
    checkTablePrivilegeMatrix(snap, graph, tbl, out);
  }

  // Verify declared counterOnAnchor tables grant UPDATE on at least one column so FOR NO KEY UPDATE / FOR SHARE works.
  for (const inv of graph.spec.invariants) {
    if (inv.kind !== "counterOnAnchor") continue;
    const anchor = graph.tables[inv.anchorTable];
    const source = graph.tables[inv.sourceTable];
    if (anchor === undefined || source === undefined) continue;
    const anchorKey = qualifiedName(anchor.schema, anchor.name);
    if (!snap.tables.some((t) => qualifiedName(t.schema, t.name) === anchorKey)) continue;
    for (const role of snap.runtimeRoles) {
      const writesSource =
        expectedColumns(source.grants[role]?.insert, ["*"]).size > 0 ||
        expectedColumns(source.grants[role]?.update, ["*"]).size > 0 ||
        source.grants[role]?.delete === true;
      if (!writesSource || anchor.definerOnly === true) continue;
      const anchorUpdateCols = snap.privileges.columnPrivs[anchorKey]?.[role]?.UPDATE ?? [];
      if (anchorUpdateCols.length === 0) {
        const pkCol = anchor.primaryKey[0] ?? "id";
        out.push({
          severity: "error",
          category: "integrity",
          code: "LOCK_ANCHOR_MISSING_UPDATE_PRIV",
          object: `table:${anchor.name}:${role}`,
          message: `Lock anchor ${anchor.name} grants zero column UPDATE privileges to ${role} (FOR NO KEY UPDATE / FOR SHARE will fail with 42501)`,
          remediationSql: `GRANT UPDATE (${pkCol}) ON TABLE ${anchor.schema}.${anchor.name} TO ${role};`,
        });
      }
    }
  }
}

/** Strips SQL line/block comments, single-quoted literals, and dollar-quoted literals. */
export function stripSqlCommentsAndStrings(source: string): string {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "-" && source[i + 1] === "-") {
      const nl = source.indexOf("\n", i + 2);
      i = nl === -1 ? source.length : nl + 1;
      out += " ";
      continue;
    }
    if (ch === "/" && source[i + 1] === "*") {
      const close = source.indexOf("*/", i + 2);
      i = close === -1 ? source.length : close + 2;
      out += " ";
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      while (j < source.length) {
        if (source[j] === "'" && source[j + 1] === "'") {
          j += 2;
          continue;
        }
        if (source[j] === "'") {
          j += 1;
          break;
        }
        j += 1;
      }
      out += "''";
      i = j;
      continue;
    }
    if (ch === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(source.slice(i));
      if (m !== null) {
        const tag = m[0];
        const close = source.indexOf(tag, i + tag.length);
        i = close === -1 ? source.length : close + tag.length;
        out += "''";
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

/** Computes lowercase hex SHA-256 over a whitespace-normalized SQL function body (`prosrc`). */
export function functionBodySha256(source: string): string {
  const normalized = source.trim().replaceAll(/\s+/g, " ");
  return createHash("sha256").update(normalized, "utf8").digest("hex");
}

const RLS_PROOF_HELPERS: ReadonlyMap<string, readonly string[]> = new Map([
  ["web_scope_proven", ["current_setting", "_web_scope_mac"]],
  ["system_entry_proven", ["current_setting", "_system_audit_mac"]],
]);
const RLS_SETTING_ACCESSORS: ReadonlySet<string> = new Set([
  "scope_kind",
  "current_tenant_id",
  "current_user_id",
  "current_actor_id",
  "actor_role",
  "invite_id",
  "share_proposal_id",
  "system_actor",
  "system_audit_id",
]);
const RLS_ENTRY_HELPERS: ReadonlySet<string> = new Set([
  "enter_tenant_user",
  "enter_user",
  "enter_actor",
  "enter_guest",
  "enter_invitation",
  "enter_share_token",
  "enter_worker",
]);

function rlsHelperBodyProblem(fnName: string, source: string): string | null {
  const stripped = stripSqlCommentsAndStrings(source);
  const requiredProof = RLS_PROOF_HELPERS.get(fnName);
  if (requiredProof !== undefined) {
    const missing = requiredProof.filter((tok) => !new RegExp(`\\b${tok}\\b`, "i").test(stripped));
    return missing.length > 0 ? `missing required reference(s): ${missing.join(", ")}` : null;
  }
  if (RLS_SETTING_ACCESSORS.has(fnName) && !/\bcurrent_setting\b/i.test(stripped)) {
    return "missing required reference to current_setting";
  }
  if (RLS_ENTRY_HELPERS.has(fnName) && !/\bset_config\b/i.test(stripped)) {
    return "missing required reference to set_config";
  }
  return null;
}

export function checkFunctions(snap: CatalogSnapshot, graph: Graph, out: VerifyDiagnostic[]): void {
  const definerOwners = allowedDefinerOwners(graph);
  const liveRoles = new Map(snap.roles.map((r) => [r.name, r]));
  const declaredSigs = new Set(
    graph.spec.functions.map((f) => `${f.schema}.${f.name}(${f.argTypes.join(", ")})`),
  );

  // Global sweep over every non-system schema: zero PUBLIC EXECUTE, RLS helper body integrity,
  // trusted pinned search_path, allow-listed definer owners, and no undeclared definer reachable
  // by a runtime role.
  for (const fn of snap.functions) {
    const sig = `${fn.schema}.${fn.name}(${fn.identityArgs})`;
    if (fn.schema === "app") {
      const helperProblem = rlsHelperBodyProblem(fn.name, fn.source);
      if (helperProblem !== null) {
        out.push({
          severity: "error",
          category: "security",
          code: "RLS_HELPER_BODY_NEUTERED",
          object: `function:${sig}`,
          message: `Critical RLS helper function ${sig} appears neutered (${helperProblem})`,
          remediationSql: `-- Re-apply kernel bootstrap or migration defining ${sig}`,
        });
      }
    }
    if (fn.publicExecute) {
      out.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_FUNCTION_EXECUTE",
        object: `function:${sig}`,
        message: `Function ${sig} grants EXECUTE to PUBLIC`,
        remediationSql: `REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC;`,
      });
    }
    if (!fn.securityDefiner) continue;

    const spEntry = fn.proconfig.find((c) => c.startsWith("search_path="));
    const spProblem = definerSearchPathProblem(spEntry);
    if (spProblem !== null) {
      out.push({
        severity: "error",
        category: "security",
        code: "DEFINER_SEARCH_PATH",
        object: `function:${sig}`,
        message: `SECURITY DEFINER function ${sig} has an unsafe search_path (${spProblem}; got "${spEntry ?? "<unset>"}")`,
        remediationSql: `ALTER FUNCTION ${sig} SET search_path = pg_catalog, ${fn.schema}, pg_temp;`,
      });
    }

    const owner = liveRoles.get(fn.owner);
    const ownerSpec = graph.spec.roles.find((r) => r.name === fn.owner);
    const expectedBypassRls = ownerSpec?.bypassRls ?? false;
    const ownerSafe =
      definerOwners.has(fn.owner) &&
      owner !== undefined &&
      !owner.login &&
      !owner.superuser &&
      owner.bypassRls === expectedBypassRls &&
      !owner.createRole &&
      !owner.replication &&
      !owner.createDb;
    if (!ownerSafe) {
      out.push({
        severity: "error",
        category: "security",
        code: "DEFINER_OWNER",
        object: `function:${sig}`,
        message: `SECURITY DEFINER function ${sig} is owned by "${fn.owner}", which is not an allow-listed NOLOGIN NOSUPERUSER NOCREATEROLE NOREPLICATION definer role matching its declared BYPASSRLS flag (${expectedBypassRls})`,
        remediationSql: `ALTER FUNCTION ${sig} OWNER TO invariant_owner;`,
      });
    }

    if (!declaredSigs.has(sig)) {
      const reachable = snap.runtimeRoles.filter((r) => fn.executeByRole[r] === true);
      if (reachable.length > 0 || fn.publicExecute) {
        out.push({
          severity: "error",
          category: "security",
          code: "UNDECLARED_DEFINER_FUNCTION",
          object: `function:${sig}`,
          message: `Undeclared SECURITY DEFINER function ${sig} is executable by runtime role(s) [${[...reachable, ...(fn.publicExecute ? ["PUBLIC"] : [])].join(", ")}]`,
          remediationSql: `REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC, ${[...snap.runtimeRoles].join(", ")}; -- or declare it in Graph.functions`,
        });
      }
    }
  }

  // Verify all declared graph functions exist with expected owner, definer flag & runtime execute matrix
  const liveBySig = new Map(
    snap.functions.map((f) => [`${f.schema}.${f.name}(${f.identityArgs})`, f]),
  );
  for (const spec of graph.spec.functions) {
    const sig = `${spec.schema}.${spec.name}(${spec.argTypes.join(", ")})`;
    const live = liveBySig.get(sig);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_FUNCTION",
        object: `function:${sig}`,
        message: `Declared function ${sig} does not exist`,
        remediationSql: `-- Re-apply migration defining ${sig}`,
      });
      continue;
    }
    if (live.owner !== spec.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "DEFINER_OWNER",
        object: `function:${sig}`,
        message: `Function ${sig} owner expected "${spec.owner}", got "${live.owner}"`,
        remediationSql: `ALTER FUNCTION ${sig} OWNER TO ${spec.owner};`,
      });
    }
    if (live.securityDefiner !== spec.securityDefiner) {
      out.push({
        severity: "error",
        category: "security",
        code: "FUNCTION_SECURITY_DRIFT",
        object: `function:${sig}`,
        message: `Function ${sig} SECURITY ${spec.securityDefiner ? "DEFINER" : "INVOKER"} expected, got SECURITY ${live.securityDefiner ? "DEFINER" : "INVOKER"}`,
        remediationSql: `ALTER FUNCTION ${sig} SECURITY ${spec.securityDefiner ? "DEFINER" : "INVOKER"};`,
      });
    }
    if (spec.bodySha256 !== undefined) {
      const actualHash = functionBodySha256(live.source);
      const expectedHash = spec.bodySha256.toLowerCase();
      if (actualHash !== expectedHash) {
        out.push({
          severity: "error",
          category: "security",
          code: "FUNCTION_BODY_DRIFT",
          object: `function:${sig}`,
          message: `Function ${sig} body SHA-256 drifted (expected ${expectedHash}, got ${actualHash})`,
          remediationSql: `-- Re-apply migration defining ${sig} matching declared bodySha256`,
        });
      }
    }
    for (const runtimeRole of snap.runtimeRoles) {
      const shouldExec = spec.executeRoles.includes(runtimeRole);
      const canExec = live.executeByRole[runtimeRole] === true;
      if (canExec !== shouldExec) {
        out.push({
          severity: "error",
          category: "security",
          code: "FUNCTION_EXECUTE_DRIFT",
          object: `function:${sig}:${runtimeRole}`,
          message: `Function ${sig} EXECUTE for ${runtimeRole} expected ${shouldExec}, got ${canExec}`,
          remediationSql: shouldExec
            ? `GRANT EXECUTE ON FUNCTION ${sig} TO ${runtimeRole};`
            : `REVOKE EXECUTE ON FUNCTION ${sig} FROM ${runtimeRole};`,
        });
      }
    }
  }
}
