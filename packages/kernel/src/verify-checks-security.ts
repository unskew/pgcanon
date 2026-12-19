/**
 * Core invariant: Pure security diagnostic checks over a PG 18 `CatalogSnapshot`
 * for `verifySchema` — covering roles, session settings, memberships, schema
 * `CREATE` leaks, `pg_default_acl`, `pg_parameter_acl`, table/column/PUBLIC
 * privileges, and `app.*` `SECURITY DEFINER` function hygiene.
 */

import type { CatalogSnapshot } from "./catalog-types.js";
import type { Graph, RoleTableGrant } from "./types/graph-types.js";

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

function allowedColumnsFor(
  grant: boolean | readonly string[] | undefined,
  allColumns: readonly string[],
): ReadonlySet<string> {
  if (grant === true) return new Set(allColumns);
  if (Array.isArray(grant)) return new Set(grant);
  return new Set();
}

function expectsAnyPriv(grant: boolean | readonly string[] | undefined): boolean {
  if (grant === true) return true;
  return Array.isArray(grant) && grant.length > 0;
}

export function checkRolesAndPrivileges(
  snap: CatalogSnapshot,
  graph: Graph,
  out: VerifyDiagnostic[],
): void {
  const liveRoles = new Map(snap.roles.map((r) => [r.name, r]));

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
    if (live.login !== spec.login || live.bypassRls !== spec.bypassRls || live.superuser) {
      out.push({
        severity: "error",
        category: "security",
        code: "ROLE_FLAGS",
        object: `role:${spec.name}`,
        message: `Role "${spec.name}" flags drifted (login=${live.login}, bypassrls=${live.bypassRls}, super=${live.superuser})`,
        remediationSql: `ALTER ROLE ${spec.name} WITH NOSUPERUSER ${spec.login ? "LOGIN" : "NOLOGIN"} ${spec.bypassRls ? "BYPASSRLS" : "NOBYPASSRLS"};`,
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

  for (const role of ["app_web", "app_worker"] as const) {
    const bySchema = snap.privileges.schemaCreate[role];
    for (const schema of ["public", "app"] as const) {
      if (bySchema?.[schema] === true) {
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
        remediationSql:
          "REVOKE ALL ON PARAMETER session_replication_role FROM app_web, app_worker, PUBLIC;",
      });
    }
  }

  // Per-table & column-level privilege verification for app_web, app_worker & PUBLIC
  const liveTableMap = new Map(snap.tables.map((t) => [t.name, t]));
  for (const tbl of Object.values(graph.tables)) {
    const liveTableInfo = liveTableMap.get(tbl.name);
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
    const allCols = Object.keys(tbl.columns);

    for (const role of ["app_web", "app_worker"] as const) {
      const expected: RoleTableGrant = tbl.grants[role] ?? {};
      const liveTbl = snap.privileges.tablePrivs[tbl.name]?.[role];
      const liveAnyCol = snap.privileges.anyColumnPrivs[tbl.name]?.[role];

      if (liveTbl?.["TRUNCATE"] === true) {
        out.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" holds forbidden TRUNCATE privilege on ${tbl.name}`,
          remediationSql: `REVOKE TRUNCATE ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      }
      if (liveTbl?.["DELETE"] === true && expected.delete !== true) {
        out.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" holds undeclared DELETE privilege on ${tbl.name}`,
          remediationSql: `REVOKE DELETE ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      }
      if (liveAnyCol?.["SELECT"] === true && !expectsAnyPriv(expected.select)) {
        out.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" holds forbidden SELECT privilege on ${tbl.name}`,
          remediationSql: `REVOKE SELECT ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      }
      if (liveAnyCol?.["INSERT"] === true && !expectsAnyPriv(expected.insert)) {
        out.push({
          severity: "error",
          category: "security",
          code: "FORBIDDEN_TABLE_PRIVILEGE",
          object: `table:${tbl.name}:${role}`,
          message: `Role "${role}" holds forbidden INSERT privilege on ${tbl.name}`,
          remediationSql: `REVOKE INSERT ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
        });
      }

      const allowedUpdateCols = allowedColumnsFor(expected.update, allCols);
      const liveUpdateCols = snap.privileges.columnUpdatePrivs[tbl.name]?.[role] ?? [];
      for (const colName of liveUpdateCols) {
        if (!allowedUpdateCols.has(colName)) {
          out.push({
            severity: "error",
            category: "security",
            code: "FORBIDDEN_COLUMN_PRIVILEGE",
            object: `column:${tbl.name}.${colName}:${role}`,
            message: `Role "${role}" holds forbidden UPDATE privilege on ${tbl.name}.${colName}`,
            remediationSql: `REVOKE UPDATE (${colName}) ON TABLE ${tbl.schema}.${tbl.name} FROM ${role};`,
          });
        }
      }

      if (
        role === "app_web" &&
        tbl.definerOnly === true &&
        (liveAnyCol?.["INSERT"] === true ||
          liveAnyCol?.["UPDATE"] === true ||
          liveTbl?.["DELETE"] === true)
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "DEFINER_ONLY_DML_LEAK",
          object: `table:${tbl.name}:app_web`,
          message: `definerOnly table ${tbl.name} grants direct DML to app_web`,
          remediationSql: `REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE ${tbl.schema}.${tbl.name} FROM app_web;`,
        });
      }

      if (
        role === "app_worker" &&
        tbl.lifecycle.kind === "queue" &&
        tbl.lifecycle.mode === "coalescing" &&
        tbl.lifecycle.revColumn !== undefined &&
        liveUpdateCols.includes(tbl.lifecycle.revColumn)
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "COALESCING_REV_COLUMN_GRANT",
          object: `column:${tbl.name}.${tbl.lifecycle.revColumn}:app_worker`,
          message: `Coalescing queue ${tbl.name} must not grant UPDATE on ${tbl.lifecycle.revColumn} to app_worker`,
          remediationSql: `REVOKE UPDATE (${tbl.lifecycle.revColumn}) ON TABLE ${tbl.schema}.${tbl.name} FROM app_worker;`,
        });
      }
    }
  }

  // Verify declared counterOnAnchor tables grant UPDATE on at least one column so FOR NO KEY UPDATE / FOR SHARE works.
  for (const inv of graph.spec.invariants) {
    if (inv.kind !== "counterOnAnchor") continue;
    const anchor = graph.tables[inv.anchorTable];
    const source = graph.tables[inv.sourceTable];
    if (anchor === undefined || source === undefined || !liveTableMap.has(anchor.name)) continue;
    const webWritesSource =
      expectsAnyPriv(source.grants["app_web"]?.insert) ||
      expectsAnyPriv(source.grants["app_web"]?.update) ||
      source.grants["app_web"]?.delete === true;
    if (webWritesSource && anchor.definerOnly !== true) {
      const anchorUpdateCols = snap.privileges.columnUpdatePrivs[anchor.name]?.["app_web"] ?? [];
      if (anchorUpdateCols.length === 0) {
        const pkCol = anchor.primaryKey[0] ?? "id";
        out.push({
          severity: "error",
          category: "integrity",
          code: "LOCK_ANCHOR_MISSING_UPDATE_PRIV",
          object: `table:${anchor.name}:app_web`,
          message: `Lock anchor ${anchor.name} grants zero column UPDATE privileges to app_web (FOR NO KEY UPDATE / FOR SHARE will fail with 42501)`,
          remediationSql: `GRANT UPDATE (${pkCol}) ON TABLE ${anchor.schema}.${anchor.name} TO app_web;`,
        });
      }
    }
  }
}

export function checkFunctions(snap: CatalogSnapshot, graph: Graph, out: VerifyDiagnostic[]): void {
  // Global sweep: ZERO PUBLIC EXECUTE & valid pg_temp-last search_path on every app.* definer
  for (const fn of snap.functions) {
    const sig = `${fn.schema}.${fn.name}(${fn.identityArgs})`;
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
    if (fn.securityDefiner) {
      const spEntry = fn.proconfig.find((c) => c.startsWith("search_path="));
      const parts =
        spEntry === undefined
          ? []
          : spEntry
              .slice("search_path=".length)
              .split(",")
              .map((s) => s.trim());
      if (
        parts.length === 0 ||
        !parts.includes("pg_catalog") ||
        parts[parts.length - 1] !== "pg_temp"
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "DEFINER_SEARCH_PATH",
          object: `function:${sig}`,
          message: `SECURITY DEFINER function ${sig} missing pg_catalog + pg_temp-last search_path (got "${spEntry ?? "<unset>"}")`,
          remediationSql: `ALTER FUNCTION ${sig} SET search_path = pg_catalog, app, pg_temp;`,
        });
      }
      if (fn.owner === "migrator" || fn.owner === "postgres" || fn.owner === "app_web") {
        out.push({
          severity: "error",
          category: "security",
          code: "DEFINER_OWNER",
          object: `function:${sig}`,
          message: `SECURITY DEFINER function ${sig} must not be owned by "${fn.owner}"`,
          remediationSql: `ALTER FUNCTION ${sig} OWNER TO invariant_owner;`,
        });
      }
    }
  }

  // Verify all declared graph functions exist with expected owner & runtime execute matrix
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
    for (const runtimeRole of ["app_web", "app_worker"] as const) {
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
