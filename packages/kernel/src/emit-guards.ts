/**
 * Core invariant: Pure, lock-safe, catalog-diffed DDL guard emitter (`emitCatalogGuards`).
 * Sets `SET LOCAL lock_timeout`, isolates one table per transaction, emits `COMMENT ON TABLE`,
 * RLS enable/force, role grant matrices, function `REVOKE EXECUTE FROM PUBLIC`, and prefers
 * `ALTER POLICY` over `DROP`/`CREATE` when diffing against a live catalog snapshot.
 */

import type { CatalogPolicyInfo, CatalogSnapshot } from "./catalog-types.js";
import { validateGraph } from "./graph.js";
import type { AnyTableDef, Graph, PolicyDef, RoleTableGrant } from "./types/graph-types.js";

export interface EmitGuardsOptions {
  readonly lockTimeout?: string;
  /** Optional live catalog snapshot to emit minimal diffed DDL (preferring `ALTER POLICY`). */
  readonly existingCatalog?: CatalogSnapshot;
  /** Optional fresh PG 18 reference snapshot for semantic deparsed policy comparison. */
  readonly referenceCatalog?: CatalogSnapshot;
}

export interface GuardBatch {
  readonly scope: string;
  readonly statements: readonly string[];
  readonly sql: string;
}

export interface EmittedCatalogGuards {
  readonly batches: readonly GuardBatch[];
  readonly totalStatements: number;
  toSql(): string;
}

export function expectedTableComment(tbl: AnyTableDef): string {
  const parts = [`scope=${tbl.scope.kind}`, `lifecycle=${tbl.lifecycle.kind}`];
  if (tbl.scope.kind === "global" && tbl.scope.public) {
    parts.push("public=true");
  }
  if (tbl.scope.kind === "world") {
    parts.push(`readPolicy=${tbl.scope.readPolicy}`);
  }
  if (tbl.scope.kind === "tenant" && tbl.scope.tenantKey === "id") {
    parts.push("tenantKey=id");
  }
  if (tbl.definerOnly === true) {
    parts.push("definerOnly=true");
  }
  if (tbl.lifecycle.kind === "softArchivable") {
    parts.push(`archivedAtColumn=${tbl.lifecycle.archivedAtColumn}`);
  }
  if (tbl.lifecycle.kind === "appendOnlyWithRetention") {
    parts.push(`minAgeDays=${tbl.lifecycle.minAgeDays}`);
  }
  if (tbl.lifecycle.kind === "queue") {
    parts.push(`retentionDays=${tbl.lifecycle.retentionDays}`);
    if (tbl.lifecycle.mode === "coalescing") {
      parts.push("mode=coalescing");
    }
  }
  return `pgcanon:${parts.join(" ")}`;
}

function normalizeSqlExpr(expr: string | null | undefined): string {
  if (expr === null || expr === undefined) return "";
  return expr
    .trim()
    .replaceAll(/\s+/g, " ")
    .replaceAll(/\(\s+/g, "(")
    .replaceAll(/\s+\)/g, ")")
    .toLowerCase();
}

function sameRoles(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((v, i) => v === sb[i]);
}

function policyMatchesLive(
  declared: PolicyDef,
  live: CatalogPolicyInfo,
  reference?: CatalogPolicyInfo,
): boolean {
  if (declared.permissive !== live.permissive || declared.command !== live.command) {
    return false;
  }
  if (!sameRoles(declared.roles, live.roles)) {
    return false;
  }
  if (reference !== undefined) {
    return (
      normalizeSqlExpr(live.qual) === normalizeSqlExpr(reference.qual) &&
      normalizeSqlExpr(live.withCheck) === normalizeSqlExpr(reference.withCheck)
    );
  }
  return (
    normalizeSqlExpr(live.qual) === normalizeSqlExpr(declared.using) &&
    normalizeSqlExpr(live.withCheck) === normalizeSqlExpr(declared.withCheck)
  );
}

function formatCreatePolicy(policy: PolicyDef, schema: string): string {
  const perm = policy.permissive ? "PERMISSIVE" : "RESTRICTIVE";
  const roles = policy.roles.join(", ");
  const parts = [
    `CREATE POLICY ${policy.name} ON ${schema}.${policy.table}`,
    `  AS ${perm} FOR ${policy.command} TO ${roles}`,
  ];
  if (policy.using !== undefined) {
    parts.push(`  USING (${policy.using})`);
  }
  if (policy.withCheck !== undefined) {
    parts.push(`  WITH CHECK (${policy.withCheck})`);
  }
  return `${parts.join("\n")};`;
}

function formatAlterPolicy(policy: PolicyDef, schema: string): string {
  const parts = [
    `ALTER POLICY ${policy.name} ON ${schema}.${policy.table} TO ${policy.roles.join(", ")}`,
  ];
  if (policy.using !== undefined) {
    parts.push(`  USING (${policy.using})`);
  }
  if (policy.withCheck !== undefined) {
    parts.push(`  WITH CHECK (${policy.withCheck})`);
  }
  return `${parts.join("\n")};`;
}

function formatRoleGrants(
  schema: string,
  tableName: string,
  role: string,
  grant: RoleTableGrant,
): readonly string[] {
  const clauses: string[] = [];
  if (grant.select === true) {
    clauses.push("SELECT");
  } else if (Array.isArray(grant.select) && grant.select.length > 0) {
    clauses.push(`SELECT (${grant.select.join(", ")})`);
  }
  if (grant.insert === true) {
    clauses.push("INSERT");
  } else if (Array.isArray(grant.insert) && grant.insert.length > 0) {
    clauses.push(`INSERT (${grant.insert.join(", ")})`);
  }
  if (grant.update === true) {
    clauses.push("UPDATE");
  } else if (Array.isArray(grant.update) && grant.update.length > 0) {
    clauses.push(`UPDATE (${grant.update.join(", ")})`);
  }
  if (grant.delete === true) {
    clauses.push("DELETE");
  }
  if (clauses.length === 0) {
    return [];
  }
  return [`GRANT ${clauses.join(", ")} ON TABLE ${schema}.${tableName} TO ${role};`];
}

function wrapBatch(scope: string, statements: readonly string[], lockTimeout: string): GuardBatch {
  const lines = [
    `-- pgcanon:guard_batch=${scope}`,
    "BEGIN;",
    `SET LOCAL lock_timeout = '${lockTimeout}';`,
    ...statements,
    "COMMIT;",
  ];
  return {
    scope,
    statements,
    sql: lines.join("\n"),
  };
}

function tableNeedsRls(tbl: AnyTableDef): boolean {
  return !(tbl.scope.kind === "global" && tbl.scope.public);
}

export function emitCatalogGuards(graph: Graph, options?: EmitGuardsOptions): EmittedCatalogGuards {
  validateGraph(graph);

  const lockTimeout = options?.lockTimeout ?? "2s";
  const existing = options?.existingCatalog;
  const reference = options?.referenceCatalog;
  const batches: GuardBatch[] = [];

  const existingTables = new Map((existing?.tables ?? []).map((t) => [t.name, t]));
  const existingPoliciesByTable = new Map<string, Map<string, CatalogPolicyInfo>>();
  for (const pol of existing?.policies ?? []) {
    let byName = existingPoliciesByTable.get(pol.table);
    if (byName === undefined) {
      byName = new Map();
      existingPoliciesByTable.set(pol.table, byName);
    }
    byName.set(pol.name, pol);
  }
  const refPoliciesByTable = new Map<string, Map<string, CatalogPolicyInfo>>();
  for (const pol of reference?.policies ?? []) {
    let byName = refPoliciesByTable.get(pol.table);
    if (byName === undefined) {
      byName = new Map();
      refPoliciesByTable.set(pol.table, byName);
    }
    byName.set(pol.name, pol);
  }

  // 1. One isolated lock-safe transaction batch per table
  for (const tbl of Object.values(graph.tables)) {
    const stmts: string[] = [];
    const liveTable = existingTables.get(tbl.name);
    const desiredComment = expectedTableComment(tbl);

    if (liveTable === undefined || liveTable.comment !== desiredComment) {
      stmts.push(
        `COMMENT ON TABLE ${tbl.schema}.${tbl.name} IS '${desiredComment.replaceAll("'", "''")}';`,
      );
    }

    if (tableNeedsRls(tbl)) {
      if (liveTable === undefined || !liveTable.rlsEnabled) {
        stmts.push(`ALTER TABLE ${tbl.schema}.${tbl.name} ENABLE ROW LEVEL SECURITY;`);
      }
      if (liveTable === undefined || !liveTable.rlsForced) {
        stmts.push(`ALTER TABLE ${tbl.schema}.${tbl.name} FORCE ROW LEVEL SECURITY;`);
      }
    }

    // Grants (always emitted when generating fresh DDL; only emitted in diff mode if live table absent)
    if (existing === undefined || liveTable === undefined) {
      stmts.push(`REVOKE ALL ON TABLE ${tbl.schema}.${tbl.name} FROM PUBLIC;`);
      for (const [role, grant] of Object.entries(tbl.grants)) {
        if (grant !== undefined) {
          stmts.push(...formatRoleGrants(tbl.schema, tbl.name, role, grant));
        }
      }
    }

    // Policies: prefer ALTER POLICY over DROP/CREATE when diffing!
    const declaredPolicies = graph.spec.policies.filter((p) => p.table === tbl.name);
    const declaredNames = new Set(declaredPolicies.map((p) => p.name));
    const livePols = existingPoliciesByTable.get(tbl.name);
    const refPols = refPoliciesByTable.get(tbl.name);

    if (livePols !== undefined) {
      for (const livePol of livePols.values()) {
        if (!declaredNames.has(livePol.name)) {
          stmts.push(`DROP POLICY ${livePol.name} ON ${tbl.schema}.${tbl.name};`);
        }
      }
    }

    for (const pol of declaredPolicies) {
      const livePol = livePols?.get(pol.name);
      const refPol = refPols?.get(pol.name);
      if (livePol === undefined) {
        stmts.push(formatCreatePolicy(pol, tbl.schema));
      } else if (!policyMatchesLive(pol, livePol, refPol)) {
        if (livePol.permissive === pol.permissive && livePol.command === pol.command) {
          stmts.push(formatAlterPolicy(pol, tbl.schema));
        } else {
          stmts.push(`DROP POLICY ${pol.name} ON ${tbl.schema}.${tbl.name};`);
          stmts.push(formatCreatePolicy(pol, tbl.schema));
        }
      }
    }

    if (stmts.length > 0) {
      batches.push(wrapBatch(`table:${tbl.schema}.${tbl.name}`, stmts, lockTimeout));
    }
  }

  // 2. Views batch (`security_invoker = true` + explicit grants)
  const existingViews = new Map((existing?.views ?? []).map((v) => [v.name, v]));
  const viewStmts: string[] = [];
  for (const view of graph.spec.views) {
    const liveView = existingViews.get(view.name);
    if (liveView === undefined || !liveView.reloptions.includes("security_invoker=true")) {
      viewStmts.push(`ALTER VIEW ${view.schema}.${view.name} SET (security_invoker = true);`);
    }
    if (existing === undefined || liveView === undefined) {
      viewStmts.push(`REVOKE ALL ON TABLE ${view.schema}.${view.name} FROM PUBLIC;`);
      if (view.selectRoles.length > 0) {
        viewStmts.push(
          `GRANT SELECT ON TABLE ${view.schema}.${view.name} TO ${view.selectRoles.join(", ")};`,
        );
      }
    }
  }
  if (viewStmts.length > 0) {
    batches.push(wrapBatch("views", viewStmts, lockTimeout));
  }

  // 3. Functions EXECUTE lockdown batch (zero PUBLIC EXECUTE)
  const existingFns = new Map(
    (existing?.functions ?? []).map((f) => [`${f.schema}.${f.name}(${f.identityArgs})`, f]),
  );
  const fnStmts: string[] = [];
  for (const fn of graph.spec.functions) {
    const sig = `${fn.schema}.${fn.name}(${fn.argTypes.join(", ")})`;
    const liveFn = existingFns.get(sig);
    if (existing === undefined || liveFn === undefined || liveFn.publicExecute) {
      fnStmts.push(`REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC;`);
      if (fn.executeRoles.length > 0) {
        fnStmts.push(`GRANT EXECUTE ON FUNCTION ${sig} TO ${fn.executeRoles.join(", ")};`);
      }
    }
  }
  if (fnStmts.length > 0) {
    batches.push(wrapBatch("functions", fnStmts, lockTimeout));
  }

  const totalStatements = batches.reduce((acc, b) => acc + b.statements.length, 0);
  return {
    batches,
    totalStatements,
    toSql(): string {
      return batches.map((b) => b.sql).join("\n\n");
    },
  };
}
