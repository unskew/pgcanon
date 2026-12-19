/**
 * Core invariant: Deep PostgreSQL 18+ schema & security verifier
 * (`verifySchema(clientOrPool, graph, { mode })`) running under
 * `SET LOCAL search_path = pg_catalog`. Enforces exact or compatible
 * rolling-deploy verification across tables, columns, RLS matrices,
 * partitions, views/matviews, roles, privileges, functions, triggers,
 * PG 18 `conenforced`/`contype='n'` constraints, and indexes.
 */

import {
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  introspectCatalog,
} from "./catalog-introspect.js";
import type { PgConnection, PgDriver } from "./driver.js";
import { expectedTableComment } from "./emit-guards.js";
import { validateGraph } from "./graph.js";
import type { AnyTableDef, Graph, PolicyDef } from "./types/graph-types.js";
import { checkConstraintsTriggersIndexes } from "./verify-checks-integrity.js";
import {
  checkFunctions,
  checkRolesAndPrivileges,
  type VerifyDiagnostic,
} from "./verify-checks-security.js";

export type VerifyMode = "exact" | "compatible";

export interface VerifySchemaOptions {
  readonly mode: VerifyMode;
  /** Optional fresh PG 18 reference catalog snapshot for semantic deparsed policy comparison. */
  readonly referenceCatalog?: CatalogSnapshot;
}

export interface VerifySchemaReport {
  readonly ok: boolean;
  readonly mode: VerifyMode;
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
  readonly snapshot: CatalogSnapshot;
}

function normalizeExpr(expr: string | null | undefined): string {
  if (expr === null || expr === undefined) return "";
  return expr.trim().replaceAll(/\s+/g, " ").toLowerCase();
}

function sameRoles(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((v, i) => v === sb[i]);
}

function checkTablesColumnsPoliciesViews(
  snap: CatalogSnapshot,
  graph: Graph,
  mode: VerifyMode,
  referenceCatalog: CatalogSnapshot | undefined,
  out: VerifyDiagnostic[],
): void {
  const declaredTables = new Map<string, AnyTableDef>(
    Object.values(graph.tables).map((t) => [t.name, t]),
  );
  const liveTables = new Map(snap.tables.map((t) => [t.name, t]));

  // 1. Check undeclared live tables (security breach unless RLS-forced + zero app grants in compatible mode)
  for (const live of snap.tables) {
    if (!declaredTables.has(live.name)) {
      const webAny =
        snap.privileges.anyColumnPrivs[live.name]?.["app_web"]?.["SELECT"] === true ||
        snap.privileges.anyColumnPrivs[live.name]?.["app_web"]?.["INSERT"] === true ||
        snap.privileges.anyColumnPrivs[live.name]?.["app_web"]?.["UPDATE"] === true ||
        snap.privileges.tablePrivs[live.name]?.["app_web"]?.["DELETE"] === true;
      const workerAny =
        snap.privileges.anyColumnPrivs[live.name]?.["app_worker"]?.["SELECT"] === true ||
        snap.privileges.anyColumnPrivs[live.name]?.["app_worker"]?.["INSERT"] === true ||
        snap.privileges.anyColumnPrivs[live.name]?.["app_worker"]?.["UPDATE"] === true ||
        snap.privileges.tablePrivs[live.name]?.["app_worker"]?.["DELETE"] === true;

      if (mode === "compatible" && live.rlsEnabled && live.rlsForced && !webAny && !workerAny) {
        out.push({
          severity: "warning",
          category: "drift",
          code: "UNDECLARED_LOCKED_TABLE",
          object: `table:${live.name}`,
          message: `Undeclared table "${live.name}" has FORCE RLS and zero app grants (tolerated in compatible mode)`,
          remediationSql: `-- Classify table public.${live.name} in Graph or drop it after migration`,
        });
      } else {
        out.push({
          severity: "error",
          category: "security",
          code: "UNCLASSIFIED_TABLE",
          object: `table:${live.name}`,
          message: `Unclassified table "${live.name}" found in public schema (rlsForced=${live.rlsForced}, appGrants=${webAny || workerAny})`,
          remediationSql: `ALTER TABLE public.${live.name} ENABLE ROW LEVEL SECURITY; ALTER TABLE public.${live.name} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE public.${live.name} FROM PUBLIC, app_web, app_worker;`,
        });
      }
    }
  }

  // 2. Check declared tables: existence, ownership, COMMENT, FORCE RLS, columns
  const liveColsByTable = new Map<string, Map<string, (typeof snap.columns)[number]>>();
  for (const col of snap.columns) {
    let map = liveColsByTable.get(col.table);
    if (map === undefined) {
      map = new Map();
      liveColsByTable.set(col.table, map);
    }
    map.set(col.name, col);
  }

  for (const tbl of declaredTables.values()) {
    const live = liveTables.get(tbl.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${tbl.name}`,
        message: `Declared table "${tbl.name}" is missing from database`,
        remediationSql: `-- Run SQL migration creating ${tbl.schema}.${tbl.name}`,
      });
      continue;
    }

    if (live.owner !== tbl.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "WRONG_TABLE_OWNER",
        object: `table:${tbl.name}`,
        message: `Table ${tbl.name} owner expected "${tbl.owner}", got "${live.owner}"`,
        remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} OWNER TO ${tbl.owner};`,
      });
    }

    const wantComment = expectedTableComment(tbl);
    if (live.comment !== wantComment) {
      out.push({
        severity: mode === "exact" ? "error" : "warning",
        category: "drift",
        code: "TABLE_COMMENT_DRIFT",
        object: `table:${tbl.name}`,
        message: `Table ${tbl.name} comment expected "${wantComment}", got "${live.comment ?? "<none>"}"`,
        remediationSql: `COMMENT ON TABLE ${tbl.schema}.${tbl.name} IS '${wantComment.replaceAll("'", "''")}';`,
      });
    }

    const requiresRls = !(tbl.scope.kind === "global" && tbl.scope.public);
    if (requiresRls && (!live.rlsEnabled || !live.rlsForced)) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_FORCE_RLS",
        object: `table:${tbl.name}`,
        message: `Table ${tbl.name} must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
        remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${tbl.schema}.${tbl.name} FORCE ROW LEVEL SECURITY;`,
      });
    }

    const liveCols = liveColsByTable.get(tbl.name) ?? new Map();
    for (const colName of Object.keys(tbl.columns)) {
      if (!liveCols.has(colName)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_COLUMN",
          object: `column:${tbl.name}.${colName}`,
          message: `Declared column ${tbl.name}.${colName} does not exist`,
          remediationSql: `-- Add missing column ${colName} to ${tbl.schema}.${tbl.name}`,
        });
      }
    }

    for (const [liveColName, liveCol] of liveCols.entries()) {
      if (!(liveColName in tbl.columns)) {
        const isSafeExpand = !liveCol.notNull || liveCol.hasDefault || liveCol.generated;
        if (mode === "compatible" && isSafeExpand) {
          out.push({
            severity: "warning",
            category: "drift",
            code: "EXTRA_EXPAND_COLUMN",
            object: `column:${tbl.name}.${liveColName}`,
            message: `Extra nullable/defaulted column ${tbl.name}.${liveColName} (tolerated in compatible mode)`,
            remediationSql: `-- Declare ${tbl.name}.${liveColName} in Graph once rollout completes`,
          });
        } else {
          out.push({
            severity: "error",
            category: isSafeExpand ? "drift" : "integrity",
            code: isSafeExpand ? "EXTRA_COLUMN" : "BREAKING_EXTRA_COLUMN",
            object: `column:${tbl.name}.${liveColName}`,
            message: `Undeclared column ${tbl.name}.${liveColName} (notNull=${liveCol.notNull}, hasDefault=${liveCol.hasDefault})`,
            remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} DROP COLUMN ${liveColName};`,
          });
        }
      }
    }
  }

  // 3. Complete RLS policy matrix verification (missing, extra/rogue, missing WITH CHECK, ref diff)
  const livePolsByTable = new Map<string, Map<string, CatalogPolicyInfo>>();
  for (const pol of snap.policies) {
    let byName = livePolsByTable.get(pol.table);
    if (byName === undefined) {
      byName = new Map();
      livePolsByTable.set(pol.table, byName);
    }
    byName.set(pol.name, pol);
  }
  const refPolsByTable = new Map<string, Map<string, CatalogPolicyInfo>>();
  for (const pol of referenceCatalog?.policies ?? []) {
    let byName = refPolsByTable.get(pol.table);
    if (byName === undefined) {
      byName = new Map();
      refPolsByTable.set(pol.table, byName);
    }
    byName.set(pol.name, pol);
  }

  const declaredPolsByTable = new Map<string, Map<string, PolicyDef>>();
  for (const pol of graph.spec.policies) {
    let byName = declaredPolsByTable.get(pol.table);
    if (byName === undefined) {
      byName = new Map();
      declaredPolsByTable.set(pol.table, byName);
    }
    byName.set(pol.name, pol);
  }

  for (const tbl of declaredTables.values()) {
    if (!liveTables.has(tbl.name)) continue;
    const declared = declaredPolsByTable.get(tbl.name) ?? new Map<string, PolicyDef>();
    const live = livePolsByTable.get(tbl.name) ?? new Map<string, CatalogPolicyInfo>();
    const ref = refPolsByTable.get(tbl.name);

    // Extra / rogue policies
    for (const livePol of live.values()) {
      if (!declared.has(livePol.name)) {
        out.push({
          severity: "error",
          category: "security",
          code: "EXTRA_POLICY",
          object: `policy:${tbl.name}.${livePol.name}`,
          message: `Undeclared policy "${livePol.name}" (${livePol.permissive ? "PERMISSIVE" : "RESTRICTIVE"} FOR ${livePol.command}) exists on ${tbl.name}`,
          remediationSql: `DROP POLICY ${livePol.name} ON ${tbl.schema}.${tbl.name};`,
        });
      }
    }

    // Missing or drifted policies
    for (const decPol of declared.values()) {
      const livePol = live.get(decPol.name);
      if (livePol === undefined) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_POLICY",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Declared policy "${decPol.name}" is missing on ${tbl.name}`,
          remediationSql: `-- Re-emit via emitCatalogGuards(graph) for ${tbl.schema}.${tbl.name}`,
        });
        continue;
      }

      if (
        livePol.permissive !== decPol.permissive ||
        livePol.command !== decPol.command ||
        !sameRoles(livePol.roles, decPol.roles)
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "POLICY_DRIFT",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Policy "${decPol.name}" on ${tbl.name} header drifted (permissive=${livePol.permissive}, cmd=${livePol.command}, roles=[${livePol.roles.join(",")}])`,
          remediationSql: `DROP POLICY ${decPol.name} ON ${tbl.schema}.${tbl.name}; -- Recreate from emitCatalogGuards(graph)`,
        });
        continue;
      }

      if (decPol.withCheck !== undefined && livePol.withCheck === null) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_WITH_CHECK",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Policy "${decPol.name}" on ${tbl.name} is missing its WITH CHECK expression`,
          remediationSql: `ALTER POLICY ${decPol.name} ON ${tbl.schema}.${tbl.name} WITH CHECK (${decPol.withCheck});`,
        });
      }
      if (decPol.using !== undefined && livePol.qual === null) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_USING",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Policy "${decPol.name}" on ${tbl.name} is missing its USING expression`,
          remediationSql: `ALTER POLICY ${decPol.name} ON ${tbl.schema}.${tbl.name} USING (${decPol.using});`,
        });
      }

      // When a fresh PG 18 reference snapshot is provided, compare deparsed expressions identically!
      const refPol = ref?.get(decPol.name);
      if (refPol !== undefined) {
        if (
          normalizeExpr(livePol.qual) !== normalizeExpr(refPol.qual) ||
          normalizeExpr(livePol.withCheck) !== normalizeExpr(refPol.withCheck)
        ) {
          out.push({
            severity: "error",
            category: "security",
            code: "POLICY_EXPRESSION_DRIFT",
            object: `policy:${tbl.name}.${decPol.name}`,
            message: `Policy "${decPol.name}" on ${tbl.name} expression drifted from PG 18 reference`,
            remediationSql: `ALTER POLICY ${decPol.name} ON ${tbl.schema}.${tbl.name}${decPol.using ? ` USING (${decPol.using})` : ""}${decPol.withCheck ? ` WITH CHECK (${decPol.withCheck})` : ""};`,
          });
        }
      }
    }
  }

  // 4. Child partitions: must enforce RLS and hold zero direct app role grants.
  for (const part of snap.partitions) {
    if (!part.rlsEnabled || !part.rlsForced || part.directAppGrants.length > 0) {
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_RLS_OR_GRANT",
        object: `partition:${part.name}`,
        message: `Partition ${part.name} of ${part.parentName} violates RLS/grant hygiene (rlsForced=${part.rlsForced}, directAppGrants=[${part.directAppGrants.join(",")}])`,
        remediationSql: `ALTER TABLE public.${part.name} ENABLE ROW LEVEL SECURITY; ALTER TABLE public.${part.name} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE public.${part.name} FROM PUBLIC, app_web, app_worker;`,
      });
    }
  }

  // 5. Materialized views over tenant / principal / sink tables are forbidden (bypass RLS!).
  for (const mv of snap.matviews) {
    const protectedRefs = mv.referencedTables.filter((refName) => {
      const refTbl = declaredTables.get(refName);
      return refTbl !== undefined && !(refTbl.scope.kind === "global" && refTbl.scope.public);
    });
    if (protectedRefs.length > 0) {
      out.push({
        severity: "error",
        category: "security",
        code: "TENANT_MATVIEW",
        object: `matview:${mv.name}`,
        message: `Materialized view ${mv.name} references RLS-protected table(s) [${protectedRefs.join(", ")}]`,
        remediationSql: `DROP MATERIALIZED VIEW public.${mv.name};`,
      });
    }
  }

  // 6. Views: every live view must enforce `security_invoker=true`, and declared views must match owner.
  const liveViews = new Map(snap.views.map((v) => [v.name, v]));
  const declaredViewNames = new Set(graph.spec.views.map((v) => v.name));
  for (const liveView of snap.views) {
    if (
      !declaredViewNames.has(liveView.name) &&
      !liveView.reloptions.includes("security_invoker=true")
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_SECURITY_INVOKER",
        object: `view:${liveView.name}`,
        message: `Undeclared view ${liveView.name} is missing security_invoker=true in pg_class.reloptions`,
        remediationSql: `ALTER VIEW ${liveView.schema}.${liveView.name} SET (security_invoker = true);`,
      });
    }
  }
  for (const viewSpec of graph.spec.views) {
    const liveView = liveViews.get(viewSpec.name);
    if (liveView === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_VIEW",
        object: `view:${viewSpec.name}`,
        message: `Declared view "${viewSpec.name}" is missing`,
        remediationSql: `-- Re-create view ${viewSpec.schema}.${viewSpec.name} WITH (security_invoker = true)`,
      });
      continue;
    }
    if (liveView.owner !== viewSpec.owner) {
      out.push({
        severity: "error",
        category: "security",
        code: "WRONG_VIEW_OWNER",
        object: `view:${viewSpec.name}`,
        message: `View ${viewSpec.name} owner expected "${viewSpec.owner}", got "${liveView.owner}"`,
        remediationSql: `ALTER VIEW ${viewSpec.schema}.${viewSpec.name} OWNER TO ${viewSpec.owner};`,
      });
    }
    if (!liveView.reloptions.includes("security_invoker=true")) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_SECURITY_INVOKER",
        object: `view:${viewSpec.name}`,
        message: `View ${viewSpec.name} is missing security_invoker=true in pg_class.reloptions`,
        remediationSql: `ALTER VIEW ${viewSpec.schema}.${viewSpec.name} SET (security_invoker = true);`,
      });
    }
  }
}

export async function verifySchema(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
  options: VerifySchemaOptions,
): Promise<VerifySchemaReport> {
  validateGraph(graph);
  const snapshot = await introspectCatalog(clientOrPool, graph);
  const diagnostics: VerifyDiagnostic[] = [];

  checkTablesColumnsPoliciesViews(
    snapshot,
    graph,
    options.mode,
    options.referenceCatalog,
    diagnostics,
  );
  checkRolesAndPrivileges(snapshot, graph, diagnostics);
  checkFunctions(snapshot, graph, diagnostics);
  checkConstraintsTriggersIndexes(snapshot, graph, diagnostics);

  const errors = diagnostics.filter((d) => d.severity === "error");
  const warnings = diagnostics.filter((d) => d.severity === "warning");

  return {
    ok: errors.length === 0,
    mode: options.mode,
    diagnostics,
    errors,
    warnings,
    snapshot,
  };
}
