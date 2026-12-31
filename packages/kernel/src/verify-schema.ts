/**
 * Core invariant: Deep PostgreSQL 18+ schema & security verifier
 * (`verifySchema(clientOrPool, graph, { mode })`) running under
 * `SET LOCAL search_path = pg_catalog` inside an always-rolled-back session.
 * Enforces exact or compatible rolling-deploy verification across tables in every
 * non-system schema, column types, RLS matrices (policy expressions compared
 * against PostgreSQL's OWN deparse of the declared `Graph` strings, replayed onto
 * rolled-back scratch tables — never a self-snapshot), partitions, views/matviews,
 * roles, privileges, functions, triggers, constraints, and indexes. Fails closed
 * (security error) whenever independent policy verification cannot run.
 */

import type { PgConnection, PgDriver } from "@pgcanon/core";
import { assertSamePgMajor } from "@pgcanon/core/internal";
import type { CatalogPolicyInfo, CatalogSnapshot } from "@pgcanon/verify";
import { assertVerifyMode, isSecurityInvokerView, qualifiedName } from "@pgcanon/verify/internal";
import type {
  DeparsedCheckInfo,
  DeparsedDeclaredDefinitions,
  DeparsedIndexPredicateInfo,
} from "./catalog-deparse.js";
import { introspectCatalog, introspectCatalogWithDeparse } from "./catalog-introspect.js";
import { expectedTableComment, indexExpectedPolicies } from "./emit-guards.js";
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
  /**
   * Optional externally produced PG 18 reference snapshot (e.g. a golden catalog of a
   * fresh migration run). When omitted, declared policies are replayed onto rolled-back
   * scratch tables and deparsed by the live server itself.
   */
  readonly referenceCatalog?: CatalogSnapshot;
  /** Opt in to weaker isolation only for a caller-owned transaction. */
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
}

export interface VerifySchemaReport {
  /**
   * exact: zero errors. compatible: zero errors outside `COMPATIBLE_TOLERATED_ERROR_CODES`
   * (expand-phase drift is emitted as warnings, while missing/incompatible schema objects
   * and security regressions still fail).
   */
  readonly ok: boolean;
  readonly mode: VerifyMode;
  readonly diagnostics: readonly VerifyDiagnostic[];
  readonly errors: readonly VerifyDiagnostic[];
  readonly warnings: readonly VerifyDiagnostic[];
  readonly snapshot: CatalogSnapshot;
  /**
   * Declared policies in PostgreSQL-deparsed form (the independent reference used for
   * `POLICY_EXPRESSION_DRIFT`). Pass as `emitCatalogGuards(graph, { expectedPolicies })`
   * so converged policies never produce redundant `ALTER POLICY` statements.
   */
  readonly expectedPolicies: readonly CatalogPolicyInfo[];
}

/**
 * Error codes tolerated by `mode: "compatible"`. All expected expand-phase drift
 * (`EXTRA_EXPAND_COLUMN`, `UNDECLARED_LOCKED_TABLE`, `TABLE_COMMENT_DRIFT`,
 * `INVALID_INDEX`, `CONSTRAINT_NOT_VALID`) is already emitted as `severity: "warning"`,
 * so `compatible` fails closed on every remaining `security` and `integrity` error.
 */
const COMPATIBLE_TOLERATED_ERROR_CODES: ReadonlySet<string> = new Set();

const CANONICAL_PG_TYPES: Readonly<Record<string, string>> = {
  timestamptz: "timestamp with time zone",
  timestamp: "timestamp without time zone",
  timetz: "time with time zone",
  time: "time without time zone",
  int: "integer",
  int2: "smallint",
  int4: "integer",
  int8: "bigint",
  bool: "boolean",
  varchar: "character varying",
  float4: "real",
  float8: "double precision",
};

/** Compares a declared codec `pgType` with `format_type(atttypid, atttypmod)` (typmods tolerated). */
export function pgTypeMatches(declared: string, live: string): boolean {
  const want = CANONICAL_PG_TYPES[declared.toLowerCase()] ?? declared.toLowerCase();
  const have = live.toLowerCase();
  return have === want || have.startsWith(`${want}(`);
}

function sameRoles(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((v, i) => v === sb[i]);
}

function runtimeRoleHasAccess(snap: CatalogSnapshot, key: string): boolean {
  return snap.runtimeRoles.some((role) => {
    const tbl = snap.privileges.tablePrivs[key]?.[role] ?? {};
    const anyCol = snap.privileges.anyColumnPrivs[key]?.[role] ?? {};
    return Object.values(tbl).some(Boolean) || Object.values(anyCol).some(Boolean);
  });
}

function policyAlterSql(tbl: AnyTableDef, decPol: PolicyDef): string {
  return `ALTER POLICY ${decPol.name} ON ${tbl.schema}.${tbl.name}${decPol.using !== undefined ? ` USING (${decPol.using})` : ""}${decPol.withCheck !== undefined ? ` WITH CHECK (${decPol.withCheck})` : ""};`;
}

function checkUndeclaredTables(
  snap: CatalogSnapshot,
  graph: Graph,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const declared = new Set(Object.values(graph.tables).map((t) => qualifiedName(t.schema, t.name)));
  const tableSchemas = new Set(Object.values(graph.tables).map((t) => t.schema));
  const runtimeList = [...snap.runtimeRoles, "PUBLIC"].join(", ");

  for (const live of snap.tables) {
    const key = qualifiedName(live.schema, live.name);
    if (declared.has(key)) continue;
    const runtimeAccess = runtimeRoleHasAccess(snap, key) || live.hasPublicGrants;
    const remediationSql = `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${key} FROM ${runtimeList};`;

    if (!tableSchemas.has(live.schema)) {
      // Outside the graph's table schemas, only tables reachable by runtime roles / PUBLIC are a breach
      // (owner-only secrets such as definer HMAC keys are legitimate).
      if (runtimeAccess) {
        out.push({
          severity: "error",
          category: "security",
          code: "UNCLASSIFIED_TABLE",
          object: `table:${key}`,
          message: `Unclassified table "${key}" outside the Graph's schemas is reachable by runtime roles or PUBLIC`,
          remediationSql,
        });
      }
      continue;
    }

    if (mode === "compatible" && live.rlsEnabled && live.rlsForced && !runtimeAccess) {
      out.push({
        severity: "warning",
        category: "drift",
        code: "UNDECLARED_LOCKED_TABLE",
        object: `table:${live.name}`,
        message: `Undeclared table "${key}" has FORCE RLS and zero app grants (tolerated in compatible mode)`,
        remediationSql: `-- Classify table ${key} in Graph or drop it after migration`,
      });
    } else {
      out.push({
        severity: "error",
        category: "security",
        code: "UNCLASSIFIED_TABLE",
        object: `table:${live.name}`,
        message: `Unclassified table "${live.name}" found in ${live.schema} schema (rlsForced=${live.rlsForced}, appGrants=${runtimeAccess})`,
        remediationSql,
      });
    }
  }
}

function checkDeclaredTablesAndColumns(
  snap: CatalogSnapshot,
  graph: Graph,
  mode: VerifyMode,
  out: VerifyDiagnostic[],
): void {
  const liveTables = new Map(snap.tables.map((t) => [qualifiedName(t.schema, t.name), t]));
  const liveColsByTable = new Map<string, Map<string, (typeof snap.columns)[number]>>();
  for (const col of snap.columns) {
    const key = qualifiedName(col.schema, col.table);
    let map = liveColsByTable.get(key);
    if (map === undefined) {
      map = new Map();
      liveColsByTable.set(key, map);
    }
    map.set(col.name, col);
  }

  for (const tbl of Object.values(graph.tables)) {
    const key = qualifiedName(tbl.schema, tbl.name);
    const live = liveTables.get(key);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${tbl.name}`,
        message: `Declared table "${tbl.name}" is missing from database`,
        remediationSql: `-- Run SQL migration creating ${key}`,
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
        remediationSql: `ALTER TABLE ${key} OWNER TO ${tbl.owner};`,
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
        remediationSql: `COMMENT ON TABLE ${key} IS '${wantComment.replaceAll("'", "''")}';`,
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
        remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY;`,
      });
    }

    const liveCols = liveColsByTable.get(key) ?? new Map();
    for (const [colName, colDef] of Object.entries(tbl.columns)) {
      const liveCol = liveCols.get(colName);
      if (liveCol === undefined) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_COLUMN",
          object: `column:${tbl.name}.${colName}`,
          message: `Declared column ${tbl.name}.${colName} does not exist`,
          remediationSql: `-- Add missing column ${colName} to ${key}`,
        });
      } else {
        if (!pgTypeMatches(colDef.codec.pgType, liveCol.pgType)) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "COLUMN_TYPE_MISMATCH",
            object: `column:${tbl.name}.${colName}`,
            message: `Column ${tbl.name}.${colName} type expected "${colDef.codec.pgType}", got "${liveCol.pgType}"`,
            remediationSql: `ALTER TABLE ${key} ALTER COLUMN ${colName} TYPE ${colDef.codec.pgType};`,
          });
        }
        if (colDef.hasDefault && !colDef.isGenerated && !liveCol.hasDefault && !liveCol.generated) {
          out.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_COLUMN_DEFAULT",
            object: `column:${tbl.name}.${colName}`,
            message: `Column ${tbl.name}.${colName} declares .default() in Graph but has no DEFAULT in database`,
            remediationSql: `ALTER TABLE ${key} ALTER COLUMN ${colName} SET DEFAULT <expr>;`,
          });
        }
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
            remediationSql: `ALTER TABLE ${key} DROP COLUMN ${liveColName};`,
          });
        }
      }
    }
  }
}

function checkPolicies(
  snap: CatalogSnapshot,
  graph: Graph,
  expected: readonly CatalogPolicyInfo[],
  deparsed: DeparsedDeclaredDefinitions | undefined,
  out: VerifyDiagnostic[],
): void {
  if (deparsed?.unavailable !== undefined && deparsed.unavailable !== null) {
    out.push({
      severity: "error",
      category: "security",
      code: "POLICY_VERIFICATION_UNAVAILABLE",
      object: "policies:*",
      message: `Independent policy expression verification could not run (${deparsed.unavailable}); failing closed`,
      remediationSql:
        "-- Grant the verifying role TEMP on the database (or CREATE on a non-graph schema), or pass an external referenceCatalog",
    });
  }
  const failedObjects = new Set<string>();
  for (const failure of deparsed?.failures ?? []) {
    failedObjects.add(failure.object);
    out.push({
      severity: "error",
      category: failure.object.startsWith("index:") ? "integrity" : "security",
      code: failure.object.startsWith("policy:")
        ? "POLICY_EXPRESSION_UNVERIFIABLE"
        : failure.object.startsWith("index:")
          ? "INDEX_PREDICATE_UNVERIFIABLE"
          : "CHECK_EXPRESSION_UNVERIFIABLE",
      object: failure.object,
      message: `PostgreSQL rejected the declared definition of ${failure.object} during scratch replay: ${failure.message}`,
      remediationSql: `-- Fix the declared Graph expression for ${failure.object}`,
    });
  }

  const livePols = new Map(
    snap.policies.map((p) => [`${qualifiedName(p.schema, p.table)}.${p.name}`, p]),
  );
  const expectedPols = indexExpectedPolicies(expected);
  const declaredKeys = new Set<string>();
  const liveTables = new Set(snap.tables.map((t) => qualifiedName(t.schema, t.name)));

  for (const tbl of Object.values(graph.tables)) {
    const tkey = qualifiedName(tbl.schema, tbl.name);
    if (!liveTables.has(tkey)) continue;
    for (const decPol of graph.spec.policies.filter((p) => p.table === tbl.name)) {
      declaredKeys.add(`${tkey}.${decPol.name}`);
      const livePol = livePols.get(`${tkey}.${decPol.name}`);
      if (livePol === undefined) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_POLICY",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Declared policy "${decPol.name}" is missing on ${tbl.name}`,
          remediationSql: `-- Re-emit via emitCatalogGuards(graph) for ${tkey}`,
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
          remediationSql: `DROP POLICY ${decPol.name} ON ${tkey}; -- Recreate from emitCatalogGuards(graph)`,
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
          remediationSql: `ALTER POLICY ${decPol.name} ON ${tkey} WITH CHECK (${decPol.withCheck});`,
        });
      }
      if (decPol.using !== undefined && livePol.qual === null) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_USING",
          object: `policy:${tbl.name}.${decPol.name}`,
          message: `Policy "${decPol.name}" on ${tbl.name} is missing its USING expression`,
          remediationSql: `ALTER POLICY ${decPol.name} ON ${tkey} USING (${decPol.using});`,
        });
      }

      // Independent expression comparison against PostgreSQL's own deparse of the declared strings.
      const objectKey = `policy:${tbl.name}.${decPol.name}`;
      const refPol = expectedPols.get(`${tkey}.${decPol.name}`);
      if (refPol === undefined) {
        if (
          deparsed !== undefined &&
          deparsed.unavailable === null &&
          !failedObjects.has(objectKey)
        ) {
          out.push({
            severity: "error",
            category: "security",
            code: "POLICY_EXPRESSION_UNVERIFIABLE",
            object: objectKey,
            message: `No PostgreSQL-deparsed reference was produced for policy "${decPol.name}" on ${tbl.name}`,
            remediationSql: policyAlterSql(tbl, decPol),
          });
        } else if (deparsed === undefined) {
          out.push({
            severity: "error",
            category: "security",
            code: "POLICY_EXPRESSION_UNVERIFIABLE",
            object: objectKey,
            message: `referenceCatalog has no entry for declared policy "${decPol.name}" on ${tbl.name}`,
            remediationSql: policyAlterSql(tbl, decPol),
          });
        }
        continue;
      }
      if (livePol.qual !== refPol.qual || livePol.withCheck !== refPol.withCheck) {
        out.push({
          severity: "error",
          category: "security",
          code: "POLICY_EXPRESSION_DRIFT",
          object: objectKey,
          message: `Policy "${decPol.name}" on ${tbl.name} expression drifted from the PostgreSQL-deparsed Graph declaration (live USING ${livePol.qual ?? "<none>"} WITH CHECK ${livePol.withCheck ?? "<none>"}; expected USING ${refPol.qual ?? "<none>"} WITH CHECK ${refPol.withCheck ?? "<none>"})`,
          remediationSql: policyAlterSql(tbl, decPol),
        });
      }
    }
  }

  // Extra / rogue policies on any declared table
  const declaredTableKeys = new Set(
    Object.values(graph.tables).map((t) => qualifiedName(t.schema, t.name)),
  );
  for (const livePol of snap.policies) {
    const tkey = qualifiedName(livePol.schema, livePol.table);
    if (!declaredTableKeys.has(tkey) || declaredKeys.has(`${tkey}.${livePol.name}`)) continue;
    out.push({
      severity: "error",
      category: "security",
      code: "EXTRA_POLICY",
      object: `policy:${livePol.table}.${livePol.name}`,
      message: `Undeclared policy "${livePol.name}" (${livePol.permissive ? "PERMISSIVE" : "RESTRICTIVE"} FOR ${livePol.command}) exists on ${livePol.table}`,
      remediationSql: `DROP POLICY ${livePol.name} ON ${tkey};`,
    });
  }
}

function checkPartitionsMatviewsViews(
  snap: CatalogSnapshot,
  graph: Graph,
  out: VerifyDiagnostic[],
): void {
  const runtimeList = [...snap.runtimeRoles, "PUBLIC"].join(", ");
  // Child partitions: must enforce RLS and hold zero direct runtime role grants.
  for (const part of snap.partitions) {
    if (!part.rlsEnabled || !part.rlsForced || part.directAppGrants.length > 0) {
      const key = qualifiedName(part.schema, part.name);
      out.push({
        severity: "error",
        category: "security",
        code: "PARTITION_RLS_OR_GRANT",
        object: `partition:${part.name}`,
        message: `Partition ${key} of ${qualifiedName(part.parentSchema, part.parentName)} violates RLS/grant hygiene (rlsForced=${part.rlsForced}, directAppGrants=[${part.directAppGrants.join(",")}])`,
        remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY; REVOKE ALL ON TABLE ${key} FROM ${runtimeList};`,
      });
    }
  }

  // Materialized views reaching RLS-protected tables (directly or through views) bypass RLS.
  const protectedTables = new Set(
    Object.values(graph.tables)
      .filter((t) => !(t.scope.kind === "global" && t.scope.public))
      .map((t) => qualifiedName(t.schema, t.name)),
  );
  for (const mv of snap.matviews) {
    const protectedRefs = mv.referencedTables.filter((ref) => protectedTables.has(ref));
    if (protectedRefs.length > 0) {
      out.push({
        severity: "error",
        category: "security",
        code: "TENANT_MATVIEW",
        object: `matview:${mv.name}`,
        message: `Materialized view ${qualifiedName(mv.schema, mv.name)} references RLS-protected table(s) [${protectedRefs.join(", ")}]`,
        remediationSql: `DROP MATERIALIZED VIEW ${qualifiedName(mv.schema, mv.name)};`,
      });
    }
  }

  // Views: every live view must enforce `security_invoker=true`, and declared views must match owner.
  const liveViews = new Map(snap.views.map((v) => [qualifiedName(v.schema, v.name), v]));
  const declaredViews = new Set(graph.spec.views.map((v) => qualifiedName(v.schema, v.name)));
  for (const liveView of snap.views) {
    const key = qualifiedName(liveView.schema, liveView.name);
    if (!declaredViews.has(key) && !isSecurityInvokerView(liveView.reloptions)) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_SECURITY_INVOKER",
        object: `view:${liveView.name}`,
        message: `Undeclared view ${key} is missing security_invoker=true in pg_class.reloptions`,
        remediationSql: `ALTER VIEW ${key} SET (security_invoker = true);`,
      });
    }
  }
  for (const viewSpec of graph.spec.views) {
    const key = qualifiedName(viewSpec.schema, viewSpec.name);
    const liveView = liveViews.get(key);
    if (liveView === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_VIEW",
        object: `view:${viewSpec.name}`,
        message: `Declared view "${viewSpec.name}" is missing`,
        remediationSql: `-- Re-create view ${key} WITH (security_invoker = true)`,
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
        remediationSql: `ALTER VIEW ${key} OWNER TO ${viewSpec.owner};`,
      });
    }
    if (!isSecurityInvokerView(liveView.reloptions)) {
      out.push({
        severity: "error",
        category: "security",
        code: "VIEW_SECURITY_INVOKER",
        object: `view:${viewSpec.name}`,
        message: `View ${viewSpec.name} is missing security_invoker=true in pg_class.reloptions`,
        remediationSql: `ALTER VIEW ${key} SET (security_invoker = true);`,
      });
    }
  }
}

export async function verifySchema(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
  options: VerifySchemaOptions,
): Promise<VerifySchemaReport> {
  const mode = assertVerifyMode(options.mode);
  validateGraph(graph);

  let snapshot: CatalogSnapshot;
  let expectedPolicies: readonly CatalogPolicyInfo[];
  let deparsed: DeparsedDeclaredDefinitions | undefined;
  if (options.referenceCatalog !== undefined) {
    snapshot = await introspectCatalog(clientOrPool, graph, options);
    assertSamePgMajor(snapshot.serverVersionNum, options.referenceCatalog.serverVersionNum);
    const declared = new Set(
      Object.values(graph.tables).flatMap((tbl) =>
        graph.spec.policies
          .filter((p) => p.table === tbl.name)
          .map((p) => `${qualifiedName(tbl.schema, tbl.name)}.${p.name}`),
      ),
    );
    expectedPolicies = options.referenceCatalog.policies.filter((p) =>
      declared.has(`${qualifiedName(p.schema, p.table)}.${p.name}`),
    );
  } else {
    const result = await introspectCatalogWithDeparse(clientOrPool, graph, options);
    snapshot = result.snapshot;
    deparsed = result.deparsed;
    expectedPolicies = deparsed.policies;
  }

  const deparsedChecks: readonly DeparsedCheckInfo[] =
    options.referenceCatalog !== undefined
      ? options.referenceCatalog.constraints
          .filter((c) => c.type === "c")
          .map((c) => ({
            schema: c.schema,
            table: c.table,
            name: c.name,
            definition: c.definition,
          }))
      : (deparsed?.checks ?? []);
  const deparsedIndexPredicates: readonly DeparsedIndexPredicateInfo[] =
    options.referenceCatalog !== undefined
      ? options.referenceCatalog.indexes
          .filter((i): i is typeof i & { readonly predicate: string } => i.predicate !== null)
          .map((i) => ({
            schema: i.schema,
            table: i.table,
            name: i.name,
            predicate: i.predicate,
          }))
      : (deparsed?.indexPredicates ?? []);

  const diagnostics: VerifyDiagnostic[] = [];
  checkUndeclaredTables(snapshot, graph, mode, diagnostics);
  checkDeclaredTablesAndColumns(snapshot, graph, mode, diagnostics);
  checkPolicies(snapshot, graph, expectedPolicies, deparsed, diagnostics);
  checkPartitionsMatviewsViews(snapshot, graph, diagnostics);
  checkRolesAndPrivileges(snapshot, graph, diagnostics);
  checkFunctions(snapshot, graph, diagnostics);
  checkConstraintsTriggersIndexes(
    snapshot,
    graph,
    mode,
    deparsedChecks,
    diagnostics,
    deparsedIndexPredicates,
  );

  const errors = diagnostics.filter((d) => d.severity === "error");
  const warnings = diagnostics.filter((d) => d.severity === "warning");
  const ok =
    mode === "exact"
      ? errors.length === 0
      : errors.every((d) => COMPATIBLE_TOLERATED_ERROR_CODES.has(d.code));

  return {
    ok,
    mode,
    diagnostics,
    errors,
    warnings,
    snapshot,
    expectedPolicies,
  };
}
