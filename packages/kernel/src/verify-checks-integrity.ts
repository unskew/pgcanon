/**
 * Core invariant: Pure integrity diagnostic checks over a PG 18 `CatalogSnapshot`
 * for `verifySchema` — covering enabled triggers (`tgenabled IN ('O','A')`) and
 * their full definitions (timing / events / level / deferral / target function),
 * neutered guard functions (no reachable `RAISE`), neutered `counterOnAnchor`
 * trigger bodies (missing `UPDATE`, anchor table, or counter column reference),
 * append-only guard coverage, PG 18 `conenforced`/`convalidated`/`contype='n'`
 * constraints, declared FK / UNIQUE (`NULLS NOT DISTINCT`) / CHECK definitions,
 * constant (`CHECK (true)`) weakening, composite tenant PK/FK shapes,
 * cross-tenant unique indexes, partial-index `WHERE` predicate parity, and
 * `indisvalid AND indisready` index contracts.
 */

import type {
  CatalogConstraintInfo,
  CatalogFunctionInfo,
  CatalogIndexInfo,
  CatalogSnapshot,
  CatalogTriggerInfo,
} from "@pgcanon/verify";
import { isUnconditionalBeforeTrigger, qualifiedName } from "@pgcanon/verify/internal";
import type { DeparsedCheckInfo, DeparsedIndexPredicateInfo } from "./catalog-deparse.js";
import type {
  AnyTableDef,
  ForeignKeyDeleteAction,
  Graph,
  TriggerContractSpec,
} from "./types/graph-types.js";
import { stripSqlCommentsAndStrings, type VerifyDiagnostic } from "./verify-checks-security.js";

const DELETE_ACTION_CODES: Readonly<Record<ForeignKeyDeleteAction, string>> = {
  "NO ACTION": "a",
  RESTRICT: "r",
  CASCADE: "c",
  "SET NULL": "n",
};

function identRegex(ident: string): RegExp {
  const escaped = ident.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`\\b${escaped}\\b`, "i");
}

function counterTriggerBodyProblems(
  source: string,
  anchorTable: string,
  counterColumn: string,
): readonly string[] {
  const stripped = stripSqlCommentsAndStrings(source);
  const problems: string[] = [];
  if (!/\bupdate\b/i.test(stripped)) {
    problems.push("missing UPDATE statement");
  }
  if (!identRegex(anchorTable).test(stripped)) {
    problems.push(`does not reference anchor table "${anchorTable}"`);
  }
  if (!identRegex(counterColumn).test(stripped)) {
    problems.push(`does not reference counter column "${counterColumn}"`);
  }
  return problems;
}

/**
 * True when a PL/pgSQL body contains a reachable-looking error-level `RAISE`
 * (comments and string literals stripped; NOTICE/WARNING/INFO/LOG/DEBUG ignored).
 */
export function functionBodyRaises(source: string): boolean {
  const stripped = stripSqlCommentsAndStrings(source);
  return /\braise\b(?!\s+(?:notice|warning|info|log|debug)\b)/i.test(stripped);
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = new Set(a);
  return sa.size === new Set(b).size && b.every((x) => sa.has(x));
}

export function triggerDefinitionProblems(
  spec: TriggerContractSpec,
  live: CatalogTriggerInfo,
): readonly string[] {
  const problems: string[] = [];
  if (live.functionName !== spec.functionName) {
    problems.push(`function ${live.functionName} (expected ${spec.functionName})`);
  }
  if (live.timing !== spec.timing) problems.push(`timing ${live.timing} (expected ${spec.timing})`);
  if (!sameSet(live.events, spec.events)) {
    problems.push(`events [${live.events.join(", ")}] (expected [${spec.events.join(", ")}])`);
  }
  if (!sameSet(live.updateOf ?? [], spec.updateOf ?? [])) {
    problems.push(
      `UPDATE OF [${live.updateOf?.join(", ") ?? ""}] (expected [${spec.updateOf?.join(", ") ?? ""}])`,
    );
  }
  if (live.whenClause !== (spec.when ?? null)) {
    problems.push(`WHEN ${live.whenClause ?? "<none>"} (expected ${spec.when ?? "<none>"})`);
  }
  const wantLevel = spec.level ?? (spec.events.includes("TRUNCATE") ? "STATEMENT" : undefined);
  if (wantLevel !== undefined && live.level !== wantLevel) {
    problems.push(`level ${live.level} (expected ${wantLevel})`);
  }
  const liveDeferral = !live.deferrable ? undefined : live.initDeferred ? "DEFERRED" : "IMMEDIATE";
  if (liveDeferral !== spec.deferrable) {
    problems.push(
      `deferral ${liveDeferral ?? "NOT DEFERRABLE"} (expected ${spec.deferrable ?? "NOT DEFERRABLE"})`,
    );
  }
  if (spec.referencing?.newTable !== undefined && live.newTable !== spec.referencing.newTable) {
    problems.push(`REFERENCING NEW TABLE ${live.newTable ?? "<none>"}`);
  }
  if (spec.referencing?.oldTable !== undefined && live.oldTable !== spec.referencing.oldTable) {
    problems.push(`REFERENCING OLD TABLE ${live.oldTable ?? "<none>"}`);
  }
  return problems;
}

function findTriggerFunction(
  snap: CatalogSnapshot,
  qualified: string,
): CatalogFunctionInfo | undefined {
  return snap.functions.find(
    (f) => qualifiedName(f.schema, f.name) === qualified && f.identityArgs.trim() === "",
  );
}

function checkTriggers(
  snap: CatalogSnapshot,
  graph: Graph,
  tables: readonly AnyTableDef[],
  out: VerifyDiagnostic[],
): void {
  const liveTriggers = new Map<string, CatalogTriggerInfo>();
  for (const trig of snap.triggers) {
    liveTriggers.set(`${qualifiedName(trig.schema, trig.table)}.${trig.name}`, trig);
    if (trig.enabled !== "O" && trig.enabled !== "A") {
      out.push({
        severity: "error",
        category: "security",
        code: "DISABLED_OR_REPLICA_TRIGGER",
        object: `trigger:${trig.table}.${trig.name}`,
        message: `Trigger ${trig.name} on ${trig.table} has tgenabled='${trig.enabled}' (expected 'O' or 'A')`,
        remediationSql: `ALTER TABLE ${trig.schema}.${trig.table} ENABLE TRIGGER ${trig.name};`,
      });
    }
  }
  const tableByName = new Map(tables.map((t) => [t.name, t]));
  const liveTrigger = (tableName: string, trigName: string): CatalogTriggerInfo | undefined => {
    const tbl = tableByName.get(tableName);
    return liveTriggers.get(`${qualifiedName(tbl?.schema ?? "public", tableName)}.${trigName}`);
  };

  const neuteredReported = new Set<string>();
  for (const tbl of tables) {
    for (const spec of tbl.triggers) {
      const live = liveTrigger(tbl.name, spec.name);
      if (live === undefined) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_TRIGGER",
          object: `trigger:${tbl.name}.${spec.name}`,
          message: `Declared trigger ${spec.name} is missing on ${tbl.name}`,
          remediationSql: `-- Re-create trigger ${spec.name} ON ${tbl.schema}.${tbl.name} EXECUTE FUNCTION ${spec.functionName}() (emitCatalogGuards(graph, { triggers: "missing" }))`,
        });
        continue;
      }
      const problems = triggerDefinitionProblems(spec, live);
      if (problems.length > 0) {
        out.push({
          severity: "error",
          category: "security",
          code: "TRIGGER_DEFINITION_DRIFT",
          object: `trigger:${tbl.name}.${spec.name}`,
          message: `Trigger ${spec.name} on ${tbl.name} drifted: ${problems.join("; ")}`,
          remediationSql: `-- Re-create trigger ${spec.name} ON ${tbl.schema}.${tbl.name} from Graph (emitCatalogGuards(graph, { triggers: "all" }))`,
        });
      }
      // Guard triggers that declare raised constraints must target a function that can actually raise.
      if ((spec.raisedConstraints ?? []).length > 0 && !neuteredReported.has(live.functionName)) {
        const fn = findTriggerFunction(snap, live.functionName);
        if (fn !== undefined && fn.language === "plpgsql" && !functionBodyRaises(fn.source)) {
          neuteredReported.add(live.functionName);
          out.push({
            severity: "error",
            category: "security",
            code: "TRIGGER_FUNCTION_NEUTERED",
            object: `function:${live.functionName}()`,
            message: `Guard trigger function ${live.functionName}() (used by ${tbl.name}.${spec.name}) contains no error-level RAISE; the guard is neutered`,
            remediationSql: `-- Re-apply the migration defining ${live.functionName}() with its RAISE EXCEPTION body`,
          });
        }
      }
    }

    // Append-only lifecycles must be guarded by BEFORE triggers whose function raises.
    const requiredEvents =
      tbl.lifecycle.kind === "appendOnly"
        ? (["UPDATE", "DELETE", "TRUNCATE"] as const)
        : tbl.lifecycle.kind === "appendOnlyWithRetention"
          ? (["UPDATE", "TRUNCATE"] as const)
          : [];
    for (const event of requiredEvents) {
      const guarded = snap.triggers.some((t) => {
        if (t.schema !== tbl.schema || t.table !== tbl.name) return false;
        if (!isUnconditionalBeforeTrigger(t, event)) return false;
        const fn = findTriggerFunction(snap, t.functionName);
        return fn !== undefined && (fn.language !== "plpgsql" || functionBodyRaises(fn.source));
      });
      if (!guarded) {
        out.push({
          severity: "error",
          category: "security",
          code: "APPEND_ONLY_GUARD_MISSING",
          object: `table:${tbl.name}`,
          message: `Append-only table ${tbl.name} has no enabled unconditional BEFORE ${event} trigger whose function raises`,
          remediationSql: `-- Re-create the ${event} guard trigger on ${tbl.schema}.${tbl.name} (emitCatalogGuards(graph, { triggers: "missing" }))`,
        });
      }
    }
  }

  for (const inv of graph.spec.invariants) {
    const target =
      inv.kind === "counterOnAnchor"
        ? inv.sourceTable
        : inv.kind === "states" || inv.kind === "setInvariant"
          ? inv.table
          : undefined;
    if (target === undefined || inv.kind === "footprint") continue;
    const live = liveTrigger(target, inv.triggerName);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${target}.${inv.triggerName}`,
        message: `Invariant trigger ${inv.triggerName} is missing on ${target}`,
        remediationSql: `-- Re-create invariant trigger ${inv.triggerName} ON ${tableByName.get(target)?.schema ?? "public"}.${target}`,
      });
      continue;
    }
    if (
      !tableByName.get(target)?.triggers.some((spec) => spec.name === inv.triggerName) &&
      (live.whenClause !== null || (live.updateOf?.length ?? 0) > 0)
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "TRIGGER_DEFINITION_DRIFT",
        object: `trigger:${target}.${inv.triggerName}`,
        message: `Invariant trigger ${inv.triggerName} on ${target} has an undeclared WHEN or UPDATE OF restriction`,
        remediationSql:
          "-- Restore the unconditional invariant trigger or declare its intended restriction in the Graph",
      });
    }
    if (inv.kind === "counterOnAnchor") {
      const fn = findTriggerFunction(snap, live.functionName);
      if (fn !== undefined && (fn.language === "plpgsql" || fn.language === "sql")) {
        const problems = counterTriggerBodyProblems(fn.source, inv.anchorTable, inv.counterColumn);
        if (problems.length > 0) {
          out.push({
            severity: "error",
            category: "security",
            code: "COUNTER_TRIGGER_BODY_DRIFT",
            object: `function:${live.functionName}()`,
            message: `Counter-on-anchor trigger function ${live.functionName}() (used by ${target}.${inv.triggerName} -> ${inv.anchorTable}.${inv.counterColumn}) drifted: ${problems.join("; ")}`,
            remediationSql: `-- Re-apply the migration defining ${live.functionName}() so it updates ${inv.anchorTable}.${inv.counterColumn}`,
          });
        }
      }
    }
  }
}

function constraintProblem(
  out: VerifyDiagnostic[],
  tbl: AnyTableDef,
  name: string,
  message: string,
  remediationSql: string,
): void {
  out.push({
    severity: "error",
    category: "security",
    code: "CONSTRAINT_DEFINITION_DRIFT",
    object: `constraint:${tbl.name}.${name}`,
    message,
    remediationSql,
  });
}

function checkDeclaredConstraintDefinitions(
  tbl: AnyTableDef,
  liveCons: ReadonlyMap<string, CatalogConstraintInfo>,
  deparsedChecks: ReadonlyMap<string, DeparsedCheckInfo>,
  out: VerifyDiagnostic[],
): void {
  for (const fk of tbl.foreignKeys) {
    const live = liveCons.get(fk.name);
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_OR_RENAMED_CONSTRAINT",
        object: `constraint:${tbl.name}.${fk.name}`,
        message: `Declared foreign key constraint ${fk.name} is missing or renamed on ${tbl.name}`,
        remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${fk.name} FOREIGN KEY (${fk.columns.join(", ")}) REFERENCES ${tbl.schema}.${fk.referencesTable} (${fk.referencesColumns.join(", ")}) ON DELETE ${fk.onDelete};`,
      });
      continue;
    }
    if (
      live.type !== "f" ||
      live.columns.join(",") !== fk.columns.join(",") ||
      live.refTable !== fk.referencesTable ||
      live.refColumns.join(",") !== fk.referencesColumns.join(",") ||
      live.deleteAction !== DELETE_ACTION_CODES[fk.onDelete]
    ) {
      constraintProblem(
        out,
        tbl,
        fk.name,
        `Foreign key ${fk.name} on ${tbl.name} drifted: live "${live.definition}"`,
        `ALTER TABLE ${tbl.schema}.${tbl.name} DROP CONSTRAINT ${fk.name}, ADD CONSTRAINT ${fk.name} FOREIGN KEY (${fk.columns.join(", ")}) REFERENCES ${tbl.schema}.${fk.referencesTable} (${fk.referencesColumns.join(", ")}) ON DELETE ${fk.onDelete};`,
      );
    }
  }

  for (const uq of tbl.uniques) {
    const live = liveCons.get(uq.name);
    const addSql = `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${uq.name} UNIQUE ${uq.nullsNotDistinct ? "NULLS NOT DISTINCT " : ""}(${uq.columns.join(", ")});`;
    if (live === undefined) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_OR_RENAMED_CONSTRAINT",
        object: `constraint:${tbl.name}.${uq.name}`,
        message: `Declared unique constraint ${uq.name} is missing or renamed on ${tbl.name}`,
        remediationSql: addSql,
      });
      continue;
    }
    const liveNnd = /\bNULLS NOT DISTINCT\b/i.test(live.definition);
    const liveDeferral = !live.deferrable
      ? undefined
      : live.initDeferred
        ? "DEFERRED"
        : "IMMEDIATE";
    if (
      live.type !== "u" ||
      live.columns.join(",") !== uq.columns.join(",") ||
      liveNnd !== (uq.nullsNotDistinct === true) ||
      liveDeferral !== uq.deferrable
    ) {
      constraintProblem(
        out,
        tbl,
        uq.name,
        `Unique constraint ${uq.name} on ${tbl.name} drifted (expected ${uq.nullsNotDistinct ? "NULLS NOT DISTINCT " : ""}(${uq.columns.join(", ")})): live "${live.definition}"`,
        `ALTER TABLE ${tbl.schema}.${tbl.name} DROP CONSTRAINT ${uq.name}; ${addSql}`,
      );
    }
  }

  for (const chk of tbl.checks) {
    const live = liveCons.get(chk.name);
    if (live === undefined || live.type !== "c") {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_OR_RENAMED_CONSTRAINT",
        object: `constraint:${tbl.name}.${chk.name}`,
        message: `Declared check constraint ${chk.name} is missing or renamed on ${tbl.name}`,
        remediationSql:
          chk.expression !== undefined
            ? `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${chk.name} CHECK (${chk.expression});`
            : `-- Restore check constraint ${chk.name} on ${tbl.schema}.${tbl.name}`,
      });
      continue;
    }
    const expected = deparsedChecks.get(`${qualifiedName(tbl.schema, tbl.name)}.${chk.name}`);
    if (expected !== undefined && expected.definition !== live.definition) {
      out.push({
        severity: "error",
        category: "security",
        code: "CHECK_DEFINITION_DRIFT",
        object: `constraint:${tbl.name}.${chk.name}`,
        message: `Check constraint ${chk.name} on ${tbl.name} drifted: live "${live.definition}", expected "${expected.definition}"`,
        remediationSql:
          chk.expression !== undefined
            ? `ALTER TABLE ${tbl.schema}.${tbl.name} DROP CONSTRAINT ${chk.name}, ADD CONSTRAINT ${chk.name} CHECK (${chk.expression});`
            : `ALTER TABLE ${tbl.schema}.${tbl.name} DROP CONSTRAINT ${chk.name}, ADD CONSTRAINT ${chk.name} ${expected.definition};`,
      });
    }
  }
}

function checkIndexes(
  snap: CatalogSnapshot,
  tables: readonly AnyTableDef[],
  mode: "exact" | "compatible",
  deparsedIndexPredicates: ReadonlyMap<string, DeparsedIndexPredicateInfo>,
  out: VerifyDiagnostic[],
): void {
  const declaredUniqueIndexKeys = new Set<string>();
  for (const tbl of tables) {
    for (const idxSpec of tbl.indexes) {
      if (idxSpec.unique === true) {
        declaredUniqueIndexKeys.add(`${qualifiedName(tbl.schema, tbl.name)}.${idxSpec.name}`);
      }
    }
  }
  const liveIndexMap = new Map<string, CatalogIndexInfo>();
  for (const idx of snap.indexes) {
    const idxKey = `${qualifiedName(idx.schema, idx.table)}.${idx.name}`;
    liveIndexMap.set(idxKey, idx);
    if (!idx.valid || !idx.ready) {
      const isDeclaredUnique = declaredUniqueIndexKeys.has(idxKey);
      out.push({
        // In-progress / failed extra or non-unique CREATE INDEX CONCURRENTLY is an expected
        // expand-phase state; invalid/unready declared unique indexes fail even in compatible mode.
        severity: mode === "compatible" && !isDeclaredUnique ? "warning" : "error",
        category: "integrity",
        code: "INVALID_INDEX",
        object: `index:${idx.table}.${idx.name}`,
        message: `Index ${idx.name} on ${idx.table} is invalid or not ready (indisvalid=${idx.valid}, indisready=${idx.ready})`,
        remediationSql: `DROP INDEX CONCURRENTLY ${idx.schema}.${idx.name};`,
      });
    }
  }

  for (const tbl of tables) {
    // Cross-tenant existence probing: every unique index on a tenant-scoped table must lead with the tenant key.
    const tenantKey =
      tbl.scope.kind === "tenant"
        ? (tbl.scope.tenantKey ?? "tenant_id")
        : tbl.scope.kind === "sink" && "tenant_id" in tbl.columns
          ? "tenant_id"
          : undefined;
    if (tenantKey !== undefined) {
      for (const idx of snap.indexes) {
        if (idx.schema !== tbl.schema || idx.table !== tbl.name || !idx.unique) continue;
        if (idx.columns[0] !== tenantKey) {
          out.push({
            severity: "error",
            category: "security",
            code: "CROSS_TENANT_UNIQUE_INDEX",
            object: `index:${tbl.name}.${idx.name}`,
            message: `Unique index ${idx.name} on tenant-scoped ${tbl.name} does not lead with ${tenantKey} (cross-tenant existence probing via 23505): ${idx.definition}`,
            remediationSql: `DROP INDEX CONCURRENTLY ${idx.schema}.${idx.name}; -- recreate as UNIQUE (${tenantKey}, ...)`,
          });
        }
      }
    }

    for (const idxSpec of tbl.indexes) {
      const live = liveIndexMap.get(`${qualifiedName(tbl.schema, tbl.name)}.${idxSpec.name}`);
      const usingClause = idxSpec.using === "gin" ? "USING gin " : "";
      const whereClause = idxSpec.where !== undefined ? ` WHERE ${idxSpec.where}` : "";
      const createSql = `CREATE ${idxSpec.unique ? "UNIQUE " : ""}INDEX CONCURRENTLY ${idxSpec.name} ON ${tbl.schema}.${tbl.name} ${usingClause}(${idxSpec.columns.join(", ")})${whereClause};`;
      if (live === undefined) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INDEX",
          object: `index:${tbl.name}.${idxSpec.name}`,
          message: `Declared index ${idxSpec.name} is missing on ${tbl.name}`,
          remediationSql: createSql,
        });
        continue;
      }
      const expectedPredicate =
        idxSpec.where !== undefined
          ? deparsedIndexPredicates.get(`${qualifiedName(tbl.schema, tbl.name)}.${idxSpec.name}`)
          : undefined;
      const predicateDrifted =
        idxSpec.where !== undefined &&
        expectedPredicate !== undefined &&
        live.predicate !== expectedPredicate.predicate;
      if (
        live.columns.join(",") !== idxSpec.columns.join(",") ||
        live.unique !== (idxSpec.unique === true) ||
        live.method !== (idxSpec.using ?? "btree") ||
        (live.predicate !== null) !== (idxSpec.where !== undefined) ||
        predicateDrifted
      ) {
        const message = predicateDrifted
          ? `Index ${idxSpec.name} on ${tbl.name} predicate drifted: live "${live.predicate ?? "<none>"}", expected "${expectedPredicate.predicate}" (live def: "${live.definition}")`
          : `Index ${idxSpec.name} on ${tbl.name} drifted: live "${live.definition}"`;
        out.push({
          severity: "error",
          category: "integrity",
          code: "INDEX_DEFINITION_DRIFT",
          object: `index:${tbl.name}.${idxSpec.name}`,
          message,
          remediationSql: `DROP INDEX CONCURRENTLY ${tbl.schema}.${idxSpec.name}; ${createSql}`,
        });
      }
    }
  }
}

export function checkConstraintsTriggersIndexes(
  snap: CatalogSnapshot,
  graph: Graph,
  mode: "exact" | "compatible",
  deparsedChecks: readonly DeparsedCheckInfo[],
  out: VerifyDiagnostic[],
  deparsedIndexPredicates: readonly DeparsedIndexPredicateInfo[] = [],
): void {
  const tables = Object.values(graph.tables);
  const tableMap = new Map<string, AnyTableDef>(tables.map((t) => [t.name, t]));
  const declaredKeys = new Set(tables.map((t) => qualifiedName(t.schema, t.name)));

  // 1. Triggers
  checkTriggers(snap, graph, tables, out);

  // 2. Constraints: convalidated, PG 18 conenforced, constant CHECKs, appendOnly CASCADE ban, tenant FK shape.
  const liveConstraintsByTable = new Map<string, Map<string, CatalogConstraintInfo>>();
  for (const con of snap.constraints) {
    const key = qualifiedName(con.schema, con.table);
    let byName = liveConstraintsByTable.get(key);
    if (byName === undefined) {
      byName = new Map();
      liveConstraintsByTable.set(key, byName);
    }
    byName.set(con.name, con);

    if (!con.enforced) {
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${con.table}.${con.name}`,
        message: `Constraint ${con.name} on ${con.table} is NOT ENFORCED (PG 18 conenforced=false)`,
        remediationSql: `ALTER TABLE ${con.schema}.${con.table} ALTER CONSTRAINT ${con.name} ENFORCED;`,
      });
    } else if (!con.validated) {
      out.push({
        // ADD CONSTRAINT ... NOT VALID is the expand phase of a zero-downtime migration.
        severity: mode === "compatible" ? "warning" : "error",
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${con.table}.${con.name}`,
        message: `Constraint ${con.name} on ${con.table} is NOT VALID (convalidated=false)`,
        remediationSql: `ALTER TABLE ${con.schema}.${con.table} VALIDATE CONSTRAINT ${con.name};`,
      });
    }

    if (!declaredKeys.has(key)) continue;
    const childTbl = tableMap.get(con.table);
    if (childTbl === undefined) continue;

    if (con.type === "c" && con.columns.length === 0) {
      out.push({
        severity: "error",
        category: "security",
        code: "CHECK_CONSTRAINT_WEAKENED",
        object: `constraint:${con.table}.${con.name}`,
        message: `Check constraint ${con.name} on ${con.table} references no columns and is trivially constant: ${con.definition}`,
        remediationSql: `ALTER TABLE ${con.schema}.${con.table} DROP CONSTRAINT ${con.name}; -- re-apply the migration defining ${con.name}`,
      });
    }

    if (con.type === "f") {
      const parentTbl = con.refTable !== null ? tableMap.get(con.refTable) : undefined;
      if (
        (childTbl.lifecycle.kind === "appendOnly" ||
          childTbl.lifecycle.kind === "appendOnlyWithRetention") &&
        (con.deleteAction === "c" || con.deleteAction === "n")
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "APPEND_ONLY_CASCADE_FK",
          object: `constraint:${con.table}.${con.name}`,
          message: `Foreign key ${con.name} on append-only table ${con.table} uses forbidden ON DELETE ${con.deleteAction === "c" ? "CASCADE" : "SET NULL"}`,
          remediationSql: `ALTER TABLE ${con.schema}.${con.table} DROP CONSTRAINT ${con.name}; -- Re-add with ON DELETE RESTRICT`,
        });
      }
      if (
        parentTbl !== undefined &&
        (childTbl.scope.kind === "tenant" || childTbl.scope.kind === "sink") &&
        parentTbl.scope.kind === "tenant" &&
        (parentTbl.scope.tenantKey ?? "tenant_id") === "tenant_id" &&
        con.columns[0] !== "tenant_id"
      ) {
        out.push({
          severity: "error",
          category: "security",
          code: "NON_COMPOSITE_TENANT_FK",
          object: `constraint:${con.table}.${con.name}`,
          message: `Foreign key ${con.name} on ${con.table} -> ${parentTbl.name} must lead with tenant_id`,
          remediationSql: `-- Replace ${con.name} with composite FK (tenant_id, ...) REFERENCES ${parentTbl.schema}.${parentTbl.name} (tenant_id, ...)`,
        });
      }
    }
  }

  const deparsedByName = new Map(
    deparsedChecks.map((c) => [`${qualifiedName(c.schema, c.table)}.${c.name}`, c]),
  );
  const deparsedPredicatesByName = new Map(
    deparsedIndexPredicates.map((p) => [`${qualifiedName(p.schema, p.table)}.${p.name}`, p]),
  );
  const liveTableKeys = new Set(snap.tables.map((t) => qualifiedName(t.schema, t.name)));
  for (const tbl of tables) {
    const key = qualifiedName(tbl.schema, tbl.name);
    if (!liveTableKeys.has(key)) continue;
    const liveCons = liveConstraintsByTable.get(key) ?? new Map<string, CatalogConstraintInfo>();

    const pk = [...liveCons.values()].find((c) => c.type === "p");
    if (pk === undefined || pk.columns.join(",") !== tbl.primaryKey.join(",")) {
      out.push({
        severity: "error",
        category: "security",
        code: "PRIMARY_KEY_DRIFT",
        object: `table:${tbl.name}`,
        message: `Table ${tbl.name} primary key expected (${tbl.primaryKey.join(", ")}), got (${pk?.columns.join(", ") ?? "<none>"})`,
        remediationSql: `-- Align primary key on ${tbl.schema}.${tbl.name} to (${tbl.primaryKey.join(", ")})`,
      });
    }

    if (tbl.companionOf !== undefined) {
      const parentTbl = tableMap.get(tbl.companionOf.table);
      const hasLive1to1Fk =
        parentTbl !== undefined &&
        [...liveCons.values()].some(
          (c) =>
            c.type === "f" &&
            c.refTable === parentTbl.name &&
            c.columns.join(",") === tbl.primaryKey.join(",") &&
            c.refColumns.join(",") === parentTbl.primaryKey.join(","),
        );
      if (!hasLive1to1Fk) {
        out.push({
          severity: "error",
          category: "security",
          code: "COMPANION_SECRET_SHAPE",
          object: `table:${tbl.name}`,
          message: `Companion secret table ${tbl.name} is missing live 1:1 PK=FK referencing ${tbl.companionOf.table}`,
          remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${tbl.name}_parent_fk FOREIGN KEY (${tbl.primaryKey.join(", ")}) REFERENCES ${tbl.schema}.${tbl.companionOf.table} (${parentTbl?.primaryKey.join(", ") ?? tbl.primaryKey.join(", ")}) ON DELETE RESTRICT;`,
        });
      }
    }

    checkDeclaredConstraintDefinitions(tbl, liveCons, deparsedByName, out);

    // Verify PG 18 NOT NULL constraints (contype = 'n') exist for declared non-null columns
    const notNullCols = new Set(
      [...liveCons.values()].filter((c) => c.type === "n").flatMap((c) => c.columns),
    );
    for (const [colName, colDef] of Object.entries(tbl.columns)) {
      if (!colDef.isNullable && !notNullCols.has(colName)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_NOT_NULL",
          object: `column:${tbl.name}.${colName}`,
          message: `Column ${tbl.name}.${colName} is missing PG 18 NOT NULL constraint (contype='n')`,
          remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ALTER COLUMN ${colName} SET NOT NULL;`,
        });
      }
    }
  }

  for (const inv of graph.spec.invariants) {
    if (inv.kind !== "counterOnAnchor") continue;
    const anchor = tableMap.get(inv.anchorTable);
    const anchorCons = liveConstraintsByTable.get(
      qualifiedName(anchor?.schema ?? "public", inv.anchorTable),
    );
    if (anchorCons === undefined || !anchorCons.has(inv.constraintName)) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_OR_RENAMED_CONSTRAINT",
        object: `constraint:${inv.anchorTable}.${inv.constraintName}`,
        message: `Counter-on-anchor constraint ${inv.constraintName} is missing or renamed on ${inv.anchorTable}`,
        remediationSql: `-- Restore counter CHECK constraint ${inv.constraintName} on ${anchor?.schema ?? "public"}.${inv.anchorTable}`,
      });
    }
  }

  // 3. Indexes
  checkIndexes(snap, tables, mode, deparsedPredicatesByName, out);
}
