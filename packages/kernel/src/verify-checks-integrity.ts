/**
 * Core invariant: Pure integrity diagnostic checks over a PG 18 `CatalogSnapshot`
 * for `verifySchema` — covering enabled triggers (`tgenabled IN ('O','A')`),
 * PG 18 `conenforced`/`convalidated`/`contype='n'` constraints, `appendOnly`
 * CASCADE bans, composite tenant PK/FK shapes, named constraint registries, and
 * `indisvalid AND indisready` index contracts.
 */

import type { CatalogSnapshot } from "./catalog-types.js";
import type { AnyTableDef, Graph } from "./types/graph-types.js";
import type { VerifyDiagnostic } from "./verify-checks-security.js";

export function checkConstraintsTriggersIndexes(
  snap: CatalogSnapshot,
  graph: Graph,
  out: VerifyDiagnostic[],
): void {
  const tableMap = new Map<string, AnyTableDef>(
    Object.values(graph.tables).map((t) => [t.name, t]),
  );

  // 1. Triggers: all user triggers must be enabled ('O' or 'A'), and declared triggers must exist.
  const liveTriggerKeys = new Set<string>();
  for (const trig of snap.triggers) {
    liveTriggerKeys.add(`${trig.table}.${trig.name}`);
    if (trig.enabled !== "O" && trig.enabled !== "A") {
      out.push({
        severity: "error",
        category: "security",
        code: "DISABLED_OR_REPLICA_TRIGGER",
        object: `trigger:${trig.table}.${trig.name}`,
        message: `Trigger ${trig.name} on ${trig.table} has tgenabled='${trig.enabled}' (expected 'O' or 'A')`,
        remediationSql: `ALTER TABLE public.${trig.table} ENABLE TRIGGER ${trig.name};`,
      });
    }
  }

  for (const tbl of tableMap.values()) {
    for (const spec of tbl.triggers) {
      if (!liveTriggerKeys.has(`${tbl.name}.${spec.name}`)) {
        out.push({
          severity: "error",
          category: "security",
          code: "MISSING_TRIGGER",
          object: `trigger:${tbl.name}.${spec.name}`,
          message: `Declared trigger ${spec.name} is missing on ${tbl.name}`,
          remediationSql: `-- Re-create trigger ${spec.name} ON ${tbl.schema}.${tbl.name} EXECUTE FUNCTION ${spec.functionName}()`,
        });
      }
    }
  }

  for (const inv of graph.spec.invariants) {
    if (
      inv.kind === "counterOnAnchor" &&
      !liveTriggerKeys.has(`${inv.sourceTable}.${inv.triggerName}`)
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${inv.sourceTable}.${inv.triggerName}`,
        message: `Counter-on-anchor trigger ${inv.triggerName} is missing on ${inv.sourceTable}`,
        remediationSql: `-- Re-create counter trigger ${inv.triggerName} ON public.${inv.sourceTable}`,
      });
    } else if (
      (inv.kind === "states" || inv.kind === "setInvariant") &&
      !liveTriggerKeys.has(`${inv.table}.${inv.triggerName}`)
    ) {
      out.push({
        severity: "error",
        category: "security",
        code: "MISSING_TRIGGER",
        object: `trigger:${inv.table}.${inv.triggerName}`,
        message: `Invariant trigger ${inv.triggerName} is missing on ${inv.table}`,
        remediationSql: `-- Re-create invariant trigger ${inv.triggerName} ON public.${inv.table}`,
      });
    }
  }

  // 2. Constraints: convalidated, PG 18 conenforced, appendOnly CASCADE ban, tenant PK/FK shape, mapped names.
  const liveConstraintsByTable = new Map<string, Map<string, (typeof snap.constraints)[number]>>();
  for (const con of snap.constraints) {
    let byName = liveConstraintsByTable.get(con.table);
    if (byName === undefined) {
      byName = new Map();
      liveConstraintsByTable.set(con.table, byName);
    }
    byName.set(con.name, con);

    if (!con.enforced) {
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${con.table}.${con.name}`,
        message: `Constraint ${con.name} on ${con.table} is NOT ENFORCED (PG 18 conenforced=false)`,
        remediationSql: `ALTER TABLE public.${con.table} ALTER CONSTRAINT ${con.name} ENFORCED;`,
      });
    } else if (!con.validated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${con.table}.${con.name}`,
        message: `Constraint ${con.name} on ${con.table} is NOT VALID (convalidated=false)`,
        remediationSql: `ALTER TABLE public.${con.table} VALIDATE CONSTRAINT ${con.name};`,
      });
    }

    if (con.type === "f") {
      const childTbl = tableMap.get(con.table);
      const parentTbl = con.refTable !== null ? tableMap.get(con.refTable) : undefined;
      if (
        childTbl !== undefined &&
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
          remediationSql: `ALTER TABLE public.${con.table} DROP CONSTRAINT ${con.name}; -- Re-add with ON DELETE RESTRICT`,
        });
      }
      if (
        childTbl !== undefined &&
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
          remediationSql: `-- Replace ${con.name} with composite FK (tenant_id, ...) REFERENCES public.${parentTbl.name} (tenant_id, ...)`,
        });
      }
    }
  }

  for (const tbl of tableMap.values()) {
    const liveCons = liveConstraintsByTable.get(tbl.name);
    if (liveCons === undefined) continue;

    const pk = [...liveCons.values()].find((c) => c.type === "p");
    if (pk === undefined || pk.columns.join(",") !== tbl.primaryKey.join(",")) {
      out.push({
        severity: "error",
        category: "security",
        code: "PRIMARY_KEY_DRIFT",
        object: `table:${tbl.name}`,
        message: `Table ${tbl.name} primary key expected (${tbl.primaryKey.join(", ")}), got (${pk?.columns.join(", ") ?? "<none>"})`,
        remediationSql: `-- Align primary key on public.${tbl.name} to (${tbl.primaryKey.join(", ")})`,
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

    for (const fk of tbl.foreignKeys) {
      if (!liveCons.has(fk.name)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_OR_RENAMED_CONSTRAINT",
          object: `constraint:${tbl.name}.${fk.name}`,
          message: `Declared foreign key constraint ${fk.name} is missing or renamed on ${tbl.name}`,
          remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${fk.name} FOREIGN KEY (${fk.columns.join(", ")}) REFERENCES ${tbl.schema}.${fk.referencesTable} (${fk.referencesColumns.join(", ")}) ON DELETE ${fk.onDelete};`,
        });
      }
    }
    for (const uq of tbl.uniques) {
      if (!liveCons.has(uq.name)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_OR_RENAMED_CONSTRAINT",
          object: `constraint:${tbl.name}.${uq.name}`,
          message: `Declared unique constraint ${uq.name} is missing or renamed on ${tbl.name}`,
          remediationSql: `ALTER TABLE ${tbl.schema}.${tbl.name} ADD CONSTRAINT ${uq.name} UNIQUE ${uq.nullsNotDistinct ? "NULLS NOT DISTINCT " : ""}(${uq.columns.join(", ")});`,
        });
      }
    }
    for (const chk of tbl.checks) {
      if (!liveCons.has(chk.name)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_OR_RENAMED_CONSTRAINT",
          object: `constraint:${tbl.name}.${chk.name}`,
          message: `Declared check constraint ${chk.name} is missing or renamed on ${tbl.name}`,
          remediationSql: `-- Restore check constraint ${chk.name} on ${tbl.schema}.${tbl.name}`,
        });
      }
    }
  }

  for (const inv of graph.spec.invariants) {
    if (inv.kind === "counterOnAnchor") {
      const anchorCons = liveConstraintsByTable.get(inv.anchorTable);
      if (anchorCons === undefined || !anchorCons.has(inv.constraintName)) {
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_OR_RENAMED_CONSTRAINT",
          object: `constraint:${inv.anchorTable}.${inv.constraintName}`,
          message: `Counter-on-anchor constraint ${inv.constraintName} is missing or renamed on ${inv.anchorTable}`,
          remediationSql: `-- Restore counter CHECK constraint ${inv.constraintName} on public.${inv.anchorTable}`,
        });
      }
    }
  }

  for (const tbl of tableMap.values()) {
    const liveCons = liveConstraintsByTable.get(tbl.name);
    if (liveCons === undefined) continue;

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

  // 3. Indexes: indisvalid AND indisready + declared index contracts.
  const liveIndexMap = new Map<string, (typeof snap.indexes)[number]>();
  for (const idx of snap.indexes) {
    liveIndexMap.set(`${idx.table}.${idx.name}`, idx);
    if (!idx.valid || !idx.ready) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "INVALID_INDEX",
        object: `index:${idx.table}.${idx.name}`,
        message: `Index ${idx.name} on ${idx.table} is invalid or not ready (indisvalid=${idx.valid}, indisready=${idx.ready})`,
        remediationSql: `DROP INDEX CONCURRENTLY public.${idx.name};`,
      });
    }
  }

  for (const tbl of tableMap.values()) {
    for (const idxSpec of tbl.indexes) {
      if (!liveIndexMap.has(`${tbl.name}.${idxSpec.name}`)) {
        const usingClause = idxSpec.using === "gin" ? "USING gin " : "";
        const whereClause = idxSpec.where !== undefined ? ` WHERE ${idxSpec.where}` : "";
        out.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_INDEX",
          object: `index:${tbl.name}.${idxSpec.name}`,
          message: `Declared index ${idxSpec.name} is missing on ${tbl.name}`,
          remediationSql: `CREATE ${idxSpec.unique ? "UNIQUE " : ""}INDEX CONCURRENTLY ${idxSpec.name} ON ${tbl.schema}.${tbl.name} ${usingClause}(${idxSpec.columns.join(", ")})${whereClause};`,
        });
      }
    }
  }
}
