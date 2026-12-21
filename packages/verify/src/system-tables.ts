/**
 * Core invariant: Single pure, zero-I/O resolver for bootstrap-managed kernel
 * system tables (`command_receipts`, `system_access_log`) shared by
 * `verifyAgainstReference` and `verifyOverlay`. Ensures `verifyOverlay` NEVER
 * auto-exempts arbitrary tables named `command_receipts` / `system_access_log`
 * in unverified schemas (Opus H1 / Astra A5).
 */

import type { VerifyDiagnostic } from "@pgcanon/core";
import {
  RECEIPT_TABLE_REQUIRED_COLUMNS,
  SYSTEM_ACCESS_LOG_REQUIRED_COLUMNS,
} from "@pgcanon/core/internal";
import type { CatalogSnapshot } from "./catalog-types.js";

const KERNEL_RECEIPT_REQUIRED_COL_NAMES: readonly string[] = RECEIPT_TABLE_REQUIRED_COLUMNS.map(
  (c) => c.name,
);

/**
 * Finds schemas in `snap` containing BOTH kernel-shaped `command_receipts` and
 * `system_access_log` tables (matching the canonical bootstrap column sets).
 */
export function findKernelSystemTableSchemas(snap: CatalogSnapshot): readonly string[] {
  const colsByTable = new Map<string, Set<string>>();
  for (const col of snap.columns) {
    if (col.table !== "command_receipts" && col.table !== "system_access_log") continue;
    const key = `${col.schema}.${col.table}`;
    let set = colsByTable.get(key);
    if (set === undefined) {
      set = new Set<string>();
      colsByTable.set(key, set);
    }
    set.add(col.name);
  }
  const receiptsSchemas = new Set<string>();
  const auditSchemas = new Set<string>();
  for (const tbl of snap.tables) {
    if (tbl.name === "command_receipts") {
      const cols = colsByTable.get(`${tbl.schema}.command_receipts`);
      if (cols !== undefined && KERNEL_RECEIPT_REQUIRED_COL_NAMES.every((c) => cols.has(c))) {
        receiptsSchemas.add(tbl.schema);
      }
    } else if (tbl.name === "system_access_log") {
      const cols = colsByTable.get(`${tbl.schema}.system_access_log`);
      if (cols !== undefined && SYSTEM_ACCESS_LOG_REQUIRED_COLUMNS.every((c) => cols.has(c))) {
        auditSchemas.add(tbl.schema);
      }
    }
  }
  return [...receiptsSchemas].filter((sc) => auditSchemas.has(sc)).sort();
}

export function hasKernelSystemPrunerFunctions(snap: CatalogSnapshot): boolean {
  return snap.functions.some(
    (f) =>
      f.schema === "app" &&
      (f.name === "prune_command_receipts" || f.name === "prune_system_access_log"),
  );
}

export interface ResolveBootstrapSystemTablesInput {
  readonly refSnap: CatalogSnapshot;
  readonly liveSnap: CatalogSnapshot;
  readonly overlayReceiptSchema?: string | undefined;
  readonly explicitTableSchema?: string | undefined;
  readonly explicitIncludeSystemTables?: boolean | undefined;
}

export interface ResolvedBootstrapSystemTables {
  readonly derivedTableSchema: string;
  readonly derivedIncludeSystemTables: boolean;
  readonly refKernelSysSchemas: readonly string[];
  readonly liveKernelSysSchemas: readonly string[];
  readonly conflictDiagnostic?: VerifyDiagnostic | undefined;
  readonly ambiguousDiagnostic?: VerifyDiagnostic | undefined;
}

/**
 * Derives the exact `tableSchema` and `includeSystemTables` contract target
 * from unambiguous kernel provenance, failing closed on `--no-system-tables`
 * conflicts or multi-schema ambiguity.
 */
export function resolveBootstrapSystemTables(
  input: ResolveBootstrapSystemTablesInput,
): ResolvedBootstrapSystemTables {
  const refKernelSysSchemas = findKernelSystemTableSchemas(input.refSnap);
  const liveKernelSysSchemas = findKernelSystemTableSchemas(input.liveSnap);
  const refHasKernelPruners = hasKernelSystemPrunerFunctions(input.refSnap);
  const liveHasKernelPruners = hasKernelSystemPrunerFunctions(input.liveSnap);

  let derivedTableSchema: string;
  let derivedIncludeSystemTables: boolean;
  let conflictDiagnostic: VerifyDiagnostic | undefined;
  let ambiguousDiagnostic: VerifyDiagnostic | undefined;

  if (input.explicitIncludeSystemTables === false) {
    derivedIncludeSystemTables = false;
    derivedTableSchema = input.explicitTableSchema ?? input.overlayReceiptSchema ?? "public";
    const presentKernelSchemas = [
      ...new Set([...refKernelSysSchemas, ...liveKernelSysSchemas]),
    ].sort();
    if (presentKernelSchemas.length > 0 || refHasKernelPruners || liveHasKernelPruners) {
      conflictDiagnostic = {
        severity: "error",
        category: "security",
        code: "KERNEL_SYSTEM_TABLES_PRESENT_CONFLICT",
        object:
          presentKernelSchemas.length > 0
            ? `schemas:${presentKernelSchemas.join(",")}`
            : "app.prune_command_receipts",
        message: `--no-system-tables (includeSystemTables: false) was specified, but kernel system tables or retention pruners exist on the database (${presentKernelSchemas.length > 0 ? presentKernelSchemas.join(", ") : "app.prune_*"})`,
        remediationSql:
          "-- Remove --no-system-tables (and pass --table-schema <schema> if using a non-public system table schema)",
      };
    }
  } else if (input.explicitTableSchema !== undefined) {
    derivedTableSchema = input.explicitTableSchema;
    derivedIncludeSystemTables =
      input.explicitIncludeSystemTables ??
      (refHasKernelPruners || refKernelSysSchemas.includes(input.explicitTableSchema));
  } else if (refKernelSysSchemas.length === 1 && refKernelSysSchemas[0] !== undefined) {
    derivedTableSchema = refKernelSysSchemas[0];
    derivedIncludeSystemTables = input.explicitIncludeSystemTables ?? true;
  } else if (refKernelSysSchemas.length > 1) {
    if (
      input.overlayReceiptSchema !== undefined &&
      refKernelSysSchemas.includes(input.overlayReceiptSchema)
    ) {
      derivedTableSchema = input.overlayReceiptSchema;
      derivedIncludeSystemTables = input.explicitIncludeSystemTables ?? true;
    } else {
      derivedTableSchema = "public";
      derivedIncludeSystemTables = false;
      ambiguousDiagnostic = {
        severity: "error",
        category: "integrity",
        code: "AMBIGUOUS_KERNEL_SYSTEM_TABLE_SCHEMA",
        object: `schemas:${refKernelSysSchemas.join(",")}`,
        message: `Multiple schemas contain kernel-shaped command_receipts & system_access_log tables (${refKernelSysSchemas.join(", ")}); specify --table-schema / checkRuntimeContract.tableSchema explicitly`,
        remediationSql:
          "-- Re-run with --table-schema <schema> (or --no-system-tables if system tables are disabled)",
      };
    }
  } else {
    derivedTableSchema = input.overlayReceiptSchema ?? "public";
    derivedIncludeSystemTables = input.explicitIncludeSystemTables ?? refHasKernelPruners;
  }

  return {
    derivedTableSchema,
    derivedIncludeSystemTables,
    refKernelSysSchemas,
    liveKernelSysSchemas,
    ...(conflictDiagnostic !== undefined ? { conflictDiagnostic } : {}),
    ...(ambiguousDiagnostic !== undefined ? { ambiguousDiagnostic } : {}),
  };
}
