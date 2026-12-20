/**
 * Core invariant: Pure, zero-I/O compact semantic overlay (`defineOverlay` /
 * `verifyOverlay`) expressing only the facts PostgreSQL cannot infer from SQL
 * DDL alone — table scopes, lifecycles, companion secret isolation, append-only
 * guards, invariant contracts, lock ordering, and receipt-store identifiers.
 */

import type { CatalogDiffReport } from "./catalog-diff.js";
import {
  type CatalogConstraintInfo,
  type CatalogFunctionInfo,
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  type CatalogTriggerInfo,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";
import { PgCanonInvariantError } from "./errors.js";
import type {
  GraphInvariant,
  PolicyCommand,
  ReceiptStoreSpec,
  ScopeKind,
  TableLifecycle,
  TableScope,
} from "./types/graph-types.js";
import type { VerifyDiagnostic } from "./verify-checks-security.js";
import type { VerifyMode } from "./verify-schema.js";

export interface OverlayTableSpec {
  readonly scope: TableScope;
  readonly lifecycle?: TableLifecycle | undefined;
  readonly visibleTo?: Readonly<Record<string, readonly ScopeKind[]>> | undefined;
  readonly sensitive?: readonly string[] | undefined;
  readonly companionOf?: string | undefined;
}

export interface SemanticOverlaySpec {
  readonly defaultSchema?: string | undefined;
  readonly tables: Readonly<Record<string, OverlayTableSpec>>;
  readonly invariants?: readonly GraphInvariant[] | undefined;
  readonly lockOrder?: readonly (readonly [string, string])[] | undefined;
  readonly receipts?: ReceiptStoreSpec | undefined;
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  readonly ignoreTables?: readonly string[] | undefined;
}

export interface SemanticOverlay {
  readonly spec: SemanticOverlaySpec;
  readonly tables: ReadonlyMap<string, OverlayTableSpec>;
  readonly ignoreTables: ReadonlySet<string>;
}

const PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const PG_QUALIFIED_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const WHEN_FALSE_RE = /\bWHEN\s*\(\s*false\s*\)/i;
const VALID_SCOPE_KINDS = new Set<string>([
  "tenant",
  "principal",
  "system",
  "sink",
  "global",
  "world",
]);
const DML_COMMANDS: readonly Exclude<PolicyCommand, "ALL">[] = [
  "SELECT",
  "INSERT",
  "UPDATE",
  "DELETE",
];

function qTableKey(key: string): string {
  const dot = key.indexOf(".");
  if (dot === -1) return quoteIdent(key);
  return `${quoteIdent(key.slice(0, dot))}.${quoteIdent(key.slice(dot + 1))}`;
}

function qualifyTableKey(raw: string, defaultSchema: string, label: string): string {
  if (raw.includes(".")) {
    if (!PG_QUALIFIED_IDENT_RE.test(raw)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_IDENT",
        `Invalid qualified identifier for ${label}: ${JSON.stringify(raw)}`,
      );
    }
    return raw;
  }
  if (!PG_IDENT_RE.test(raw)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Invalid identifier for ${label}: ${JSON.stringify(raw)}`,
    );
  }
  return qualifiedName(defaultSchema, raw);
}

/** Validates and freezes a compact `SemanticOverlay` descriptor. */
export function defineOverlay(spec: SemanticOverlaySpec): SemanticOverlay {
  const defaultSchema = spec.defaultSchema ?? "public";
  if (!PG_IDENT_RE.test(defaultSchema)) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_INVALID_IDENT",
      `Overlay defaultSchema must match ${PG_IDENT_RE.source}, got ${JSON.stringify(defaultSchema)}`,
    );
  }

  const rawEntries = Object.entries(spec.tables);
  if (rawEntries.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_OVERLAY_EMPTY",
      "SemanticOverlay must declare at least one table",
    );
  }

  if (spec.receipts !== undefined) {
    const { table, uniqueConstraint } = spec.receipts;
    if (table !== undefined && !PG_QUALIFIED_IDENT_RE.test(table)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RECEIPT_STORE",
        `Overlay receipts.table must be a schema-qualified lower-case identifier, got ${JSON.stringify(table)}`,
      );
    }
    if (uniqueConstraint !== undefined && !PG_IDENT_RE.test(uniqueConstraint)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RECEIPT_STORE",
        `Overlay receipts.uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(uniqueConstraint)}`,
      );
    }
  }

  const tables = new Map<string, OverlayTableSpec>();
  for (const [rawKey, tblSpec] of rawEntries) {
    const key = qualifyTableKey(rawKey, defaultSchema, `tables[${JSON.stringify(rawKey)}]`);
    if (tables.has(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_DUPLICATE_TABLE",
        `Duplicate normalized table key "${key}" in SemanticOverlay`,
      );
    }
    if (!VALID_SCOPE_KINDS.has(tblSpec.scope?.kind)) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_SCOPE",
        `Table "${key}" has invalid scope kind: ${JSON.stringify(tblSpec.scope?.kind)}`,
      );
    }
    tables.set(key, Object.freeze({ ...tblSpec }));
  }

  const companionParent = new Map<string, string>();
  for (const [key, tblSpec] of tables) {
    if (tblSpec.companionOf !== undefined) {
      const targetKey = qualifyTableKey(
        tblSpec.companionOf,
        defaultSchema,
        `tables[${key}].companionOf`,
      );
      if (targetKey === key) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION_CYCLE",
          `Companion table "${key}" cannot reference itself`,
        );
      }
      if (!tables.has(targetKey)) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION",
          `Companion table "${key}" references undeclared parent "${tblSpec.companionOf}"`,
        );
      }
      companionParent.set(key, targetKey);
    }
  }

  for (const startKey of companionParent.keys()) {
    const visited = new Set<string>();
    let cur: string | undefined = startKey;
    while (cur !== undefined) {
      if (visited.has(cur)) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION_CYCLE",
          `Companion table cycle detected involving "${cur}"`,
        );
      }
      visited.add(cur);
      cur = companionParent.get(cur);
    }
  }

  const ignoreTables = new Set<string>();
  for (const rawIgnore of spec.ignoreTables ?? []) {
    ignoreTables.add(qualifyTableKey(rawIgnore, defaultSchema, "ignoreTables"));
  }

  return Object.freeze({
    spec: Object.freeze({ ...spec }),
    tables,
    ignoreTables,
  });
}

function resolveTableKey(name: string, overlay: SemanticOverlay): string {
  const defaultSchema = overlay.spec.defaultSchema ?? "public";
  if (name.includes(".")) return name;
  const candidate = qualifiedName(defaultSchema, name);
  if (overlay.tables.has(candidate)) return candidate;
  for (const key of overlay.tables.keys()) {
    if (key.endsWith(`.${name}`)) return key;
  }
  return candidate;
}

function sortDiagnostics(diags: VerifyDiagnostic[]): VerifyDiagnostic[] {
  return [...diags].sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === "error" ? -1 : 1;
    if (a.category !== b.category) return a.category < b.category ? -1 : 1;
    if (a.code !== b.code) return a.code < b.code ? -1 : 1;
    if (a.object !== b.object) return a.object < b.object ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
}

function roleHoldsAnyPrivilege(snap: CatalogSnapshot, tableKey: string, role: string): boolean {
  const tbl = snap.privileges.tablePrivs[tableKey]?.[role];
  if (tbl !== undefined && Object.values(tbl).some(Boolean)) return true;
  const anyCol = snap.privileges.anyColumnPrivs[tableKey]?.[role];
  if (anyCol !== undefined && Object.values(anyCol).some(Boolean)) return true;
  const cols = snap.privileges.columnPrivs[tableKey]?.[role];
  if (cols !== undefined) {
    return cols.SELECT.length > 0 || cols.INSERT.length > 0 || cols.UPDATE.length > 0;
  }
  return false;
}

function roleGrantedDmlCommands(
  snap: CatalogSnapshot,
  tableKey: string,
  role: string,
): Exclude<PolicyCommand, "ALL">[] {
  const tbl = snap.privileges.tablePrivs[tableKey]?.[role];
  const anyCol = snap.privileges.anyColumnPrivs[tableKey]?.[role];
  const cols = snap.privileges.columnPrivs[tableKey]?.[role];
  const cmds: Exclude<PolicyCommand, "ALL">[] = [];
  for (const cmd of DML_COMMANDS) {
    if (tbl?.[cmd] === true) {
      cmds.push(cmd);
      continue;
    }
    if (cmd !== "DELETE") {
      if (anyCol?.[cmd] === true || (cols?.[cmd]?.length ?? 0) > 0) {
        cmds.push(cmd);
      }
    }
  }
  return cmds;
}

function sameColumnSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.every((v, i) => v === sb[i]);
}

function checkInvariantTrigger(
  triggerName: string,
  tableKey: string,
  triggersByTable: ReadonlyMap<string, readonly CatalogTriggerInfo[]>,
  out: VerifyDiagnostic[],
): void {
  const trig = (triggersByTable.get(tableKey) ?? []).find((t) => t.name === triggerName);
  const qt = qTableKey(tableKey);
  const qtrg = quoteIdent(triggerName);
  if (trig === undefined) {
    out.push({
      severity: "error",
      category: "security",
      code: "MISSING_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" is missing on ${tableKey}`,
      remediationSql: `-- Restore trigger ${qtrg} on ${qt}`,
    });
  } else if (trig.enabled !== "O" && trig.enabled !== "A") {
    out.push({
      severity: "error",
      category: "security",
      code: "DISABLED_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" on ${tableKey} has tgenabled='${trig.enabled}' (expected 'O' or 'A')`,
      remediationSql: `ALTER TABLE ${qt} ENABLE TRIGGER ${qtrg};`,
    });
  } else if (trig.definition !== undefined && WHEN_FALSE_RE.test(trig.definition)) {
    out.push({
      severity: "error",
      category: "security",
      code: "NEUTERED_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" on ${tableKey} has a neutered WHEN (false) predicate`,
      remediationSql: `-- Recreate trigger ${qtrg} on ${qt} without WHEN (false)`,
    });
  }
}

function checkInvariantConstraint(
  constraintName: string,
  primaryTableKey: string,
  fallbackTriggerTables: readonly string[],
  constraintsByTable: ReadonlyMap<string, readonly CatalogConstraintInfo[]>,
  triggersByTable: ReadonlyMap<string, readonly CatalogTriggerInfo[]>,
  label: string,
  out: VerifyDiagnostic[],
  raisedBy?: {
    readonly triggerName: string;
    readonly functionsByName: ReadonlyMap<string, readonly CatalogFunctionInfo[]>;
  },
): void {
  const qt = qTableKey(primaryTableKey);
  const qcon = quoteIdent(constraintName);
  const con = (constraintsByTable.get(primaryTableKey) ?? []).find(
    (c) => c.name === constraintName,
  );
  if (con !== undefined) {
    if (!con.enforced) {
      out.push({
        severity: "error",
        category: "security",
        code: "CONSTRAINT_NOT_ENFORCED",
        object: `constraint:${primaryTableKey}.${constraintName}`,
        message: `${label} constraint ${constraintName} on ${primaryTableKey} is NOT ENFORCED`,
        remediationSql: `ALTER TABLE ${qt} ALTER CONSTRAINT ${qcon} ENFORCED;`,
      });
    } else if (!con.validated) {
      out.push({
        severity: "error",
        category: "integrity",
        code: "CONSTRAINT_NOT_VALID",
        object: `constraint:${primaryTableKey}.${constraintName}`,
        message: `${label} constraint ${constraintName} on ${primaryTableKey} is NOT VALID`,
        remediationSql: `ALTER TABLE ${qt} VALIDATE CONSTRAINT ${qcon};`,
      });
    }
    return;
  }

  // PG constraint triggers live in pg_trigger (isConstraintTrigger=true) rather than pg_constraint.
  const searchTables = [primaryTableKey, ...fallbackTriggerTables];
  let conTrig: CatalogTriggerInfo | undefined;
  for (const tk of searchTables) {
    conTrig = (triggersByTable.get(tk) ?? []).find(
      (t) => t.isConstraintTrigger && t.name === constraintName,
    );
    if (conTrig !== undefined) break;
  }
  if (conTrig !== undefined) {
    if (conTrig.enabled !== "O" && conTrig.enabled !== "A") {
      out.push({
        severity: "error",
        category: "security",
        code: "DISABLED_TRIGGER",
        object: `trigger:${conTrig.schema}.${conTrig.table}.${conTrig.name}`,
        message: `Constraint trigger ${conTrig.name} has tgenabled='${conTrig.enabled}' (expected 'O' or 'A')`,
        remediationSql: `ALTER TABLE ${quoteIdent(conTrig.schema)}.${quoteIdent(conTrig.table)} ENABLE TRIGGER ${quoteIdent(conTrig.name)};`,
      });
    } else if (conTrig.definition !== undefined && WHEN_FALSE_RE.test(conTrig.definition)) {
      out.push({
        severity: "error",
        category: "security",
        code: "NEUTERED_TRIGGER",
        object: `trigger:${conTrig.schema}.${conTrig.table}.${conTrig.name}`,
        message: `Constraint trigger ${conTrig.name} has a neutered WHEN (false) predicate`,
        remediationSql: `-- Recreate constraint trigger ${quoteIdent(conTrig.name)} on ${quoteIdent(conTrig.schema)}.${quoteIdent(conTrig.table)} without WHEN (false)`,
      });
    }
    return;
  }

  // State-machine and set invariants may declare SQL error CONSTRAINT labels raised by their trigger function.
  if (raisedBy !== undefined && raisedBy.triggerName.length > 0) {
    const linked = (triggersByTable.get(primaryTableKey) ?? []).find(
      (t) => t.name === raisedBy.triggerName,
    );
    if (linked !== undefined) {
      const fns = raisedBy.functionsByName.get(linked.functionName) ?? [];
      if (fns.some((fn) => fn.source.includes(`'${constraintName}'`))) {
        return;
      }
    }
  }

  out.push({
    severity: "error",
    category: "integrity",
    code: "MISSING_OR_RENAMED_CONSTRAINT",
    object: `constraint:${primaryTableKey}.${constraintName}`,
    message: `${label} constraint ${constraintName} is missing or renamed on ${primaryTableKey}`,
    remediationSql: `-- Restore constraint ${qcon} on ${qt}`,
  });
}

/** Verifies a live PG 18 catalog snapshot against a compact `SemanticOverlay`. */
export function verifyOverlay(
  snapshot: CatalogSnapshot,
  overlay: SemanticOverlay,
  options?: { readonly mode?: VerifyMode | undefined },
): CatalogDiffReport {
  const mode: VerifyMode = options?.mode ?? "exact";
  const defaultSchema = overlay.spec.defaultSchema ?? "public";
  const diagnostics: VerifyDiagnostic[] = [];

  const liveTables = new Map(snapshot.tables.map((t) => [qualifiedName(t.schema, t.name), t]));
  const policiesByTable = new Map<string, CatalogPolicyInfo[]>();
  for (const p of snapshot.policies) {
    const key = qualifiedName(p.schema, p.table);
    const list = policiesByTable.get(key) ?? [];
    list.push(p);
    policiesByTable.set(key, list);
  }
  const constraintsByTable = new Map<string, CatalogConstraintInfo[]>();
  for (const c of snapshot.constraints) {
    const key = qualifiedName(c.schema, c.table);
    const list = constraintsByTable.get(key) ?? [];
    list.push(c);
    constraintsByTable.set(key, list);
  }
  const triggersByTable = new Map<string, CatalogTriggerInfo[]>();
  for (const t of snapshot.triggers) {
    const key = qualifiedName(t.schema, t.table);
    const list = triggersByTable.get(key) ?? [];
    list.push(t);
    triggersByTable.set(key, list);
  }
  const functionsByName = new Map<string, CatalogFunctionInfo[]>();
  for (const fn of snapshot.functions) {
    const key = qualifiedName(fn.schema, fn.name);
    const list = functionsByName.get(key) ?? [];
    list.push(fn);
    functionsByName.set(key, list);
  }

  for (const live of snapshot.tables) {
    const key = qualifiedName(live.schema, live.name);
    const qt = `${quoteIdent(live.schema)}.${quoteIdent(live.name)}`;
    if (live.hasPublicGrants) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (live.hasPublicColumnGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct column-level privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
    if (!overlay.ignoreTables.has(key) && !overlay.tables.has(key)) {
      diagnostics.push({
        severity: mode === "exact" ? "error" : "warning",
        category: "security",
        code: "UNCLASSIFIED_TABLE",
        object: `table:${key}`,
        message: `Table ${key} is not classified in SemanticOverlay (and not listed in ignoreTables)`,
        remediationSql: `-- Classify ${qt} in overlay.tables or add it to overlay.ignoreTables`,
      });
    }
  }

  for (const part of snapshot.partitions) {
    const key = qualifiedName(part.schema, part.name);
    const qt = `${quoteIdent(part.schema)}.${quoteIdent(part.name)}`;
    if (part.hasPublicGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`,
      });
    }
    if (part.hasPublicColumnGrants === true) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_COLUMN_GRANT",
        object: `partition:${key}:public`,
        message: `Partition ${key} grants direct column-level privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${qt} FROM PUBLIC; -- and revoke column-level grants from PUBLIC`,
      });
    }
  }

  for (const [key, tblSpec] of overlay.tables) {
    const live = liveTables.get(key);
    const qt = qTableKey(key);
    if (live === undefined) {
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${key}`,
        message: `Overlay table ${key} is missing from database`,
        remediationSql: `-- Apply migration creating table ${qt}`,
      });
      continue;
    }

    const pols = policiesByTable.get(key) ?? [];
    const cons = constraintsByTable.get(key) ?? [];
    const trigs = triggersByTable.get(key) ?? [];
    let checkedForceRls = false;
    let checkedPermissive = false;
    let checkedRestrictive = false;

    if (tblSpec.scope.kind === "tenant") {
      checkedForceRls = true;
      checkedPermissive = true;
      checkedRestrictive = true;
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Tenant table ${key} must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      const hasPermissive = pols.some((p) => p.permissive);
      const hasRestrictive = pols.some((p) => !p.permissive);
      if (!hasPermissive) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: hasRestrictive ? "RESTRICTIVE_ONLY_RLS" : "MISSING_POLICY",
          object: `table:${key}`,
          message: hasRestrictive
            ? `Tenant table ${key} has restrictive policies only (zero permissive access paths)`
            : `Tenant table ${key} has no permissive RLS policies`,
          remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
        });
      }
      if (!hasRestrictive) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_SCOPE_CEILING",
          object: `table:${key}`,
          message: `Tenant table ${key} is missing an AS RESTRICTIVE scope ceiling policy`,
          remediationSql: `-- Add an AS RESTRICTIVE scope ceiling policy keyed on app.scope_kind() on ${qt}`,
        });
      } else {
        for (const role of snapshot.runtimeRoles) {
          const cmds = roleGrantedDmlCommands(snapshot, key, role);
          for (const cmd of cmds) {
            const covered = pols.some(
              (p) =>
                !p.permissive &&
                (p.roles.includes(role) || p.roles.includes("public")) &&
                (p.command === "ALL" || p.command === cmd),
            );
            if (!covered) {
              diagnostics.push({
                severity: "error",
                category: "security",
                code: "MISSING_SCOPE_CEILING",
                object: `table:${key}:${role}:${cmd}`,
                message: `Tenant table ${key} lacks an AS RESTRICTIVE scope ceiling policy covering role "${role}" for ${cmd}`,
                remediationSql: `-- Add an AS RESTRICTIVE FOR ${cmd} policy TO ${quoteIdent(role)} keyed on app.scope_kind() on ${qt}`,
              });
            }
          }
        }
      }
      const tenantKey = tblSpec.scope.tenantKey ?? "tenant_id";
      if (tblSpec.companionOf === undefined) {
        const pk = cons.find((c) => c.type === "p");
        if (pk === undefined || pk.columns[0] !== tenantKey) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "TENANT_PK_MISSING_TENANT_KEY",
            object: `table:${key}`,
            message: `Tenant table ${key} primary key must start with "${tenantKey}" (got [${pk?.columns.join(", ") ?? "<none>"}])`,
            remediationSql: `-- Align primary key on ${qt} so ${quoteIdent(tenantKey)} is the leading column`,
          });
        }
      }
      for (const fk of cons) {
        if (fk.type !== "f" || fk.refSchema === null || fk.refTable === null) continue;
        const refKey = qualifiedName(fk.refSchema, fk.refTable);
        const refSpec = overlay.tables.get(refKey);
        if (refSpec?.scope.kind !== "tenant") continue;
        if (!fk.columns.includes(tenantKey)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "NON_TENANT_COMPOSITE_FK",
            object: `constraint:${key}.${fk.name}`,
            message: `Foreign key ${fk.name} from tenant table ${key} to tenant table ${refKey} must include "${tenantKey}" (got [${fk.columns.join(", ")}])`,
            remediationSql: `-- Make FK ${quoteIdent(fk.name)} on ${qt} tenant-composite including ${quoteIdent(tenantKey)}`,
          });
        }
      }
    } else if (
      tblSpec.scope.kind === "principal" ||
      tblSpec.scope.kind === "system" ||
      tblSpec.scope.kind === "sink"
    ) {
      checkedForceRls = true;
      checkedPermissive = true;
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      if (pols.length === 0) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_POLICY",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) has no RLS policies`,
          remediationSql: `-- Add RLS policies for ${qt}`,
        });
      } else if (!pols.some((p) => p.permissive)) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "RESTRICTIVE_ONLY_RLS",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) has restrictive policies only (zero permissive access paths)`,
          remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
        });
      }
      if (tblSpec.scope.kind === "sink") {
        for (const role of snapshot.runtimeRoles) {
          if (role === "app_worker") continue;
          const tblPriv = snapshot.privileges.tablePrivs[key]?.[role];
          const anyCol = snapshot.privileges.anyColumnPrivs[key]?.[role];
          const colPriv = snapshot.privileges.columnPrivs[key]?.[role];
          const mutates =
            tblPriv?.["UPDATE"] === true ||
            tblPriv?.["DELETE"] === true ||
            tblPriv?.["TRUNCATE"] === true ||
            anyCol?.["UPDATE"] === true ||
            (colPriv?.UPDATE.length ?? 0) > 0;
          if (mutates) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "SINK_MUTATION_GRANT",
              object: `table:${key}:${role}`,
              message: `Sink table ${key} must not grant UPDATE, DELETE, or TRUNCATE to "${role}"`,
              remediationSql: `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE ${qt} FROM ${quoteIdent(role)};`,
            });
          }
        }
      }
    }

    if (tblSpec.companionOf !== undefined) {
      const parentKey = qualifyTableKey(
        tblSpec.companionOf,
        defaultSchema,
        `tables[${key}].companionOf`,
      );
      if (!checkedForceRls && (!live.rlsEnabled || !live.rlsForced)) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Companion table ${key} (of ${parentKey}) must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`,
        });
      }
      const pk = cons.find((c) => c.type === "p");
      const hasOneToOneFk =
        pk !== undefined &&
        cons.some(
          (c) =>
            c.type === "f" &&
            c.enforced &&
            c.validated &&
            c.refSchema !== null &&
            c.refTable !== null &&
            qualifiedName(c.refSchema, c.refTable) === parentKey &&
            sameColumnSet(c.columns, pk.columns),
        );
      if (!hasOneToOneFk) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "COMPANION_MISSING_1TO1_FK",
          object: `table:${key}`,
          message: `Companion table ${key} must define an enforced, validated 1:1 PK=FK constraint referencing ${parentKey}`,
          remediationSql: `-- Add a PK=FK foreign key constraint from ${qt} referencing ${qTableKey(parentKey)}`,
        });
      }
      if (pols.length === 0) {
        for (const role of snapshot.runtimeRoles) {
          if (roleHoldsAnyPrivilege(snapshot, key, role)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "COMPANION_SECRET_LEAK",
              object: `table:${key}:${role}`,
              message: `Definer-only companion secret table ${key} (of ${parentKey}) grants privileges to runtime role "${role}"`,
              remediationSql: `REVOKE ALL ON TABLE ${qt} FROM ${quoteIdent(role)};`,
            });
          }
        }
      } else {
        const hasPermissive = pols.some((p) => p.permissive);
        const hasRestrictive = pols.some((p) => !p.permissive);
        if (!checkedPermissive && !hasPermissive) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: hasRestrictive ? "RESTRICTIVE_ONLY_RLS" : "MISSING_POLICY",
            object: `table:${key}`,
            message: `RLS-guarded companion table ${key} has restrictive policies only (zero permissive access paths)`,
            remediationSql: `-- Add at least one permissive access-path policy on ${qt}`,
          });
        }
        if (!checkedRestrictive && !hasRestrictive) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "MISSING_SCOPE_CEILING",
            object: `table:${key}`,
            message: `RLS-guarded companion table ${key} is missing an AS RESTRICTIVE scope ceiling policy`,
            remediationSql: `-- Add an AS RESTRICTIVE scope ceiling policy on ${qt}`,
          });
        }
      }
    }

    const requiredAppendOnlyEvents =
      tblSpec.lifecycle?.kind === "appendOnly"
        ? (["UPDATE", "DELETE", "TRUNCATE"] as const)
        : tblSpec.lifecycle?.kind === "appendOnlyWithRetention"
          ? (["UPDATE", "TRUNCATE"] as const)
          : [];
    for (const event of requiredAppendOnlyEvents) {
      const matching = trigs.filter(
        (t) =>
          (t.enabled === "O" || t.enabled === "A") &&
          t.timing === "BEFORE" &&
          t.events.includes(event),
      );
      const guarded = matching.some(
        (t) => !(t.definition !== undefined && WHEN_FALSE_RE.test(t.definition)),
      );
      if (!guarded) {
        for (const neutered of matching) {
          if (neutered.definition !== undefined && WHEN_FALSE_RE.test(neutered.definition)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "NEUTERED_TRIGGER",
              object: `trigger:${key}.${neutered.name}`,
              message: `Append-only trigger "${neutered.name}" on ${key} has a neutered WHEN (false) predicate`,
              remediationSql: `-- Recreate trigger ${quoteIdent(neutered.name)} on ${qt} without WHEN (false)`,
            });
          }
        }
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_APPEND_ONLY_TRIGGER",
          object: `table:${key}`,
          message: `Append-only table ${key} has no enabled BEFORE ${event} mutation-blocking trigger`,
          remediationSql: `-- Add an enabled BEFORE ${event} trigger on ${qt}`,
        });
      }
    }
  }

  if (overlay.spec.receipts !== undefined) {
    const { table, uniqueConstraint } = overlay.spec.receipts;
    if (table !== undefined) {
      if (!liveTables.has(table)) {
        diagnostics.push({
          severity: "error",
          category: "integrity",
          code: "MISSING_RECEIPT_TABLE",
          object: `table:${table}`,
          message: `Declared receipt store table ${table} is missing from database`,
          remediationSql: `-- Apply migration creating receipt table ${qTableKey(table)}`,
        });
      } else if (uniqueConstraint !== undefined) {
        const hasConstraint = (constraintsByTable.get(table) ?? []).some(
          (c) =>
            (c.type === "u" || c.type === "p") &&
            c.name === uniqueConstraint &&
            c.validated &&
            c.enforced,
        );
        const hasUniqueIndex = snapshot.indexes.some(
          (i) =>
            qualifiedName(i.schema, i.table) === table &&
            i.name === uniqueConstraint &&
            i.unique &&
            i.valid &&
            i.ready,
        );
        if (!hasConstraint && !hasUniqueIndex) {
          diagnostics.push({
            severity: "error",
            category: "integrity",
            code: "MISSING_RECEIPT_CONSTRAINT",
            object: `constraint:${table}.${uniqueConstraint}`,
            message: `Declared receipt unique constraint/index "${uniqueConstraint}" is missing, unvalidated, or unenforced on ${table}`,
            remediationSql: `-- Restore validated, enforced unique constraint ${quoteIdent(uniqueConstraint)} on ${qTableKey(table)}`,
          });
        }
      }
    }
  }

  for (const inv of overlay.spec.invariants ?? []) {
    if (inv.kind === "counterOnAnchor") {
      const anchorKey = resolveTableKey(inv.anchorTable, overlay);
      const sourceKey = resolveTableKey(inv.sourceTable, overlay);
      if (inv.constraintName.length > 0) {
        checkInvariantConstraint(
          inv.constraintName,
          anchorKey,
          [sourceKey],
          constraintsByTable,
          triggersByTable,
          "Counter-on-anchor",
          diagnostics,
        );
      }
      if (inv.triggerName.length > 0) {
        checkInvariantTrigger(inv.triggerName, sourceKey, triggersByTable, diagnostics);
      }
      if (inv.counterColumn.length > 0) {
        for (const role of snapshot.runtimeRoles) {
          const tblPriv = snapshot.privileges.tablePrivs[anchorKey]?.[role];
          const colPriv = snapshot.privileges.columnPrivs[anchorKey]?.[role];
          if (tblPriv?.["UPDATE"] === true || (colPriv?.UPDATE ?? []).includes(inv.counterColumn)) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "COUNTER_COLUMN_MUTABLE",
              object: `column:${anchorKey}.${inv.counterColumn}:${role}`,
              message: `Counter-on-anchor column ${anchorKey}.${inv.counterColumn} is updatable by runtime role "${role}"`,
              remediationSql: `REVOKE UPDATE (${quoteIdent(inv.counterColumn)}) ON TABLE ${qTableKey(anchorKey)} FROM ${quoteIdent(role)};`,
            });
          }
        }
      }
    } else if (inv.kind === "states") {
      const tableKey = resolveTableKey(inv.table, overlay);
      if (inv.constraintName.length > 0) {
        checkInvariantConstraint(
          inv.constraintName,
          tableKey,
          [],
          constraintsByTable,
          triggersByTable,
          "State-machine",
          diagnostics,
          { triggerName: inv.triggerName, functionsByName },
        );
      }
      if (inv.triggerName.length > 0) {
        checkInvariantTrigger(inv.triggerName, tableKey, triggersByTable, diagnostics);
      }
    } else if (inv.kind === "setInvariant") {
      const tableKey = resolveTableKey(inv.table, overlay);
      for (const constraintName of inv.constraintNames) {
        if (constraintName.length > 0) {
          checkInvariantConstraint(
            constraintName,
            tableKey,
            [],
            constraintsByTable,
            triggersByTable,
            "Set-invariant",
            diagnostics,
            { triggerName: inv.triggerName, functionsByName },
          );
        }
      }
      if (inv.triggerName.length > 0) {
        checkInvariantTrigger(inv.triggerName, tableKey, triggersByTable, diagnostics);
      }
    }
  }

  const sorted = sortDiagnostics(diagnostics);
  const errors = sorted.filter((d) => d.severity === "error");
  const warnings = sorted.filter((d) => d.severity === "warning");
  return {
    ok: errors.length === 0,
    mode,
    diagnostics: sorted,
    errors,
    warnings,
  };
}
