/**
 * Core invariant: Pure, zero-I/O compact semantic overlay (`defineOverlay` /
 * `verifyOverlay`) expressing only the facts PostgreSQL cannot infer from SQL
 * DDL alone — table scopes, lifecycles, companion secret isolation, append-only
 * guards, invariant contracts, lock ordering, and receipt-store identifiers.
 */

import type { CatalogDiffReport } from "./catalog-diff.js";
import {
  type CatalogConstraintInfo,
  type CatalogPolicyInfo,
  type CatalogSnapshot,
  type CatalogTriggerInfo,
  qualifiedName,
} from "./catalog-types.js";
import { PgCanonInvariantError } from "./errors.js";
import type {
  GraphInvariant,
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
const VALID_SCOPE_KINDS = new Set<string>([
  "tenant",
  "principal",
  "system",
  "sink",
  "global",
  "world",
]);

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

  for (const [key, tblSpec] of tables) {
    if (tblSpec.companionOf !== undefined) {
      const targetKey = qualifyTableKey(
        tblSpec.companionOf,
        defaultSchema,
        `tables[${key}].companionOf`,
      );
      if (!tables.has(targetKey)) {
        throw new PgCanonInvariantError(
          "PGCANON_OVERLAY_COMPANION",
          `Companion table "${key}" references undeclared parent "${tblSpec.companionOf}"`,
        );
      }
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

function checkInvariantTrigger(
  triggerName: string,
  tableKey: string,
  triggersByTable: ReadonlyMap<string, readonly CatalogTriggerInfo[]>,
  out: VerifyDiagnostic[],
): void {
  const trig = (triggersByTable.get(tableKey) ?? []).find((t) => t.name === triggerName);
  if (trig === undefined) {
    out.push({
      severity: "error",
      category: "security",
      code: "MISSING_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" is missing on ${tableKey}`,
      remediationSql: `-- Restore trigger ${triggerName} on ${tableKey}`,
    });
  } else if (trig.enabled !== "O") {
    out.push({
      severity: "error",
      category: "security",
      code: "DISABLED_TRIGGER",
      object: `trigger:${tableKey}.${triggerName}`,
      message: `Invariant trigger "${triggerName}" on ${tableKey} has tgenabled='${trig.enabled}' (expected 'O')`,
      remediationSql: `ALTER TABLE ${tableKey} ENABLE TRIGGER ${triggerName};`,
    });
  }
}

/** Verifies a live PG 18 catalog snapshot against a compact `SemanticOverlay`. */
export function verifyOverlay(
  snapshot: CatalogSnapshot,
  overlay: SemanticOverlay,
  options?: { readonly mode?: VerifyMode | undefined },
): CatalogDiffReport {
  const mode: VerifyMode = options?.mode ?? "exact";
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

  for (const live of snapshot.tables) {
    const key = qualifiedName(live.schema, live.name);
    if (live.hasPublicGrants) {
      diagnostics.push({
        severity: "error",
        category: "security",
        code: "PUBLIC_TABLE_GRANT",
        object: `table:${key}:public`,
        message: `Table ${key} grants direct privileges to PUBLIC`,
        remediationSql: `REVOKE ALL ON TABLE ${key} FROM PUBLIC;`,
      });
    }
    if (!overlay.ignoreTables.has(key) && !overlay.tables.has(key)) {
      diagnostics.push({
        severity: mode === "exact" ? "error" : "warning",
        category: "security",
        code: "UNCLASSIFIED_TABLE",
        object: `table:${key}`,
        message: `Table ${key} is not classified in SemanticOverlay (and not listed in ignoreTables)`,
        remediationSql: `-- Classify ${key} in overlay.tables or add it to overlay.ignoreTables`,
      });
    }
  }

  for (const [key, tblSpec] of overlay.tables) {
    const live = liveTables.get(key);
    if (live === undefined) {
      diagnostics.push({
        severity: "error",
        category: "integrity",
        code: "MISSING_TABLE",
        object: `table:${key}`,
        message: `Overlay table ${key} is missing from database`,
        remediationSql: `-- Apply migration creating table ${key}`,
      });
      continue;
    }

    const pols = policiesByTable.get(key) ?? [];
    const cons = constraintsByTable.get(key) ?? [];
    const trigs = triggersByTable.get(key) ?? [];

    if (tblSpec.scope.kind === "tenant") {
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Tenant table ${key} must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY;`,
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
          remediationSql: `-- Add at least one permissive access-path policy on ${key}`,
        });
      }
      if (!hasRestrictive) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_SCOPE_CEILING",
          object: `table:${key}`,
          message: `Tenant table ${key} is missing an AS RESTRICTIVE scope ceiling policy`,
          remediationSql: `-- Add an AS RESTRICTIVE scope ceiling policy keyed on app.scope_kind() on ${key}`,
        });
      }
      if (tblSpec.companionOf === undefined) {
        const tenantKey = tblSpec.scope.tenantKey ?? "tenant_id";
        const pk = cons.find((c) => c.type === "p");
        if (pk === undefined || pk.columns[0] !== tenantKey) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "TENANT_PK_MISSING_TENANT_KEY",
            object: `table:${key}`,
            message: `Tenant table ${key} primary key must start with "${tenantKey}" (got [${pk?.columns.join(", ") ?? "<none>"}])`,
            remediationSql: `-- Align primary key on ${key} so "${tenantKey}" is the leading column`,
          });
        }
      }
    } else if (
      tblSpec.scope.kind === "principal" ||
      tblSpec.scope.kind === "system" ||
      tblSpec.scope.kind === "sink"
    ) {
      if (!live.rlsEnabled || !live.rlsForced) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_FORCE_RLS",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) must have ENABLE + FORCE ROW LEVEL SECURITY (enabled=${live.rlsEnabled}, forced=${live.rlsForced})`,
          remediationSql: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY;`,
        });
      }
      if (pols.length === 0) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_POLICY",
          object: `table:${key}`,
          message: `Scoped table ${key} (${tblSpec.scope.kind}) has no RLS policies`,
          remediationSql: `-- Add RLS policies for ${key}`,
        });
      }
      if (tblSpec.scope.kind === "sink") {
        const webTable = snapshot.privileges.tablePrivs[key]?.["app_web"];
        const webCols = snapshot.privileges.columnPrivs[key]?.["app_web"];
        const webMutates =
          webTable?.["UPDATE"] === true ||
          webTable?.["DELETE"] === true ||
          (webCols?.UPDATE.length ?? 0) > 0;
        if (webMutates) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "SINK_MUTATION_GRANT",
            object: `table:${key}:app_web`,
            message: `Sink table ${key} must not grant UPDATE or DELETE to app_web`,
            remediationSql: `REVOKE UPDATE, DELETE ON TABLE ${key} FROM app_web;`,
          });
        }
      }
    }

    if (tblSpec.companionOf !== undefined) {
      for (const role of snapshot.runtimeRoles) {
        if (roleHoldsAnyPrivilege(snapshot, key, role)) {
          diagnostics.push({
            severity: "error",
            category: "security",
            code: "COMPANION_SECRET_LEAK",
            object: `table:${key}:${role}`,
            message: `Companion secret table ${key} (of ${tblSpec.companionOf}) grants privileges to runtime role "${role}"`,
            remediationSql: `REVOKE ALL ON TABLE ${key} FROM ${role};`,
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
      const guarded = trigs.some(
        (t) =>
          (t.enabled === "O" || t.enabled === "A") &&
          t.timing === "BEFORE" &&
          t.events.includes(event),
      );
      if (!guarded) {
        diagnostics.push({
          severity: "error",
          category: "security",
          code: "MISSING_APPEND_ONLY_TRIGGER",
          object: `table:${key}`,
          message: `Append-only table ${key} has no enabled BEFORE ${event} mutation-blocking trigger`,
          remediationSql: `-- Add an enabled BEFORE ${event} trigger on ${key}`,
        });
      }
    }
  }

  for (const inv of overlay.spec.invariants ?? []) {
    if (inv.kind === "counterOnAnchor") {
      const anchorKey = resolveTableKey(inv.anchorTable, overlay);
      const sourceKey = resolveTableKey(inv.sourceTable, overlay);
      if (inv.constraintName.length > 0) {
        const con = (constraintsByTable.get(anchorKey) ?? []).find(
          (c) => c.name === inv.constraintName,
        );
        if (con !== undefined) {
          if (!con.enforced) {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "CONSTRAINT_NOT_ENFORCED",
              object: `constraint:${anchorKey}.${inv.constraintName}`,
              message: `Counter-on-anchor constraint ${inv.constraintName} on ${anchorKey} is NOT ENFORCED`,
              remediationSql: `ALTER TABLE ${anchorKey} ALTER CONSTRAINT ${inv.constraintName} ENFORCED;`,
            });
          } else if (!con.validated) {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code: "CONSTRAINT_NOT_VALID",
              object: `constraint:${anchorKey}.${inv.constraintName}`,
              message: `Counter-on-anchor constraint ${inv.constraintName} on ${anchorKey} is NOT VALID`,
              remediationSql: `ALTER TABLE ${anchorKey} VALIDATE CONSTRAINT ${inv.constraintName};`,
            });
          }
        } else {
          // PG constraint triggers live in pg_trigger (isConstraintTrigger=true) rather than pg_constraint.
          const conTrig = [
            ...(triggersByTable.get(anchorKey) ?? []),
            ...(triggersByTable.get(sourceKey) ?? []),
          ].find((t) => t.isConstraintTrigger && t.name === inv.constraintName);
          if (conTrig === undefined) {
            diagnostics.push({
              severity: "error",
              category: "integrity",
              code: "MISSING_OR_RENAMED_CONSTRAINT",
              object: `constraint:${anchorKey}.${inv.constraintName}`,
              message: `Counter-on-anchor constraint ${inv.constraintName} is missing or renamed on ${anchorKey}`,
              remediationSql: `-- Restore constraint ${inv.constraintName} on ${anchorKey}`,
            });
          } else if (conTrig.enabled !== "O" && conTrig.enabled !== "A") {
            diagnostics.push({
              severity: "error",
              category: "security",
              code: "DISABLED_TRIGGER",
              object: `trigger:${conTrig.schema}.${conTrig.table}.${conTrig.name}`,
              message: `Constraint trigger ${conTrig.name} has tgenabled='${conTrig.enabled}' (expected 'O' or 'A')`,
              remediationSql: `ALTER TABLE ${conTrig.schema}.${conTrig.table} ENABLE TRIGGER ${conTrig.name};`,
            });
          }
        }
      }
      if (inv.triggerName.length > 0) {
        checkInvariantTrigger(inv.triggerName, sourceKey, triggersByTable, diagnostics);
      }
    } else if (inv.kind === "states" || inv.kind === "setInvariant") {
      const tableKey = resolveTableKey(inv.table, overlay);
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
