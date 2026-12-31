/**
 * Core invariant: Pure, lock-safe, catalog-diffed DDL guard emitter (`emitCatalogGuards`).
 * Sets `SET LOCAL lock_timeout`, isolates one table per transaction, emits `COMMENT ON TABLE`,
 * RLS enable/force, role grant matrices, function `REVOKE EXECUTE FROM PUBLIC`, and prefers
 * `ALTER POLICY` over `DROP`/`CREATE` when diffing against a live catalog snapshot.
 */

import { PgCanonInvariantError } from "@pgcanon/core";
import { assertSamePgMajor } from "@pgcanon/core/internal";
import type { CatalogPolicyInfo, CatalogSnapshot, CatalogTriggerInfo } from "@pgcanon/verify";
import {
  displayText,
  isSecurityInvokerView,
  isUnconditionalBeforeTrigger,
  parsePgQualifiedIdent,
  qualifiedName,
  quoteIdent,
  quoteTypeNames,
  sqlIdent,
} from "@pgcanon/verify/internal";
import { validateGraph } from "./graph.js";
import type {
  AnyTableDef,
  Graph,
  PolicyDef,
  RoleTableGrant,
  StateMachineInvariant,
  TriggerContractSpec,
} from "./types/graph-types.js";
import { triggerDefinitionProblems } from "./verify-checks-integrity.js";

export interface EmitGuardsOptions {
  readonly lockTimeout?: string;
  /** Optional live catalog snapshot to emit minimal diffed DDL (preferring `ALTER POLICY`). */
  readonly existingCatalog?: CatalogSnapshot;
  /** Optional fresh PG 18 reference snapshot for semantic deparsed policy comparison. */
  readonly referenceCatalog?: CatalogSnapshot;
  /**
   * Optional PostgreSQL-deparsed expected policies (e.g. `report.expectedPolicies` from
   * `verifySchema`) so diff mode skips redundant `ALTER POLICY` statements when live
   * expressions already match PG's deparsed form.
   */
  readonly expectedPolicies?: readonly CatalogPolicyInfo[];
  /**
   * Trigger guard emission mode: `"missing"` (default in diff mode) emits declared /
   * `appendOnly` / `states` / `freezePayload` triggers that are missing, disabled, or
   * drifted; `"all"` (default in fresh mode) emits every guard trigger; `"none"` skips them.
   */
  readonly triggers?: "none" | "missing" | "all";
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

function sqlName(schema: string, name: string): string {
  return `${sqlIdent(schema)}.${sqlIdent(name)}`;
}

function sqlRoles(roles: readonly string[]): string {
  return roles.map((role) => (role === "PUBLIC" ? "PUBLIC" : sqlIdent(role))).join(", ");
}

export function indexExpectedPolicies(
  policies: readonly CatalogPolicyInfo[],
): ReadonlyMap<string, CatalogPolicyInfo> {
  const indexed = new Map<string, CatalogPolicyInfo>();
  for (const policy of policies) {
    const key = `${qualifiedName(policy.schema, policy.table)}.${policy.name}`;
    if (indexed.has(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_DUPLICATE_EXPECTED_POLICY",
        `Duplicate expected policy ${key}`,
      );
    }
    indexed.set(key, policy);
  }
  return indexed;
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
    return live.qual === reference.qual && live.withCheck === reference.withCheck;
  }
  return live.qual === (declared.using ?? null) && live.withCheck === (declared.withCheck ?? null);
}

function canAlterPolicyInPlace(declared: PolicyDef, live: CatalogPolicyInfo): boolean {
  if (live.permissive !== declared.permissive || live.command !== declared.command) return false;
  // PostgreSQL ALTER POLICY cannot drop an existing USING or WITH CHECK clause.
  if (declared.using === undefined && live.qual !== null) return false;
  if (declared.withCheck === undefined && live.withCheck !== null) return false;
  return true;
}

function formatCreatePolicy(policy: PolicyDef, schema: string): string {
  const perm = policy.permissive ? "PERMISSIVE" : "RESTRICTIVE";
  const roles = sqlRoles(policy.roles);
  const parts = [
    `CREATE POLICY ${sqlIdent(policy.name)} ON ${sqlName(schema, policy.table)}`,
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
    `ALTER POLICY ${sqlIdent(policy.name)} ON ${sqlName(schema, policy.table)} TO ${sqlRoles(policy.roles)}`,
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
    clauses.push(`SELECT (${grant.select.map(sqlIdent).join(", ")})`);
  }
  if (grant.insert === true) {
    clauses.push("INSERT");
  } else if (Array.isArray(grant.insert) && grant.insert.length > 0) {
    clauses.push(`INSERT (${grant.insert.map(sqlIdent).join(", ")})`);
  }
  if (grant.update === true) {
    clauses.push("UPDATE");
  } else if (Array.isArray(grant.update) && grant.update.length > 0) {
    clauses.push(`UPDATE (${grant.update.map(sqlIdent).join(", ")})`);
  }
  if (grant.delete === true) {
    clauses.push("DELETE");
  }
  if (clauses.length === 0) {
    return [];
  }
  return [
    `GRANT ${clauses.join(", ")} ON TABLE ${sqlName(schema, tableName)} TO ${sqlIdent(role)};`,
  ];
}

function wrapBatch(scope: string, statements: readonly string[], lockTimeout: string): GuardBatch {
  const lines = [
    `-- pgcanon:guard_batch=${displayText(scope)}`,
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

const TABLE_ONLY_PRIVS = ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"] as const;
const COLUMN_PRIVS = [
  ["SELECT", "select"],
  ["INSERT", "insert"],
  ["UPDATE", "update"],
] as const;

function expectedGrantCols(
  grant: boolean | readonly string[] | undefined,
  allCols: readonly string[],
): ReadonlySet<string> {
  if (grant === true) return new Set(allCols);
  if (Array.isArray(grant)) return new Set(grant);
  return new Set();
}

function diffTableGrants(
  tbl: AnyTableDef,
  liveTable: CatalogSnapshot["tables"][number] | undefined,
  existing: CatalogSnapshot | undefined,
): readonly string[] {
  const target = sqlName(tbl.schema, tbl.name);
  if (existing === undefined || liveTable === undefined) {
    const out = [`REVOKE ALL ON TABLE ${target} FROM PUBLIC;`];
    for (const [role, grant] of Object.entries(tbl.grants)) {
      if (grant !== undefined) out.push(...formatRoleGrants(tbl.schema, tbl.name, role, grant));
    }
    return out;
  }

  const out: string[] = [];
  const revokePublic = liveTable.hasPublicGrants || liveTable.hasPublicColumnGrants === true;
  if (revokePublic) {
    out.push(`REVOKE ALL ON TABLE ${target} FROM PUBLIC;`);
  }
  const key = qualifiedName(tbl.schema, tbl.name);
  const liveCols = existing.columns
    .filter((c) => c.schema === tbl.schema && c.table === tbl.name)
    .map((c) => c.name);
  const allCols = liveCols.length > 0 ? liveCols : Object.keys(tbl.columns);
  const liveRolePrivs = existing.privileges.tablePrivs[key] ?? {};
  const liveRoleColPrivs = existing.privileges.columnPrivs[key] ?? {};
  const roles = new Set<string>([
    ...Object.keys(tbl.grants),
    ...existing.runtimeRoles,
    ...Object.keys(liveRolePrivs),
  ]);
  const owner = liveTable.owner;

  for (const role of roles) {
    if (role === owner || role === "PUBLIC") continue;
    const expected: RoleTableGrant = tbl.grants[role] ?? {};
    const liveTbl = liveRolePrivs[role];
    const liveCol = liveRoleColPrivs[role];
    if (liveTbl === undefined && liveCol === undefined && tbl.grants[role] === undefined) continue;

    // Effective privileges include PUBLIC until our first REVOKE. Only direct
    // grants can be counted on to survive it.
    const direct = revokePublic
      ? (liveTable.explicitAcl ?? []).filter((grant) => grant.grantee === role)
      : undefined;
    const hasTableGrant = (
      privilege: (typeof TABLE_ONLY_PRIVS)[number] | (typeof COLUMN_PRIVS)[number][0],
    ): boolean =>
      direct === undefined
        ? liveTbl?.[privilege] === true
        : direct.some((g) => g.privilege === privilege && g.column === undefined);
    for (const priv of TABLE_ONLY_PRIVS) {
      const want = priv === "DELETE" && expected.delete === true;
      const have = hasTableGrant(priv);
      if (have && !want) {
        out.push(`REVOKE ${priv} ON TABLE ${target} FROM ${sqlIdent(role)};`);
      } else if (want && !have) {
        out.push(`GRANT ${priv} ON TABLE ${target} TO ${sqlIdent(role)};`);
      }
    }

    for (const [priv, field] of COLUMN_PRIVS) {
      const wantCols = expectedGrantCols(expected[field], allCols);
      const wholeTableLive = hasTableGrant(priv);
      const haveCols = new Set(
        wholeTableLive
          ? allCols
          : direct === undefined
            ? (liveCol?.[priv] ?? [])
            : direct.flatMap((g) =>
                g.privilege === priv && g.column !== undefined ? [g.column] : [],
              ),
      );
      const excess = [...haveCols].filter((c) => !wantCols.has(c));
      const missing = [...wantCols].filter((c) => !haveCols.has(c));

      if (excess.length > 0) {
        if (wantCols.size === 0) {
          out.push(`REVOKE ${priv} ON TABLE ${target} FROM ${sqlIdent(role)};`);
        } else if (wholeTableLive) {
          // Revoking a table-level privilege clears all column grants; re-grant the declared subset.
          out.push(`REVOKE ${priv} ON TABLE ${target} FROM ${sqlIdent(role)};`);
          out.push(
            `GRANT ${priv} (${[...wantCols].map(sqlIdent).join(", ")}) ON TABLE ${target} TO ${sqlIdent(role)};`,
          );
        } else {
          out.push(
            `REVOKE ${priv} (${excess.map(sqlIdent).join(", ")}) ON TABLE ${target} FROM ${sqlIdent(role)};`,
          );
        }
      }
      if (missing.length > 0 && !(excess.length > 0 && wholeTableLive && wantCols.size > 0)) {
        if (expected[field] === true && excess.length === 0) {
          out.push(`GRANT ${priv} ON TABLE ${target} TO ${sqlIdent(role)};`);
        } else {
          out.push(
            `GRANT ${priv} (${missing.map(sqlIdent).join(", ")}) ON TABLE ${target} TO ${sqlIdent(role)};`,
          );
        }
      }
    }
  }
  return out;
}

function sqlLit(value: string): string {
  return `'${value.replaceAll("'", "''")}'`;
}

function forbidMutationFnSql(): string {
  return [
    "CREATE OR REPLACE FUNCTION app.pgcanon_forbid_mutation()",
    "  RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, app, pg_temp AS $$",
    "BEGIN",
    "  RAISE EXCEPTION 'append-only table %.% forbids %', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP",
    "    USING ERRCODE = '23514', CONSTRAINT = TG_TABLE_NAME || '_append_only';",
    "END;",
    "$$;",
    "REVOKE ALL ON FUNCTION app.pgcanon_forbid_mutation() FROM PUBLIC;",
  ].join("\n");
}

function stateMachineFnSql(
  tbl: AnyTableDef,
  inv: StateMachineInvariant,
): {
  readonly qualifiedName: string;
  readonly sql: string;
} {
  const fnName = sqlName("app", `pgcanon_state_${tbl.name}_${inv.column}`);
  const colIdent = quoteIdent(inv.column);
  const initialList = inv.initial.map(sqlLit).join(", ");
  const transitionArms = Object.entries(inv.transitions).map(([from, tos]) => {
    const allowed =
      tos.length === 0 ? "FALSE" : `NEW.${colIdent} IN (${tos.map(sqlLit).join(", ")})`;
    return `    WHEN OLD.${colIdent} = ${sqlLit(from)} THEN IF NOT (${allowed}) THEN RAISE EXCEPTION 'illegal state transition % -> % on %.%', OLD.${colIdent}, NEW.${colIdent}, TG_TABLE_SCHEMA, TG_TABLE_NAME USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)}; END IF;`;
  });
  const lines = [
    `CREATE OR REPLACE FUNCTION ${fnName}()`,
    "  RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, app, pg_temp AS $$",
    "BEGIN",
    "  IF TG_OP = 'INSERT' THEN",
    `    IF NEW.${colIdent} NOT IN (${initialList}) THEN`,
    `      RAISE EXCEPTION 'invalid initial state % on %.%', NEW.${colIdent}, TG_TABLE_SCHEMA, TG_TABLE_NAME`,
    `        USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)};`,
    "    END IF;",
    "    RETURN NEW;",
    "  END IF;",
  ];
  const terminalFrozen = (inv.freezeAfter ?? []).filter(
    (s) => inv.transitions[s] !== undefined && inv.transitions[s].length === 0,
  );
  if (transitionArms.length > 0) {
    lines.push(`  IF NEW.${colIdent} IS DISTINCT FROM OLD.${colIdent} THEN`);
    lines.push("    CASE");
    lines.push(...transitionArms);
    lines.push("      ELSE");
    lines.push(
      `        RAISE EXCEPTION 'undeclared source state % on %.%', OLD.${colIdent}, TG_TABLE_SCHEMA, TG_TABLE_NAME`,
    );
    lines.push(`          USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)};`);
    lines.push("    END CASE;");
    lines.push("  END IF;");
  }
  if (inv.freezeAfter !== undefined && inv.freezeAfter.length > 0) {
    lines.push(
      `  IF OLD.${colIdent} IN (${inv.freezeAfter.map(sqlLit).join(", ")}) AND (pg_catalog.to_jsonb(NEW) - ${sqlLit(inv.column)}) IS DISTINCT FROM (pg_catalog.to_jsonb(OLD) - ${sqlLit(inv.column)}) THEN`,
    );
    lines.push(
      `    RAISE EXCEPTION 'payload columns in frozen state % on %.% cannot be updated', OLD.${colIdent}, TG_TABLE_SCHEMA, TG_TABLE_NAME`,
    );
    lines.push(`      USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)};`);
    lines.push("  END IF;");
  }
  if (terminalFrozen.length > 0) {
    lines.push(
      `  IF NEW.${colIdent} IS NOT DISTINCT FROM OLD.${colIdent} AND OLD.${colIdent} IN (${terminalFrozen.map(sqlLit).join(", ")}) THEN`,
    );
    lines.push(
      `    RAISE EXCEPTION 'row in terminal frozen state % on %.% cannot be updated', OLD.${colIdent}, TG_TABLE_SCHEMA, TG_TABLE_NAME`,
    );
    lines.push(`      USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)};`);
    lines.push("  END IF;");
  }
  if (inv.freezePayload === true) {
    lines.push(
      `  IF (pg_catalog.to_jsonb(NEW) - ${sqlLit(inv.column)}) IS DISTINCT FROM (pg_catalog.to_jsonb(OLD) - ${sqlLit(inv.column)}) THEN`,
    );
    lines.push(
      `    RAISE EXCEPTION 'payload columns on %.% are frozen', TG_TABLE_SCHEMA, TG_TABLE_NAME`,
    );
    lines.push(`      USING ERRCODE = '23514', CONSTRAINT = ${sqlLit(inv.constraintName)};`);
    lines.push("  END IF;");
  }
  lines.push("  RETURN NEW;", "END;", "$$;", `REVOKE ALL ON FUNCTION ${fnName}() FROM PUBLIC;`);
  return { qualifiedName: fnName, sql: lines.join("\n") };
}

function formatCreateTrigger(tbl: AnyTableDef, spec: TriggerContractSpec): string {
  const target = sqlName(tbl.schema, tbl.name);
  const level = spec.level ?? (spec.events.includes("TRUNCATE") ? "STATEMENT" : "ROW");
  const events = spec.events
    .map((event) =>
      event === "UPDATE" && spec.updateOf !== undefined
        ? `UPDATE OF ${spec.updateOf.map(sqlIdent).join(", ")}`
        : event,
    )
    .join(" OR ");
  const when = spec.when === undefined ? "" : ` WHEN (${spec.when})`;
  const parts = parsePgQualifiedIdent(spec.functionName);
  const fn = parts === undefined ? sqlIdent(spec.functionName) : sqlName(...parts);
  const refParts: string[] = [];
  if (spec.referencing?.newTable !== undefined) {
    refParts.push(`NEW TABLE AS ${quoteIdent(spec.referencing.newTable)}`);
  }
  if (spec.referencing?.oldTable !== undefined) {
    refParts.push(`OLD TABLE AS ${quoteIdent(spec.referencing.oldTable)}`);
  }
  const refClause = refParts.length > 0 ? ` REFERENCING ${refParts.join(" ")}` : "";
  if (spec.deferrable !== undefined) {
    return [
      `DROP TRIGGER IF EXISTS ${sqlIdent(spec.name)} ON ${target};`,
      `CREATE CONSTRAINT TRIGGER ${sqlIdent(spec.name)} ${spec.timing} ${events} ON ${target} DEFERRABLE INITIALLY ${spec.deferrable}${refClause} FOR EACH ${level}${when} EXECUTE FUNCTION ${fn}();`,
    ].join("\n");
  }
  return `CREATE OR REPLACE TRIGGER ${sqlIdent(spec.name)} ${spec.timing} ${events} ON ${target}${refClause} FOR EACH ${level}${when} EXECUTE FUNCTION ${fn}();`;
}

function appendTriggerGuards(
  tbl: AnyTableDef,
  graph: Graph,
  liveTriggers: ReadonlyMap<string, CatalogTriggerInfo>,
  triggersMode: "none" | "missing" | "all",
  stmts: string[],
  needsForbidFn: { value: boolean },
): void {
  if (triggersMode === "none") return;
  const target = sqlName(tbl.schema, tbl.name);
  const coveredEvents = new Set<string>();
  const emittedNames = new Set<string>();

  for (const spec of tbl.triggers) {
    emittedNames.add(spec.name);
    for (const ev of spec.events) {
      if (
        spec.timing === "BEFORE" &&
        spec.when === undefined &&
        (ev !== "UPDATE" || spec.updateOf === undefined)
      )
        coveredEvents.add(ev);
    }
    const live = liveTriggers.get(spec.name);
    if (
      triggersMode === "missing" &&
      live !== undefined &&
      triggerDefinitionProblems(spec, live).length === 0
    ) {
      if (live.enabled !== "O" && live.enabled !== "A") {
        stmts.push(`ALTER TABLE ${target} ENABLE TRIGGER ${sqlIdent(spec.name)};`);
      }
      continue;
    }
    if (live !== undefined && spec.deferrable === undefined) {
      stmts.push(`DROP TRIGGER IF EXISTS ${sqlIdent(spec.name)} ON ${target};`);
    }
    stmts.push(formatCreateTrigger(tbl, spec));
  }

  for (const inv of graph.spec.invariants) {
    if (inv.kind !== "states" || inv.table !== tbl.name) continue;
    const live = liveTriggers.get(inv.triggerName);
    if (
      !emittedNames.has(inv.triggerName) &&
      (triggersMode === "all" ||
        live === undefined ||
        !isUnconditionalBeforeTrigger(live, "UPDATE") ||
        !live.events.includes("INSERT"))
    ) {
      const fn = stateMachineFnSql(tbl, inv);
      stmts.push(fn.sql);
      stmts.push(
        `CREATE OR REPLACE TRIGGER ${sqlIdent(inv.triggerName)} BEFORE INSERT OR UPDATE ON ${target} FOR EACH ROW EXECUTE FUNCTION ${fn.qualifiedName}();`,
      );
    }
    if (inv.freezePayload === true) {
      for (const [suffix, events, level] of [
        ["freeze_delete", "DELETE", "ROW"],
        ["freeze_truncate", "TRUNCATE", "STATEMENT"],
      ] as const) {
        if (coveredEvents.has(events)) continue;
        const trigName = `${tbl.name}_${suffix}`;
        const hasLive = [...liveTriggers.values()].some((t) =>
          isUnconditionalBeforeTrigger(t, events),
        );
        if (triggersMode === "all" || !hasLive) {
          needsForbidFn.value = true;
          stmts.push(
            `CREATE OR REPLACE TRIGGER ${sqlIdent(trigName)} BEFORE ${events} ON ${target} FOR EACH ${level} EXECUTE FUNCTION app.pgcanon_forbid_mutation();`,
          );
          coveredEvents.add(events);
        }
      }
    }
  }

  const requiredBefore: readonly ("UPDATE" | "DELETE" | "TRUNCATE")[] =
    tbl.lifecycle.kind === "appendOnly"
      ? ["UPDATE", "DELETE", "TRUNCATE"]
      : tbl.lifecycle.kind === "appendOnlyWithRetention"
        ? ["UPDATE", "TRUNCATE"]
        : [];
  const missingRow = requiredBefore.filter(
    (e) =>
      e !== "TRUNCATE" &&
      !coveredEvents.has(e) &&
      (triggersMode === "all" ||
        ![...liveTriggers.values()].some((t) => isUnconditionalBeforeTrigger(t, e))),
  );
  if (missingRow.length > 0) {
    needsForbidFn.value = true;
    const guardName = `${tbl.name}_forbid_mutation`;
    const rowEvents = requiredBefore.filter(
      (e) =>
        e !== "TRUNCATE" &&
        !coveredEvents.has(e) &&
        (missingRow.includes(e) || liveTriggers.get(guardName)?.events.includes(e)),
    );
    stmts.push(
      `CREATE OR REPLACE TRIGGER ${sqlIdent(guardName)} BEFORE ${rowEvents.join(" OR ")} ON ${target} FOR EACH ROW EXECUTE FUNCTION app.pgcanon_forbid_mutation();`,
    );
  }
  if (
    requiredBefore.includes("TRUNCATE") &&
    !coveredEvents.has("TRUNCATE") &&
    (triggersMode === "all" ||
      ![...liveTriggers.values()].some((t) => isUnconditionalBeforeTrigger(t, "TRUNCATE")))
  ) {
    needsForbidFn.value = true;
    stmts.push(
      `CREATE OR REPLACE TRIGGER ${sqlIdent(`${tbl.name}_forbid_truncate`)} BEFORE TRUNCATE ON ${target} FOR EACH STATEMENT EXECUTE FUNCTION app.pgcanon_forbid_mutation();`,
    );
  }
}

const LOCK_TIMEOUT_RE = /^[0-9]+(?:\.[0-9]+)?[ \t]*(?:us|ms|s|min|h|d)?$/i;

export function emitCatalogGuards(graph: Graph, options?: EmitGuardsOptions): EmittedCatalogGuards {
  validateGraph(graph);

  const lockTimeout = options?.lockTimeout ?? "2s";
  if (!LOCK_TIMEOUT_RE.test(lockTimeout)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `Invalid lockTimeout ${JSON.stringify(lockTimeout)}; expected a PostgreSQL duration literal like "2s" or "500ms".`,
    );
  }
  const existing = options?.existingCatalog;
  if (existing !== undefined && options?.referenceCatalog !== undefined) {
    assertSamePgMajor(existing.serverVersionNum, options.referenceCatalog.serverVersionNum);
  }
  const referencePolicies = indexExpectedPolicies(
    options?.expectedPolicies ?? options?.referenceCatalog?.policies ?? [],
  );
  const triggersMode = options?.triggers ?? (existing !== undefined ? "missing" : "all");
  const batches: GuardBatch[] = [];

  const existingTables = new Map(
    (existing?.tables ?? []).map((t) => [qualifiedName(t.schema, t.name), t]),
  );
  const existingPoliciesByTable = new Map<string, Map<string, CatalogPolicyInfo>>();
  for (const pol of existing?.policies ?? []) {
    const key = qualifiedName(pol.schema, pol.table);
    const byName = existingPoliciesByTable.get(key) ?? new Map<string, CatalogPolicyInfo>();
    byName.set(pol.name, pol);
    existingPoliciesByTable.set(key, byName);
  }
  const existingTriggersByTable = new Map<string, Map<string, CatalogTriggerInfo>>();
  for (const trig of existing?.triggers ?? []) {
    const key = qualifiedName(trig.schema, trig.table);
    const byName = existingTriggersByTable.get(key) ?? new Map<string, CatalogTriggerInfo>();
    byName.set(trig.name, trig);
    existingTriggersByTable.set(key, byName);
  }

  const needsForbidFn = { value: false };
  const tableBatches: { readonly scope: string; readonly statements: string[] }[] = [];

  // 1. One isolated lock-safe transaction batch per table
  for (const tbl of Object.values(graph.tables)) {
    const stmts: string[] = [];
    const key = qualifiedName(tbl.schema, tbl.name);
    const target = sqlName(tbl.schema, tbl.name);
    const liveTable = existingTables.get(key);
    const desiredComment = expectedTableComment(tbl);

    if (liveTable === undefined || liveTable.comment !== desiredComment) {
      stmts.push(`COMMENT ON TABLE ${target} IS ${sqlLit(desiredComment)};`);
    }

    if (tableNeedsRls(tbl)) {
      if (liveTable === undefined || !liveTable.rlsEnabled) {
        stmts.push(`ALTER TABLE ${target} ENABLE ROW LEVEL SECURITY;`);
      }
      if (liveTable === undefined || !liveTable.rlsForced) {
        stmts.push(`ALTER TABLE ${target} FORCE ROW LEVEL SECURITY;`);
      }
    }

    // Grants: diff per role (REVOKE stray + GRANT missing) on existing tables too!
    stmts.push(...diffTableGrants(tbl, liveTable, existing));

    // Policies: prefer ALTER POLICY over DROP/CREATE when diffing!
    const declaredPolicies = graph.spec.policies.filter((p) => p.table === tbl.name);
    const declaredNames = new Set(declaredPolicies.map((p) => p.name));
    const livePols = existingPoliciesByTable.get(key);

    if (livePols !== undefined) {
      for (const livePol of livePols.values()) {
        if (!declaredNames.has(livePol.name)) {
          stmts.push(`DROP POLICY ${sqlIdent(livePol.name)} ON ${target};`);
        }
      }
    }

    for (const pol of declaredPolicies) {
      const livePol = livePols?.get(pol.name);
      const refPol = referencePolicies.get(`${key}.${pol.name}`);
      if (livePol === undefined) {
        stmts.push(formatCreatePolicy(pol, tbl.schema));
      } else if (!policyMatchesLive(pol, livePol, refPol)) {
        if (canAlterPolicyInPlace(pol, livePol)) {
          stmts.push(formatAlterPolicy(pol, tbl.schema));
        } else {
          stmts.push(`DROP POLICY ${sqlIdent(pol.name)} ON ${target};`);
          stmts.push(formatCreatePolicy(pol, tbl.schema));
        }
      }
    }

    appendTriggerGuards(
      tbl,
      graph,
      existingTriggersByTable.get(key) ?? new Map(),
      triggersMode,
      stmts,
      needsForbidFn,
    );

    if (stmts.length > 0) {
      tableBatches.push({ scope: `table:${key}`, statements: stmts });
    }
  }

  // 2. Views batch (`security_invoker = true` + explicit grants)
  const existingViews = new Map(
    (existing?.views ?? []).map((v) => [qualifiedName(v.schema, v.name), v]),
  );
  const viewStmts: string[] = [];
  for (const view of graph.spec.views) {
    const key = qualifiedName(view.schema, view.name);
    const target = sqlName(view.schema, view.name);
    const liveView = existingViews.get(key);
    if (liveView === undefined || !isSecurityInvokerView(liveView.reloptions)) {
      viewStmts.push(`ALTER VIEW ${target} SET (security_invoker = true);`);
    }
    if (existing === undefined || liveView === undefined) {
      viewStmts.push(`REVOKE ALL ON TABLE ${target} FROM PUBLIC;`);
      if (view.selectRoles.length > 0) {
        viewStmts.push(`GRANT SELECT ON TABLE ${target} TO ${sqlRoles(view.selectRoles)};`);
      }
    }
  }

  // 3. Functions EXECUTE lockdown batch (zero PUBLIC EXECUTE + per-role diff)
  const existingFns = new Map(
    (existing?.functions ?? []).map((f) => [
      `${qualifiedName(f.schema, f.name)}(${f.identityArgs})`,
      f,
    ]),
  );
  const fnStmts: string[] = [];
  if (needsForbidFn.value) {
    fnStmts.push(forbidMutationFnSql());
  }
  for (const fn of graph.spec.functions) {
    const args = fn.argTypes.join(", ");
    const sig = `${sqlName(fn.schema, fn.name)}(${quoteTypeNames(args)})`;
    const liveFn = existingFns.get(`${qualifiedName(fn.schema, fn.name)}(${args})`);
    if (existing === undefined || liveFn === undefined) {
      fnStmts.push(`REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC;`);
      if (fn.executeRoles.length > 0) {
        fnStmts.push(`GRANT EXECUTE ON FUNCTION ${sig} TO ${sqlRoles(fn.executeRoles)};`);
      }
      continue;
    }
    if (liveFn.publicExecute) {
      fnStmts.push(`REVOKE ALL ON FUNCTION ${sig} FROM PUBLIC;`);
    }
    const hasExecute = (role: string) =>
      liveFn.publicExecute
        ? (liveFn.explicitAcl ?? []).some(
            (grant) => grant.grantee === role && grant.privilege === "EXECUTE",
          )
        : liveFn.executeByRole[role] === true;
    const revokeRoles = existing.runtimeRoles.filter(
      (r) => hasExecute(r) && !fn.executeRoles.includes(r),
    );
    const grantRoles = fn.executeRoles.filter(
      (r) => (liveFn.publicExecute || existing.runtimeRoles.includes(r)) && !hasExecute(r),
    );
    if (revokeRoles.length > 0) {
      fnStmts.push(`REVOKE EXECUTE ON FUNCTION ${sig} FROM ${sqlRoles(revokeRoles)};`);
    }
    if (grantRoles.length > 0) {
      fnStmts.push(`GRANT EXECUTE ON FUNCTION ${sig} TO ${sqlRoles(grantRoles)};`);
    }
  }
  if (needsForbidFn.value) {
    // Emit guard helper function before table batches that attach triggers to it.
    batches.push(wrapBatch("functions", fnStmts, lockTimeout));
    for (const tb of tableBatches) batches.push(wrapBatch(tb.scope, tb.statements, lockTimeout));
    if (viewStmts.length > 0) batches.push(wrapBatch("views", viewStmts, lockTimeout));
  } else {
    for (const tb of tableBatches) batches.push(wrapBatch(tb.scope, tb.statements, lockTimeout));
    if (viewStmts.length > 0) batches.push(wrapBatch("views", viewStmts, lockTimeout));
    if (fnStmts.length > 0) batches.push(wrapBatch("functions", fnStmts, lockTimeout));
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
