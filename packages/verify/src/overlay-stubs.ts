/**
 * Core invariant: Pure, zero-I/O starter SQL emitter (`emitOverlayPolicyStubs`)
 * deriving baseline `ENABLE`/`FORCE ROW LEVEL SECURITY`, `REVOKE ALL FROM PUBLIC`,
 * role-scoped grants, permissive access-path policies, `AS RESTRICTIVE` scope
 * ceiling policies, and `appendOnly` / `appendOnlyWithRetention` triggers directly
 * from a `SemanticOverlay` — opt-in starter DDL, never a schema migration generator
 * (ADR-006). Zero `pg` or filesystem imports.
 */

import {
  assertSqlIdentifier,
  type OverlayTableSpec,
  PgCanonInvariantError,
  type SemanticOverlay,
} from "@pgcanon/core";
import { quoteIdent } from "./catalog-types.js";

export interface OverlayPolicyStubsOptions {
  /** Kernel helper schema (default `"app"`). */
  readonly schema?: string | undefined;
  /**
   * Role to `SET ROLE` to before emitting DDL (default `"migrator"`; pass `false`
   * to omit `SET ROLE` / `RESET ROLE`).
   */
  readonly setRole?: string | false | undefined;
  /** Optional `SET LOCAL lock_timeout` duration (e.g. `"2s"`). */
  readonly lockTimeout?: string | undefined;
}

const LOCK_TIMEOUT_RE = /^[0-9]+(?:\.[0-9]+)?[ \t]*(?:us|ms|s|min|h|d)?$/i;
const BOOTSTRAP_SECRET_TABLES = new Set(["app._scope_secret", "app._system_audit_secret"]);

function splitQualifiedKey(key: string): { readonly schema: string; readonly name: string } {
  const dot = key.indexOf(".");
  if (dot === -1) return { schema: "public", name: key };
  return { schema: key.slice(0, dot), name: key.slice(dot + 1) };
}

function qTable(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

function policyIdent(table: string, suffix: string): string {
  const raw = `${table}_${suffix}`;
  // Keep within PostgreSQL's 63-byte NAMEDATALEN identifier cap.
  return quoteIdent(raw.slice(0, 63));
}

function emitPolicy(
  lines: string[],
  qt: string,
  table: string,
  suffix: string,
  kind: "PERMISSIVE" | "RESTRICTIVE",
  command: "ALL" | "SELECT" | "INSERT" | "UPDATE",
  roles: string,
  usingExpr?: string,
  withCheckExpr?: string,
): void {
  const name = policyIdent(table, suffix);
  lines.push(`DROP POLICY IF EXISTS ${name} ON ${qt};`);
  lines.push(`CREATE POLICY ${name} ON ${qt}`);
  lines.push(`  AS ${kind} FOR ${command} TO ${roles}`);
  if (usingExpr !== undefined) {
    lines.push(`  USING (${usingExpr})`);
  }
  if (withCheckExpr !== undefined) {
    lines.push(`  WITH CHECK (${withCheckExpr})`);
  }
  const last = lines[lines.length - 1];
  if (last !== undefined) {
    lines[lines.length - 1] = `${last};`;
  }
}

function emitImmutabilityTriggers(
  lines: string[],
  qt: string,
  schema: string,
  table: string,
  helperSchema: string,
  spec: OverlayTableSpec,
): void {
  const lifecycle = spec.lifecycle;
  if (lifecycle?.kind !== "appendOnly" && lifecycle?.kind !== "appendOnlyWithRetention") {
    return;
  }
  const hs = quoteIdent(helperSchema);
  const rowTrg = policyIdent(table, "forbid_mutation");
  const truncTrg = policyIdent(table, "forbid_truncate");

  if (lifecycle.kind === "appendOnly") {
    lines.push(`DROP TRIGGER IF EXISTS ${rowTrg} ON ${qt};`);
    lines.push(`CREATE TRIGGER ${rowTrg}`);
    lines.push(`  BEFORE UPDATE OR DELETE ON ${qt}`);
    lines.push(`  FOR EACH ROW EXECUTE FUNCTION ${hs}.forbid_mutation();`);
    lines.push(`DROP TRIGGER IF EXISTS ${truncTrg} ON ${qt};`);
    lines.push(`CREATE TRIGGER ${truncTrg}`);
    lines.push(`  BEFORE TRUNCATE ON ${qt}`);
    lines.push(`  FOR EACH STATEMENT EXECUTE FUNCTION ${hs}.forbid_mutation();`);
    return;
  }

  // appendOnlyWithRetention: block UPDATE/TRUNCATE via app.forbid_mutation(), and guard DELETE.
  const updTrg = policyIdent(table, "forbid_update");
  lines.push(`DROP TRIGGER IF EXISTS ${updTrg} ON ${qt};`);
  lines.push(`CREATE TRIGGER ${updTrg}`);
  lines.push(`  BEFORE UPDATE ON ${qt}`);
  lines.push(`  FOR EACH ROW EXECUTE FUNCTION ${hs}.forbid_mutation();`);
  lines.push(`DROP TRIGGER IF EXISTS ${truncTrg} ON ${qt};`);
  lines.push(`CREATE TRIGGER ${truncTrg}`);
  lines.push(`  BEFORE TRUNCATE ON ${qt}`);
  lines.push(`  FOR EACH STATEMENT EXECUTE FUNCTION ${hs}.forbid_mutation();`);

  const delTrg = policyIdent(table, "guard_retention_delete");
  if (lifecycle.ageColumn !== undefined && lifecycle.minAgeDays !== undefined) {
    const ageCol = quoteIdent(assertSqlIdentifier(lifecycle.ageColumn, "lifecycle.ageColumn"));
    const minAgeDays = lifecycle.minAgeDays;
    const actor = assertSqlIdentifier(lifecycle.actor ?? "retention_owner", "lifecycle.actor");
    const fnName = policyIdent(`guard_retention_${schema}_${table}`, "del");
    lines.push(
      `-- Retention DELETE guard: permits only ${actor} past ${minAgeDays}d (or purge_owner).`,
    );
    lines.push(`CREATE OR REPLACE FUNCTION ${hs}.${fnName}()`);
    lines.push("RETURNS trigger");
    lines.push("LANGUAGE plpgsql");
    lines.push(`SET search_path = pg_catalog, ${hs}, pg_temp`);
    lines.push("AS $$");
    lines.push("BEGIN");
    lines.push("  IF current_user = 'purge_owner' THEN");
    lines.push("    RETURN OLD;");
    lines.push("  END IF;");
    lines.push(
      `  IF current_user = '${actor}' AND OLD.${ageCol} <= pg_catalog.now() - pg_catalog.make_interval(days => ${minAgeDays}) THEN`,
    );
    lines.push("    RETURN OLD;");
    lines.push("  END IF;");
    lines.push(
      "  RAISE EXCEPTION 'Table %.% is append-only with retention; DELETE forbidden for role %',",
    );
    lines.push("    TG_TABLE_SCHEMA, TG_TABLE_NAME, current_user");
    lines.push("    USING ERRCODE = '23514',");
    lines.push("          CONSTRAINT = TG_TABLE_NAME || '_retention_guard',");
    lines.push("          SCHEMA = TG_TABLE_SCHEMA,");
    lines.push("          TABLE = TG_TABLE_NAME;");
    lines.push("END;");
    lines.push("$$;");
    lines.push(`REVOKE ALL ON FUNCTION ${hs}.${fnName}() FROM PUBLIC;`);
    lines.push(`DROP TRIGGER IF EXISTS ${delTrg} ON ${qt};`);
    lines.push(`CREATE TRIGGER ${delTrg}`);
    lines.push(`  BEFORE DELETE ON ${qt}`);
    lines.push(`  FOR EACH ROW EXECUTE FUNCTION ${hs}.${fnName}();`);
    lines.push(`GRANT SELECT, DELETE ON TABLE ${qt} TO ${quoteIdent(actor)};`);
  } else {
    lines.push(
      "-- TODO: customize retention DELETE trigger with ageColumn/minAgeDays before enabling pruning.",
    );
    lines.push(`DROP TRIGGER IF EXISTS ${delTrg} ON ${qt};`);
    lines.push(`CREATE TRIGGER ${delTrg}`);
    lines.push(`  BEFORE DELETE ON ${qt}`);
    lines.push(`  FOR EACH ROW EXECUTE FUNCTION ${hs}.forbid_mutation();`);
  }
}

function emitQueueWorkerGrants(lines: string[], qt: string, spec: OverlayTableSpec): void {
  const lifecycle = spec.lifecycle;
  if (lifecycle?.kind !== "queue") {
    lines.push(`GRANT SELECT ON TABLE ${qt} TO app_worker;`);
    return;
  }
  const mutableCols =
    "mutableDeliveryColumns" in lifecycle &&
    lifecycle.mutableDeliveryColumns !== undefined &&
    lifecycle.mutableDeliveryColumns.length > 0
      ? lifecycle.mutableDeliveryColumns.map((c) => quoteIdent(assertSqlIdentifier(c, "queueCol")))
      : undefined;
  if (mutableCols !== undefined) {
    lines.push(`GRANT SELECT, UPDATE (${mutableCols.join(", ")}) ON TABLE ${qt} TO app_worker;`);
  } else {
    lines.push(
      "-- TODO: narrow app_worker UPDATE grant to delivery columns only (status, attempts, available_at, delivered_at, updated_at, lease_epoch).",
    );
    lines.push(`GRANT SELECT ON TABLE ${qt} TO app_worker;`);
  }
}

/**
 * Emits deterministic, idempotent starter SQL (`ENABLE`/`FORCE RLS`, `REVOKE ALL FROM PUBLIC`,
 * baseline role grants, permissive + `AS RESTRICTIVE` scope ceiling policies, and `appendOnly*`
 * immutability triggers) from a `SemanticOverlay`.
 *
 * Opt-in starter scaffolding only — review and customize permissive policies and column-level
 * grants for your application's authorization rules (not a migration generator; ADR-006).
 */
export function emitOverlayPolicyStubs(
  overlay: SemanticOverlay,
  options?: OverlayPolicyStubsOptions,
): string {
  const helperSchema = assertSqlIdentifier(options?.schema ?? "app", "stubs.schema");
  const hs = quoteIdent(helperSchema);
  const setRole =
    options?.setRole === false
      ? undefined
      : assertSqlIdentifier(options?.setRole ?? "migrator", "stubs.setRole");
  if (options?.lockTimeout !== undefined && !LOCK_TIMEOUT_RE.test(options.lockTimeout.trim())) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `Invalid lockTimeout duration: ${JSON.stringify(options.lockTimeout)}`,
    );
  }

  const lines: string[] = [
    "-- pgcanon starter RLS, privilege, and immutability trigger stubs",
    "-- Generated from SemanticOverlay via emitOverlayPolicyStubs() (opt-in starter SQL; NOT a migration generator).",
    "-- Review and adapt permissive policies, column grants, and retention rules before applying in production.",
    "",
  ];

  if (options?.lockTimeout !== undefined) {
    lines.push(`SET LOCAL lock_timeout = '${options.lockTimeout.trim()}';`);
  }
  if (setRole !== undefined) {
    lines.push(`SET ROLE ${quoteIdent(setRole)};`);
  }
  lines.push("");

  const webProven = `(SELECT ${hs}.web_scope_proven())`;
  const workerCeiling = `(SELECT ${hs}.scope_kind()) IN ('worker', 'system') AND ((SELECT ${hs}.scope_kind()) = 'worker' OR (SELECT ${hs}.system_scope_pinned()))`;

  const entries = [...overlay.tables.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  for (const [key, spec] of entries) {
    if (BOOTSTRAP_SECRET_TABLES.has(key)) continue;
    const { schema, name } = splitQualifiedKey(key);
    const qt = qTable(schema, name);
    const isAppendOnly =
      spec.lifecycle?.kind === "appendOnly" || spec.lifecycle?.kind === "appendOnlyWithRetention";
    const isQueue = spec.lifecycle?.kind === "queue";

    lines.push(`-- ---------------------------------------------------------------------------`);
    lines.push(
      `-- ${key} (scope: ${spec.scope.kind}, lifecycle: ${spec.lifecycle?.kind ?? "mutable"}${spec.companionOf ? `, companionOf: ${spec.companionOf}` : ""})`,
    );
    lines.push(`-- ---------------------------------------------------------------------------`);
    lines.push(`ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY;`);
    lines.push(`ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`);
    lines.push(`REVOKE ALL ON TABLE ${qt} FROM PUBLIC;`);

    if (spec.companionOf !== undefined) {
      // Companion secret table: never grant runtime app_web access by default.
      lines.push(
        `-- Companion secret table of ${spec.companionOf}: keep zero app_web grants; access via SECURITY DEFINER helpers owned by invariant_owner.`,
      );
      lines.push(`GRANT SELECT, INSERT, UPDATE ON TABLE ${qt} TO invariant_owner;`);
      emitPolicy(
        lines,
        qt,
        name,
        "definer_all",
        "PERMISSIVE",
        "ALL",
        "invariant_owner",
        "true",
        "true",
      );
      emitPolicy(lines, qt, name, "web_ceiling", "RESTRICTIVE", "ALL", "app_web", "false", "false");
      emitImmutabilityTriggers(lines, qt, schema, name, helperSchema, spec);
      lines.push("");
      continue;
    }

    switch (spec.scope.kind) {
      case "tenant": {
        const tenantKey = quoteIdent(
          assertSqlIdentifier(spec.scope.tenantKey ?? "tenant_id", "scope.tenantKey"),
        );
        const tenantMatch = `${tenantKey} = (SELECT ${hs}.current_tenant_id())`;
        const webGrant = isAppendOnly ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
        lines.push(`GRANT ${webGrant} ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);

        if (isAppendOnly) {
          emitPolicy(lines, qt, name, "web_select", "PERMISSIVE", "SELECT", "app_web", tenantMatch);
          emitPolicy(
            lines,
            qt,
            name,
            "web_insert",
            "PERMISSIVE",
            "INSERT",
            "app_web",
            undefined,
            tenantMatch,
          );
        } else {
          emitPolicy(
            lines,
            qt,
            name,
            "web_tenant",
            "PERMISSIVE",
            "ALL",
            "app_web",
            tenantMatch,
            tenantMatch,
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          `(SELECT ${hs}.scope_kind()) = 'tenant' AND ${webProven}`,
          `(SELECT ${hs}.scope_kind()) = 'tenant' AND ${webProven}`,
        );

        const workerMatch = `(SELECT ${hs}.scope_kind()) = 'worker' OR ${tenantMatch}`;
        emitPolicy(
          lines,
          qt,
          name,
          "worker_select",
          "PERMISSIVE",
          "SELECT",
          "app_worker",
          workerMatch,
        );
        if (isQueue) {
          emitPolicy(
            lines,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            workerMatch,
            workerMatch,
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerCeiling,
          workerCeiling,
        );
        break;
      }

      case "principal": {
        const userKey = quoteIdent(
          assertSqlIdentifier(spec.scope.userKey ?? "user_id", "scope.userKey"),
        );
        const userMatch = `${userKey} = (SELECT ${hs}.current_user_id())`;
        const webGrant = isAppendOnly ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
        lines.push(`GRANT ${webGrant} ON TABLE ${qt} TO app_web;`);

        if (isAppendOnly) {
          emitPolicy(lines, qt, name, "web_select", "PERMISSIVE", "SELECT", "app_web", userMatch);
          emitPolicy(
            lines,
            qt,
            name,
            "web_insert",
            "PERMISSIVE",
            "INSERT",
            "app_web",
            undefined,
            userMatch,
          );
        } else {
          emitPolicy(
            lines,
            qt,
            name,
            "web_principal",
            "PERMISSIVE",
            "ALL",
            "app_web",
            userMatch,
            userMatch,
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          `(SELECT ${hs}.scope_kind()) IN ('user', 'tenant') AND ${webProven}`,
          `(SELECT ${hs}.scope_kind()) IN ('user', 'tenant') AND ${webProven}`,
        );
        break;
      }

      case "sink": {
        // Sinks are write-only for app_web (INSERT only, zero SELECT/UPDATE/DELETE) and read/update for app_worker.
        lines.push(`GRANT INSERT ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);

        emitPolicy(
          lines,
          qt,
          name,
          "web_insert",
          "PERMISSIVE",
          "INSERT",
          "app_web",
          undefined,
          "true",
        );
        emitPolicy(
          lines,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          "false",
          `(SELECT ${hs}.scope_kind()) IN ('tenant', 'user', 'actor', 'guest') AND ${webProven}`,
        );

        emitPolicy(lines, qt, name, "worker_select", "PERMISSIVE", "SELECT", "app_worker", "true");
        if (isQueue) {
          emitPolicy(
            lines,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            "true",
            "true",
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerCeiling,
          workerCeiling,
        );
        break;
      }

      case "system": {
        const workerGrant = isAppendOnly ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
        lines.push(`GRANT ${workerGrant} ON TABLE ${qt} TO app_worker;`);
        if (isAppendOnly) {
          emitPolicy(
            lines,
            qt,
            name,
            "worker_select",
            "PERMISSIVE",
            "SELECT",
            "app_worker",
            "true",
          );
          emitPolicy(
            lines,
            qt,
            name,
            "worker_insert",
            "PERMISSIVE",
            "INSERT",
            "app_worker",
            undefined,
            "true",
          );
        } else {
          emitPolicy(
            lines,
            qt,
            name,
            "worker_all",
            "PERMISSIVE",
            "ALL",
            "app_worker",
            "true",
            "true",
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerCeiling,
          workerCeiling,
        );
        break;
      }

      case "global": {
        if (spec.scope.public) {
          lines.push(`GRANT SELECT ON TABLE ${qt} TO app_web, app_worker;`);
          emitPolicy(
            lines,
            qt,
            name,
            "public_select",
            "PERMISSIVE",
            "SELECT",
            "app_web, app_worker",
            "true",
          );
          emitPolicy(
            lines,
            qt,
            name,
            "web_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_web",
            `(SELECT ${hs}.scope_kind()) IS NOT NULL AND ${webProven}`,
            "false",
          );
          emitPolicy(
            lines,
            qt,
            name,
            "worker_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_worker",
            workerCeiling,
            "false",
          );
        } else {
          lines.push(
            "-- Non-public global table: zero runtime grants by default; customize policies if app_web/app_worker access is needed.",
          );
          emitPolicy(
            lines,
            qt,
            name,
            "definer_select",
            "PERMISSIVE",
            "SELECT",
            "invariant_owner",
            "true",
          );
          emitPolicy(
            lines,
            qt,
            name,
            "web_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_web",
            "false",
            "false",
          );
        }
        break;
      }

      case "world": {
        lines.push(`GRANT SELECT ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);
        emitPolicy(lines, qt, name, "web_select", "PERMISSIVE", "SELECT", "app_web", "true");
        emitPolicy(
          lines,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          `(SELECT ${hs}.scope_kind()) IS NOT NULL AND ${webProven}`,
          "false",
        );
        emitPolicy(lines, qt, name, "worker_select", "PERMISSIVE", "SELECT", "app_worker", "true");
        if (isQueue) {
          emitPolicy(
            lines,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            "true",
            "true",
          );
        }
        emitPolicy(
          lines,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerCeiling,
          workerCeiling,
        );
        break;
      }
    }

    emitImmutabilityTriggers(lines, qt, schema, name, helperSchema, spec);
    lines.push("");
  }

  if (setRole !== undefined) {
    lines.push("RESET ROLE;");
    lines.push("");
  }
  return lines.join("\n");
}
