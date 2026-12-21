/**
 * Core invariant: Pure, zero-I/O starter SQL emitter (`emitOverlayPolicyStubs`)
 * deriving baseline transactional `ENABLE`/`FORCE ROW LEVEL SECURITY`,
 * `REVOKE ALL FROM PUBLIC`, role-scoped grants, permissive access-path policies,
 * proof-verified `AS RESTRICTIVE` scope ceiling policies (`web_scope_proven()` /
 * `system_entry_proven()`), retention RLS policies, and `appendOnly` /
 * `appendOnlyWithRetention` triggers directly from a `SemanticOverlay` — opt-in
 * starter DDL, never a schema migration generator (ADR-006). Zero `pg` or
 * filesystem imports.
 */

import {
  assertSqlIdentifier,
  type OverlayTableSpec,
  PgCanonInvariantError,
  type SemanticOverlay,
  sha256Hex,
} from "@pgcanon/core";
import {
  BOOTSTRAP_SECRET_TABLES,
  CANONICAL_APP_SCHEMA,
  MAX_PG_IDENT_BYTES,
  UTF8,
} from "@pgcanon/core/internal";
import { quoteIdent } from "./catalog-types.js";

export interface OverlayPolicyStubsOptions {
  /** Kernel helper schema (default `"app"`). */
  readonly schema?: string | undefined;
  /**
   * Role to `SET LOCAL ROLE` to inside the emitted transaction (default `"migrator"`;
   * pass `false` to omit `SET LOCAL ROLE`).
   */
  readonly setRole?: string | false | undefined;
  /** Optional `SET LOCAL lock_timeout` duration (e.g. `"2s"`). */
  readonly lockTimeout?: string | undefined;
}

const LOCK_TIMEOUT_RE = /^[0-9]+(?:\.[0-9]+)?[ \t]*(?:us|ms|s|min|h|d)?$/i;

function splitQualifiedKey(key: string): { readonly schema: string; readonly name: string } {
  const dot = key.indexOf(".");
  if (dot === -1) return { schema: "public", name: key };
  return { schema: key.slice(0, dot), name: key.slice(dot + 1) };
}

function qTable(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  if (UTF8.encode(input).length <= maxBytes) return input;
  let out = "";
  let bytes = 0;
  for (const ch of input) {
    const chBytes = UTF8.encode(ch).length;
    if (bytes + chBytes > maxBytes) break;
    out += ch;
    bytes += chBytes;
  }
  return out;
}

/**
 * Produces a PostgreSQL NAMEDATALEN-safe (<= 63 UTF-8 bytes) identifier that
 * preserves the differentiating `suffix` and appends a deterministic digest
 * whenever truncation is needed, asserting zero collisions within `registry`.
 */
function uniqueIdent(
  registry: Set<string>,
  identityContext: string,
  base: string,
  suffix: string,
): string {
  const full = `${base}_${suffix}`;
  let candidate: string;
  if (UTF8.encode(full).length <= MAX_PG_IDENT_BYTES && !registry.has(full)) {
    candidate = full;
  } else {
    const digest = sha256Hex(`${identityContext}:${base}:${suffix}`).slice(0, 8);
    const tail = `_${digest}_${suffix}`;
    const tailBytes = UTF8.encode(tail).length;
    if (tailBytes > MAX_PG_IDENT_BYTES) {
      candidate = `pgc_${sha256Hex(`${identityContext}:${base}:${suffix}`).slice(0, 16)}`;
    } else {
      const prefixBudget = MAX_PG_IDENT_BYTES - tailBytes;
      const trimmedBase = truncateUtf8Bytes(base, prefixBudget).replace(/_+$/g, "");
      candidate = `${trimmedBase.length > 0 ? trimmedBase : "t"}${tail}`;
    }
  }
  if (registry.has(candidate)) {
    throw new PgCanonInvariantError(
      "PGCANON_STUB_IDENT_COLLISION",
      `Generated stub identifier "${candidate}" collided for ${identityContext} (${suffix})`,
    );
  }
  registry.add(candidate);
  return quoteIdent(candidate);
}

function emitPolicy(
  lines: string[],
  policyRegistry: Set<string>,
  tableKey: string,
  qt: string,
  table: string,
  suffix: string,
  kind: "PERMISSIVE" | "RESTRICTIVE",
  command: "ALL" | "SELECT" | "INSERT" | "UPDATE" | "DELETE",
  roles: string,
  usingExpr?: string,
  withCheckExpr?: string,
): void {
  const name = uniqueIdent(policyRegistry, `policy:${tableKey}`, table, suffix);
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
  policyRegistry: Set<string>,
  triggerRegistry: Set<string>,
  helperFnRegistry: Set<string>,
  tableKey: string,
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
  const truncTrg = uniqueIdent(triggerRegistry, `trigger:${tableKey}`, table, "forbid_truncate");

  if (lifecycle.kind === "appendOnly") {
    const rowTrg = uniqueIdent(triggerRegistry, `trigger:${tableKey}`, table, "forbid_mutation");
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
  const updTrg = uniqueIdent(triggerRegistry, `trigger:${tableKey}`, table, "forbid_update");
  lines.push(`DROP TRIGGER IF EXISTS ${updTrg} ON ${qt};`);
  lines.push(`CREATE TRIGGER ${updTrg}`);
  lines.push(`  BEFORE UPDATE ON ${qt}`);
  lines.push(`  FOR EACH ROW EXECUTE FUNCTION ${hs}.forbid_mutation();`);
  lines.push(`DROP TRIGGER IF EXISTS ${truncTrg} ON ${qt};`);
  lines.push(`CREATE TRIGGER ${truncTrg}`);
  lines.push(`  BEFORE TRUNCATE ON ${qt}`);
  lines.push(`  FOR EACH STATEMENT EXECUTE FUNCTION ${hs}.forbid_mutation();`);

  const delTrg = uniqueIdent(
    triggerRegistry,
    `trigger:${tableKey}`,
    table,
    "guard_retention_delete",
  );
  if (lifecycle.ageColumn !== undefined && lifecycle.minAgeDays !== undefined) {
    const minAgeDays = lifecycle.minAgeDays;
    if (typeof minAgeDays !== "number" || !Number.isSafeInteger(minAgeDays) || minAgeDays < 0) {
      throw new PgCanonInvariantError(
        "PGCANON_OVERLAY_INVALID_LIFECYCLE",
        `Table "${tableKey}" appendOnlyWithRetention.minAgeDays must be a non-negative safe integer, got ${String(minAgeDays)}`,
      );
    }
    const ageCol = quoteIdent(assertSqlIdentifier(lifecycle.ageColumn, "lifecycle.ageColumn"));
    const actor = assertSqlIdentifier(lifecycle.actor ?? "retention_owner", "lifecycle.actor");
    const qActor = quoteIdent(actor);
    const fnName = uniqueIdent(
      helperFnRegistry,
      `fn:${helperSchema}:${tableKey}`,
      `guard_retention_${schema}_${table}`,
      "del",
    );
    const agePredicate = `${ageCol} <= pg_catalog.now() - pg_catalog.make_interval(days => ${minAgeDays})`;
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
    lines.push(`GRANT SELECT, DELETE ON TABLE ${qt} TO ${qActor};`);
    emitPolicy(
      lines,
      policyRegistry,
      tableKey,
      qt,
      table,
      "retention_select",
      "PERMISSIVE",
      "SELECT",
      qActor,
      agePredicate,
    );
    emitPolicy(
      lines,
      policyRegistry,
      tableKey,
      qt,
      table,
      "retention_delete",
      "PERMISSIVE",
      "DELETE",
      qActor,
      agePredicate,
    );
    if (actor !== "purge_owner") {
      lines.push(`GRANT SELECT, DELETE ON TABLE ${qt} TO purge_owner;`);
      emitPolicy(
        lines,
        policyRegistry,
        tableKey,
        qt,
        table,
        "purge_select",
        "PERMISSIVE",
        "SELECT",
        "purge_owner",
        "true",
      );
      emitPolicy(
        lines,
        policyRegistry,
        tableKey,
        qt,
        table,
        "purge_delete",
        "PERMISSIVE",
        "DELETE",
        "purge_owner",
        "true",
      );
    }
  } else {
    lines.push(
      "-- TODO: customize retention DELETE trigger and retention_owner RLS policies with ageColumn/minAgeDays before enabling pruning.",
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
 * Emits deterministic, idempotent, transaction-wrapped starter SQL (`ENABLE`/`FORCE RLS`,
 * `REVOKE ALL FROM PUBLIC`, baseline role grants, permissive + proof-verified `AS RESTRICTIVE`
 * scope ceiling policies, retention RLS policies, and `appendOnly*` immutability triggers)
 * from a `SemanticOverlay`.
 *
 * Opt-in starter scaffolding only — review and customize permissive policies and column-level
 * grants for your application's authorization rules (not a migration generator; ADR-006).
 */
export function emitOverlayPolicyStubs(
  overlay: SemanticOverlay,
  options?: OverlayPolicyStubsOptions,
): string {
  const helperSchema = assertSqlIdentifier(options?.schema ?? CANONICAL_APP_SCHEMA, "stubs.schema");
  if (helperSchema !== CANONICAL_APP_SCHEMA) {
    throw new PgCanonInvariantError(
      "PGCANON_UNSUPPORTED_HELPER_SCHEMA",
      `Unsupported helper schema ${JSON.stringify(helperSchema)}: pgcanon 0.1.x runtime scope helpers and verifiers require helper schema "${CANONICAL_APP_SCHEMA}".`,
    );
  }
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
    "BEGIN;",
  ];

  if (options?.lockTimeout !== undefined) {
    lines.push(`SET LOCAL lock_timeout = '${options.lockTimeout.trim()}';`);
  }
  if (setRole !== undefined) {
    lines.push(`SET LOCAL ROLE ${quoteIdent(setRole)};`);
  }
  lines.push("");

  const webProven = `(SELECT ${hs}.web_scope_proven())`;
  const systemProven = `(SELECT ${hs}.system_entry_proven())`;
  // Tenant-scoped tables NEVER allow bare 'worker' scope or fakeable system_scope_pinned():
  // app_worker must enter an audited, tenant-pinned system scope verified via system_entry_proven().
  const workerOrSystemCeiling = `((SELECT ${hs}.scope_kind()) = 'worker' OR ((SELECT ${hs}.scope_kind()) = 'system' AND ${systemProven}))`;

  const helperFnRegistry = new Set<string>();
  const entries = [...overlay.tables.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  for (const [key, spec] of entries) {
    if (BOOTSTRAP_SECRET_TABLES.has(key)) continue;
    const { schema, name } = splitQualifiedKey(key);
    const qt = qTable(schema, name);
    const isAppendOnly =
      spec.lifecycle?.kind === "appendOnly" || spec.lifecycle?.kind === "appendOnlyWithRetention";
    const isQueue = spec.lifecycle?.kind === "queue";
    const policyRegistry = new Set<string>();
    const triggerRegistry = new Set<string>();

    lines.push(`-- ---------------------------------------------------------------------------`);
    lines.push(
      `-- ${key} (scope: ${spec.scope.kind}, lifecycle: ${spec.lifecycle?.kind ?? "mutable"}${spec.companionOf ? `, companionOf: ${spec.companionOf}` : ""})`,
    );
    lines.push(`-- ---------------------------------------------------------------------------`);
    lines.push(`ALTER TABLE ${qt} ENABLE ROW LEVEL SECURITY;`);
    lines.push(`ALTER TABLE ${qt} FORCE ROW LEVEL SECURITY;`);
    lines.push(`REVOKE ALL ON TABLE ${qt} FROM PUBLIC, app_web, app_worker;`);

    if (spec.companionOf !== undefined) {
      // Companion secret table: never grant runtime app_web access by default.
      lines.push(
        `-- Companion secret table of ${spec.companionOf}: keep zero app_web grants; access via SECURITY DEFINER helpers owned by invariant_owner.`,
      );
      lines.push(`GRANT SELECT, INSERT, UPDATE ON TABLE ${qt} TO invariant_owner;`);
      emitPolicy(
        lines,
        policyRegistry,
        key,
        qt,
        name,
        "definer_all",
        "PERMISSIVE",
        "ALL",
        "invariant_owner",
        "true",
        "true",
      );
      emitPolicy(
        lines,
        policyRegistry,
        key,
        qt,
        name,
        "web_ceiling",
        "RESTRICTIVE",
        "ALL",
        "app_web",
        "false",
        "false",
      );
      emitImmutabilityTriggers(
        lines,
        policyRegistry,
        triggerRegistry,
        helperFnRegistry,
        key,
        qt,
        schema,
        name,
        helperSchema,
        spec,
      );
      lines.push("");
      continue;
    }

    switch (spec.scope.kind) {
      case "tenant": {
        const tenantKey = quoteIdent(
          assertSqlIdentifier(spec.scope.tenantKey ?? "tenant_id", "scope.tenantKey"),
        );
        const tenantMatch = `${tenantKey} = (SELECT ${hs}.current_tenant_id())`;
        // Queue and append-only tables never receive table-wide UPDATE for app_web.
        const webGrant = isAppendOnly || isQueue ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
        lines.push(`GRANT ${webGrant} ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);

        if (isAppendOnly || isQueue) {
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_select",
            "PERMISSIVE",
            "SELECT",
            "app_web",
            tenantMatch,
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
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
        const webCeiling = `(SELECT ${hs}.scope_kind()) = 'tenant' AND ${tenantMatch} AND ${webProven}`;
        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          webCeiling,
          webCeiling,
        );

        const tenantWorkerCeiling = `(SELECT ${hs}.scope_kind()) = 'system' AND ${tenantMatch} AND ${systemProven}`;
        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "worker_select",
          "PERMISSIVE",
          "SELECT",
          "app_worker",
          tenantMatch,
        );
        if (isQueue) {
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            tenantMatch,
            tenantMatch,
          );
        }
        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          tenantWorkerCeiling,
          tenantWorkerCeiling,
        );
        break;
      }

      case "principal": {
        const userKey = quoteIdent(assertSqlIdentifier(spec.scope.userKey, "scope.userKey"));
        const userMatch = `${userKey} = (SELECT ${hs}.current_user_id())`;
        const webGrant = isAppendOnly || isQueue ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
        lines.push(`GRANT ${webGrant} ON TABLE ${qt} TO app_web;`);

        if (isAppendOnly || isQueue) {
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_select",
            "PERMISSIVE",
            "SELECT",
            "app_web",
            userMatch,
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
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
          policyRegistry,
          key,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          `(SELECT ${hs}.scope_kind()) IN ('user', 'tenant') AND ${webProven}`,
          `(SELECT ${hs}.scope_kind()) IN ('user', 'tenant') AND ${webProven}`,
        );
        if (isQueue) {
          emitQueueWorkerGrants(lines, qt, spec);
          const principalWorkerCeiling = `(SELECT ${hs}.scope_kind()) = 'system' AND ${systemProven}`;
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            "true",
            "true",
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "worker_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_worker",
            principalWorkerCeiling,
            principalWorkerCeiling,
          );
        }
        break;
      }

      case "sink": {
        // Sinks are write-only for app_web (INSERT only, zero SELECT/UPDATE/DELETE) and read/update for app_worker.
        lines.push(`GRANT INSERT ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);

        if (spec.scope.tenantKey !== undefined) {
          const sinkTenantKey = quoteIdent(
            assertSqlIdentifier(spec.scope.tenantKey, "scope.tenantKey"),
          );
          const sinkTenantMatch = `${sinkTenantKey} = (SELECT ${hs}.current_tenant_id())`;
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_insert",
            "PERMISSIVE",
            "INSERT",
            "app_web",
            undefined,
            sinkTenantMatch,
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_web",
            "false",
            `(SELECT ${hs}.scope_kind()) = 'tenant' AND ${sinkTenantMatch} AND ${webProven}`,
          );
        } else {
          lines.push(
            `-- TODO: sink table ${key} omits scope.tenantKey; app_web INSERT defaults to WITH CHECK (false) to prevent cross-tenant writes.`,
          );
          lines.push(
            `-- Set scope: { kind: "sink", tenantKey: "tenant_id" } in your SemanticOverlay or replace WITH CHECK (false) with your actor/tenant guard.`,
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_insert",
            "PERMISSIVE",
            "INSERT",
            "app_web",
            undefined,
            "false",
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_web",
            "false",
            `(SELECT ${hs}.scope_kind()) IN ('tenant', 'user', 'actor', 'guest') AND ${webProven}`,
          );
        }

        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "worker_select",
          "PERMISSIVE",
          "SELECT",
          "app_worker",
          "true",
        );
        if (isQueue) {
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
          policyRegistry,
          key,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerOrSystemCeiling,
          workerOrSystemCeiling,
        );
        break;
      }

      case "system": {
        if (isQueue) {
          lines.push(`GRANT INSERT ON TABLE ${qt} TO app_worker;`);
          emitQueueWorkerGrants(lines, qt, spec);
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
            qt,
            name,
            "worker_insert",
            "PERMISSIVE",
            "INSERT",
            "app_worker",
            undefined,
            "true",
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "worker_update",
            "PERMISSIVE",
            "UPDATE",
            "app_worker",
            "true",
            "true",
          );
        } else {
          const workerGrant = isAppendOnly ? "SELECT, INSERT" : "SELECT, INSERT, UPDATE";
          lines.push(`GRANT ${workerGrant} ON TABLE ${qt} TO app_worker;`);
          if (isAppendOnly) {
            emitPolicy(
              lines,
              policyRegistry,
              key,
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
              policyRegistry,
              key,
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
              policyRegistry,
              key,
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
        }
        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "web_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_web",
          "false",
          "false",
        );
        emitPolicy(
          lines,
          policyRegistry,
          key,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerOrSystemCeiling,
          workerOrSystemCeiling,
        );
        break;
      }

      case "global": {
        if (spec.scope.public) {
          lines.push(`GRANT SELECT ON TABLE ${qt} TO app_web, app_worker;`);
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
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
            policyRegistry,
            key,
            qt,
            name,
            "worker_ceiling",
            "RESTRICTIVE",
            "ALL",
            "app_worker",
            workerOrSystemCeiling,
            "false",
          );
        } else {
          lines.push(
            "-- Non-public global table: zero runtime grants by default; customize policies if app_web/app_worker access is needed.",
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
            policyRegistry,
            key,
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
        const readPolicy = spec.scope.readPolicy ?? "public";
        lines.push(`GRANT SELECT ON TABLE ${qt} TO app_web;`);
        emitQueueWorkerGrants(lines, qt, spec);
        if (readPolicy === "custom") {
          lines.push(
            `-- TODO: world table ${key} declares readPolicy: "custom" — replace USING (false) with your domain visibility predicate.`,
          );
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_select",
            "PERMISSIVE",
            "SELECT",
            "app_web",
            "false",
          );
        } else {
          emitPolicy(
            lines,
            policyRegistry,
            key,
            qt,
            name,
            "web_select",
            "PERMISSIVE",
            "SELECT",
            "app_web",
            "true",
          );
        }
        emitPolicy(
          lines,
          policyRegistry,
          key,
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
          policyRegistry,
          key,
          qt,
          name,
          "worker_select",
          "PERMISSIVE",
          "SELECT",
          "app_worker",
          "true",
        );
        if (isQueue) {
          emitPolicy(
            lines,
            policyRegistry,
            key,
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
          policyRegistry,
          key,
          qt,
          name,
          "worker_ceiling",
          "RESTRICTIVE",
          "ALL",
          "app_worker",
          workerOrSystemCeiling,
          workerOrSystemCeiling,
        );
        break;
      }
    }

    emitImmutabilityTriggers(
      lines,
      policyRegistry,
      triggerRegistry,
      helperFnRegistry,
      key,
      qt,
      schema,
      name,
      helperSchema,
      spec,
    );
    lines.push("");
  }

  lines.push("COMMIT;");
  lines.push("");
  return lines.join("\n");
}
