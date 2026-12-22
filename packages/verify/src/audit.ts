/**
 * Core invariant: Single-URL read-only PostgreSQL security and integrity audit
 * (`auditLiveDatabase`). Runs inside one `REPEATABLE READ READ ONLY` catalog
 * session (always rolled back), auto-discovers non-system cluster roles and
 * exposed runtime/PostgREST roles when not explicitly supplied, and delegates
 * all rule evaluation to pure `auditCatalogSnapshot`.
 */

import type { PgConnection, PgDriver } from "@pgcanon/core";
import {
  type AuditCatalogOptions,
  type AuditReport,
  auditCatalogSnapshot,
  MANAGED_INFRA_ROLES,
} from "./audit-rules.js";
import { runIntrospectionOnConn, withCatalogSession } from "./catalog-introspect-raw.js";
import { parsePgBool } from "./catalog-types.js";

export interface AuditLiveDatabaseOptions extends AuditCatalogOptions {
  /** Override tracked PostgreSQL roles inspected in `pg_roles` (auto-discovers all non-system roles when omitted). */
  readonly trackedRoles?: readonly string[] | undefined;
  /** Override runtime roles whose effective table/column/view/function privileges are evaluated. */
  readonly runtimeRoles?: readonly string[] | undefined;
  /** Permit running inside an already-open non-REPEATABLE-READ caller transaction. */
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
}

const SUPABASE_API_ROLES = new Set<string>(["anon", "authenticated"]);

/**
 * Introspects a live PostgreSQL 15+ database in a single `REPEATABLE READ READ ONLY`
 * transaction (always rolled back) and runs `auditCatalogSnapshot`.
 */
export async function auditLiveDatabase(
  clientOrPool: PgDriver | PgConnection,
  options?: AuditLiveDatabaseOptions,
): Promise<AuditReport> {
  const preset = options?.preset ?? "generic";
  return withCatalogSession(
    clientOrPool,
    async (conn) => {
      let trackedRoles: readonly string[];
      let runtimeRoles: readonly string[];

      if (options?.trackedRoles !== undefined && options?.runtimeRoles !== undefined) {
        runtimeRoles = [...new Set(options.runtimeRoles)];
        trackedRoles = [...new Set([...options.trackedRoles, ...runtimeRoles])];
      } else {
        const discovered = await conn.query<{
          readonly rolname: string;
          readonly rolcanlogin: string;
          readonly rolsuper: string;
        }>(
          `SELECT r.rolname,
                  r.rolcanlogin::text AS rolcanlogin,
                  r.rolsuper::text AS rolsuper
             FROM pg_catalog.pg_roles r
            WHERE r.rolname NOT LIKE 'pg\\_%' ESCAPE '\\'
            ORDER BY r.rolname`,
        );

        const allNonSystem = discovered.rows.map((r) => r.rolname);
        const autoRuntime = discovered.rows
          .filter((r) => {
            if (SUPABASE_API_ROLES.has(r.rolname)) return true;
            const isLogin = parsePgBool(r.rolcanlogin);
            const isSuper = parsePgBool(r.rolsuper);
            return isLogin && !isSuper && !MANAGED_INFRA_ROLES.has(r.rolname);
          })
          .map((r) => r.rolname);

        if (options?.trackedRoles !== undefined) {
          const explicitTracked = [...new Set(options.trackedRoles)];
          const explicitTrackedSet = new Set(explicitTracked);
          runtimeRoles = autoRuntime.filter((r) => explicitTrackedSet.has(r));
          trackedRoles = explicitTracked;
        } else if (options?.runtimeRoles !== undefined) {
          runtimeRoles = [...new Set(options.runtimeRoles)];
          trackedRoles = [...new Set([...allNonSystem, ...runtimeRoles])];
        } else {
          runtimeRoles = autoRuntime;
          trackedRoles = [...new Set([...allNonSystem, ...runtimeRoles])];
        }
      }

      const snapshot = await runIntrospectionOnConn(conn, trackedRoles, runtimeRoles);
      return auditCatalogSnapshot(snapshot, {
        preset,
        ...(options?.failOn !== undefined ? { failOn: options.failOn } : {}),
        ...(options?.ignoreSchemas !== undefined ? { ignoreSchemas: options.ignoreSchemas } : {}),
        ...(options?.ignoreTables !== undefined ? { ignoreTables: options.ignoreTables } : {}),
        ...(options?.sensitiveColumnPatterns !== undefined
          ? { sensitiveColumnPatterns: options.sensitiveColumnPatterns }
          : {}),
      });
    },
    options?.allowNonRepeatableSnapshot === true ? { allowNonRepeatableSnapshot: true } : undefined,
  );
}
