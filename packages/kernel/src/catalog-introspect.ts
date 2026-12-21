/**
 * Core invariant: Introspects a live PostgreSQL 18+ database strictly under
 * `SET LOCAL search_path = pg_catalog` across every non-system schema, combining
 * structural schema objects with roles, memberships, functions (incl. `prosrc`),
 * `pg_default_acl`, `pg_parameter_acl`, and schema/table/column privilege matrices
 * for every graph-declared role. Every session is transaction-scoped and always
 * rolled back; a leased connection that errors mid-introspection is destroyed,
 * never returned poisoned to the pool.
 *
 * `deparseDeclaredDefinitions` independently derives PostgreSQL's own deparsed
 * form of every declared policy (and declared CHECK expression) by replaying the
 * `Graph` strings onto rolled-back scratch copies of each table (in `pg_temp`
 * when `TEMP` is granted, otherwise in another schema the caller may `CREATE` in),
 * so `verifySchema` never trusts a self-snapshot of the database under test.
 */

import {
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
} from "@pgcanon/core";
import { safeReleaseConnection } from "@pgcanon/core/internal";
import {
  type CatalogColumnInfo,
  type CatalogConstraintInfo,
  type CatalogDefaultAclInfo,
  type CatalogFunctionInfo,
  type CatalogIndexInfo,
  type CatalogMatviewInfo,
  type CatalogPartitionInfo,
  type CatalogPolicyInfo,
  type CatalogPrivilegeMatrix,
  type CatalogRoleInfo,
  type CatalogRoleMembershipInfo,
  type CatalogSchemaInfo,
  type CatalogSnapshot,
  type CatalogTableInfo,
  type CatalogTriggerInfo,
  type CatalogViewInfo,
  type IntrospectCatalogRawOptions,
  introspectCatalogRaw,
} from "@pgcanon/verify";
import {
  CATALOG_SESSION_PIN_SQL,
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  runIntrospectionOnConn,
} from "@pgcanon/verify/internal";
import {
  type DeparsedDeclaredDefinitions,
  deparseOnConn,
  SCRATCH_SAVEPOINT,
} from "./catalog-deparse.js";
import type { Graph } from "./types/graph-types.js";

export type { DeparsedCheckInfo, DeparsedDeclaredDefinitions } from "./catalog-deparse.js";

export type {
  CatalogColumnInfo,
  CatalogConstraintInfo,
  CatalogDefaultAclInfo,
  CatalogFunctionInfo,
  CatalogIndexInfo,
  CatalogMatviewInfo,
  CatalogPartitionInfo,
  CatalogPolicyInfo,
  CatalogPrivilegeMatrix,
  CatalogRoleInfo,
  CatalogRoleMembershipInfo,
  CatalogSchemaInfo,
  CatalogSnapshot,
  CatalogTableInfo,
  CatalogTriggerInfo,
  CatalogViewInfo,
  IntrospectCatalogRawOptions,
};

export {
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  introspectCatalogRaw,
  runIntrospectionOnConn,
};

/** Graph-declared roles tracked by introspection, and the runtime (LOGIN + NOBYPASSRLS) subset. */
export function graphRoleSets(graph: Graph): {
  readonly tracked: readonly string[];
  readonly runtime: readonly string[];
} {
  if (graph.spec.roles.length === 0) {
    return { tracked: FALLBACK_TRACKED_ROLES, runtime: FALLBACK_RUNTIME_ROLES };
  }
  return {
    tracked: graph.spec.roles.map((r) => r.name),
    runtime: graph.spec.roles.filter((r) => r.login && !r.bypassRls).map((r) => r.name),
  };
}

function isPgDriver(clientOrPool: PgDriver | PgConnection): clientOrPool is PgDriver {
  return "connect" in clientOrPool && typeof clientOrPool.connect === "function";
}

function sqlState(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { readonly code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

// ---------------------------------------------------------------------------
// Transaction-scoped catalog sessions (always rolled back; never leak a poisoned lease)
// ---------------------------------------------------------------------------
const SESSION_SAVEPOINT = "pgcanon_catalog_session";

/**
 * Runs `fn` inside a rolled-back catalog session with `search_path = pg_catalog`.
 * - `PgDriver`: leases a connection, `BEGIN` (READ ONLY unless `readWrite`), always
 *   `ROLLBACK`, and destroys the lease on any error.
 * - `PgConnection` inside a caller transaction: isolates under a SAVEPOINT that is
 *   rolled back (restoring the caller's `search_path` and discarding scratch objects).
 * - `PgConnection` outside a transaction: opens and rolls back its own transaction.
 */
async function withCatalogSession<T>(
  clientOrPool: PgDriver | PgConnection,
  readWrite: boolean,
  fn: (conn: PgConnection) => Promise<T>,
): Promise<T> {
  const begin = `BEGIN ISOLATION LEVEL READ COMMITTED${readWrite ? "" : " READ ONLY"}`;
  if (isPgDriver(clientOrPool)) {
    const conn: PgLeasedConnection = await clientOrPool.connect();
    let destroy = true;
    try {
      await conn.query(begin);
      await conn.query(CATALOG_SESSION_PIN_SQL);
      const result = await fn(conn);
      await conn.query("ROLLBACK");
      destroy = false;
      return result;
    } catch (err) {
      await conn.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      safeReleaseConnection(conn, destroy);
    }
  }

  const conn = clientOrPool;
  let ownTransaction = false;
  try {
    await conn.query(`SAVEPOINT ${SESSION_SAVEPOINT}`);
  } catch (err) {
    if (sqlState(err) !== "25P01") throw err;
    await conn.query(begin);
    ownTransaction = true;
  }
  let result: T;
  try {
    await conn.query(CATALOG_SESSION_PIN_SQL);
    result = await fn(conn);
  } catch (err) {
    if (ownTransaction) {
      await conn.query("ROLLBACK").catch(() => {});
    } else {
      await conn.query(`ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}`).catch(() => {});
      await conn.query(`RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`).catch(() => {});
    }
    throw err;
  }
  if (ownTransaction) {
    await conn.query("ROLLBACK");
  } else {
    await conn.query(`ROLLBACK TO SAVEPOINT ${SESSION_SAVEPOINT}`);
    await conn.query(`RELEASE SAVEPOINT ${SESSION_SAVEPOINT}`);
  }
  return result;
}

/**
 * The private full-Graph kernel stays PG 18+ (ADR-006): it compiles `RETURNING OLD/NEW`
 * and verifies PG 18 `NOT NULL` constraint rows. The published packages support older majors.
 */
async function introspectKernelSnapshot(
  conn: PgConnection,
  tracked: readonly string[],
  runtime: readonly string[],
): Promise<CatalogSnapshot> {
  const snapshot = await runIntrospectionOnConn(conn, tracked, runtime);
  if (snapshot.serverVersionNum < 180_000) {
    throw new PgCanonInvariantError(
      "PGCANON_PG_VERSION",
      `@pgcanon/kernel requires PostgreSQL 18+, found server_version_num=${snapshot.serverVersionNum}`,
      { remediation: "Connect the full-Graph kernel to a PostgreSQL 18+ server (ADR-006)." },
    );
  }
  return snapshot;
}

/**
 * Reads a full PG 18 catalog snapshot under `SET LOCAL search_path = pg_catalog`.
 * Works on both a `PgDriver` pool (opens a rolled-back `READ ONLY` tx and destroys
 * the lease on error) and an existing `PgConnection` (isolated under a rolled-back
 * SAVEPOINT inside the caller's transaction, or its own rolled-back transaction).
 */
export async function introspectCatalog(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
): Promise<CatalogSnapshot> {
  const { tracked, runtime } = graphRoleSets(graph);
  return withCatalogSession(clientOrPool, false, (conn) =>
    introspectKernelSnapshot(conn, tracked, runtime),
  );
}

/**
 * Introspects the catalog AND derives PostgreSQL-deparsed reference definitions for
 * every declared policy / CHECK expression in the same rolled-back session.
 * Replay failures never throw: they surface via `failures` / `unavailable` so the
 * verifier can fail closed with diagnostics.
 */
export async function introspectCatalogWithDeparse(
  clientOrPool: PgDriver | PgConnection,
  graph: Graph,
): Promise<{ readonly snapshot: CatalogSnapshot; readonly deparsed: DeparsedDeclaredDefinitions }> {
  const { tracked, runtime } = graphRoleSets(graph);
  return withCatalogSession(clientOrPool, true, async (conn) => {
    const snapshot = await introspectKernelSnapshot(conn, tracked, runtime);
    await conn.query(`SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`);
    try {
      const deparsed = await deparseOnConn(conn, graph, snapshot);
      await conn.query(`ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`);
      await conn.query(`RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`);
      return { snapshot, deparsed };
    } catch (err) {
      await conn.query(`ROLLBACK TO SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`).catch(() => {});
      await conn.query(`RELEASE SAVEPOINT ${SCRATCH_SAVEPOINT}_outer`).catch(() => {});
      return {
        snapshot,
        deparsed: {
          policies: [],
          checks: [],
          failures: [],
          unavailable: `scratch replay failed: ${errorMessage(err)}`,
        },
      };
    }
  });
}
