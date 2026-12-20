/**
 * Core invariant: Thin I/O wrapper verifying a live PostgreSQL 18+ database
 * against either an already-migrated reference connection/pool or an ephemeral
 * reference database freshly created from ordered SQL migrations and always
 * dropped with `WITH (FORCE)` in `finally`. Zero imports from `./testing/`.
 */

import { randomUUID } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  type CatalogDiffOptions,
  type CatalogDiffReport,
  diffCatalogSnapshots,
} from "./catalog-diff.js";
import { introspectCatalogRaw } from "./catalog-introspect.js";
import { createPgDriver, type PgConnection, type PgDriver } from "./driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import { type SemanticOverlay, verifyOverlay } from "./overlay.js";
import type { VerifyDiagnostic } from "./verify-checks-security.js";
import type { VerifyMode } from "./verify-schema.js";

export interface ReferenceMigrationStep {
  readonly name: string;
  readonly sql: string;
  readonly runAs?: "admin" | "migrator" | undefined;
}

export type ReferenceSource =
  | { readonly kind: "driver"; readonly driver: PgDriver | PgConnection }
  | {
      readonly kind: "migrations";
      readonly adminUrl: string;
      readonly migrations: readonly ReferenceMigrationStep[];
      readonly migratorPassword?: string | undefined;
      readonly connectRoles?: readonly string[] | undefined;
    };

export interface VerifyAgainstReferenceOptions extends CatalogDiffOptions {
  readonly overlay?: SemanticOverlay | undefined;
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  /** Allows replaying migrations onto the same PG cluster as `live` (emits a security warning). */
  readonly allowSameCluster?: boolean | undefined;
}

export interface VerifyAgainstReferenceReport extends CatalogDiffReport {
  readonly catalogDiagnostics: readonly VerifyDiagnostic[];
  readonly overlayDiagnostics: readonly VerifyDiagnostic[];
}

const VALID_PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;

function assertPgIdent(ident: string, label: string): string {
  if (!VALID_PG_IDENT_RE.test(ident)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENT",
      `Invalid PostgreSQL identifier for ${label}: ${JSON.stringify(ident)}`,
    );
  }
  return ident;
}

function buildDbUrl(
  baseUrl: string,
  overrides: { readonly database: string; readonly user?: string; readonly password?: string },
): string {
  const parsed = new URL(baseUrl);
  parsed.pathname = `/${encodeURIComponent(overrides.database)}`;
  if (overrides.user !== undefined) parsed.username = overrides.user;
  if (overrides.password !== undefined) parsed.password = overrides.password;
  return parsed.toString();
}

/** Loads all `*.sql` files directly inside `dirPath`, ordered lexicographically. */
export async function loadSqlMigrationsFromDir(
  dirPath: string,
): Promise<readonly ReferenceMigrationStep[]> {
  const entries = await readdir(dirPath, { withFileTypes: true });
  const sqlFiles = entries
    .filter((entry) => entry.isFile() && entry.name.endsWith(".sql"))
    .map((entry) => entry.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  if (sqlFiles.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_MIGRATIONS_DIR",
      `No .sql migration files found in ${dirPath}`,
    );
  }

  return Promise.all(
    sqlFiles.map(async (name) => ({
      name,
      sql: await readFile(resolve(dirPath, name), "utf8"),
      runAs: "admin" as const,
    })),
  );
}

const CLUSTER_ID_SAVEPOINT = "pgcanon_cluster_id_probe";

interface ClusterIdentity {
  readonly systemIdentifier?: string | undefined;
  readonly serverAddr?: string | null | undefined;
  readonly serverPort?: string | null | undefined;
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

function normalizeServerAddr(addr: string | null | undefined): string | undefined {
  if (addr === undefined || addr === null) return "local-socket";
  const bare = addr.split("/")[0]?.trim().toLowerCase();
  if (bare === undefined || bare === "") return undefined;
  if (bare === "127.0.0.1" || bare === "::1" || bare === "localhost") return "loopback";
  return bare;
}

async function runIsolatedQuery<T extends Record<string, unknown>>(
  driverOrConn: PgDriver | PgConnection,
  sql: string,
): Promise<T | undefined> {
  if (isPgDriver(driverOrConn)) {
    try {
      const res = await driverOrConn.query<T>(sql);
      return res.rows[0];
    } catch {
      return undefined;
    }
  }
  let usedSavepoint = false;
  try {
    await driverOrConn.query(`SAVEPOINT ${CLUSTER_ID_SAVEPOINT}`);
    usedSavepoint = true;
  } catch (err) {
    if (sqlState(err) !== "25P01") return undefined;
  }
  try {
    const res = await driverOrConn.query<T>(sql);
    if (usedSavepoint) {
      await driverOrConn.query(`RELEASE SAVEPOINT ${CLUSTER_ID_SAVEPOINT}`).catch(() => {});
    }
    return res.rows[0];
  } catch {
    if (usedSavepoint) {
      await driverOrConn
        .query(
          `ROLLBACK TO SAVEPOINT ${CLUSTER_ID_SAVEPOINT}; RELEASE SAVEPOINT ${CLUSTER_ID_SAVEPOINT}`,
        )
        .catch(() => {});
    }
    return undefined;
  }
}

async function readClusterIdentity(
  driverOrConn: PgDriver | PgConnection,
): Promise<ClusterIdentity> {
  const sysRow = await runIsolatedQuery<{ readonly id: string }>(
    driverOrConn,
    "SELECT system_identifier::text AS id FROM pg_catalog.pg_control_system()",
  );
  const endpointRow = await runIsolatedQuery<{
    readonly addr: string | null;
    readonly port: string | null;
  }>(
    driverOrConn,
    "SELECT pg_catalog.inet_server_addr()::text AS addr, pg_catalog.inet_server_port()::text AS port",
  );
  return {
    systemIdentifier:
      typeof sysRow?.id === "string" && sysRow.id.length > 0 ? sysRow.id : undefined,
    serverAddr: endpointRow?.addr,
    serverPort: endpointRow?.port,
  };
}

function isSameCluster(live: ClusterIdentity, admin: ClusterIdentity): boolean {
  if (live.systemIdentifier !== undefined && admin.systemIdentifier !== undefined) {
    return live.systemIdentifier === admin.systemIdentifier;
  }
  if (
    live.serverPort !== undefined &&
    live.serverPort !== null &&
    admin.serverPort !== undefined &&
    admin.serverPort !== null &&
    live.serverPort === admin.serverPort
  ) {
    const liveAddr = normalizeServerAddr(live.serverAddr);
    const adminAddr = normalizeServerAddr(admin.serverAddr);
    return liveAddr !== undefined && adminAddr !== undefined && liveAddr === adminAddr;
  }
  return false;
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

async function withEphemeralReferenceDb<T>(
  source: Extract<ReferenceSource, { readonly kind: "migrations" }>,
  liveCluster: ClusterIdentity,
  allowSameCluster: boolean,
  fn: (refDriver: PgDriver) => Promise<T>,
): Promise<{ readonly value: T; readonly sameClusterWarning: boolean }> {
  const dbName = assertPgIdent(
    `pgc_ref_${process.pid}_${randomUUID().slice(0, 8)}`,
    "referenceDbName",
  );
  const connectRoles = (source.connectRoles ?? []).map((r) => assertPgIdent(r, "connectRole"));
  const adminDriver = createPgDriver({
    connectionString: source.adminUrl,
    max: 1,
    applicationName: "pgcanon-ref-admin",
  });
  let created = false;
  let sameClusterWarning = false;
  let hasPrimaryError = false;
  let hasCleanupError = false;
  let cleanupError: unknown;
  let result!: T;
  try {
    const adminCluster = await readClusterIdentity(adminDriver);
    if (isSameCluster(liveCluster, adminCluster)) {
      if (!allowSameCluster) {
        throw new PgCanonInvariantError(
          "PGCANON_SAME_CLUSTER_REFERENCE",
          "Refusing to replay migrations onto the same PostgreSQL cluster as the live database: cluster-wide roles, passwords, GUCs, and ACLs can be mutated and cluster-wide drift is masked. Run against a separate ephemeral PostgreSQL 18 cluster, or pass allowSameCluster: true / --allow-same-cluster only for disposable dev/CI clusters.",
        );
      }
      sameClusterWarning = true;
    }

    await adminDriver.query(`CREATE DATABASE "${dbName}"`);
    created = true;

    for (const step of source.migrations) {
      const runAs = step.runAs ?? "admin";
      const stepUrl =
        runAs === "migrator"
          ? buildDbUrl(source.adminUrl, {
              database: dbName,
              user: "migrator",
              ...(source.migratorPassword !== undefined
                ? { password: source.migratorPassword }
                : {}),
            })
          : buildDbUrl(source.adminUrl, { database: dbName });
      const stepDriver = createPgDriver({
        connectionString: stepUrl,
        max: 1,
        applicationName: "pgcanon-ref-migrate",
      });
      try {
        await stepDriver.query(step.sql);
      } catch (error) {
        const detail = isPgDatabaseError(error)
          ? ` [${error.code}${error.detail ? `: ${error.detail}` : ""}]`
          : "";
        throw new PgCanonInvariantError(
          "PGCANON_REFERENCE_MIGRATION_FAILED",
          `Reference migration ${step.name} (as ${runAs}) failed${detail}: ${error instanceof Error ? error.message : String(error)}`,
          { cause: error },
        );
      } finally {
        await stepDriver.close();
      }
    }

    const refDriver = createPgDriver({
      connectionString: buildDbUrl(source.adminUrl, { database: dbName }),
      max: 1,
      applicationName: "pgcanon-ref-introspect",
    });
    try {
      if (connectRoles.length > 0) {
        await refDriver.query(`REVOKE ALL ON DATABASE "${dbName}" FROM PUBLIC`);
        const roleList = connectRoles.map((r) => `"${r}"`).join(", ");
        await refDriver.query(`GRANT CONNECT ON DATABASE "${dbName}" TO ${roleList}`);
      }
      result = await fn(refDriver);
    } finally {
      await refDriver.close();
    }
  } catch (err) {
    hasPrimaryError = true;
    throw err;
  } finally {
    if (created) {
      await adminDriver
        .query(
          `SELECT pg_terminate_backend(pid)
             FROM pg_stat_activity
            WHERE datname = $1::text
              AND pid <> pg_backend_pid()`,
          [dbName],
        )
        .catch(() => {});
      try {
        await adminDriver.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
      } catch (err) {
        hasCleanupError = true;
        cleanupError = err;
      }
    }
    if (hasPrimaryError) {
      await adminDriver.close().catch(() => {});
    } else {
      await adminDriver.close();
    }
  }
  if (hasCleanupError) {
    throw new PgCanonInvariantError(
      "PGCANON_REFERENCE_CLEANUP_FAILED",
      `Failed to drop ephemeral reference database "${dbName}": ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
      { cause: cleanupError },
    );
  }
  return { value: result, sameClusterWarning };
}

/**
 * Verifies a live PG 18 database against a reference database (or ordered SQL
 * migrations replayed in an ephemeral database) and optionally against a compact
 * `SemanticOverlay`.
 */
export async function verifyAgainstReference(
  liveDriverOrConn: PgDriver | PgConnection,
  reference: ReferenceSource,
  options?: VerifyAgainstReferenceOptions,
): Promise<VerifyAgainstReferenceReport> {
  const mode: VerifyMode = options?.mode ?? "exact";
  const allowSameCluster = options?.allowSameCluster ?? false;
  const trackedRoles = options?.trackedRoles ?? options?.overlay?.spec.trackedRoles;
  const runtimeRoles = options?.runtimeRoles ?? options?.overlay?.spec.runtimeRoles;
  const introspectOpts = {
    ...(trackedRoles !== undefined ? { trackedRoles } : {}),
    ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
  };

  let sameClusterWarning = false;
  const refSnap =
    reference.kind === "driver"
      ? await introspectCatalogRaw(reference.driver, introspectOpts)
      : await (async () => {
          const liveCluster = await readClusterIdentity(liveDriverOrConn);
          const result = await withEphemeralReferenceDb(
            reference,
            liveCluster,
            allowSameCluster,
            (refDriver) => introspectCatalogRaw(refDriver, introspectOpts),
          );
          sameClusterWarning = result.sameClusterWarning;
          return result.value;
        })();

  const liveSnap = await introspectCatalogRaw(liveDriverOrConn, introspectOpts);

  const mergedIgnoreTables =
    options?.overlay !== undefined || options?.ignoreTables !== undefined
      ? [...(options?.ignoreTables ?? []), ...(options?.overlay?.ignoreTables ?? [])]
      : undefined;
  const catalogReport = diffCatalogSnapshots(liveSnap, refSnap, {
    ...options,
    ...(mergedIgnoreTables !== undefined ? { ignoreTables: mergedIgnoreTables } : {}),
  });
  const overlayReport =
    options?.overlay !== undefined ? verifyOverlay(liveSnap, options.overlay, { mode }) : undefined;

  const extraWarnings: VerifyDiagnostic[] = sameClusterWarning
    ? [
        {
          severity: "warning",
          category: "security",
          code: "SAME_CLUSTER_REFERENCE",
          object: "cluster:system_identifier",
          message:
            "Reference migrations ran on the same PostgreSQL cluster as the live database; cluster-wide catalogs (pg_roles, pg_auth_members, cluster pg_db_role_setting, pg_parameter_acl) are shared and cannot detect cluster-wide drift",
          remediationSql:
            "-- Run pgcanon diff against a separate ephemeral PostgreSQL 18 cluster in CI/production verification",
        },
      ]
    : [];

  const catalogDiagnostics = sortDiagnostics([...catalogReport.diagnostics, ...extraWarnings]);
  const overlayDiagnostics = overlayReport?.diagnostics ?? [];
  const diagnostics = sortDiagnostics([...catalogDiagnostics, ...overlayDiagnostics]);
  const errors = diagnostics.filter((d) => d.severity === "error");
  const warnings = diagnostics.filter((d) => d.severity === "warning");

  return {
    ok: errors.length === 0,
    mode,
    diagnostics,
    errors,
    warnings,
    catalogDiagnostics,
    overlayDiagnostics,
  };
}
