/**
 * Core invariant: Thin I/O wrapper verifying a live PostgreSQL 18+ database
 * against either an already-migrated reference connection/pool or an ephemeral
 * reference database freshly created from ordered SQL migrations and always
 * dropped with `WITH (FORCE)` in `finally`. Zero imports from `@pgcanon/pgtest`
 * or `@pgcanon/kernel`.
 */

import { randomUUID } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import {
  createPgDriver,
  executeSqlMigrationStep,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type SqlMigrationStep,
  type VerifyDiagnostic,
  type VerifyMode,
} from "@pgcanon/core";
import {
  BOOTSTRAP_SECRET_TABLES,
  resolveReceiptStoreSpec,
  rewritePgConnectionString,
} from "@pgcanon/core/internal";
import { type VerifyRuntimeContractOptions, verifyRuntimeContract } from "./bootstrap-sql.js";
import {
  type CatalogDiffOptions,
  type CatalogDiffReport,
  diffCatalogSnapshots,
} from "./catalog-diff.js";
import { assertPg18Server, introspectCatalogRaw } from "./catalog-introspect-raw.js";
import { assertVerifyMode, type CatalogSnapshot } from "./catalog-types.js";
import { type SemanticOverlay, verifyOverlay } from "./overlay.js";

/** Alias of `@pgcanon/core`'s `SqlMigrationStep` for ordered reference migrations. */
export type ReferenceMigrationStep = SqlMigrationStep;

export type ReferenceSource =
  | { readonly kind: "driver"; readonly driver: PgDriver | PgConnection }
  | {
      readonly kind: "migrations";
      readonly adminUrl: string;
      readonly migrations: readonly SqlMigrationStep[];
      readonly migratorPassword?: string | undefined;
      readonly connectRoles?: readonly string[] | undefined;
    };

export type VerifyRuntimeContractOption =
  | boolean
  | "auto"
  | (VerifyRuntimeContractOptions & {
      /** `"always"` (default for options objects) or `"auto"` (run only when `app._scope_secret` exists). */
      readonly when?: "always" | "auto" | undefined;
    });

export interface VerifyAgainstReferenceOptions extends CatalogDiffOptions {
  readonly overlay?: SemanticOverlay | undefined;
  readonly trackedRoles?: readonly string[] | undefined;
  readonly runtimeRoles?: readonly string[] | undefined;
  /** Allows replaying migrations onto the same (or unverified) PG cluster as `live` (emits a security warning). */
  readonly allowSameCluster?: boolean | undefined;
  /**
   * Controls live runtime bootstrap contract verification (`verifyRuntimeContract`).
   * Defaults to `"auto"` (runs whenever `app._scope_secret` exists in the live snapshot,
   * matching `pgcanon diff`). Pass `true` to require bootstrap, `false` to skip, or an
   * options object.
   */
  readonly checkRuntimeContract?: VerifyRuntimeContractOption | undefined;
  /**
   * Explicit opt-in permitting introspection on an already-open caller `PgConnection`
   * transaction with isolation weaker than `REPEATABLE READ` (default `false`).
   */
  readonly allowNonRepeatableSnapshot?: boolean | undefined;
}

export interface VerifyAgainstReferenceReport extends CatalogDiffReport {
  readonly catalogDiagnostics: readonly VerifyDiagnostic[];
  readonly overlayDiagnostics: readonly VerifyDiagnostic[];
  /** True when `verifyRuntimeContract` ran against the live database during this check. */
  readonly runtimeContractChecked: boolean;
}

const VALID_PG_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
const FLYWAY_PREFIX_RE = /^V\d+(?:[._]\d+)*__/i;
const DBMATE_DOWN_RE = /^\s*--\s*migrate:down\b/im;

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
  return rewritePgConnectionString(baseUrl, overrides);
}

/**
 * Loads all top-level `*.sql` files inside `dirPath`, ordered lexicographically.
 * Fails closed on migration-tool layouts that cannot be replayed safely by flat
 * lexicographic order (`*.down.sql`, Flyway `V<n>__`, Prisma nested `migration.sql`,
 * or dbmate `-- migrate:down` markers) — use `--ref-url` with your native migrator.
 */
export async function loadSqlMigrationsFromDir(
  dirPath: string,
): Promise<readonly ReferenceMigrationStep[]> {
  const entries = await readdir(dirPath, { withFileTypes: true });
  const sqlFiles: string[] = [];

  for (const entry of entries) {
    const fullPath = resolve(dirPath, entry.name);
    let isDir = entry.isDirectory();
    let isFile = entry.isFile();
    if (entry.isSymbolicLink()) {
      let targetStat: Awaited<ReturnType<typeof stat>>;
      try {
        targetStat = await stat(fullPath);
      } catch (cause) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
          `Migration directory ${dirPath} contains broken or unreadable symlink "${entry.name}"`,
          {
            cause,
            remediation:
              "Fix or remove the broken symlink, or run your migration tool against a fresh PG 18 database and pass --ref-url.",
          },
        );
      }
      isDir = targetStat.isDirectory();
      isFile = targetStat.isFile();
      if (!isDir && !isFile && entry.name.endsWith(".sql")) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
          `Migration entry "${entry.name}" in ${dirPath} is not a regular file`,
        );
      }
    } else if (!isDir && !isFile && entry.name.endsWith(".sql")) {
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
        `Migration entry "${entry.name}" in ${dirPath} is not a regular file`,
      );
    }

    // Detect Prisma-style nested `<migration>/migration.sql` directories (fail closed if unreadable).
    if (isDir) {
      let subEntries: string[];
      try {
        subEntries = await readdir(fullPath);
      } catch (cause) {
        throw new PgCanonInvariantError(
          "PGCANON_MIGRATION_DIR_UNREADABLE",
          `Failed to inspect migration subdirectory "${entry.name}" in ${dirPath}`,
          {
            cause,
            remediation:
              "Ensure directory permissions allow inspection, or run your migration tool against a fresh PG 18 database and pass --ref-url.",
          },
        );
      }
      if (subEntries.includes("migration.sql")) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
          `Detected nested migration directory "${entry.name}/migration.sql" in ${dirPath}. Flat SQL loading does not replay nested tool layouts.`,
          {
            remediation:
              "Run your migration tool (e.g. Prisma) against a fresh PostgreSQL 18 reference database and pass --ref-url <REF_URL>.",
          },
        );
      }
    } else if (isFile && entry.name.endsWith(".sql")) {
      sqlFiles.push(entry.name);
    }
  }

  sqlFiles.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  if (sqlFiles.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_EMPTY_MIGRATIONS_DIR",
      `No .sql migration files found in ${dirPath}`,
    );
  }

  for (const name of sqlFiles) {
    if (name.endsWith(".down.sql")) {
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
        `Detected rollback migration "${name}" in ${dirPath}. Flat SQL loading would execute .down.sql alongside .up.sql.`,
        {
          remediation:
            "Run your migration tool (e.g. golang-migrate) against a fresh PostgreSQL 18 reference database and pass --ref-url <REF_URL>.",
        },
      );
    }
    if (FLYWAY_PREFIX_RE.test(name)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
        `Detected Flyway version-prefixed migration "${name}" in ${dirPath}. Lexicographic ordering sorts V10__ before V2__.`,
        {
          remediation:
            "Run Flyway against a fresh PostgreSQL 18 reference database and pass --ref-url <REF_URL>.",
        },
      );
    }
  }

  return Promise.all(
    sqlFiles.map(async (name) => {
      const sql = await readFile(resolve(dirPath, name), "utf8");
      if (DBMATE_DOWN_RE.test(sql)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
          `Detected "-- migrate:down" section in "${name}". Flat SQL execution would run both up and down statements.`,
          {
            remediation:
              "Run dbmate against a fresh PostgreSQL 18 reference database and pass --ref-url <REF_URL>.",
          },
        );
      }
      return {
        name,
        sql,
        runAs: "admin" as const,
      };
    }),
  );
}

const CLUSTER_ID_SAVEPOINT = "pgcanon_cluster_id_probe";

interface ClusterIdentity {
  readonly systemIdentifier?: string | undefined;
  readonly serverAddr?: string | null | undefined;
  readonly serverPort?: string | null | undefined;
  readonly dbName?: string | undefined;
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
      await driverOrConn.query(`ROLLBACK TO SAVEPOINT ${CLUSTER_ID_SAVEPOINT}`).catch(() => {});
      await driverOrConn.query(`RELEASE SAVEPOINT ${CLUSTER_ID_SAVEPOINT}`).catch(() => {});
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
    readonly db_name: string | null;
  }>(
    driverOrConn,
    "SELECT pg_catalog.inet_server_addr()::text AS addr, pg_catalog.inet_server_port()::text AS port, pg_catalog.current_database()::text AS db_name",
  );
  return {
    systemIdentifier:
      typeof sysRow?.id === "string" && sysRow.id.length > 0 ? sysRow.id : undefined,
    serverAddr: endpointRow?.addr,
    serverPort: endpointRow?.port,
    dbName:
      typeof endpointRow?.db_name === "string" && endpointRow.db_name.length > 0
        ? endpointRow.db_name
        : undefined,
  };
}

type ClusterComparison = "same" | "distinct" | "unknown";

function compareClusters(live: ClusterIdentity, admin: ClusterIdentity): ClusterComparison {
  // Only two successfully obtained, unequal pg_control_system() system identifiers
  // prove distinct clusters. Endpoint comparisons can only positively identify the
  // same cluster (e.g. matching loopback/port) and MUST fail closed as "unknown"
  // when endpoints differ (e.g. Unix socket vs 127.0.0.1 or dual-homed/proxy IPs).
  if (live.systemIdentifier !== undefined && admin.systemIdentifier !== undefined) {
    return live.systemIdentifier === admin.systemIdentifier ? "same" : "distinct";
  }
  if (
    live.serverPort !== undefined &&
    live.serverPort !== null &&
    admin.serverPort !== undefined &&
    admin.serverPort !== null
  ) {
    const liveAddr = normalizeServerAddr(live.serverAddr);
    const adminAddr = normalizeServerAddr(admin.serverAddr);
    if (
      liveAddr !== undefined &&
      adminAddr !== undefined &&
      live.serverPort === admin.serverPort &&
      liveAddr === adminAddr
    ) {
      return "same";
    }
  }
  return "unknown";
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
): Promise<{ readonly value: T; readonly clusterWarning?: "same" | "unknown" | undefined }> {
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
  let clusterWarning: "same" | "unknown" | undefined;
  let hasPrimaryError = false;
  let hasCleanupError = false;
  let cleanupError: unknown;
  let result!: T;
  let primaryError: unknown;
  try {
    await assertPg18Server(adminDriver);

    const adminCluster = await readClusterIdentity(adminDriver);
    const relation = compareClusters(liveCluster, adminCluster);
    if (relation === "same") {
      if (!allowSameCluster) {
        throw new PgCanonInvariantError(
          "PGCANON_SAME_CLUSTER_REFERENCE",
          "Refusing to replay migrations onto the same PostgreSQL cluster as the live database: cluster-wide roles, passwords, GUCs, and ACLs can be mutated and cluster-wide drift is masked. Run against a separate ephemeral PostgreSQL 18 cluster, or pass allowSameCluster: true / --allow-same-cluster only for disposable dev/CI clusters.",
        );
      }
      clusterWarning = "same";
    } else if (relation === "unknown") {
      if (!allowSameCluster) {
        throw new PgCanonInvariantError(
          "PGCANON_UNVERIFIED_CLUSTER_ISOLATION",
          "Unable to verify that live and reference admin connections target distinct PostgreSQL clusters (pg_control_system / server endpoint probes were unavailable). Refusing automatic migration replay to prevent mutating cluster-wide roles or ACLs.",
          {
            remediation:
              "Use a pre-migrated --ref-url, grant cluster identity visibility, or pass allowSameCluster: true / --allow-same-cluster ONLY on disposable dev/CI clusters.",
          },
        );
      }
      clusterWarning = "unknown";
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
        await executeSqlMigrationStep(stepDriver, step);
      } catch (error) {
        if (
          isPgCanonInvariantError(error) &&
          (error.code === "PGCANON_MIGRATION_UNCOMMITTED_TX" ||
            error.code === "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED")
        ) {
          throw error;
        }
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
      const prepCheck = await refDriver.query<{ readonly cnt: string }>(
        "SELECT count(*)::text AS cnt FROM pg_catalog.pg_prepared_xacts WHERE database = pg_catalog.current_database()",
      );
      if (Number(prepCheck.rows[0]?.cnt ?? "0") > 0) {
        throw new PgCanonInvariantError(
          "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
          `Ephemeral reference database "${dbName}" still has ${prepCheck.rows[0]?.cnt} unresolved prepared transaction(s) after migrations`,
        );
      }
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
    primaryError = err;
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
  if (hasPrimaryError && hasCleanupError) {
    throw new PgCanonInvariantError(
      "PGCANON_REFERENCE_CLEANUP_FAILED",
      `Reference verification failed (${primaryError instanceof Error ? primaryError.message : String(primaryError)}) and dropping ephemeral reference database "${dbName}" also failed: ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
      { cause: primaryError },
    );
  }
  if (hasPrimaryError) {
    throw primaryError;
  }
  if (hasCleanupError) {
    throw new PgCanonInvariantError(
      "PGCANON_REFERENCE_CLEANUP_FAILED",
      `Failed to drop ephemeral reference database "${dbName}": ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
      { cause: cleanupError },
    );
  }
  return { value: result, clusterWarning };
}

const KERNEL_RECEIPT_REQUIRED_COLS = [
  "id",
  "tenant_id",
  "scope_kind",
  "principal_key",
  "transition_name",
  "idempotency_key",
  "command_fingerprint",
  "fingerprint_version",
  "outcome_schema_version",
  "outcome_json",
] as const;

const KERNEL_AUDIT_LOG_REQUIRED_COLS = [
  "tenant_id",
  "xid",
  "actor",
  "reason",
  "entered_at",
] as const;

function findKernelSystemTableSchemas(snap: CatalogSnapshot): readonly string[] {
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
      if (cols !== undefined && KERNEL_RECEIPT_REQUIRED_COLS.every((c) => cols.has(c))) {
        receiptsSchemas.add(tbl.schema);
      }
    } else if (tbl.name === "system_access_log") {
      const cols = colsByTable.get(`${tbl.schema}.system_access_log`);
      if (cols !== undefined && KERNEL_AUDIT_LOG_REQUIRED_COLS.every((c) => cols.has(c))) {
        auditSchemas.add(tbl.schema);
      }
    }
  }
  return [...receiptsSchemas].filter((sc) => auditSchemas.has(sc)).sort();
}

function hasKernelSystemPrunerFunctions(snap: CatalogSnapshot): boolean {
  return snap.functions.some(
    (f) =>
      f.schema === "app" &&
      (f.name === "prune_command_receipts" || f.name === "prune_system_access_log"),
  );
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
  // Snapshot ALL caller-owned reference and option fields synchronously before the
  // first `await` so mutating a shared options/reference object mid-flight cannot
  // alter verification mode, ignore lists, overlay, or migration steps.
  const refSnapshot: ReferenceSource =
    reference.kind === "driver"
      ? { kind: "driver", driver: reference.driver }
      : {
          kind: "migrations",
          adminUrl: reference.adminUrl,
          migrations: Object.freeze(
            reference.migrations.map((m) =>
              Object.freeze({
                name: m.name,
                sql: m.sql,
                ...(m.runAs !== undefined ? { runAs: m.runAs } : {}),
                ...(m.executionMode !== undefined ? { executionMode: m.executionMode } : {}),
              }),
            ),
          ),
          ...(reference.migratorPassword !== undefined
            ? { migratorPassword: reference.migratorPassword }
            : {}),
          ...(reference.connectRoles !== undefined
            ? { connectRoles: Object.freeze([...reference.connectRoles]) }
            : {}),
        };
  const overlay = options?.overlay;
  const mode: VerifyMode = assertVerifyMode(options?.mode, "exact");
  const allowSameCluster = options?.allowSameCluster ?? false;
  const defaultSchema = options?.defaultSchema ?? overlay?.spec.defaultSchema ?? "public";
  const trackedRoles = options?.trackedRoles
    ? [...options.trackedRoles]
    : overlay?.spec.trackedRoles !== undefined
      ? [...overlay.spec.trackedRoles]
      : undefined;
  const runtimeRoles = options?.runtimeRoles
    ? [...options.runtimeRoles]
    : overlay?.spec.runtimeRoles !== undefined
      ? [...overlay.spec.runtimeRoles]
      : undefined;
  const allowNonRepeatableSnapshotOpt = options?.allowNonRepeatableSnapshot;
  const allowNonRepeatableSnapshot = allowNonRepeatableSnapshotOpt === true;
  const optIgnoreSchemas = options?.ignoreSchemas !== undefined ? [...options.ignoreSchemas] : [];
  const optIgnoreTables = options?.ignoreTables !== undefined ? [...options.ignoreTables] : [];
  const optProtectedTables =
    options?.protectedTables !== undefined ? [...options.protectedTables] : [];
  const optAllowedRoleMembers =
    options?.allowedRoleMembers !== undefined ? [...options.allowedRoleMembers] : [];
  const rawContractOpt = options?.checkRuntimeContract ?? "auto";
  const contractOpt: VerifyRuntimeContractOption =
    typeof rawContractOpt === "object" && rawContractOpt !== null
      ? {
          ...rawContractOpt,
          ...(rawContractOpt.allowedRoleMembers !== undefined
            ? { allowedRoleMembers: [...rawContractOpt.allowedRoleMembers] }
            : {}),
        }
      : rawContractOpt;
  const diffBaseOptions: CatalogDiffOptions = {
    mode,
    ...(options?.ignoreOwners !== undefined ? { ignoreOwners: options.ignoreOwners } : {}),
    ...(options?.checkFunctionBodies !== undefined
      ? { checkFunctionBodies: options.checkFunctionBodies }
      : {}),
    ...(options?.checkComments !== undefined ? { checkComments: options.checkComments } : {}),
    ...(options?.checkRoleSettings !== undefined
      ? { checkRoleSettings: options.checkRoleSettings }
      : {}),
  };
  const introspectOpts = {
    ...(trackedRoles !== undefined ? { trackedRoles } : {}),
    ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
    ...(allowNonRepeatableSnapshot ? { allowNonRepeatableSnapshot: true } : {}),
  };

  let clusterWarning: "same" | "unknown" | undefined;
  const { refSnap, liveSnap } =
    refSnapshot.kind === "driver"
      ? await (async () => {
          if (liveDriverOrConn === refSnapshot.driver) {
            throw new PgCanonInvariantError(
              "PGCANON_SAME_DATABASE_REFERENCE",
              "Refusing to diff a database driver/connection against itself; comparing a database to itself always reports zero drift.",
              {
                remediation:
                  "Point --ref-url / reference.driver at a separate freshly migrated reference database (ideally on an isolated PostgreSQL 18 cluster).",
              },
            );
          }
          await Promise.all([
            assertPg18Server(liveDriverOrConn),
            assertPg18Server(refSnapshot.driver),
          ]);
          const [liveCluster, refCluster] = await Promise.all([
            readClusterIdentity(liveDriverOrConn),
            readClusterIdentity(refSnapshot.driver),
          ]);
          const clusterCmp = compareClusters(liveCluster, refCluster);
          const sameDbName =
            liveCluster.dbName !== undefined &&
            refCluster.dbName !== undefined &&
            liveCluster.dbName === refCluster.dbName;
          if (clusterCmp === "same") {
            if (sameDbName) {
              throw new PgCanonInvariantError(
                "PGCANON_SAME_DATABASE_REFERENCE",
                `Refusing to diff database "${liveCluster.dbName}" against itself on the same PostgreSQL cluster; comparing a database to itself always reports zero drift.`,
                {
                  remediation:
                    "Point --ref-url at a separate freshly migrated reference database (ideally on an isolated PostgreSQL 18 cluster).",
                },
              );
            }
            clusterWarning = "same";
          } else if (clusterCmp === "unknown") {
            if (sameDbName && !allowSameCluster) {
              throw new PgCanonInvariantError(
                "PGCANON_UNVERIFIED_CLUSTER_ISOLATION",
                `Refusing to diff two connections targeting database name "${liveCluster.dbName}" while cluster isolation cannot be verified (they may resolve to the exact same database).`,
                {
                  remediation:
                    "Grant pg_control_system() visibility or connect over distinguishable clusters; pass allowSameCluster: true (--allow-same-cluster) only when you have independently confirmed distinct clusters.",
                },
              );
            }
            clusterWarning = "unknown";
          }
          const [refSnapshotResult, liveSnapshotResult] = await Promise.all([
            introspectCatalogRaw(refSnapshot.driver, introspectOpts),
            introspectCatalogRaw(liveDriverOrConn, introspectOpts),
          ]);
          return { refSnap: refSnapshotResult, liveSnap: liveSnapshotResult };
        })()
      : await (async () => {
          // Upfront PG 18+ preflight on live before creating any ephemeral reference DB.
          await assertPg18Server(liveDriverOrConn);
          const liveCluster = await readClusterIdentity(liveDriverOrConn);
          const result = await withEphemeralReferenceDb(
            refSnapshot,
            liveCluster,
            allowSameCluster,
            async (refDriver) => {
              const [refSnapshotResult, liveSnapshotResult] = await Promise.all([
                introspectCatalogRaw(refDriver, introspectOpts),
                introspectCatalogRaw(liveDriverOrConn, introspectOpts),
              ]);
              return { refSnap: refSnapshotResult, liveSnap: liveSnapshotResult };
            },
          );
          clusterWarning = result.clusterWarning;
          return result.value;
        })();

  // Merge ignoreSchemas across CLI options and overlay, never hiding kernel helper schema "app".
  const mergedIgnoreSchemas = [
    ...new Set([...optIgnoreSchemas, ...(overlay?.ignoreSchemas ?? [])]),
  ].filter((s) => s !== "app");

  // Build one unified protected-table set combining bootstrap secrets, caller-supplied
  // protectedTables, explicitly declared overlay tables, receipt/system tables, and
  // any descendant partitions so ignoreSchemas / ignoreTables can never hide them.
  const normalizeIgnore = (raw: string): string =>
    raw.includes(".") ? raw : `${defaultSchema}.${raw}`;
  const hasBootstrapSecrets =
    liveSnap.tables.some((t) => t.schema === "app" && t.name === "_scope_secret") ||
    refSnap.tables.some((t) => t.schema === "app" && t.name === "_scope_secret");
  const protectedTables = new Set<string>([
    ...BOOTSTRAP_SECRET_TABLES,
    ...optProtectedTables.map(normalizeIgnore),
  ]);
  if (overlay !== undefined) {
    for (const tableKey of overlay.tables.keys()) {
      protectedTables.add(tableKey);
    }
    if (overlay.spec.receipts !== undefined) {
      protectedTables.add(resolveReceiptStoreSpec(overlay.spec.receipts).table);
    }
  }
  const refKernelSysSchemas = findKernelSystemTableSchemas(refSnap);
  const liveKernelSysSchemas = findKernelSystemTableSchemas(liveSnap);
  const refHasKernelPruners = hasKernelSystemPrunerFunctions(refSnap);
  const liveHasKernelPruners = hasKernelSystemPrunerFunctions(liveSnap);
  const explicitContractObj =
    typeof contractOpt === "object" && contractOpt !== null ? contractOpt : undefined;
  const overlayReceiptSchema = overlay?.spec.receipts?.table?.includes(".")
    ? overlay.spec.receipts.table.split(".")[0]
    : undefined;

  // Always protect kernel-shaped system tables whenever bootstrap secrets exist,
  // regardless of `--no-system-tables`, so ignore flags can never hide tampered
  // `command_receipts` / `system_access_log` tables.
  if (hasBootstrapSecrets) {
    const protectedSysSchemas = new Set<string>([
      ...refKernelSysSchemas,
      ...liveKernelSysSchemas,
      ...(explicitContractObj?.tableSchema !== undefined &&
      explicitContractObj.includeSystemTables !== false
        ? [explicitContractObj.tableSchema]
        : []),
    ]);
    for (const sc of protectedSysSchemas) {
      protectedTables.add(`${sc}.command_receipts`);
      protectedTables.add(`${sc}.system_access_log`);
    }
  }
  let addedPartition = true;
  while (addedPartition) {
    addedPartition = false;
    for (const part of [...refSnap.partitions, ...liveSnap.partitions]) {
      const parentKey = `${part.parentSchema}.${part.parentName}`;
      const partKey = `${part.schema}.${part.name}`;
      if (protectedTables.has(parentKey) && !protectedTables.has(partKey)) {
        protectedTables.add(partKey);
        addedPartition = true;
      }
    }
  }
  const mergedCatalogIgnoreTables = [
    ...new Set([...optIgnoreTables.map(normalizeIgnore), ...(overlay?.ignoreTables ?? [])]),
  ].filter((t) => !protectedTables.has(t));

  const mergedOverlayIgnoreTables = optIgnoreTables
    .map(normalizeIgnore)
    .filter((t) => !protectedTables.has(t));

  const mergedAllowedRoleMembers = [
    ...new Set([...optAllowedRoleMembers, ...(overlay?.spec.allowedRoleMembers ?? [])]),
  ];

  const catalogReport = diffCatalogSnapshots(liveSnap, refSnap, {
    ...diffBaseOptions,
    defaultSchema,
    ignoreSchemas: mergedIgnoreSchemas,
    ignoreTables: mergedCatalogIgnoreTables,
    protectedTables: [...protectedTables],
    ...(mergedAllowedRoleMembers.length > 0
      ? { allowedRoleMembers: mergedAllowedRoleMembers }
      : {}),
  });
  const overlayReport =
    overlay !== undefined
      ? verifyOverlay(liveSnap, overlay, {
          mode,
          ignoreSchemas: mergedIgnoreSchemas,
          ignoreTables: mergedOverlayIgnoreTables,
        })
      : undefined;

  const extraDiagnostics: VerifyDiagnostic[] = [];
  if (clusterWarning === "same") {
    extraDiagnostics.push({
      severity: "warning",
      category: "security",
      code: "SAME_CLUSTER_REFERENCE",
      object: "cluster:system_identifier",
      message:
        refSnapshot.kind === "driver"
          ? "Reference database resides on the same PostgreSQL cluster as the live database; cluster-wide catalogs (pg_roles, pg_auth_members, cluster pg_db_role_setting, pg_parameter_acl) are shared and cannot detect cluster-wide drift"
          : "Reference migrations ran on the same PostgreSQL cluster as the live database; cluster-wide catalogs (pg_roles, pg_auth_members, cluster pg_db_role_setting, pg_parameter_acl) are shared and cannot detect cluster-wide drift",
      remediationSql:
        "-- Run pgcanon diff against a separate ephemeral PostgreSQL 18 cluster in CI/production verification",
    });
  } else if (clusterWarning === "unknown") {
    extraDiagnostics.push({
      severity: "warning",
      category: "security",
      code: "UNVERIFIED_CLUSTER_ISOLATION",
      object: "cluster:system_identifier",
      message:
        refSnapshot.kind === "driver"
          ? "Reference database cluster identity could not be verified against the live cluster (pg_control_system() unavailable); cluster-wide drift detection cannot be confirmed"
          : "Reference migrations ran with allowSameCluster=true while cluster identity probes were unavailable; isolation between live and reference clusters was not verified",
      remediationSql:
        "-- Run pgcanon diff against a separate ephemeral PostgreSQL 18 cluster or verify pg_control_system() access",
    });
  }

  if (liveSnap.roles.length === 0) {
    extraDiagnostics.push({
      severity: "warning",
      category: "security",
      code: "UNMATCHED_TRACKED_ROLES",
      object: "roles:tracked",
      message:
        "None of the tracked PostgreSQL roles exist on the live database, so role privilege matrices were not compared. Pass --tracked-roles / --runtime-roles (or configure overlay.trackedRoles) for custom role names.",
      remediationSql:
        "-- Pass --tracked-roles <role1,role2> --runtime-roles <role1> matching your application roles",
    });
  }

  const liveHasBootstrapSecrets = liveSnap.tables.some(
    (t) => t.schema === "app" && t.name === "_scope_secret",
  );
  const contractWhen =
    typeof contractOpt === "object" && contractOpt !== null
      ? (contractOpt.when ?? "always")
      : contractOpt === "auto"
        ? "auto"
        : contractOpt === true
          ? "always"
          : "never";
  const shouldRunContract =
    contractWhen === "always" || (contractWhen === "auto" && liveHasBootstrapSecrets);
  if (shouldRunContract) {
    const explicitContract =
      typeof contractOpt === "object" && contractOpt !== null ? contractOpt : {};
    const { when: _when, ...contractOpts } = explicitContract;
    // Derive tableSchema & includeSystemTables from unambiguous kernel provenance
    // (both kernel-shaped system tables in the same schema + prune_* functions),
    // never mistaking an unrelated app table like `billing.command_receipts` under
    // `--no-system-tables` for a kernel system table. Fail closed on ambiguity.
    let derivedTableSchema: string;
    let derivedIncludeSystemTables: boolean;
    let ambiguousSystemSchemas: readonly string[] | undefined;

    if (contractOpts.includeSystemTables === false) {
      derivedIncludeSystemTables = false;
      derivedTableSchema = contractOpts.tableSchema ?? overlayReceiptSchema ?? "public";
      const presentKernelSchemas = [
        ...new Set([...refKernelSysSchemas, ...liveKernelSysSchemas]),
      ].sort();
      if (presentKernelSchemas.length > 0 || refHasKernelPruners || liveHasKernelPruners) {
        extraDiagnostics.push({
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
        });
      }
    } else if (contractOpts.tableSchema !== undefined) {
      derivedTableSchema = contractOpts.tableSchema;
      derivedIncludeSystemTables =
        contractOpts.includeSystemTables ??
        (refHasKernelPruners || refKernelSysSchemas.includes(contractOpts.tableSchema));
    } else if (refKernelSysSchemas.length === 1 && refKernelSysSchemas[0] !== undefined) {
      derivedTableSchema = refKernelSysSchemas[0];
      derivedIncludeSystemTables = contractOpts.includeSystemTables ?? true;
    } else if (refKernelSysSchemas.length > 1) {
      if (
        overlayReceiptSchema !== undefined &&
        refKernelSysSchemas.includes(overlayReceiptSchema)
      ) {
        derivedTableSchema = overlayReceiptSchema;
        derivedIncludeSystemTables = contractOpts.includeSystemTables ?? true;
      } else {
        ambiguousSystemSchemas = refKernelSysSchemas;
        derivedTableSchema = "public";
        derivedIncludeSystemTables = false;
      }
    } else {
      derivedTableSchema = overlayReceiptSchema ?? "public";
      derivedIncludeSystemTables = contractOpts.includeSystemTables ?? refHasKernelPruners;
    }

    if (ambiguousSystemSchemas !== undefined) {
      extraDiagnostics.push({
        severity: "error",
        category: "integrity",
        code: "AMBIGUOUS_KERNEL_SYSTEM_TABLE_SCHEMA",
        object: `schemas:${ambiguousSystemSchemas.join(",")}`,
        message: `Multiple schemas contain kernel-shaped command_receipts & system_access_log tables (${ambiguousSystemSchemas.join(", ")}); specify --table-schema / checkRuntimeContract.tableSchema explicitly`,
        remediationSql: `-- Re-run with --table-schema <schema> (or --no-system-tables if system tables are disabled)`,
      });
    }

    const contractAllowedMembers = [
      ...new Set([...(contractOpts.allowedRoleMembers ?? []), ...mergedAllowedRoleMembers]),
    ];
    const effectiveAllowNonRepeatable =
      contractOpts.allowNonRepeatableSnapshot ?? allowNonRepeatableSnapshotOpt;
    const contractReport = await verifyRuntimeContract(liveDriverOrConn, {
      ...contractOpts,
      tableSchema: derivedTableSchema,
      includeSystemTables: derivedIncludeSystemTables,
      ...(contractAllowedMembers.length > 0 ? { allowedRoleMembers: contractAllowedMembers } : {}),
      ...(effectiveAllowNonRepeatable !== undefined
        ? { allowNonRepeatableSnapshot: effectiveAllowNonRepeatable }
        : {}),
    });
    extraDiagnostics.push(...contractReport.diagnostics);
  }

  const catalogDiagnostics = sortDiagnostics([...catalogReport.diagnostics, ...extraDiagnostics]);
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
    runtimeContractChecked: shouldRunContract,
  };
}
