/**
 * Core invariant: Thin I/O wrapper verifying a live PostgreSQL 15+ database
 * against either an already-migrated reference connection/pool or an ephemeral
 * reference database freshly created from ordered SQL migrations and always
 * dropped even while in use in `finally`. Zero imports from `@pgcanon/pgtest`
 * or `@pgcanon/kernel`.
 *
 * Runs live catalog introspection and live `verifyRuntimeContract` inside ONE
 * `REPEATABLE READ READ ONLY` transaction so both checks observe the same
 * MVCC snapshot, uses `Promise.allSettled` for concurrent branch cleanup, and
 * only exempts bootstrap system tables in `verifyOverlay` when
 * `verifyRuntimeContract` verified that exact schema.
 */

import { randomUUID } from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import {
  createPgDriver,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgConnection,
  type PgDriver,
  type SqlMigrationStep,
  type VerifyDiagnostic,
  type VerifyMode,
} from "@pgcanon/core";
import {
  assertSamePgMajor,
  assertSqlIdentifier,
  BOOTSTRAP_SECRET_TABLES,
  dropDatabaseIfExists,
  type PgServerCapabilities,
  readPgCapabilities,
  replayMigrations,
  resolveReceiptStoreSpec,
  rewritePgConnectionString,
  safeReleaseConnection,
  snapshotMigrationSteps,
  terminateDatabaseSessions,
} from "@pgcanon/core/internal";
import {
  type CatalogDiffOptions,
  type CatalogDiffReport,
  diffCatalogSnapshots,
} from "./catalog-diff.js";
import { normalizeTableSet } from "./catalog-diff-helpers.js";
import {
  assertSupportedPgServer,
  FALLBACK_RUNTIME_ROLES,
  FALLBACK_TRACKED_ROLES,
  introspectWithFactsOnConn,
  withCatalogSession,
} from "./catalog-introspect-raw.js";
import { collectDescendantRelations } from "./catalog-relations.js";
import {
  assertVerifyMode,
  type CatalogSnapshot,
  finishDiagnostics,
  qualifiedName,
  quoteIdent,
} from "./catalog-types.js";
import { type RolesToCompare, readDatabaseRoles, rolesToCompare } from "./diff-roles.js";
import { type SemanticOverlay, verifyOverlay } from "./overlay.js";
import {
  type VerifyRuntimeContractOptions,
  type VerifyRuntimeContractReport,
  verifyRuntimeContractOnConn,
} from "./runtime-contract.js";
import {
  type ResolvedBootstrapSystemTables,
  resolveBootstrapSystemTables,
} from "./system-tables.js";

export type ReferenceSource =
  | { readonly kind: "driver"; readonly driver: PgDriver | PgConnection }
  | {
      readonly kind: "migrations";
      readonly adminUrl: string;
      readonly migrations: readonly SqlMigrationStep[];
      readonly migratorPassword?: string | undefined;
      readonly connectRoles?: readonly string[] | undefined;
    };

export type RuntimeContractMode = "auto" | "always" | "never";

export type VerifyRuntimeContractOption =
  | RuntimeContractMode
  | (Omit<VerifyRuntimeContractOptions, "allowNonRepeatableSnapshot"> & {
      /** `"always"` (default for options objects) or `"auto"` (run only when `app._scope_secret` exists). */
      readonly when?: "always" | "auto" | undefined;
    });

export interface VerifyAgainstReferenceOptions extends CatalogDiffOptions {
  readonly overlay?: SemanticOverlay | undefined;
  /**
   * Roles whose flags, memberships and privileges are compared. Default: pgcanon's own role names,
   * and every role that holds a grant or owns something in the compared schemas, or can act as one
   * that does.
   */
  readonly trackedRoles?: readonly string[] | undefined;
  /**
   * The tracked roles that use the database rather than own it. Default: `app_web`, `app_worker`
   * and, for the catalog comparison, each role found as above that is not an owner. Overlay
   * checks hold runtime roles to stricter rules, so they apply only to the names given here or in
   * the overlay, or to `app_web` and `app_worker`.
   */
  readonly runtimeRoles?: readonly string[] | undefined;
  /** Allows replaying migrations onto the same (or unverified) PG cluster as `live` (emits a security warning). */
  readonly allowSameCluster?: boolean | undefined;
  /**
   * Controls live runtime bootstrap contract verification (`verifyRuntimeContract`).
   * Defaults to `"auto"` (runs whenever `app._scope_secret` exists in the live snapshot,
   * matching `pgcanon diff`). Pass `"always"` to require bootstrap, `"never"` to skip, or
   * a `VerifyRuntimeContractOptions` object (with optional `when: "always" | "auto"`).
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

const FLYWAY_PREFIX_RE = /^V\d+(?:[._]\d+)*__/i;
const DBMATE_DOWN_RE = /^\s*--\s*migrate:down\b/im;

/**
 * Runs two concurrent async branches with `Promise.allSettled` so if one fails,
 * the sibling branch ALWAYS finishes its transaction `ROLLBACK`/cleanup before
 * rethrowing the primary error (preventing leaked open read-only transactions
 * on borrowed `PgConnection` handles).
 */
async function runConcurrentPair<A, B>(
  first: () => Promise<A>,
  second: () => Promise<B>,
): Promise<readonly [A, B]> {
  const [r1, r2] = await Promise.allSettled([first(), second()]);
  if (r1.status === "rejected") {
    throw r1.reason;
  }
  if (r2.status === "rejected") {
    throw r2.reason;
  }
  return [r1.value, r2.value];
}

/**
 * Loads all top-level `*.sql` files inside `dirPath`, ordered lexicographically.
 * Fails closed on migration-tool layouts that cannot be replayed safely by flat
 * lexicographic order (`*.down.sql`, Flyway `V<n>__`, Prisma nested `migration.sql`,
 * or dbmate `-- migrate:down` markers) — use `--ref-url` with your native migrator.
 */
export async function loadSqlMigrationsFromDir(
  dirPath: string,
): Promise<readonly SqlMigrationStep[]> {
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
              "Fix or remove the broken symlink, or run your migration tool against a fresh same-major PostgreSQL database and pass --ref-url.",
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
              "Ensure directory permissions allow inspection, or run your migration tool against a fresh same-major PostgreSQL database and pass --ref-url.",
          },
        );
      }
      if (subEntries.includes("migration.sql")) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
          `Detected nested migration directory "${entry.name}/migration.sql" in ${dirPath}. Flat SQL loading does not replay nested tool layouts.`,
          {
            remediation:
              "Run your migration tool (e.g. Prisma) against a fresh same-major PostgreSQL reference database and pass --ref-url <REF_URL>.",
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
            "Run your migration tool (e.g. golang-migrate) against a fresh same-major PostgreSQL reference database and pass --ref-url <REF_URL>.",
        },
      );
    }
    if (FLYWAY_PREFIX_RE.test(name)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNSUPPORTED_MIGRATION_LAYOUT",
        `Detected Flyway version-prefixed migration "${name}" in ${dirPath}. Lexicographic ordering sorts V10__ before V2__.`,
        {
          remediation:
            "Run Flyway against a fresh same-major PostgreSQL reference database and pass --ref-url <REF_URL>.",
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
              "Run dbmate against a fresh same-major PostgreSQL reference database and pass --ref-url <REF_URL>.",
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

async function withEphemeralReferenceDb<T>(
  source: Extract<ReferenceSource, { readonly kind: "migrations" }>,
  liveCluster: ClusterIdentity,
  liveVersionNum: number,
  allowSameCluster: boolean,
  fn: (refDriver: PgDriver) => Promise<T>,
): Promise<{ readonly value: T; readonly clusterWarning?: "same" | "unknown" | undefined }> {
  const dbName = `pgc_ref_${process.pid}_${randomUUID().replaceAll("-", "")}`;
  const connectRoles = (source.connectRoles ?? []).map((r) =>
    assertSqlIdentifier(r, "connectRole"),
  );
  const migrations = snapshotMigrationSteps(source.migrations);
  const adminDriver = createPgDriver({
    connectionString: source.adminUrl,
    max: 1,
    applicationName: "pgcanon-ref-admin",
  });
  let createOutcome: "absent" | "unanswered" | "created" = "absent";
  let clusterWarning: "same" | "unknown" | undefined;
  let hasPrimaryError = false;
  let hasCleanupError = false;
  let cleanupError: unknown;
  let result!: T;
  let primaryError: unknown;
  try {
    assertSamePgMajor(liveVersionNum, await assertSupportedPgServer(adminDriver));

    const adminCluster = await readClusterIdentity(adminDriver);
    const relation = compareClusters(liveCluster, adminCluster);
    if (relation === "same") {
      if (!allowSameCluster) {
        throw new PgCanonInvariantError(
          "PGCANON_SAME_CLUSTER_REFERENCE",
          "Refusing to replay migrations onto the same PostgreSQL cluster as the live database: cluster-wide roles, passwords, GUCs, and ACLs can be mutated and cluster-wide drift is masked. Run against a separate ephemeral cluster on the same PostgreSQL major, or pass allowSameCluster: true / --allow-same-cluster only for disposable dev/CI clusters.",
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

    // A session lock lets cleanup wait for CREATE to finish if a client
    // timeout or transport loss races the server's commit. Never replay CREATE.
    const creator = await adminDriver.connect();
    try {
      await creator.query(
        "SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtextextended($1::text, 0))",
        [dbName],
      );
      createOutcome = "unanswered";
      try {
        await creator.query(`CREATE DATABASE "${dbName}"`);
        createOutcome = "created";
      } catch (error) {
        if (isPgDatabaseError(error)) createOutcome = "absent";
        throw error;
      }
    } finally {
      safeReleaseConnection(creator, true);
    }

    await replayMigrations({
      adminUrl: source.adminUrl,
      database: dbName,
      migrations,
      migratorPassword: source.migratorPassword,
      connectRoles,
    });

    const refDriver = createPgDriver({
      connectionString: rewritePgConnectionString(source.adminUrl, { database: dbName }),
      max: 1,
      applicationName: "pgcanon-ref-introspect",
    });
    try {
      result = await fn(refDriver);
    } finally {
      await refDriver.close();
    }
  } catch (err) {
    hasPrimaryError = true;
    primaryError = err;
  } finally {
    if (createOutcome !== "absent") {
      try {
        if (createOutcome === "unanswered") {
          // This name is generated privately for this call. A new lease can
          // safely remove it once the creator no longer holds the lock.
          await adminDriver.query(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
            [dbName],
          );
        }
        await terminateDatabaseSessions(adminDriver, dbName).catch(() => {});
        await dropDatabaseIfExists(adminDriver, dbName);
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
  if (createOutcome === "unanswered" && hasCleanupError) {
    throw new PgCanonInvariantError(
      "PGCANON_REFERENCE_CREATE_OUTCOME_UNKNOWN",
      `CREATE DATABASE "${dbName}" received no answer and cleanup failed: ${cleanupError instanceof Error ? cleanupError.message : String(cleanupError)}`,
      {
        cause: primaryError,
        remediation: `Check for the ephemeral reference database "${dbName}" before retrying.`,
      },
    );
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

/**
 * Verifies a live database against a same-major reference database (or ordered SQL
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
  const rawContractOpt: unknown = options?.checkRuntimeContract ?? "auto";
  let contractWhen: RuntimeContractMode;
  let explicitContractObj:
    | (Omit<VerifyRuntimeContractOptions, "allowNonRepeatableSnapshot"> & {
        readonly when?: "always" | "auto" | undefined;
      })
    | undefined;
  if (rawContractOpt === "auto" || rawContractOpt === "always" || rawContractOpt === "never") {
    contractWhen = rawContractOpt;
  } else if (
    typeof rawContractOpt === "object" &&
    rawContractOpt !== null &&
    !Array.isArray(rawContractOpt)
  ) {
    const obj = rawContractOpt as Omit<
      VerifyRuntimeContractOptions,
      "allowNonRepeatableSnapshot"
    > & {
      readonly when?: unknown;
    };
    const when = obj.when ?? "always";
    if (when !== "auto" && when !== "always") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_RUNTIME_CONTRACT_MODE",
        `Invalid checkRuntimeContract.when ${JSON.stringify(when)}; expected "auto" or "always"`,
        {
          remediation:
            'Pass checkRuntimeContract: "auto" | "always" | "never", or an options object with when: "auto" | "always".',
        },
      );
    }
    contractWhen = when;
    explicitContractObj = {
      ...obj,
      when,
      ...(obj.allowedRoleMembers !== undefined
        ? { allowedRoleMembers: [...obj.allowedRoleMembers] }
        : {}),
    };
  } else {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RUNTIME_CONTRACT_MODE",
      `Invalid checkRuntimeContract option ${JSON.stringify(rawContractOpt)}; expected "auto", "always", "never", or a contract options object`,
      {
        remediation:
          'Pass checkRuntimeContract: "auto" (default), "always", "never", or a VerifyRuntimeContractOptions object.',
      },
    );
  }
  const diffBaseOptions: CatalogDiffOptions = {
    mode,
    ...(trackedRoles !== undefined ? { restrictToTrackedRoles: true } : {}),
    ...(options?.ignoreOwners !== undefined ? { ignoreOwners: options.ignoreOwners } : {}),
    ...(options?.checkFunctionBodies !== undefined
      ? { checkFunctionBodies: options.checkFunctionBodies }
      : {}),
    ...(options?.checkComments !== undefined ? { checkComments: options.checkComments } : {}),
    ...(options?.checkRoleSettings !== undefined
      ? { checkRoleSettings: options.checkRoleSettings }
      : {}),
  };
  const overlayRuntimeRoles = runtimeRoles ?? FALLBACK_RUNTIME_ROLES;
  const mergedAllowedRoleMembers = [
    ...new Set([...optAllowedRoleMembers, ...(overlay?.spec.allowedRoleMembers ?? [])]),
  ];
  const overlayReceiptSchema = overlay?.spec.receipts?.table?.includes(".")
    ? overlay.spec.receipts.table.split(".")[0]
    : undefined;

  // Merge ignoreSchemas across CLI options and overlay, never hiding kernel helper schema "app".
  const mergedIgnoreSchemas = [
    ...new Set([...optIgnoreSchemas, ...(overlay?.ignoreSchemas ?? [])]),
  ].filter((s) => s !== "app");
  const ignoredTables = normalizeTableSet(optIgnoreTables, defaultSchema);
  const sessionOptions = allowNonRepeatableSnapshot
    ? { allowNonRepeatableSnapshot: true }
    : undefined;

  /** One side's open catalog session connection with the capabilities read on it. */
  interface CatalogSide {
    readonly conn: PgConnection;
    readonly caps: PgServerCapabilities;
  }

  /** The roles that matter to either database; none when the caller named the tracked roles. */
  const findRoles = async (live: CatalogSide, ref: CatalogSide): Promise<RolesToCompare> => {
    if (trackedRoles !== undefined) {
      return { tracked: [], runtime: [], onlyLive: [], onlyReference: [] };
    }
    const ignoreSchemaSet = new Set(mergedIgnoreSchemas);
    const ignoreTableSet = new Set([...ignoredTables, ...(overlay?.ignoreTables ?? [])]);
    const read = (side: CatalogSide) =>
      readDatabaseRoles(side.conn, side.caps, ignoreSchemaSet, ignoreTableSet);
    const [referenceRoles, liveRoles] = await runConcurrentPair(
      () => read(ref),
      () => read(live),
    );
    return rolesToCompare(liveRoles, referenceRoles, new Set(mergedAllowedRoleMembers));
  };

  interface CollectedSnapshotsAndContract {
    readonly foundRoles: RolesToCompare;
    readonly refSnap: CatalogSnapshot;
    readonly liveSnap: CatalogSnapshot;
    readonly shouldRunContract: boolean;
    readonly sysTables: ResolvedBootstrapSystemTables;
    readonly contractReport?: VerifyRuntimeContractReport | undefined;
  }

  /**
   * Opens ONE live and ONE reference `REPEATABLE READ READ ONLY` catalog session (the reference
   * nested inside the live one) and does all of each side's reading there: role discovery and
   * introspection (concurrently across the two sides) and, when enabled,
   * `verifyRuntimeContractOnConn` on the live side. Each side therefore inspects one coherent
   * MVCC snapshot, and capabilities and role facts are read once per session connection.
   */
  const collectAgainstRef = async (
    refDriverOrConn: PgDriver | PgConnection,
  ): Promise<CollectedSnapshotsAndContract> =>
    withCatalogSession(
      liveDriverOrConn,
      (liveConn) =>
        withCatalogSession(
          refDriverOrConn,
          async (refConn) => {
            const [refCaps, liveCaps] = await runConcurrentPair(
              () => readPgCapabilities(refConn),
              () => readPgCapabilities(liveConn),
            );
            const live: CatalogSide = { conn: liveConn, caps: liveCaps };
            const ref: CatalogSide = { conn: refConn, caps: refCaps };
            // Both sides must be read for the same roles, so these are settled first.
            const foundRoles = await findRoles(live, ref);
            const runtime = [
              ...new Set(runtimeRoles ?? [...FALLBACK_RUNTIME_ROLES, ...foundRoles.runtime]),
            ];
            const tracked = [
              ...new Set([
                ...(trackedRoles ?? [...FALLBACK_TRACKED_ROLES, ...foundRoles.tracked]),
                ...runtime,
              ]),
            ];
            const [refRead, liveRead] = await runConcurrentPair(
              () => introspectWithFactsOnConn(refConn, tracked, runtime, refCaps),
              () => introspectWithFactsOnConn(liveConn, tracked, runtime, liveCaps),
            );
            const refSnap = refRead.snapshot;
            const liveSnap = liveRead.snapshot;
            const liveHasBootstrapSecrets = liveSnap.tables.some(
              (t) => t.schema === "app" && t.name === "_scope_secret",
            );
            const shouldRunContract =
              contractWhen === "always" || (contractWhen === "auto" && liveHasBootstrapSecrets);
            const sysTables = resolveBootstrapSystemTables({
              refSnap,
              liveSnap,
              overlayReceiptSchema,
              explicitTableSchema: explicitContractObj?.tableSchema,
              explicitIncludeSystemTables: explicitContractObj?.includeSystemTables,
            });
            let contractReport: VerifyRuntimeContractReport | undefined;
            if (shouldRunContract) {
              const { when: _when, ...contractOpts } = explicitContractObj ?? {};
              const contractAllowedMembers = [
                ...new Set([
                  ...(contractOpts.allowedRoleMembers ?? []),
                  ...mergedAllowedRoleMembers,
                ]),
              ];
              contractReport = await verifyRuntimeContractOnConn(
                liveConn,
                {
                  ...contractOpts,
                  tableSchema: sysTables.derivedTableSchema,
                  includeSystemTables: sysTables.derivedIncludeSystemTables,
                  ...(contractAllowedMembers.length > 0
                    ? { allowedRoleMembers: contractAllowedMembers }
                    : {}),
                },
                {
                  caps: liveCaps,
                  // Role facts are reusable only when introspection read them in the same
                  // REPEATABLE READ snapshot the contract would otherwise query.
                  ...(allowNonRepeatableSnapshot ? {} : { roleFacts: liveRead.facts }),
                },
              );
            }
            return { foundRoles, refSnap, liveSnap, shouldRunContract, sysTables, contractReport };
          },
          sessionOptions,
        ),
      sessionOptions,
    );

  let clusterWarning: "same" | "unknown" | undefined;
  const collected: CollectedSnapshotsAndContract =
    refSnapshot.kind === "driver"
      ? await (async () => {
          if (liveDriverOrConn === refSnapshot.driver) {
            throw new PgCanonInvariantError(
              "PGCANON_SAME_DATABASE_REFERENCE",
              "Refusing to diff a database driver/connection against itself; comparing a database to itself always reports zero drift.",
              {
                remediation:
                  "Point --ref-url / reference.driver at a separate freshly migrated reference database (ideally on an isolated cluster on the same PostgreSQL major).",
              },
            );
          }
          const [liveCluster, refCluster] = await runConcurrentPair(
            () => readClusterIdentity(liveDriverOrConn),
            () => readClusterIdentity(refSnapshot.driver),
          );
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
                    "Point --ref-url at a separate freshly migrated reference database (ideally on an isolated cluster on the same PostgreSQL major).",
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
          const [liveVersionNum, refVersionNum] = await runConcurrentPair(
            () => assertSupportedPgServer(liveDriverOrConn),
            () => assertSupportedPgServer(refSnapshot.driver),
          );
          assertSamePgMajor(liveVersionNum, refVersionNum);
          return await collectAgainstRef(refSnapshot.driver);
        })()
      : await (async () => {
          // Upfront version preflight on live before creating any ephemeral reference DB.
          const liveVersionNum = await assertSupportedPgServer(liveDriverOrConn);
          const liveCluster = await readClusterIdentity(liveDriverOrConn);
          const result = await withEphemeralReferenceDb(
            refSnapshot,
            liveCluster,
            liveVersionNum,
            allowSameCluster,
            (refDriver) => collectAgainstRef(refDriver),
          );
          clusterWarning = result.clusterWarning;
          return result.value;
        })();

  const { foundRoles, refSnap, liveSnap, shouldRunContract, sysTables, contractReport } = collected;

  // Build one unified protected-table set combining bootstrap secrets, caller-supplied
  // protectedTables, explicitly declared overlay tables, receipt/system tables, and
  // any descendant partitions (via shared O(V + E) BFS) so ignore lists never hide them.
  const hasBootstrapSecrets =
    liveSnap.tables.some((t) => t.schema === "app" && t.name === "_scope_secret") ||
    refSnap.tables.some((t) => t.schema === "app" && t.name === "_scope_secret");
  const baseProtectedTables = new Set<string>([
    ...BOOTSTRAP_SECRET_TABLES,
    ...normalizeTableSet(optProtectedTables, defaultSchema),
  ]);
  if (overlay !== undefined) {
    for (const tableKey of overlay.tables.keys()) {
      baseProtectedTables.add(tableKey);
    }
    if (overlay.spec.receipts !== undefined) {
      baseProtectedTables.add(resolveReceiptStoreSpec(overlay.spec.receipts).table);
    }
  }
  if (hasBootstrapSecrets) {
    const protectedSysSchemas = new Set<string>([
      ...sysTables.refKernelSysSchemas,
      ...sysTables.liveKernelSysSchemas,
      ...(explicitContractObj?.tableSchema !== undefined &&
      explicitContractObj.includeSystemTables !== false
        ? [explicitContractObj.tableSchema]
        : []),
    ]);
    for (const sc of protectedSysSchemas) {
      baseProtectedTables.add(qualifiedName(sc, "command_receipts"));
      baseProtectedTables.add(qualifiedName(sc, "system_access_log"));
    }
  }
  const protectedTables = collectDescendantRelations(baseProtectedTables, [
    ...refSnap.partitions,
    ...liveSnap.partitions,
  ]);
  const mergedCatalogIgnoreTables = [
    ...new Set([...ignoredTables, ...(overlay?.ignoreTables ?? [])]),
  ].filter((t) => !protectedTables.has(t));

  const mergedOverlayIgnoreTables = [...ignoredTables].filter((t) => !protectedTables.has(t));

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

  // ONLY exempt the exact bootstrap system-table schema when `verifyRuntimeContract`
  // SUCCEEDED with zero errors and verified `command_receipts` and `system_access_log`.
  const verifiedSystemTableSchema =
    shouldRunContract &&
    sysTables.ambiguousDiagnostic === undefined &&
    sysTables.conflictDiagnostic === undefined
      ? contractReport?.verifiedSystemTableSchema
      : undefined;

  const overlayReport =
    overlay !== undefined
      ? verifyOverlay(
          {
            ...liveSnap,
            runtimeRoles: liveSnap.runtimeRoles.filter((r) => overlayRuntimeRoles.includes(r)),
          },
          overlay,
          {
            mode,
            ignoreSchemas: mergedIgnoreSchemas,
            ignoreTables: mergedOverlayIgnoreTables,
            ...(verifiedSystemTableSchema !== undefined ? { verifiedSystemTableSchema } : {}),
          },
        )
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
        "-- Run pgcanon diff against a separate ephemeral cluster on the same PostgreSQL major in CI/production verification",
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
        "-- Run pgcanon diff against a separate ephemeral cluster on the same PostgreSQL major or verify pg_control_system() access",
    });
  }

  const alreadyCompared = new Set([...liveSnap.roles, ...refSnap.roles].map((r) => r.name));
  for (const role of foundRoles.onlyLive.filter((name) => !alreadyCompared.has(name))) {
    extraDiagnostics.push({
      severity: "error",
      category: "security",
      code: "EXTRA_ROLE",
      object: `role:${role}`,
      message: `Role "${role}" holds grants in the live database but does not exist on the reference server`,
      remediationSql: `-- Review and remove unexpected role ${quoteIdent(role)} or declare it in migrations`,
    });
  }
  for (const role of foundRoles.onlyReference.filter((name) => !alreadyCompared.has(name))) {
    extraDiagnostics.push({
      severity: "error",
      category: "security",
      code: "MISSING_ROLE",
      object: `role:${role}`,
      message: `Role "${role}" holds grants in the reference database but does not exist on the live server`,
      remediationSql: `-- Create role ${quoteIdent(role)} and restore its grants from the reference migrations`,
    });
  }

  const unknownRoles = [...new Set([...(trackedRoles ?? []), ...(runtimeRoles ?? [])])].filter(
    (name) => !alreadyCompared.has(name),
  );
  for (const role of unknownRoles) {
    extraDiagnostics.push({
      severity: "error",
      category: "security",
      code: "UNKNOWN_ROLE",
      object: `role:${role}`,
      message: `Role "${role}" was named for comparison but exists on neither server, so nothing about it was compared`,
      remediationSql: `-- Correct or remove ${quoteIdent(role)} in --tracked-roles / --runtime-roles or the overlay`,
    });
  }
  if (liveSnap.roles.length === 0 && unknownRoles.length === 0) {
    extraDiagnostics.push({
      severity: "warning",
      category: "security",
      code: "UNMATCHED_TRACKED_ROLES",
      object: "roles:tracked",
      message:
        "No role was compared: apart from superusers and the hosting provider's own roles, none that exists on both servers holds a grant or owns anything in the compared schemas",
      remediationSql:
        "-- Give the application a role of its own, or pass --tracked-roles <role1,role2> --runtime-roles <role1>",
    });
  }

  if (shouldRunContract) {
    if (sysTables.conflictDiagnostic !== undefined) {
      extraDiagnostics.push(sysTables.conflictDiagnostic);
    }
    if (sysTables.ambiguousDiagnostic !== undefined) {
      extraDiagnostics.push(sysTables.ambiguousDiagnostic);
    }
    if (contractReport !== undefined) {
      extraDiagnostics.push(...contractReport.diagnostics);
    }
  }

  const catalogDiagnostics = finishDiagnostics([...catalogReport.diagnostics, ...extraDiagnostics]);
  const overlayDiagnostics = overlayReport?.diagnostics ?? [];
  const diagnostics = finishDiagnostics([...catalogDiagnostics, ...overlayDiagnostics]);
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
