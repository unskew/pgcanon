/**
 * Core invariant: Builds one migrated template database per run (closing
 * all template sessions before cloning) and creates isolated test databases via
 * `CREATE DATABASE ... STRATEGY FILE_COPY` with per-clone database ACL hygiene.
 */

import { randomBytes } from "node:crypto";
import {
  createPgDriver,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgLeasedConnection,
  type SqlMigrationStep,
} from "@pgcanon/core";
import {
  assertSqlIdentifier,
  dropDatabaseIfExists,
  formatPgGucSetValue,
  normalizePgConnectionString,
  type PgServerCapabilities,
  quotePgGucName,
  readPgCapabilities,
  replayMigrations,
  safeReleaseConnection,
  snapshotMigrationSteps,
  terminateDatabaseSessions,
} from "@pgcanon/core/internal";
import { buildConnectionUrl, verifyPgServer } from "./cluster.js";

export type { SqlMigrationStep } from "@pgcanon/core";

async function queryDbRoleSettings(
  conn: PgLeasedConnection,
  dbName: string,
): Promise<
  readonly {
    readonly roleOid: string;
    readonly roleName: string | null;
    readonly entry: string;
  }[]
> {
  const res = await conn.query<{
    readonly role_oid: string;
    readonly role_name: string | null;
    readonly entry: string;
  }>(
    `SELECT s.setrole::text AS role_oid,
            CASE WHEN s.setrole = 0 THEN NULL ELSE r.rolname END AS role_name,
            u.entry
       FROM pg_catalog.pg_db_role_setting s
       JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase
       LEFT JOIN pg_catalog.pg_roles r ON r.oid = s.setrole AND s.setrole <> 0
       CROSS JOIN LATERAL unnest(s.setconfig) WITH ORDINALITY AS u(entry, ord)
      WHERE d.datname = $1::text
      ORDER BY s.setrole, u.ord`,
    [dbName],
  );
  return res.rows.map((row) => ({
    roleOid: row.role_oid,
    roleName: row.role_name,
    entry: row.entry,
  }));
}

export interface PrepareTemplateOptions {
  readonly adminUrl: string;
  readonly templateName: string;
  readonly migrations: readonly SqlMigrationStep[];
  /** Required only when at least one migration step specifies `runAs: "migrator"`. */
  readonly migratorPassword?: string | undefined;
  /** Optional roles granted `CONNECT` (when provided & non-empty, `PUBLIC` connect is revoked). */
  readonly connectRoles?: readonly string[] | undefined;
  /**
   * Explicit opt-in to terminate connections and drop a pre-existing database
   * named `templateName` (default `false`: fails closed with `PGCANON_TEMPLATE_EXISTS`
   * so an externally supplied cluster can never lose an unowned database).
   */
  readonly replaceExisting?: boolean | undefined;
  /**
   * Single cluster-wide database used to hold PostgreSQL database-scoped session
   * advisory locks serializing template/clone lifecycle operations (default `"postgres"`).
   * Fails closed (`PGCANON_COORDINATION_DB_UNAVAILABLE`) if inaccessible rather than
   * silently falling back to `template1` or divergent per-caller databases.
   */
  readonly coordinationDatabase?: string | undefined;
}

export interface TemplateDatabaseHandle {
  readonly adminUrl: string;
  readonly templateName: string;
  /** PostgreSQL `pg_database.oid` of the prepared template generation. */
  readonly templateOid: string;
  readonly connectRoles: readonly string[];
  /** Cluster-wide coordination database used for lifecycle advisory locks. */
  readonly coordinationDatabase: string;
  drop(): Promise<void>;
}

export interface ClonedDatabaseHandle {
  readonly dbName: string;
  readonly fileCopyMethod: "clone" | "copy";
  urlFor(role: string, password?: string): string;
  drop(): Promise<void>;
}

function dbLifecycleLockKey(dbName: string): string {
  return `pgcanon:pgtest:db:${dbName}`;
}

const DEFAULT_COORDINATION_DATABASE = "postgres";

/**
 * Connects strictly to one configured cluster coordination database (default
 * `"postgres"`) so PostgreSQL database-scoped advisory locks always serialize
 * every administrator on the same cluster. Never silently falls back to
 * `template1` (which blocks concurrent `CREATE DATABASE`) or divergent per-caller
 * admin databases (which would split advisory locks across databases).
 */
async function connectCoordinationDriver(
  adminUrl: string,
  coordinationDatabase?: string,
): Promise<{
  readonly driver: ReturnType<typeof createPgDriver>;
  readonly conn: PgLeasedConnection;
}> {
  const coordDb = assertSqlIdentifier(
    coordinationDatabase ?? DEFAULT_COORDINATION_DATABASE,
    "coordinationDatabase",
  );
  const coordUrl = buildConnectionUrl(adminUrl, { database: coordDb });
  const driver = createPgDriver({ connectionString: coordUrl, max: 1 });
  try {
    const conn = await driver.connect();
    return { driver, conn };
  } catch (err) {
    await driver.close().catch(() => {});
    const code = isPgDatabaseError(err) ? err.code : undefined;
    if (code === "3D000" || code === "42501") {
      throw new PgCanonInvariantError(
        "PGCANON_COORDINATION_DB_UNAVAILABLE",
        `Cannot connect to pgtest coordination database "${coordDb}" (${code}). PostgreSQL advisory locks are database-scoped, so pgtest refuses to silently fall back to template1 or a caller-local database.`,
        {
          cause: err,
          remediation: `Grant CONNECT on database "${coordDb}" to every test administrator on this cluster, or pass the same explicit coordinationDatabase option to every caller.`,
        },
      );
    }
    throw err;
  }
}

function isSameConnectionUrl(adminUrl: string, coordUrl: string): boolean {
  return new URL(normalizePgConnectionString(adminUrl)).toString() === new URL(coordUrl).toString();
}

/**
 * Serializes lifecycle operations across one or more database names on the same
 * PostgreSQL cluster using a single configured coordination database and
 * lexicographically ordered session advisory locks (preventing lock-order deadlocks).
 */
async function withDbLifecycleLocks<T>(
  adminUrl: string,
  dbNames: readonly string[],
  fn: (conn: PgLeasedConnection, caps: PgServerCapabilities | undefined) => Promise<T>,
  coordinationDatabase?: string,
  options?: { readonly readCapsBeforeLock?: boolean },
): Promise<T> {
  const sortedKeys = [...new Set(dbNames)].sort().map(dbLifecycleLockKey);
  const { driver, conn } = await connectCoordinationDriver(adminUrl, coordinationDatabase);
  const acquired: string[] = [];
  let destroy = false;
  try {
    try {
      const caps =
        options?.readCapsBeforeLock === true ? await readPgCapabilities(conn) : undefined;
      for (const lockKey of sortedKeys) {
        await conn.query(
          "SELECT pg_catalog.pg_advisory_lock(pg_catalog.hashtextextended($1::text, 0))",
          [lockKey],
        );
        acquired.push(lockKey);
      }
      return await fn(conn, caps);
    } catch (err) {
      destroy = true;
      throw err;
    } finally {
      if (!destroy) {
        for (let i = acquired.length - 1; i >= 0; i -= 1) {
          const lockKey = acquired[i];
          if (lockKey === undefined) continue;
          await conn
            .query(
              "SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended($1::text, 0))",
              [lockKey],
            )
            .catch(() => {
              destroy = true;
            });
        }
      }
      safeReleaseConnection(conn, destroy);
    }
  } finally {
    await driver.close().catch(() => {});
  }
}

async function withDbLifecycleLock<T>(
  adminUrl: string,
  dbName: string,
  fn: (conn: PgLeasedConnection, caps: PgServerCapabilities | undefined) => Promise<T>,
  coordinationDatabase?: string,
  options?: { readonly readCapsBeforeLock?: boolean },
): Promise<T> {
  return withDbLifecycleLocks(adminUrl, [dbName], fn, coordinationDatabase, options);
}

async function terminateAndDropOnLockedConn(
  conn: PgLeasedConnection,
  safeName: string,
  expectedOid?: string,
): Promise<void> {
  if (expectedOid !== undefined) {
    const check = await conn.query<{ readonly oid: string }>(
      "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = $1::text",
      [safeName],
    );
    if (check.rows[0]?.oid !== expectedOid) {
      return;
    }
  }
  await terminateDatabaseSessions(conn, safeName);
  await dropDatabaseIfExists(conn, safeName);
}

async function dropDatabaseForce(
  adminUrl: string,
  dbName: string,
  expectedOid?: string,
  coordinationDatabase?: string,
): Promise<void> {
  const safeName = assertSqlIdentifier(dbName, "database");
  await withDbLifecycleLock(
    adminUrl,
    safeName,
    (conn) => terminateAndDropOnLockedConn(conn, safeName, expectedOid),
    coordinationDatabase,
  );
}

const CLONE_FALLBACK_SQLSTATES = new Set(["0A000", "22023", "58P01", "58030"]);
const CLONE_FALLBACK_ROUTINES = new Set(["copy_file", "copydir", "copy_file_clone"]);

/**
 * Identifies PostgreSQL 18 `file_copy_method = 'clone'` failures caused by an
 * unsupported build or filesystem — including Linux `EOPNOTSUPP`/`ENOTSUP` where
 * PostgreSQL's `errcode_for_file_access()` in `copydir.c` maps the OS error to
 * `XX000` (`ERRCODE_INTERNAL_ERROR`) — without blindly retrying unrelated `XX000`
 * server errors.
 */
export function isRecoverableCloneMethodError(error: unknown): boolean {
  if (!isPgDatabaseError(error)) return false;
  if (CLONE_FALLBACK_SQLSTATES.has(error.code ?? "")) {
    return true;
  }
  if (error.code === "XX000") {
    if (error.file === "copydir.c") return true;
    if (error.routine !== undefined && CLONE_FALLBACK_ROUTINES.has(error.routine)) return true;
    if (/could not clone file/i.test(error.message)) return true;
  }
  return false;
}

/**
 * CREATE runs outside a transaction. Reacquiring the same lifecycle lock on
 * a fresh session waits out any outstanding CREATE before inspecting its result.
 * A caller-supplied name alone never proves that we own a database.
 */
async function reconcileUnansweredCreate(
  adminUrl: string,
  coordinationDatabase: string,
  name: string,
  ownership: "template" | "uniqueClone" | "namedClone" | "preexisting",
  cause: unknown,
): Promise<never> {
  const kind = ownership === "template" ? "TEMPLATE" : "CLONE";
  try {
    await withDbLifecycleLock(
      adminUrl,
      name,
      async (fresh) => {
        const check = await fresh.query<{ oid: string; allowed: string }>(
          "SELECT oid::text AS oid, datallowconn::text AS allowed FROM pg_catalog.pg_database WHERE datname = $1::text",
          [name],
        );
        const database = check.rows[0];
        if (database === undefined) return;
        if (
          ownership !== "uniqueClone" &&
          !(ownership === "namedClone" && database.allowed === "false")
        ) {
          throw new Error("ownership could not be confirmed, so the database was left untouched");
        }
        await terminateAndDropOnLockedConn(fresh, name, database.oid);
      },
      coordinationDatabase,
    );
  } catch (error) {
    throw new PgCanonInvariantError(
      `PGCANON_${kind}_CREATE_OUTCOME_UNKNOWN`,
      `CREATE DATABASE "${name}" received no answer and reconciliation failed: ${error instanceof Error ? error.message : String(error)}`,
      {
        cause,
        remediation: `Inspect pg_database for "${name}" and confirm ownership before any cleanup.`,
      },
    );
  }
  throw cause;
}

function createIdempotentDropper(
  adminUrl: string,
  dbName: string,
  expectedOid: string,
  coordinationDatabase: string,
): () => Promise<void> {
  let dropped = false;
  let inFlight: Promise<void> | undefined;
  return async (): Promise<void> => {
    if (dropped) return;
    if (inFlight !== undefined) return inFlight;
    inFlight = dropDatabaseForce(adminUrl, dbName, expectedOid, coordinationDatabase)
      .then(() => {
        dropped = true;
      })
      .finally(() => {
        inFlight = undefined;
      });
    return inFlight;
  };
}

export async function prepareTemplateDatabase(
  options: PrepareTemplateOptions,
): Promise<TemplateDatabaseHandle> {
  // Snapshot ALL caller-owned configuration synchronously before the first `await`
  // so reusing or mutating a shared options object across concurrent invocations
  // can never flip `replaceExisting`, swap `adminUrl`, or alter migration steps mid-flight.
  const adminUrl = options.adminUrl;
  const templateName = assertSqlIdentifier(options.templateName, "templateName");
  const coordinationDatabase = assertSqlIdentifier(
    options.coordinationDatabase ?? DEFAULT_COORDINATION_DATABASE,
    "coordinationDatabase",
  );
  const connectRoles = Object.freeze(
    (options.connectRoles ?? []).map((r) => assertSqlIdentifier(r, "connectRole")),
  );
  const replaceExisting = options.replaceExisting === true;
  const migratorPassword = options.migratorPassword;
  const migrations = snapshotMigrationSteps(options.migrations);

  const coordUrl = buildConnectionUrl(adminUrl, { database: coordinationDatabase });
  const sameEndpoint = isSameConnectionUrl(adminUrl, coordUrl);
  if (!sameEndpoint) {
    await verifyPgServer(adminUrl);
  }

  let templateOid: string | undefined;
  let templateCreatePending = false;

  // Hold the per-database lifecycle lock across the entire creation, OID capture,
  // migration, ACL, and connection-termination flow so concurrent `replaceExisting`
  // callers cannot replace the database mid-migration.
  await withDbLifecycleLock(
    adminUrl,
    templateName,
    async (lockConn) => {
      let created = false;
      try {
        const existing = await lockConn.query<{ readonly exists: string }>(
          "SELECT 1::text AS exists FROM pg_catalog.pg_database WHERE datname = $1::text",
          [templateName],
        );
        if (existing.rows.length > 0) {
          if (!replaceExisting) {
            throw new PgCanonInvariantError(
              "PGCANON_TEMPLATE_EXISTS",
              `Refusing to drop pre-existing database "${templateName}". Use a unique templateName or pass replaceExisting: true explicitly on disposable clusters.`,
            );
          }
          await terminateAndDropOnLockedConn(lockConn, templateName);
        }
        templateCreatePending = true;
        await lockConn.query(`CREATE DATABASE "${templateName}"`);
        templateCreatePending = false;
        created = true;
        const oidRes = await lockConn.query<{ readonly oid: string }>(
          "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = $1::text",
          [templateName],
        );
        const capturedOid = oidRes.rows[0]?.oid;
        if (capturedOid === undefined || capturedOid.length === 0) {
          throw new PgCanonInvariantError(
            "PGCANON_TEMPLATE_OID_MISSING",
            `Created template database "${templateName}" could not be resolved in pg_database`,
          );
        }
        templateOid = capturedOid;

        await replayMigrations({
          adminUrl,
          database: templateName,
          migrations,
          migratorPassword,
          connectRoles,
        });

        const verifyOidRes = await lockConn.query<{ readonly oid: string }>(
          "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = $1::text",
          [templateName],
        );
        if (verifyOidRes.rows[0]?.oid !== templateOid) {
          throw new PgCanonInvariantError(
            "PGCANON_TEMPLATE_OID_CHANGED",
            `Template database "${templateName}" OID changed unexpectedly during setup (expected ${templateOid}, found ${verifyOidRes.rows[0]?.oid ?? "missing"})`,
          );
        }
        await terminateDatabaseSessions(lockConn, templateName);
      } catch (error) {
        if (created) {
          try {
            // Still holding the per-name advisory lock: drop cleanly using our captured OID
            // (or, if OID capture itself failed while still locked, drop the database we just created).
            await terminateAndDropOnLockedConn(lockConn, templateName, templateOid);
          } catch (cleanupErr) {
            throw new PgCanonInvariantError(
              "PGCANON_TEMPLATE_CLEANUP_FAILED",
              `Template setup failed (${error instanceof Error ? error.message : String(error)}) and cleanup of "${templateName}" also failed: ${cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)}`,
              { cause: error },
            );
          }
        }
        throw error;
      }
    },
    coordinationDatabase,
    { readCapsBeforeLock: sameEndpoint },
  ).catch((error: unknown) => {
    if (!templateCreatePending || isPgDatabaseError(error)) throw error;
    return reconcileUnansweredCreate(
      adminUrl,
      coordinationDatabase,
      templateName,
      "template",
      error,
    );
  });

  if (templateOid === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_TEMPLATE_OID_MISSING",
      `Template database "${templateName}" setup completed without capturing database OID`,
    );
  }

  return Object.freeze({
    adminUrl,
    templateName,
    templateOid,
    connectRoles,
    coordinationDatabase,
    drop: createIdempotentDropper(adminUrl, templateName, templateOid, coordinationDatabase),
  });
}

export async function cloneTemplateDatabase(
  template: {
    readonly adminUrl: string;
    readonly templateName: string;
    readonly templateOid?: string | undefined;
    readonly connectRoles?: readonly string[] | undefined;
    readonly coordinationDatabase?: string | undefined;
  },
  dbName: string,
): Promise<ClonedDatabaseHandle> {
  return cloneDatabase(template, assertSqlIdentifier(dbName, "cloneDbName"), false);
}

async function cloneDatabase(
  template: Parameters<typeof cloneTemplateDatabase>[0],
  safeClone: string,
  autoNamed: boolean,
): Promise<ClonedDatabaseHandle> {
  // Snapshot all caller-owned template fields synchronously before the first `await`.
  const adminUrl = template.adminUrl;
  const safeTemplate = assertSqlIdentifier(template.templateName, "templateName");
  const expectedTemplateOid = template.templateOid;
  const coordinationDatabase = assertSqlIdentifier(
    template.coordinationDatabase ?? DEFAULT_COORDINATION_DATABASE,
    "coordinationDatabase",
  );
  const connectRoles = Object.freeze(
    (template.connectRoles ?? []).map((r) => assertSqlIdentifier(r, "connectRole")),
  );

  const coordUrl = buildConnectionUrl(adminUrl, { database: coordinationDatabase });
  const sameEndpoint = isSameConnectionUrl(adminUrl, coordUrl);
  if (!sameEndpoint) {
    await verifyPgServer(adminUrl);
  }

  let fileCopyMethod: "clone" | "copy" = "clone";
  let cloneOid: string | undefined;
  let cloneCreatePending = false;
  let destinationWasAbsent = false;

  // Acquire both source template and destination clone locks in canonical order on the
  // cluster coordination database so the template cannot be replaced between OID check,
  // FILE_COPY cloning, and pg_database.datacl replication.
  await withDbLifecycleLocks(
    adminUrl,
    [safeTemplate, safeClone],
    async (conn, preLockCaps) => {
      let cloneCreated = false;
      try {
        if (expectedTemplateOid !== undefined) {
          const tplCheck = await conn.query<{ readonly oid: string }>(
            "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = $1::text",
            [safeTemplate],
          );
          if (tplCheck.rows[0]?.oid !== expectedTemplateOid) {
            throw new PgCanonInvariantError(
              "PGCANON_TEMPLATE_REPLACED",
              `Template database "${safeTemplate}" was dropped or replaced (expected OID ${expectedTemplateOid}, found ${tplCheck.rows[0]?.oid ?? "missing"})`,
            );
          }
        }
        // A lost duplicate-database error must not make an existing disabled
        // database look like our freshly created, unpublished clone.
        const before = await conn.query(
          "SELECT 1 FROM pg_catalog.pg_database WHERE datname = $1::text",
          [safeClone],
        );
        destinationWasAbsent = before.rows.length === 0;
        const caps = preLockCaps ?? (await readPgCapabilities(conn));
        const createClone = async (method: "clone" | "copy"): Promise<void> => {
          // PG 18+ `file_copy_method = clone` uses APFS clonefile(2) / Linux reflink when
          // supported; older servers have no such setting and always copy.
          if (caps.fileCopyMethod) await conn.query(`SET file_copy_method = '${method}'`);
          cloneCreatePending = true;
          await conn.query(
            `CREATE DATABASE "${safeClone}" TEMPLATE "${safeTemplate}" STRATEGY FILE_COPY ALLOW_CONNECTIONS false`,
          );
          cloneCreatePending = false;
          cloneCreated = true;
          fileCopyMethod = method;
        };
        try {
          await createClone(caps.fileCopyMethod ? "clone" : "copy");
        } catch (error) {
          // Fallback to FILE_COPY with copy method if build or filesystem rejects reflinks
          // (including Linux EOPNOTSUPP mapped by PG `copydir.c` to `XX000`). Confirm clean
          // destination state before re-running `CREATE DATABASE` so we never overwrite an
          // existing database.
          if (!caps.fileCopyMethod || !isRecoverableCloneMethodError(error)) throw error;
          cloneCreatePending = false;
          const destCheck = await conn.query<{ readonly exists_flag: string }>(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = $1::text)::text AS exists_flag",
            [safeClone],
          );
          if (destCheck.rows[0]?.exists_flag === "t" || destCheck.rows[0]?.exists_flag === "true") {
            throw error;
          }
          await createClone("copy");
        }

        const oidRes = await conn.query<{ readonly oid: string }>(
          "SELECT oid::text AS oid FROM pg_catalog.pg_database WHERE datname = $1::text",
          [safeClone],
        );
        const capturedOid = oidRes.rows[0]?.oid;
        if (capturedOid === undefined || capturedOid.length === 0) {
          throw new PgCanonInvariantError(
            "PGCANON_CLONE_OID_MISSING",
            `Cloned database "${safeClone}" could not be resolved in pg_database`,
          );
        }
        cloneOid = capturedOid;

        // `CREATE DATABASE ... TEMPLATE` does NOT copy `pg_database.datacl`; always replay
        // the source template's full explicit database ACL (including migration-level grants
        // such as `CREATE` or `TEMPORARY` for non-superuser roles) onto the clone first,
        // then apply any `connectRoles` connection policy adjustments and verify ACL parity.
        const queryDbAcl = async (targetDb: string) =>
          conn.query<{
            readonly has_explicit_acl: string;
            readonly owner_name: string;
            readonly no_acl_row: string;
            readonly is_public: string;
            readonly is_owner: string;
            readonly grantee_name: string | null;
            readonly privilege_type: string | null;
            readonly is_grantable: string | null;
          }>(
            `SELECT
             (d.datacl IS NOT NULL) AS has_explicit_acl,
             pg_catalog.pg_get_userbyid(d.datdba) AS owner_name,
             (a.grantee IS NULL) AS no_acl_row,
             (a.grantee = 0) AS is_public,
             (a.grantee = d.datdba) AS is_owner,
             CASE WHEN a.grantee = 0 THEN NULL ELSE r.rolname END AS grantee_name,
             a.privilege_type,
             a.is_grantable
           FROM pg_catalog.pg_database d
           LEFT JOIN LATERAL pg_catalog.aclexplode(
             CASE WHEN pg_catalog.array_ndims(d.datacl) = 1 THEN d.datacl ELSE NULL::aclitem[] END
           ) AS a ON true
           LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee AND a.grantee <> 0
           WHERE d.datname = $1::text
           ORDER BY a.grantee NULLS FIRST, a.privilege_type`,
            [targetDb],
          );

        const aclRes = await queryDbAcl(safeTemplate);
        const cloneInitialAclRes = await queryDbAcl(safeClone);
        const cloneOwnerName = cloneInitialAclRes.rows[0]?.owner_name;
        const safeCloneOwnerIdent =
          cloneOwnerName !== undefined ? `"${cloneOwnerName.replace(/"/g, '""')}"` : undefined;
        const hasExplicitAcl = aclRes.rows.some((r) => r.has_explicit_acl === "t");
        if (hasExplicitAcl) {
          await conn.query(`REVOKE ALL ON DATABASE "${safeClone}" FROM PUBLIC`);
          if (safeCloneOwnerIdent !== undefined) {
            await conn.query(`REVOKE ALL ON DATABASE "${safeClone}" FROM ${safeCloneOwnerIdent}`);
          }
          for (const row of aclRes.rows) {
            if (row.no_acl_row === "t") continue;
            if (
              row.privilege_type !== "CONNECT" &&
              row.privilege_type !== "TEMPORARY" &&
              row.privilege_type !== "CREATE"
            ) {
              continue;
            }
            const target =
              row.is_public === "t"
                ? "PUBLIC"
                : row.is_owner === "t" && safeCloneOwnerIdent !== undefined
                  ? safeCloneOwnerIdent
                  : row.grantee_name !== null
                    ? `"${row.grantee_name.replace(/"/g, '""')}"`
                    : undefined;
            if (target === undefined) continue;
            const grantOpt = row.is_grantable === "t" ? " WITH GRANT OPTION" : "";
            await conn.query(
              `GRANT ${row.privilege_type} ON DATABASE "${safeClone}" TO ${target}${grantOpt}`,
            );
          }
        }
        if (connectRoles.length > 0) {
          await conn.query(`REVOKE ALL ON DATABASE "${safeClone}" FROM PUBLIC`);
          const roleList = connectRoles.map((r) => `"${r}"`).join(", ");
          await conn.query(`GRANT CONNECT ON DATABASE "${safeClone}" TO ${roleList}`);
        }
        if (hasExplicitAcl || connectRoles.length > 0) {
          const normalizeAclRows = (
            rows: readonly {
              readonly no_acl_row: string;
              readonly is_public: string;
              readonly is_owner: string;
              readonly grantee_name: string | null;
              readonly privilege_type: string | null;
              readonly is_grantable: string | null;
            }[],
          ): string[] =>
            rows
              .filter(
                (r) =>
                  r.no_acl_row !== "t" &&
                  (r.privilege_type === "CONNECT" ||
                    r.privilege_type === "TEMPORARY" ||
                    r.privilege_type === "CREATE"),
              )
              .map(
                (r) =>
                  `${r.is_public === "t" ? "PUBLIC" : r.is_owner === "t" ? "OWNER" : (r.grantee_name ?? "")}:${r.privilege_type}:${r.is_grantable === "t"}`,
              )
              .sort();
          const cloneAclRes = await queryDbAcl(safeClone);
          const expectedAclSet = new Set(
            hasExplicitAcl
              ? normalizeAclRows(aclRes.rows)
              : ["OWNER:CONNECT:false", "OWNER:CREATE:false", "OWNER:TEMPORARY:false"],
          );
          if (connectRoles.length > 0) {
            for (const entry of [...expectedAclSet]) {
              if (entry.startsWith("PUBLIC:")) expectedAclSet.delete(entry);
            }
            for (const r of connectRoles) {
              const key = r === cloneOwnerName ? "OWNER" : r;
              if (!expectedAclSet.has(`${key}:CONNECT:true`)) {
                expectedAclSet.add(`${key}:CONNECT:false`);
              }
            }
          }
          const actualAcl = normalizeAclRows(cloneAclRes.rows);
          const expectedAcl = [...expectedAclSet].sort();
          const matchedAcl =
            expectedAcl.length === actualAcl.length &&
            expectedAcl.every((val, i) => val === actualAcl[i]);
          if (!matchedAcl) {
            throw new PgCanonInvariantError(
              "PGCANON_CLONE_ACL_FAILED",
              `Clone "${safeClone}" pg_database.datacl failed parity verification against template "${safeTemplate}"`,
            );
          }
        }

        // Database-wide and per-database role settings (`pg_db_role_setting`) are also NOT
        // copied by `CREATE DATABASE ... TEMPLATE`. Replicate every setting from the template
        // onto the clone and verify exact catalog parity before returning the clone handle.
        const templateSettings = await queryDbRoleSettings(conn, safeTemplate);
        if (templateSettings.length > 0) {
          for (const row of templateSettings) {
            const eqIdx = row.entry.indexOf("=");
            if (eqIdx <= 0) {
              throw new PgCanonInvariantError(
                "PGCANON_CLONE_SETTINGS_FAILED",
                `Malformed pg_db_role_setting entry ${JSON.stringify(row.entry)} on template "${safeTemplate}"`,
              );
            }
            const paramName = row.entry.slice(0, eqIdx);
            const rawValue = row.entry.slice(eqIdx + 1);
            const qParam = quotePgGucName(paramName);
            const sqlVal = formatPgGucSetValue(paramName, rawValue);
            if (row.roleOid === "0") {
              await conn.query(`ALTER DATABASE "${safeClone}" SET ${qParam} TO ${sqlVal}`);
            } else {
              if (row.roleName === null) {
                throw new PgCanonInvariantError(
                  "PGCANON_CLONE_SETTINGS_FAILED",
                  `Template "${safeTemplate}" contains pg_db_role_setting entry ${JSON.stringify(row.entry)} for unknown role OID ${row.roleOid}`,
                );
              }
              const qRole = `"${row.roleName.replaceAll('"', '""')}"`;
              await conn.query(
                `ALTER ROLE ${qRole} IN DATABASE "${safeClone}" SET ${qParam} TO ${sqlVal}`,
              );
            }
          }
          const cloneSettings = await queryDbRoleSettings(conn, safeClone);
          const expectedPairs = templateSettings.map((s) => `${s.roleOid}:${s.entry}`).sort();
          const actualPairs = cloneSettings.map((s) => `${s.roleOid}:${s.entry}`).sort();
          const matchedSettings =
            expectedPairs.length === actualPairs.length &&
            expectedPairs.every((v, i) => v === actualPairs[i]);
          if (!matchedSettings) {
            throw new PgCanonInvariantError(
              "PGCANON_CLONE_SETTINGS_MISMATCH",
              `Cloned database "${safeClone}" pg_db_role_setting diverged from template "${safeTemplate}" (expected=[${expectedPairs.join(", ")}], actual=[${actualPairs.join(", ")}])`,
            );
          }
        }

        await conn.query(`ALTER DATABASE "${safeClone}" ALLOW_CONNECTIONS true`);
      } catch (error) {
        if (cloneCreated) {
          try {
            await terminateAndDropOnLockedConn(conn, safeClone, cloneOid);
          } catch (cleanupErr) {
            throw new PgCanonInvariantError(
              "PGCANON_CLONE_CLEANUP_FAILED",
              `Clone setup for "${safeClone}" failed (${error instanceof Error ? error.message : String(error)}) and cleanup drop also failed: ${cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr)}`,
              { cause: error },
            );
          }
        }
        throw error;
      }
    },
    coordinationDatabase,
    { readCapsBeforeLock: true },
  ).catch((error: unknown) => {
    if (!cloneCreatePending || isPgDatabaseError(error)) throw error;
    return reconcileUnansweredCreate(
      adminUrl,
      coordinationDatabase,
      safeClone,
      !destinationWasAbsent ? "preexisting" : autoNamed ? "uniqueClone" : "namedClone",
      error,
    );
  });

  if (cloneOid === undefined) {
    throw new PgCanonInvariantError(
      "PGCANON_CLONE_OID_MISSING",
      `Cloned database "${safeClone}" setup completed without capturing database OID`,
    );
  }

  return Object.freeze({
    dbName: safeClone,
    fileCopyMethod,
    urlFor(role: string, password?: string): string {
      return buildConnectionUrl(
        adminUrl,
        password === undefined
          ? { database: safeClone, user: role }
          : { database: safeClone, user: role, password },
      );
    },
    drop: createIdempotentDropper(adminUrl, safeClone, cloneOid, coordinationDatabase),
  });
}

export interface WithClonedDatabaseOptions {
  /** Optional PostgreSQL database name for the clone (auto-generated uniquely when omitted). */
  readonly name?: string | undefined;
  /** Optional PostgreSQL role to connect as (defaults to the template's admin identity). */
  readonly role?: string | undefined;
  /** Optional password paired with `role`. */
  readonly password?: string | undefined;
  /** Maximum pool size for the managed `PgDriver` (default `4` so 2 connections + observer fit cleanly). */
  readonly max?: number | undefined;
}

export interface ClonedDatabaseContext {
  readonly clone: ClonedDatabaseHandle;
  readonly driver: ReturnType<typeof createPgDriver>;
  readonly connectionString: string;
}

function generateCloneDbName(): string {
  return `pgc_clone_${Date.now().toString(36)}_${randomBytes(4).toString("hex")}`;
}

/**
 * Prepares a migrated PostgreSQL 15+ template database, invokes `fn`, and
 * guarantees `template.drop()` runs in `finally` without masking failures from `fn`.
 */
export async function withTemplateDatabase<T>(
  options: PrepareTemplateOptions,
  fn: (template: TemplateDatabaseHandle) => Promise<T>,
): Promise<T> {
  const template = await prepareTemplateDatabase(options);
  let hasPrimaryError = false;
  try {
    return await fn(template);
  } catch (err) {
    hasPrimaryError = true;
    throw err;
  } finally {
    if (hasPrimaryError) {
      await template.drop().catch(() => {});
    } else {
      await template.drop();
    }
  }
}

/**
 * Clones a template database via `STRATEGY FILE_COPY`, opens a managed `PgDriver`
 * (default `max: 4` so 2 racing connections plus an observer fit cleanly), invokes `fn`,
 * and guarantees both `driver.close()` and `clone.drop()` run cleanly in `finally`.
 * Auto-generates a unique database name when `options.name` is omitted.
 */
export async function withClonedDatabase<T>(
  template: TemplateDatabaseHandle,
  fn: (ctx: ClonedDatabaseContext) => Promise<T>,
): Promise<T>;
export async function withClonedDatabase<T>(
  template: TemplateDatabaseHandle,
  options: WithClonedDatabaseOptions,
  fn: (ctx: ClonedDatabaseContext) => Promise<T>,
): Promise<T>;
export async function withClonedDatabase<T>(
  template: TemplateDatabaseHandle,
  optionsOrFn: WithClonedDatabaseOptions | ((ctx: ClonedDatabaseContext) => Promise<T>),
  maybeFn?: (ctx: ClonedDatabaseContext) => Promise<T>,
): Promise<T> {
  const options = typeof optionsOrFn === "function" ? undefined : optionsOrFn;
  const fn = typeof optionsOrFn === "function" ? optionsOrFn : maybeFn;
  if (typeof fn !== "function") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_ARGUMENT",
      "withClonedDatabase requires a callback function",
    );
  }
  const name = options?.name;
  const dbName =
    name === undefined ? generateCloneDbName() : assertSqlIdentifier(name, "cloneDbName");
  const role = options?.role;
  const password = options?.password;
  const max = options?.max ?? 4;
  const clone = await cloneDatabase(template, dbName, name === undefined);
  let driver: ReturnType<typeof createPgDriver> | undefined;
  let result!: T;
  const teardownErrors: unknown[] = [];
  try {
    const connectionString =
      role !== undefined
        ? clone.urlFor(role, password)
        : buildConnectionUrl(template.adminUrl, { database: clone.dbName });
    driver = createPgDriver({ connectionString, max });
    result = await fn({ clone, driver, connectionString });
  } finally {
    if (driver !== undefined) {
      try {
        await driver.close();
      } catch (err) {
        teardownErrors.push(err);
      }
    }
    try {
      await clone.drop();
    } catch (err) {
      teardownErrors.push(err);
    }
  }
  if (teardownErrors.length > 0) {
    throw teardownErrors[0];
  }
  return result;
}
