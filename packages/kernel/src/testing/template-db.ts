/**
 * Core invariant: Builds one migrated PG 18 template database per run (closing
 * all template sessions before cloning) and creates isolated test databases via
 * `CREATE DATABASE ... STRATEGY FILE_COPY` with per-clone database ACL hygiene.
 */

import { createPgDriver } from "../driver.js";
import { isPgDatabaseError, PgCanonInvariantError } from "../errors.js";
import { buildConnectionUrl } from "./cluster.js";

const VALID_PG_IDENT = /^[a-z_][a-z0-9_]{0,62}$/;

export function assertPgIdentifier(ident: string, label: string): string {
  if (!VALID_PG_IDENT.test(ident)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_IDENT",
      `Invalid PostgreSQL identifier for ${label}: ${JSON.stringify(ident)}`,
    );
  }
  return ident;
}

export interface SqlMigrationStep {
  readonly name: string;
  readonly sql: string;
  /** Role executing this step: `"admin"` (superuser) or `"migrator"`. */
  readonly runAs: "admin" | "migrator";
}

export interface PrepareTemplateOptions {
  readonly adminUrl: string;
  readonly templateName: string;
  readonly migrations: readonly SqlMigrationStep[];
  readonly migratorPassword: string;
  readonly connectRoles: readonly string[];
}

export interface TemplateDatabaseHandle {
  readonly adminUrl: string;
  readonly templateName: string;
  readonly connectRoles: readonly string[];
  drop(): Promise<void>;
}

export interface ClonedDatabaseHandle {
  readonly dbName: string;
  readonly fileCopyMethod: "clone" | "copy";
  urlFor(role: string, password?: string): string;
  drop(): Promise<void>;
}

async function terminateDatabaseConnections(adminUrl: string, dbName: string): Promise<void> {
  const driver = createPgDriver({ connectionString: adminUrl, max: 1 });
  try {
    await driver.query(
      `SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
        WHERE datname = $1::text
          AND pid <> pg_backend_pid()`,
      [dbName],
    );
  } finally {
    await driver.close();
  }
}

async function dropDatabaseForce(adminUrl: string, dbName: string): Promise<void> {
  const safeName = assertPgIdentifier(dbName, "database");
  await terminateDatabaseConnections(adminUrl, safeName);
  const driver = createPgDriver({ connectionString: adminUrl, max: 1 });
  try {
    await driver.query(`DROP DATABASE IF EXISTS "${safeName}"`);
  } finally {
    await driver.close();
  }
}

export async function prepareTemplateDatabase(
  options: PrepareTemplateOptions,
): Promise<TemplateDatabaseHandle> {
  const templateName = assertPgIdentifier(options.templateName, "templateName");
  const connectRoles = options.connectRoles.map((r) => assertPgIdentifier(r, "connectRole"));

  await dropDatabaseForce(options.adminUrl, templateName);

  const adminDriver = createPgDriver({ connectionString: options.adminUrl, max: 1 });
  try {
    await adminDriver.query(`CREATE DATABASE "${templateName}"`);
  } finally {
    await adminDriver.close();
  }

  for (const step of options.migrations) {
    const stepUrl =
      step.runAs === "admin"
        ? buildConnectionUrl(options.adminUrl, { database: templateName })
        : buildConnectionUrl(options.adminUrl, {
            database: templateName,
            user: "migrator",
            password: options.migratorPassword,
          });
    const driver = createPgDriver({ connectionString: stepUrl, max: 1 });
    try {
      await driver.query(step.sql);
    } catch (error) {
      const detail = isPgDatabaseError(error)
        ? ` [${error.code}${error.detail ? `: ${error.detail}` : ""}]`
        : "";
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_FAILED",
        `Migration ${step.name} (as ${step.runAs}) failed${detail}: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    } finally {
      await driver.close();
    }
  }

  // Apply database-level ACLs on template and flush before disconnecting all backends.
  const templateAdminDriver = createPgDriver({
    connectionString: buildConnectionUrl(options.adminUrl, { database: templateName }),
    max: 1,
  });
  try {
    await templateAdminDriver.query(`REVOKE ALL ON DATABASE "${templateName}" FROM PUBLIC`);
    if (connectRoles.length > 0) {
      const roleList = connectRoles.map((r) => `"${r}"`).join(", ");
      await templateAdminDriver.query(`GRANT CONNECT ON DATABASE "${templateName}" TO ${roleList}`);
    }
    await templateAdminDriver.query("CHECKPOINT");
  } finally {
    await templateAdminDriver.close();
  }

  await terminateDatabaseConnections(options.adminUrl, templateName);

  return {
    adminUrl: options.adminUrl,
    templateName,
    connectRoles,
    async drop(): Promise<void> {
      await dropDatabaseForce(options.adminUrl, templateName);
    },
  };
}

export async function cloneTemplateDatabase(
  template: {
    readonly adminUrl: string;
    readonly templateName: string;
    readonly connectRoles: readonly string[];
  },
  dbName: string,
): Promise<ClonedDatabaseHandle> {
  const safeClone = assertPgIdentifier(dbName, "cloneDbName");
  const safeTemplate = assertPgIdentifier(template.templateName, "templateName");
  const connectRoles = template.connectRoles.map((r) => assertPgIdentifier(r, "connectRole"));

  const driver = createPgDriver({ connectionString: template.adminUrl, max: 1 });
  let fileCopyMethod: "clone" | "copy" = "clone";

  try {
    const conn = await driver.connect();
    try {
      // PG 18 `file_copy_method = clone` uses APFS clonefile(2) / Linux reflink when supported.
      try {
        await conn.query("SET file_copy_method = 'clone'");
        await conn.query(
          `CREATE DATABASE "${safeClone}" TEMPLATE "${safeTemplate}" STRATEGY FILE_COPY`,
        );
        fileCopyMethod = "clone";
      } catch (error) {
        // Fallback to FILE_COPY with copy method only if the filesystem rejects reflinks.
        if (isPgDatabaseError(error) && error.code === "0A000") {
          await conn.query("SET file_copy_method = 'copy'");
          await conn.query(
            `CREATE DATABASE "${safeClone}" TEMPLATE "${safeTemplate}" STRATEGY FILE_COPY`,
          );
          fileCopyMethod = "copy";
        } else {
          throw error;
        }
      }

      // Database-level ACLs are per-database and must be enforced on every clone.
      await conn.query(`REVOKE ALL ON DATABASE "${safeClone}" FROM PUBLIC`);
      if (connectRoles.length > 0) {
        const roleList = connectRoles.map((r) => `"${r}"`).join(", ");
        await conn.query(`GRANT CONNECT ON DATABASE "${safeClone}" TO ${roleList}`);
      }
    } finally {
      conn.release();
    }
  } finally {
    await driver.close();
  }

  return {
    dbName: safeClone,
    fileCopyMethod,
    urlFor(role: string, password?: string): string {
      return buildConnectionUrl(
        template.adminUrl,
        password === undefined
          ? { database: safeClone, user: role }
          : { database: safeClone, user: role, password },
      );
    },
    async drop(): Promise<void> {
      await dropDatabaseForce(template.adminUrl, safeClone);
    },
  };
}
