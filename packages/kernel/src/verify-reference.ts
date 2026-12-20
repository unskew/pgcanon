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

async function withEphemeralReferenceDb<T>(
  source: Extract<ReferenceSource, { readonly kind: "migrations" }>,
  fn: (refDriver: PgDriver) => Promise<T>,
): Promise<T> {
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
  try {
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
      return await fn(refDriver);
    } finally {
      await refDriver.close();
    }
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
      await adminDriver.query(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`).catch(() => {});
    }
    await adminDriver.close();
  }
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
  const trackedRoles = options?.trackedRoles ?? options?.overlay?.spec.trackedRoles;
  const runtimeRoles = options?.runtimeRoles ?? options?.overlay?.spec.runtimeRoles;
  const introspectOpts = {
    ...(trackedRoles !== undefined ? { trackedRoles } : {}),
    ...(runtimeRoles !== undefined ? { runtimeRoles } : {}),
  };

  const liveSnap = await introspectCatalogRaw(liveDriverOrConn, introspectOpts);
  const refSnap =
    reference.kind === "driver"
      ? await introspectCatalogRaw(reference.driver, introspectOpts)
      : await withEphemeralReferenceDb(reference, (refDriver) =>
          introspectCatalogRaw(refDriver, introspectOpts),
        );

  const catalogReport = diffCatalogSnapshots(liveSnap, refSnap, options);
  const overlayReport =
    options?.overlay !== undefined ? verifyOverlay(liveSnap, options.overlay, { mode }) : undefined;

  const catalogDiagnostics = catalogReport.diagnostics;
  const overlayDiagnostics = overlayReport?.diagnostics ?? [];
  const diagnostics = [...catalogDiagnostics, ...overlayDiagnostics];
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
