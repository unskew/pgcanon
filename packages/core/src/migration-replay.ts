/**
 * Core invariant: Replays SQL migrations into a disposable database, the one way both
 * `@pgcanon/pgtest` (templates) and `@pgcanon/verify` (references) build one.
 */

import { rewritePgConnectionString } from "./conn-url.js";
import { createPgDriver } from "./driver.js";
import {
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonInvariantError,
} from "./errors.js";
import { executeSqlMigrationStep } from "./migration-exec.js";
import type { SqlMigrationStep } from "./shared-types.js";
import { quoteDoubleIdent } from "./sql-ident.js";

export interface ReplayMigrationsOptions {
  /** Any database on the server; every connection is made to `database` instead. */
  readonly adminUrl: string;
  readonly database: string;
  readonly migrations: readonly SqlMigrationStep[];
  /** Password of `migrator`, for steps with `runAs: "migrator"`. */
  readonly migratorPassword?: string | undefined;
  /** When not empty, only these roles (and the owner) may connect to the finished database. */
  readonly connectRoles: readonly string[];
}

const RUN_AS: readonly unknown[] = [undefined, "admin", "migrator"];
const EXECUTION_MODES: readonly unknown[] = [
  undefined,
  "auto",
  "transactional",
  "statement-by-statement",
];

/** Copies caller-owned steps, so later changes to them have no effect, and checks their options. */
export function snapshotMigrationSteps(
  migrations: readonly SqlMigrationStep[],
): readonly SqlMigrationStep[] {
  return Object.freeze(
    migrations.map(({ name, sql, runAs, executionMode }) => {
      for (const [option, value, allowed] of [
        ["runAs", runAs, RUN_AS],
        ["executionMode", executionMode, EXECUTION_MODES],
      ] as const) {
        if (!allowed.includes(value)) {
          throw new PgCanonInvariantError(
            "PGCANON_INVALID_MIGRATION_STEP",
            `Migration ${name} has ${option} ${JSON.stringify(value)}; expected one of ${allowed.filter((v) => v !== undefined).join(", ")}`,
          );
        }
      }
      return Object.freeze({ name, sql, runAs, executionMode });
    }),
  );
}

function migrationFailure(step: SqlMigrationStep, error: unknown): unknown {
  if (
    isPgCanonInvariantError(error) &&
    (error.code === "PGCANON_MIGRATION_UNCOMMITTED_TX" ||
      error.code === "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED")
  ) {
    return error;
  }
  // The executor's own errors (unknown, partially applied) carry the server's as the cause.
  const pgError: unknown = isPgDatabaseError(error)
    ? error
    : (error as { readonly cause?: unknown } | null)?.cause;
  const detail = isPgDatabaseError(pgError)
    ? ` [${pgError.code}${pgError.detail ? `: ${pgError.detail}` : ""}]`
    : "";
  const outcome = isPgCanonCommitUnknownError(error)
    ? `got no conclusive answer${detail}, so whether it committed is unknown`
    : `failed${detail}`;
  return new PgCanonInvariantError(
    "PGCANON_MIGRATION_FAILED",
    `Migration ${step.name} (as ${step.runAs ?? "admin"}) ${outcome}: ${error instanceof Error ? error.message : String(error)}`,
    { cause: error },
  );
}

/**
 * Runs each step on a connection of its own, refuses a database left with prepared
 * transactions, then limits who may connect. The caller owns creating and dropping it.
 */
export async function replayMigrations(options: ReplayMigrationsOptions): Promise<void> {
  const { adminUrl, database, migratorPassword, connectRoles } = options;
  const connect = (login?: { readonly user: string; readonly password?: string }) =>
    createPgDriver({
      connectionString: rewritePgConnectionString(adminUrl, { database, ...login }),
      max: 1,
      applicationName: "pgcanon-migrate",
    });

  for (const step of snapshotMigrationSteps(options.migrations)) {
    const driver = connect(
      step.runAs === "migrator"
        ? {
            user: "migrator",
            ...(migratorPassword !== undefined ? { password: migratorPassword } : {}),
          }
        : undefined,
    );
    try {
      await executeSqlMigrationStep(driver, step);
    } catch (error) {
      throw migrationFailure(step, error);
    } finally {
      await driver.close();
    }
  }

  const admin = connect();
  try {
    // A prepared transaction would also block copying or dropping the database.
    const prepared = await admin.query<{ readonly count: string }>(
      "SELECT count(*)::text AS count FROM pg_catalog.pg_prepared_xacts WHERE database = pg_catalog.current_database()",
    );
    const count = prepared.rows[0]?.count ?? "0";
    if (count !== "0") {
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
        `Database "${database}" still has ${count} unresolved prepared transaction(s) after migrations`,
      );
    }
    if (connectRoles.length > 0) {
      const target = quoteDoubleIdent(database);
      await admin.query(`REVOKE ALL ON DATABASE ${target} FROM PUBLIC`);
      await admin.query(
        `GRANT CONNECT ON DATABASE ${target} TO ${connectRoles.map(quoteDoubleIdent).join(", ")}`,
      );
    }
  } finally {
    await admin.close();
  }
}
