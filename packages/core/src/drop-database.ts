/**
 * Core invariant: Disconnects clients from, and drops, a disposable database as
 * any role that owns it. Only a superuser may signal PostgreSQL's own autovacuum
 * workers, so neither step may depend on being allowed to.
 */

import type { PgConnection } from "./driver.js";
import { isPgDatabaseError } from "./errors.js";
import { quoteDoubleIdent } from "./sql-ident.js";

/** Terminates every session a role opened on `database`, leaving background workers alone. */
export async function terminateDatabaseSessions(
  conn: Pick<PgConnection, "query">,
  database: string,
): Promise<void> {
  // Background workers have no user; `backend_type` is hidden from non-superusers.
  await conn.query(
    `SELECT pg_terminate_backend(pid)
       FROM pg_stat_activity
      WHERE datname = $1::text
        AND usesysid IS NOT NULL
        AND pid <> pg_backend_pid()`,
    [database],
  );
}

/** Drops `database` even while clients are connected or autovacuum is working in it. */
export async function dropDatabaseIfExists(
  conn: Pick<PgConnection, "query">,
  database: string,
): Promise<void> {
  const drop = `DROP DATABASE IF EXISTS ${quoteDoubleIdent(database)}`;
  try {
    await conn.query(`${drop} WITH (FORCE)`);
  } catch (error) {
    if (!isPgDatabaseError(error) || error.code !== "42501") throw error;
    // FORCE needs permission to signal an autovacuum worker; a plain DROP cancels it itself.
    await conn.query(drop);
  }
}
