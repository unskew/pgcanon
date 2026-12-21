/**
 * Core invariant: The single place that maps `server_version_num` to the
 * PostgreSQL features pgcanon depends on (ADR-006). Every other module branches
 * on a named capability, never on a version number, and prefers SQL that runs
 * unchanged on every supported major over adding a capability here.
 */

import type { PgConnection } from "./driver.js";
import { PgCanonInvariantError } from "./errors.js";

/** Oldest supported PostgreSQL major (first with `security_invoker` views and `NULLS NOT DISTINCT`). */
export const MIN_SUPPORTED_PG_MAJOR = 15;

export interface PgServerCapabilities {
  /** Raw `server_version_num` (e.g. `170012`). */
  readonly versionNum: number;
  readonly major: number;
  /** PG 16+: per-grant `INHERIT` / `SET` options (`pg_auth_members.inherit_option` / `set_option`). */
  readonly membershipGrantOptions: boolean;
  /** PG 17+: `transaction_timeout` setting and `25P04`. */
  readonly transactionTimeout: boolean;
  /** PG 17+: grantable `MAINTAIN` table privilege. */
  readonly maintainPrivilege: boolean;
  /** PG 18+: `NOT ENFORCED` constraints (`pg_constraint.conenforced`). */
  readonly constraintEnforcement: boolean;
  /** PG 18+: `file_copy_method` setting (reflink database clones). */
  readonly fileCopyMethod: boolean;
}

/**
 * Resolves capabilities from `server_version_num`, failing closed with
 * `PGCANON_PG_VERSION` on unparseable or unsupported (`< 15`) servers.
 */
export function resolvePgCapabilities(
  versionNum: number,
  serverVersion?: string | undefined,
): PgServerCapabilities {
  const major = Math.floor(versionNum / 10_000);
  if (!Number.isInteger(versionNum) || major < MIN_SUPPORTED_PG_MAJOR) {
    throw new PgCanonInvariantError(
      "PGCANON_PG_VERSION",
      `pgcanon requires PostgreSQL ${MIN_SUPPORTED_PG_MAJOR}+, found ${serverVersion ?? "unknown"} (server_version_num=${versionNum})`,
      { remediation: `Connect to a PostgreSQL ${MIN_SUPPORTED_PG_MAJOR}+ server (ADR-006).` },
    );
  }
  return Object.freeze({
    versionNum,
    major,
    membershipGrantOptions: major >= 16,
    transactionTimeout: major >= 17,
    maintainPrivilege: major >= 17,
    constraintEnforcement: major >= 18,
    fileCopyMethod: major >= 18,
  });
}

/** Reads and resolves the capabilities of the server behind `conn` (one round trip). */
export async function readPgCapabilities(
  conn: Pick<PgConnection, "query">,
): Promise<PgServerCapabilities> {
  const res = await conn.query<{
    readonly server_version: string;
    readonly server_version_num: string;
  }>(
    "SELECT pg_catalog.current_setting('server_version') AS server_version, pg_catalog.current_setting('server_version_num') AS server_version_num",
  );
  const row = res.rows[0];
  return resolvePgCapabilities(Number(row?.server_version_num), row?.server_version);
}

/**
 * Fails closed when two servers run different PostgreSQL majors. Catalog
 * snapshots are only comparable within one major: `pg_get_viewdef` and friends
 * deparse differently, and catalogs gain rows (PG 18 stores `NOT NULL` as
 * constraints), so a cross-major diff reports drift that does not exist.
 */
export function assertSamePgMajor(liveVersionNum: number, referenceVersionNum: number): void {
  const live = Math.floor(liveVersionNum / 10_000);
  const reference = Math.floor(referenceVersionNum / 10_000);
  if (live === reference) return;
  throw new PgCanonInvariantError(
    "PGCANON_PG_MAJOR_MISMATCH",
    `Cannot compare catalogs across PostgreSQL majors: live server is PostgreSQL ${live}, reference server is PostgreSQL ${reference}`,
    {
      remediation: `Build the reference database on a PostgreSQL ${live} server (matching the live database).`,
    },
  );
}
