/**
 * Core invariant: A database owner that is not a superuser can always clean up
 * disposable databases, even while clients are connected and PostgreSQL's own
 * autovacuum worker (which only a superuser may signal) is busy in them.
 */

import { dropDatabaseIfExists, terminateDatabaseSessions } from "@pgcanon/core/internal";
import { buildConnectionUrl, createPgDriver, withPgCluster } from "@pgcanon/pgtest";
import { describe, expect, it } from "vitest";

const OWNER = "cleanup_owner";
const DB = "cleanup_busy";

const external = process.env["PGCANON_TEST_ADMIN_URL"] !== undefined;
// Changes a server-wide setting, so it needs a cluster no other suite is using.
describe.skipIf(external && process.env["PGCANON_TEST_PRISTINE"] === undefined)(
  "database cleanup by a non-superuser",
  () => {
    it("drops a database that a client and an autovacuum worker are using", async () => {
      await withPgCluster(async (cluster) => {
        const root = createPgDriver({ connectionString: cluster.adminUrl, max: 1 });
        const url = (database: string, user?: string) =>
          buildConnectionUrl(cluster.adminUrl, {
            database,
            ...(user !== undefined ? { user, password: "cleanup_pw" } : {}),
          });
        const owner = createPgDriver({ connectionString: url("postgres", OWNER), max: 1 });
        const setup = createPgDriver({ connectionString: url(DB), max: 1 });
        const client = createPgDriver({
          connectionString: url(DB, OWNER),
          max: 1,
          onError: () => {},
        });
        const sessions = async (where: string): Promise<number> => {
          const res = await root.query<{ readonly n: string }>(
            `SELECT count(*)::text AS n FROM pg_stat_activity WHERE datname = '${DB}' AND ${where}`,
          );
          return Number(res.rows[0]?.n);
        };
        try {
          await root.query("ALTER SYSTEM SET autovacuum_naptime = 1");
          await root.query("SELECT pg_reload_conf()");
          await root.query(`CREATE ROLE ${OWNER} LOGIN CREATEDB PASSWORD 'cleanup_pw'`);
          await root.query(`CREATE DATABASE ${DB} OWNER ${OWNER}`);
          // Throttled so the worker stays inside the table for the whole test.
          await setup.query(`
            CREATE TABLE slow WITH (autovacuum_vacuum_threshold = 1, autovacuum_vacuum_scale_factor = 0,
              autovacuum_vacuum_cost_delay = 100, autovacuum_vacuum_cost_limit = 1)
              AS SELECT g, repeat('x', 100) AS p FROM generate_series(1, 60000) g;
            DELETE FROM slow WHERE g % 2 = 0`);
          await setup.close();
          await client.query("SELECT 1");
          await expect
            .poll(() => sessions("backend_type = 'autovacuum worker'"), { timeout: 40_000 })
            .toBe(1);

          await terminateDatabaseSessions(owner, DB);
          await expect.poll(() => sessions("usesysid IS NOT NULL")).toBe(0);
          expect(await sessions("backend_type = 'autovacuum worker'")).toBe(1);
          await expect(owner.query(`DROP DATABASE ${DB} WITH (FORCE)`)).rejects.toMatchObject({
            code: "42501",
          });

          await dropDatabaseIfExists(owner, DB);
          const left = await root.query("SELECT 1 FROM pg_database WHERE datname = $1::text", [DB]);
          expect(left.rows).toEqual([]);
        } finally {
          await Promise.allSettled([setup.close(), client.close(), owner.close()]);
          await root.query(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
          await root.query(`DROP ROLE IF EXISTS ${OWNER}`);
          await root.query("ALTER SYSTEM RESET autovacuum_naptime");
          await root.query("SELECT pg_reload_conf()");
          await root.close();
        }
      });
    }, 60_000);
  },
);
