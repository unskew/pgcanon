/**
 * Copy-paste recipe: ~35-line Kysely `Driver` / `DatabaseConnection` adapter
 * wrapping `@pgcanon/tx`'s `tx.pgClient` inside `withScope(...)` without adding
 * any ORM dependency to `@pgcanon/tx`.
 *
 * - Runs all compiled PostgreSQL queries through `tx.pgClient.query(...)` so
 *   standard `pg` JS type parsing (`boolean`, `int4`, `jsonb`, `timestamptz`)
 *   and `withScope`'s transaction/role/leak guards apply automatically.
 * - Rejects Kysely's `db.transaction()` with `PGCANON_TX_CONTROL_FORBIDDEN`
 *   because `withScope` owns the transaction lifecycle.
 */

import { PgCanonInvariantError, type PgClientLike } from "@pgcanon/tx";
import {
  type CompiledQuery,
  type DatabaseConnection,
  type Driver,
  Kysely,
  PostgresAdapter,
  PostgresIntrospector,
  PostgresQueryCompiler,
  type QueryResult,
} from "kysely";

export function createScopedKysely<TDatabase>(pgClient: PgClientLike): Kysely<TDatabase> {
  const connection: DatabaseConnection = {
    async executeQuery<R>(compiledQuery: CompiledQuery): Promise<QueryResult<R>> {
      const res = await pgClient.query(compiledQuery.sql, [...compiledQuery.parameters]);
      return {
        rows: res.rows as R[],
        ...(res.rowCount !== null ? { numAffectedRows: BigInt(res.rowCount) } : {}),
      };
    },
    streamQuery<R>(): AsyncIterableIterator<QueryResult<R>> {
      throw new PgCanonInvariantError(
        "PGCANON_STREAM_UNSUPPORTED",
        "Streaming queries are not supported on tx.pgClient inside withScope.",
      );
    },
  };

  const driver: Driver = {
    async init() {},
    async acquireConnection() {
      return connection;
    },
    async beginTransaction() {
      throw new PgCanonInvariantError(
        "PGCANON_TX_CONTROL_FORBIDDEN",
        "Transaction lifecycle is owned by withScope; do not call Kysely db.transaction() inside withScope.",
      );
    },
    async commitTransaction() {
      throw new PgCanonInvariantError(
        "PGCANON_TX_CONTROL_FORBIDDEN",
        "Transaction lifecycle is owned by withScope; do not commit manually.",
      );
    },
    async rollbackTransaction() {
      throw new PgCanonInvariantError(
        "PGCANON_TX_CONTROL_FORBIDDEN",
        "Transaction lifecycle is owned by withScope; do not roll back manually.",
      );
    },
    async releaseConnection() {},
    async destroy() {},
  };

  return new Kysely<TDatabase>({
    dialect: {
      createAdapter: () => new PostgresAdapter(),
      createDriver: () => driver,
      createIntrospector: (db) => new PostgresIntrospector(db),
      createQueryCompiler: () => new PostgresQueryCompiler(),
    },
  });
}
