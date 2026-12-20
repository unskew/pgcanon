/**
 * Core invariant: All database I/O flows through the thin `PgDriver` port.
 * The default `pg` adapter uses per-pool raw-text `types` overrides (forbidding
 * global `pg.types.setTypeParser`) and fails closed on `undefined` parameters.
 */

import pg from "pg";
import { PgCanonInvariantError } from "./errors.js";

export interface PgQueryResult<TRow = Record<string, unknown>> {
  readonly rows: readonly TRow[];
  readonly rowCount: number | null;
  /**
   * PostgreSQL command tag verb (`SELECT`, `UPDATE`, `COMMIT`, `ROLLBACK`, ...).
   * Executors verify `COMMIT` answered `COMMIT` (PostgreSQL answers `ROLLBACK`
   * without raising when the transaction was already aborted). Adapters that omit
   * it make every commit fail closed with `PGCANON_UNEXPECTED_COMMIT_TAG`.
   */
  readonly command?: string | undefined;
}

export interface PgRawQueryConfig {
  readonly text: string;
  readonly values?: readonly unknown[] | undefined;
  readonly name?: string | undefined;
  readonly rowMode?: "array" | undefined;
  readonly types?: pg.CustomTypesConfig | undefined;
}

export interface PgRawQueryResult<TRow = unknown> extends PgQueryResult<TRow> {
  readonly fields?: readonly unknown[] | undefined;
}

export interface PgStatement {
  readonly sql: string;
  readonly params?: readonly unknown[];
}

export interface PgConnection {
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  queryRaw?<TRow = unknown>(
    config: PgRawQueryConfig,
    params?: readonly unknown[],
  ): Promise<PgRawQueryResult<TRow>>;
  pipeline?(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]>;
}

/**
 * `pg.PoolClient`-compatible query surface for composing third-party query
 * builders (Drizzle `drizzle(tx.pgClient, { schema })` with zero casts, Kysely,
 * `sqlc`, or raw `pg`) inside a `withScope` transaction without adding external
 * ORM runtime dependencies. Connection lifecycle methods (`release`, `connect`,
 * `end`) fail closed with `PGCANON_CLIENT_LIFECYCLE_OWNED`.
 */
export type PgClientLike = pg.PoolClient;

function lifecycleOwned(method: string): never {
  throw new PgCanonInvariantError(
    "PGCANON_CLIENT_LIFECYCLE_OWNED",
    `Connection lifecycle is owned by withScope; do not call pgClient.${method}() manually.`,
  );
}

/**
 * Adapts a `PgConnection` into a `pg.PoolClient`-compatible `PgClientLike`
 * usable directly in `drizzle(tx.pgClient, { schema })` without casts.
 * Fails closed with `PGCANON_RAW_QUERY_UNSUPPORTED` (as a rejected promise)
 * when `rowMode: "array"` or custom `types` is requested on a connection
 * without `queryRaw`, and fails closed with `PGCANON_CLIENT_LIFECYCLE_OWNED`
 * if callers invoke `release()`, `connect()`, or `end()`.
 */
export function asPgClient(conn: PgConnection): PgClientLike {
  const client = {
    async query(
      sqlOrConfig: string | PgRawQueryConfig | Record<string, unknown>,
      params?: readonly unknown[] | ((err: Error, res: unknown) => void),
    ): Promise<pg.QueryResult<Record<string, unknown>>> {
      if (typeof params === "function") {
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          "Callback-style pgClient.query() is not supported inside pgcanon; await the returned Promise.",
        );
      }
      if (typeof sqlOrConfig === "string") {
        const res = await conn.query<Record<string, unknown>>(sqlOrConfig, params);
        return {
          rows: [...res.rows],
          rowCount: res.rowCount,
          command: res.command ?? "",
          oid: 0,
          fields: [],
        };
      }
      if (
        typeof sqlOrConfig !== "object" ||
        sqlOrConfig === null ||
        typeof (sqlOrConfig as { readonly text?: unknown }).text !== "string"
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          "Submittable/stream query objects are not supported on asPgClient(); pass a SQL string or QueryConfig.",
        );
      }
      const cfg = sqlOrConfig as PgRawQueryConfig;
      if (conn.queryRaw !== undefined) {
        const res = await conn.queryRaw<Record<string, unknown>>(cfg, params);
        return {
          rows: [...res.rows],
          rowCount: res.rowCount,
          command: res.command ?? "",
          oid: 0,
          fields: (res.fields ?? []) as pg.FieldDef[],
        };
      }
      if (cfg.rowMode === "array" || cfg.types !== undefined) {
        const reason =
          cfg.rowMode === "array" && cfg.types !== undefined
            ? `rowMode: "array" and custom types`
            : cfg.rowMode === "array"
              ? `rowMode: "array"`
              : `custom types`;
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          `PgConnection does not implement queryRaw, which is required for ${reason} in SQL: ${cfg.text.slice(0, 160)}`,
        );
      }
      const res = await conn.query<Record<string, unknown>>(cfg.text, params ?? cfg.values);
      return {
        rows: [...res.rows],
        rowCount: res.rowCount,
        command: res.command ?? "",
        oid: 0,
        fields: [],
      };
    },
    release(): void {
      lifecycleOwned("release");
    },
    connect(): Promise<void> {
      return Promise.reject(
        new PgCanonInvariantError(
          "PGCANON_CLIENT_LIFECYCLE_OWNED",
          "Connection lifecycle is owned by withScope; do not call pgClient.connect() manually.",
        ),
      );
    },
    end(): Promise<void> {
      return Promise.reject(
        new PgCanonInvariantError(
          "PGCANON_CLIENT_LIFECYCLE_OWNED",
          "Connection lifecycle is owned by withScope; do not call pgClient.end() manually.",
        ),
      );
    },
    escapeIdentifier(str: string): string {
      return pg.Client.prototype.escapeIdentifier(str);
    },
    escapeLiteral(str: string): string {
      return pg.Client.prototype.escapeLiteral(str);
    },
  };
  return client as unknown as PgClientLike;
}

export interface PgLeasedConnection extends PgConnection {
  release(destroy?: boolean): void;
}

export interface PgDriver {
  connect(): Promise<PgLeasedConnection>;
  /**
   * Optional read-your-writes replica router selecting a connection expected to
   * have replayed at least `minLsn` (`X/Y`). Executors still verify
   * `pg_last_wal_replay_lsn() >= minLsn` when connected to a standby.
   */
  selectConnectionForLsn?(minLsn: string): Promise<PgLeasedConnection>;
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  close(): Promise<void>;
}

export interface PgDriverConfig {
  readonly connectionString: string;
  readonly max?: number;
  readonly applicationName?: string;
  readonly idleTimeoutMillis?: number;
  readonly connectionTimeoutMillis?: number;
}

/**
 * Per-pool raw-text parser config: preserves lossless wire text for every OID
 * (avoiding JS Date microsecond truncation and int8 precision loss) without ever
 * mutating `pg.types.setTypeParser`.
 */
const RAW_TEXT_PG_TYPES: pg.CustomTypesConfig = {
  getTypeParser: (_oid, format) => {
    if (format === "binary") {
      return ((val: Buffer) => val) as unknown as (val: string) => unknown;
    }
    return (val: string) => val;
  },
};

function assertNoUndefinedParams(params: readonly unknown[] | undefined, sql: string): void {
  if (params === undefined) {
    return;
  }
  for (let i = 0; i < params.length; i += 1) {
    if (params[i] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Bind parameter $${i + 1} is undefined in SQL: ${sql.slice(0, 160)}`,
        {
          remediation:
            "Omit optional properties before compilation or pass SQL null explicitly; never bind JS undefined.",
        },
      );
    }
  }
}

export function createPgDriver(config: PgDriverConfig): PgDriver {
  const poolConfig: pg.PoolConfig = {
    connectionString: config.connectionString,
    types: RAW_TEXT_PG_TYPES,
  };
  if (config.max !== undefined) {
    poolConfig.max = config.max;
  }
  if (config.applicationName !== undefined) {
    poolConfig.application_name = config.applicationName;
  }
  if (config.idleTimeoutMillis !== undefined) {
    poolConfig.idleTimeoutMillis = config.idleTimeoutMillis;
  }
  if (config.connectionTimeoutMillis !== undefined) {
    poolConfig.connectionTimeoutMillis = config.connectionTimeoutMillis;
  }

  const pool = new pg.Pool(poolConfig);
  // Prevent unhandled EventEmitter errors on idle client disconnects / FATAL timeouts.
  pool.on("error", () => {});

  return {
    async connect(): Promise<PgLeasedConnection> {
      const client = await pool.connect();
      // Capture asynchronous backend-termination errors (e.g. PG 18 25P03/25P04 FATAL
      // timeouts arriving while idle between queries) so the next query surfaces the
      // true SQLSTATE rather than node-postgres's generic "not queryable" wrapper.
      let asyncFatalError: Error | undefined;
      const onClientError = (err: Error): void => {
        if (asyncFatalError === undefined) {
          asyncFatalError = err;
        }
      };
      client.on("error", onClientError);

      let released = false;
      return {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          if (released) {
            throw new PgCanonInvariantError(
              "PGCANON_RELEASED_CONNECTION",
              "Attempted to execute SQL on an already released PgLeasedConnection.",
            );
          }
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          assertNoUndefinedParams(params, sql);
          try {
            const result = await client.query(sql, params === undefined ? undefined : [...params]);
            return {
              rows: result.rows as readonly TRow[],
              rowCount: result.rowCount,
              command: result.command,
            };
          } catch (error) {
            if (asyncFatalError !== undefined) {
              throw asyncFatalError;
            }
            throw error;
          }
        },
        async queryRaw<TRow = unknown>(
          config: PgRawQueryConfig,
          params?: readonly unknown[],
        ): Promise<PgRawQueryResult<TRow>> {
          if (released) {
            throw new PgCanonInvariantError(
              "PGCANON_RELEASED_CONNECTION",
              "Attempted to execute SQL on an already released PgLeasedConnection.",
            );
          }
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          const effectiveParams = params ?? config.values;
          assertNoUndefinedParams(effectiveParams, config.text);
          const queryConfig: pg.QueryConfig = {
            text: config.text,
            ...(config.name !== undefined ? { name: config.name } : {}),
            ...(config.rowMode !== undefined ? { rowMode: config.rowMode } : {}),
            ...(config.types !== undefined ? { types: config.types } : {}),
          };
          try {
            const result = await client.query(
              queryConfig,
              effectiveParams === undefined ? undefined : [...effectiveParams],
            );
            return {
              rows: result.rows as readonly TRow[],
              rowCount: result.rowCount,
              command: result.command,
              fields: result.fields,
            };
          } catch (error) {
            if (asyncFatalError !== undefined) {
              throw asyncFatalError;
            }
            throw error;
          }
        },
        async pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
          if (released) {
            throw new PgCanonInvariantError(
              "PGCANON_RELEASED_CONNECTION",
              "Attempted to execute SQL pipeline on an already released PgLeasedConnection.",
            );
          }
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          for (const stmt of queries) {
            assertNoUndefinedParams(stmt.params, stmt.sql);
          }
          if (queries.length === 0) {
            return [];
          }
          // Dispatch all queued statements synchronously on the single pg client socket
          // before awaiting any reply; drain all replies via Promise.allSettled so an
          // early error never leaves unhandled rejections or unread socket frames behind.
          const pending = queries.map((stmt) =>
            client.query(stmt.sql, stmt.params === undefined ? undefined : [...stmt.params]),
          );
          const settled = await Promise.allSettled(pending);
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          const out: PgQueryResult[] = [];
          for (const item of settled) {
            if (item.status === "rejected") {
              throw item.reason;
            }
            out.push({
              rows: item.value.rows,
              rowCount: item.value.rowCount,
              command: item.value.command,
            });
          }
          return out;
        },
        release(destroy = false): void {
          if (released) {
            return;
          }
          released = true;
          client.off("error", onClientError);
          client.release(destroy || asyncFatalError !== undefined);
        },
      };
    },

    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      assertNoUndefinedParams(params, sql);
      const result = await pool.query(sql, params === undefined ? undefined : [...params]);
      return {
        rows: result.rows as readonly TRow[],
        rowCount: result.rowCount,
        command: result.command,
      };
    },

    async close(): Promise<void> {
      await pool.end();
    },
  };
}
