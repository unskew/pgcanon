/**
 * Core invariant: All database I/O flows through the thin `PgDriver` port.
 * Managed `pgcanon` queries (`conn.query`, `conn.pipeline`, `driver.query`)
 * apply per-query raw-text `types` overrides (never mutating global
 * `pg.types.setTypeParser` and never overriding pool-wide parsing for caller
 * `queryRaw` / `tx.pgClient` queries), omit `values` when `params === undefined`
 * to preserve PostgreSQL Simple Query protocol, and fail closed on `undefined`
 * bind parameters.
 */

import pg from "pg";
import { normalizePgConnectionString } from "./conn-url.js";
import { isPgDatabaseError, PgCanonInvariantError } from "./errors.js";
import {
  lexSqlStatementTokens,
  parseCanonicalRelationIdentity,
  planMigrationStatements,
} from "./sql-lex.js";

export interface PgQueryResult<TRow = Record<string, unknown>> {
  readonly rows: readonly TRow[];
  readonly rowCount: number | null;
  /**
   * PostgreSQL command tag verb (`SELECT`, `UPDATE`, `COMMIT`, `ROLLBACK`, ...).
   * Executors verify `COMMIT` answered `COMMIT`: an explicit `ROLLBACK` tag fails
   * closed with `PGCANON_UNEXPECTED_COMMIT_TAG`, whereas an omitted or inconclusive
   * tag poisons the connection and yields `CommitUnknown` (with
   * `PGCANON_UNEXPECTED_COMMIT_TAG` as `cause`) so durable commits are never
   * misreported as rolled back. Transactional custom `PgDriver` adapters must
   * populate `command`.
   */
  readonly command?: string | undefined;
  /**
   * Populated when a multi-statement Simple Query script returns multiple
   * PostgreSQL results; top-level `rows`/`rowCount`/`command` reflect the
   * final statement result.
   */
  readonly results?: readonly PgQueryResult<TRow>[] | undefined;
}

export interface PgRawQueryConfig {
  readonly text: string;
  readonly values?: readonly unknown[] | undefined;
  /**
   * Optional PostgreSQL prepared statement name. Ignored whenever
   * `singleStatement` is `true` (including all guarded `withScope` / `tx.pgClient`
   * queries), which always executes as an unnamed Extended Query Protocol
   * statement for PgBouncer transaction-pooling compatibility.
   */
  readonly name?: string | undefined;
  readonly rowMode?: "array" | undefined;
  readonly types?: pg.CustomTypesConfig | undefined;
  /**
   * When `true`, forces PostgreSQL Extended Query Protocol (`queryMode: "extended"`,
   * unnamed Parse/Bind/Execute/Sync — ignoring any `name`) so PostgreSQL's own
   * parser rejects multi-statement SQL strings with SQLSTATE `42601` before
   * executing anything and pooled connections remain PgBouncer-safe.
   */
  readonly singleStatement?: boolean | undefined;
}

export interface PgRawQueryResult<TRow = unknown> extends PgQueryResult<TRow> {
  readonly fields?: readonly unknown[] | undefined;
  readonly results?: readonly PgRawQueryResult<TRow>[] | undefined;
}

export interface PgStatement {
  readonly sql: string;
  readonly params?: readonly unknown[];
  /** When `true`, executes this pipelined statement over Extended Query Protocol. */
  readonly singleStatement?: boolean | undefined;
}

export interface PgConnection {
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  /**
   * Executes one SQL statement over PostgreSQL Extended Query Protocol
   * (`queryMode: "extended"`, unnamed statement — PgBouncer transaction-pooling
   * compatible) so multi-statement SQL strings fail closed at Parse with `42601`.
   */
  querySingleStatement?<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  queryRaw?<TRow = unknown>(
    config: PgRawQueryConfig,
    params?: readonly unknown[],
  ): Promise<PgRawQueryResult<TRow>>;
  /** Executes a parameterless multi-statement SQL script via Simple Query protocol. */
  execScript?(sql: string): Promise<void>;
  /**
   * Set to `true` only by drivers implementing true single-round-trip PostgreSQL
   * wire pipelining (e.g. libpq pipeline mode). When omitted or `false` (including
   * the bundled `pg` adapter, which dispatches queries sequentially on
   * `ReadyForQuery`), `withScope` counts `pipeline(queries)` as `queries.length`
   * round trips (0 for empty batches).
   */
  readonly supportsProtocolPipelining?: boolean | undefined;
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

export interface AsPgClientOptions {
  /**
   * Optional hook invoked synchronously with every Promise returned by
   * `pgClient.query()`, `pgClient.connect()`, or `pgClient.end()` before
   * returning it to the caller (used by `withScope` to prevent unawaited
   * query rejections from escaping as Node `unhandledRejection` while still
   * rejecting when awaited).
   */
  readonly onQueryPromise?: ((promise: Promise<unknown>) => void) | undefined;
}

/**
 * Adapts a `PgConnection` into a `pg.PoolClient`-compatible `PgClientLike`
 * usable directly in `drizzle(tx.pgClient, { schema })` without casts.
 * Fails closed with `PGCANON_RAW_QUERY_UNSUPPORTED` (as a rejected promise)
 * when `rowMode: "array"` or custom `types` is requested on a connection
 * without `queryRaw`, and fails closed with `PGCANON_CLIENT_LIFECYCLE_OWNED`
 * if callers invoke `release()`, `connect()`, or `end()`.
 */
export function asPgClient(conn: PgConnection, options?: AsPgClientOptions): PgClientLike {
  const notify = <T>(promise: Promise<T>): Promise<T> => {
    options?.onQueryPromise?.(promise);
    return promise;
  };
  const runQuery = async (
    sqlOrConfig: string | PgRawQueryConfig | Record<string, unknown>,
    params: readonly unknown[] | undefined,
  ): Promise<pg.QueryResult<Record<string, unknown>>> => {
    if (typeof sqlOrConfig === "string") {
      if (conn.queryRaw === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          `PgConnection does not implement queryRaw, which is required by asPgClient() for standard pg type parsing (use tx.query(...) for raw-text drivers)`,
        );
      }
      const res = await conn.queryRaw<Record<string, unknown>>({ text: sqlOrConfig }, params);
      return {
        rows: [...res.rows],
        rowCount: res.rowCount,
        command: res.command ?? "",
        oid: 0,
        fields: (res.fields ?? []) as pg.FieldDef[],
      };
    }
    if (
      typeof sqlOrConfig !== "object" ||
      sqlOrConfig === null ||
      typeof (sqlOrConfig as { readonly submit?: unknown }).submit === "function" ||
      typeof (sqlOrConfig as { readonly text?: unknown }).text !== "string"
    ) {
      throw new PgCanonInvariantError(
        "PGCANON_RAW_QUERY_UNSUPPORTED",
        "Submittable/stream query objects are not supported on asPgClient(); pass a SQL string or QueryConfig.",
      );
    }
    const cfg = sqlOrConfig as PgRawQueryConfig;
    if (conn.queryRaw === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_RAW_QUERY_UNSUPPORTED",
        `PgConnection does not implement queryRaw, which is required by asPgClient() for standard pg type parsing in SQL: ${cfg.text.slice(0, 160)}`,
      );
    }
    const res = await conn.queryRaw<Record<string, unknown>>(cfg, params);
    return {
      rows: [...res.rows],
      rowCount: res.rowCount,
      command: res.command ?? "",
      oid: 0,
      fields: (res.fields ?? []) as pg.FieldDef[],
    };
  };
  const client = {
    query(
      sqlOrConfig: string | PgRawQueryConfig | Record<string, unknown>,
      params?: readonly unknown[] | ((err: Error, res: unknown) => void),
      ...extraArgs: readonly unknown[]
    ): Promise<pg.QueryResult<Record<string, unknown>>> {
      // Reject callback-style queries and Submittable objects synchronously so
      // non-awaiting callback callers fail loudly rather than hanging silently.
      if (
        typeof sqlOrConfig === "function" ||
        typeof params === "function" ||
        extraArgs.some((arg) => typeof arg === "function")
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          "Callback-style pgClient.query() is not supported inside pgcanon; await the returned Promise.",
        );
      }
      if (
        typeof sqlOrConfig === "object" &&
        sqlOrConfig !== null &&
        typeof (sqlOrConfig as { readonly submit?: unknown }).submit === "function"
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_RAW_QUERY_UNSUPPORTED",
          "Submittable/stream query objects are not supported on asPgClient(); pass a SQL string or QueryConfig.",
        );
      }
      if (
        typeof sqlOrConfig === "object" &&
        sqlOrConfig !== null &&
        (sqlOrConfig as { readonly binary?: unknown }).binary === true
      ) {
        throw new PgCanonInvariantError(
          "PGCANON_UNSUPPORTED_DRIVER_OPTION",
          "binary: true query mode is not supported on asPgClient(); pgcanon requires PostgreSQL text-mode results.",
        );
      }
      return notify(runQuery(sqlOrConfig, params));
    },
    release(): void {
      lifecycleOwned("release");
    },
    connect(): Promise<void> {
      return notify(
        Promise.reject(
          new PgCanonInvariantError(
            "PGCANON_CLIENT_LIFECYCLE_OWNED",
            "Connection lifecycle is owned by withScope; do not call pgClient.connect() manually.",
          ),
        ),
      );
    },
    end(): Promise<void> {
      return notify(
        Promise.reject(
          new PgCanonInvariantError(
            "PGCANON_CLIENT_LIFECYCLE_OWNED",
            "Connection lifecycle is owned by withScope; do not call pgClient.end() manually.",
          ),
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

export type PgTxStatus = "I" | "T" | "E";

export interface PgLeasedConnection extends PgConnection {
  /**
   * Optional PostgreSQL wire-protocol `ReadyForQuery` transaction status indicator
   * (`"I"` idle, `"T"` in transaction block, `"E"` failed transaction block)
   * observed directly from server frames without extra round trips.
   */
  txStatus?(): PgTxStatus | undefined;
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
  /** Executes a parameterless multi-statement SQL script via Simple Query protocol. */
  execScript?(sql: string): Promise<void>;
  close(): Promise<void>;
}

export type PgDriverConfig = Omit<pg.PoolConfig, "types" | "binary"> & {
  /** CamelCase alias for `application_name`. */
  readonly applicationName?: string | undefined;
};

export interface FromPgPoolOptions {
  /**
   * Whether `driver.close()` should call `pool.end()` on the borrowed pool.
   * Defaults to `false` so callers retain ownership of their application pool.
   */
  readonly closePool?: boolean | undefined;
}

/**
 * Per-query raw-text parser config used strictly on `pgcanon`-managed queries:
 * preserves lossless wire text for every OID (avoiding JS Date microsecond
 * truncation and int8 precision loss) without ever mutating
 * `pg.types.setTypeParser` or overriding caller `queryRaw` / `tx.pgClient`
 * type parsing.
 */
const RAW_TEXT_PG_TYPES: pg.CustomTypesConfig = {
  getTypeParser: (_oid, format) => {
    if (format === "binary") {
      return ((val: Buffer) => val) as unknown as (val: string) => unknown;
    }
    return (val: string) => val;
  },
};

type ExtendedPgQueryConfig = pg.QueryConfig & {
  readonly queryMode?: "extended" | "simple" | undefined;
};

/**
 * Builds a per-query `pg.QueryConfig` with `RAW_TEXT_PG_TYPES`. Omits `values`
 * whenever `params === undefined` so `node-postgres` preserves PostgreSQL's
 * Simple Query protocol (required for multi-statement SQL migrations), unless
 * `singleStatement` is `true`, which forces Extended Query Protocol (`queryMode: "extended"`).
 */
function buildRawTextQueryConfig(
  sql: string,
  params?: readonly unknown[],
  singleStatement?: boolean,
): ExtendedPgQueryConfig {
  return {
    text: sql,
    ...(params !== undefined ? { values: [...params] } : {}),
    types: RAW_TEXT_PG_TYPES,
    ...(singleStatement === true ? { queryMode: "extended" as const } : {}),
  };
}

function assertNoBinaryMode(source: unknown, context: string): void {
  if (
    typeof source === "object" &&
    source !== null &&
    (source as { readonly binary?: unknown }).binary === true
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_UNSUPPORTED_DRIVER_OPTION",
      `Unsupported binary: true PostgreSQL mode in ${context}; pgcanon managed queries require PostgreSQL text-mode results.`,
    );
  }
}

function assertNoUndefinedInArray(
  arr: readonly unknown[],
  path: string,
  sql: string,
  seen: WeakSet<object>,
): void {
  if (seen.has(arr)) {
    throw new PgCanonInvariantError(
      "PGCANON_CYCLIC_PARAM",
      `Cyclic array bind parameter at ${path} in SQL: ${sql.slice(0, 160)}`,
    );
  }
  seen.add(arr);
  try {
    for (let idx = 0; idx < arr.length; idx += 1) {
      if (!Object.hasOwn(arr, idx) || arr[idx] === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNDEFINED_PARAM",
          `Bind parameter ${path}[${idx}] is undefined or sparse in SQL: ${sql.slice(0, 160)}`,
          {
            remediation:
              "Replace undefined/sparse array elements with explicit SQL null or omit them before binding.",
          },
        );
      }
      if (Array.isArray(arr[idx])) {
        assertNoUndefinedInArray(arr[idx] as readonly unknown[], `${path}[${idx}]`, sql, seen);
      }
    }
  } finally {
    seen.delete(arr);
  }
}

function assertNoUndefinedParams(params: readonly unknown[] | undefined, sql: string): void {
  if (params === undefined) {
    return;
  }
  const seen = new WeakSet<object>();
  for (let i = 0; i < params.length; i += 1) {
    if (!Object.hasOwn(params, i) || params[i] === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Bind parameter $${i + 1} is undefined in SQL: ${sql.slice(0, 160)}`,
        {
          remediation:
            "Omit optional properties before compilation or pass SQL null explicitly; never bind JS undefined.",
        },
      );
    }
    if (Array.isArray(params[i])) {
      assertNoUndefinedInArray(params[i] as readonly unknown[], `$${i + 1}`, sql, seen);
    }
  }
}

function normalizeSinglePgResult<TRow>(result: pg.QueryResult): PgQueryResult<TRow> {
  return {
    rows: (result.rows ?? []) as readonly TRow[],
    rowCount: result.rowCount ?? null,
    command: result.command,
  };
}

function normalizePgQueryResult<TRow>(
  raw: pg.QueryResult | readonly pg.QueryResult[],
): PgQueryResult<TRow> {
  if (!Array.isArray(raw)) {
    return normalizeSinglePgResult<TRow>(raw as pg.QueryResult);
  }
  const normalized = (raw as readonly pg.QueryResult[]).map((item) =>
    normalizeSinglePgResult<TRow>(item),
  );
  const last = normalized[normalized.length - 1];
  return {
    rows: last?.rows ?? [],
    rowCount: last?.rowCount ?? null,
    command: last?.command ?? "",
    results: normalized,
  };
}

function normalizeSinglePgRawResult<TRow>(result: pg.QueryResult): PgRawQueryResult<TRow> {
  return {
    rows: (result.rows ?? []) as readonly TRow[],
    rowCount: result.rowCount ?? null,
    command: result.command,
    fields: result.fields,
  };
}

function normalizePgRawQueryResult<TRow>(
  raw: pg.QueryResult | readonly pg.QueryResult[],
): PgRawQueryResult<TRow> {
  if (!Array.isArray(raw)) {
    return normalizeSinglePgRawResult<TRow>(raw as pg.QueryResult);
  }
  const normalized = (raw as readonly pg.QueryResult[]).map((item) =>
    normalizeSinglePgRawResult<TRow>(item),
  );
  const last = normalized[normalized.length - 1];
  return {
    rows: last?.rows ?? [],
    rowCount: last?.rowCount ?? null,
    command: last?.command ?? "",
    fields: last?.fields ?? [],
    results: normalized,
  };
}

function wrapPgPool(pool: pg.Pool, closePoolOnClose: boolean): PgDriver {
  assertNoBinaryMode((pool as { readonly options?: unknown }).options, "pg.Pool");
  const connect = async (): Promise<PgLeasedConnection> => {
    const client = await pool.connect();
    try {
      assertNoBinaryMode(client, "pg.PoolClient");
    } catch (err) {
      client.release();
      throw err;
    }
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

    // Observe server-pushed PostgreSQL ParameterStatus ('S') and ReadyForQuery ('Z')
    // frames with zero extra round-trips so session-persisted `standard_conforming_strings = off`
    // and unclosed transactions (`'T'`/`'E'`) are detected directly from PostgreSQL's wire state.
    let reportedStandardConformingStrings: string | undefined;
    let lastReadyForQueryStatus: PgTxStatus | undefined;
    const wireConn = (
      client as unknown as {
        readonly connection?: {
          on?(event: string, listener: (msg: unknown) => void): void;
          off?(event: string, listener: (msg: unknown) => void): void;
          removeListener?(event: string, listener: (msg: unknown) => void): void;
        };
      }
    ).connection;
    const onParamStatus = (msg: unknown): void => {
      if (typeof msg !== "object" || msg === null) return;
      const rec = msg as { readonly parameterName?: unknown; readonly parameterValue?: unknown };
      if (
        rec.parameterName === "standard_conforming_strings" &&
        typeof rec.parameterValue === "string"
      ) {
        reportedStandardConformingStrings = rec.parameterValue.toLowerCase();
      }
    };
    const onReadyForQuery = (msg: unknown): void => {
      if (typeof msg !== "object" || msg === null) return;
      const status = (msg as { readonly status?: unknown }).status;
      if (status === "I" || status === "T" || status === "E") {
        lastReadyForQueryStatus = status;
      }
    };
    wireConn?.on?.("parameterStatus", onParamStatus);
    wireConn?.on?.("readyForQuery", onReadyForQuery);

    let released = false;
    return {
      txStatus(): PgTxStatus | undefined {
        return lastReadyForQueryStatus;
      },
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
          const result = await client.query(buildRawTextQueryConfig(sql, params));
          return normalizePgQueryResult<TRow>(result as pg.QueryResult | readonly pg.QueryResult[]);
        } catch (error) {
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          throw error;
        }
      },
      async querySingleStatement<TRow = Record<string, unknown>>(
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
          const result = await client.query(buildRawTextQueryConfig(sql, params, true));
          return normalizePgQueryResult<TRow>(result as pg.QueryResult | readonly pg.QueryResult[]);
        } catch (error) {
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          throw error;
        }
      },
      async execScript(sql: string): Promise<void> {
        if (released) {
          throw new PgCanonInvariantError(
            "PGCANON_RELEASED_CONNECTION",
            "Attempted to execute SQL script on an already released PgLeasedConnection.",
          );
        }
        if (asyncFatalError !== undefined) {
          throw asyncFatalError;
        }
        try {
          await client.query(buildRawTextQueryConfig(sql, undefined));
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
        const queryConfig: ExtendedPgQueryConfig = {
          text: config.text,
          ...(config.name !== undefined && config.singleStatement !== true
            ? { name: config.name }
            : {}),
          ...(config.rowMode !== undefined ? { rowMode: config.rowMode } : {}),
          ...(config.types !== undefined ? { types: config.types } : {}),
          ...(config.singleStatement === true ? { queryMode: "extended" as const } : {}),
        };
        try {
          const result =
            effectiveParams === undefined
              ? await client.query(queryConfig)
              : await client.query(queryConfig, [...effectiveParams]);
          return normalizePgRawQueryResult<TRow>(
            result as pg.QueryResult | readonly pg.QueryResult[],
          );
        } catch (error) {
          if (asyncFatalError !== undefined) {
            throw asyncFatalError;
          }
          throw error;
        }
      },
      supportsProtocolPipelining: false,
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
          client.query(buildRawTextQueryConfig(stmt.sql, stmt.params, stmt.singleStatement)),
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
          out.push(
            normalizePgQueryResult(item.value as pg.QueryResult | readonly pg.QueryResult[]),
          );
        }
        return out;
      },
      release(destroy = false): void {
        if (released) {
          return;
        }
        released = true;
        client.off("error", onClientError);
        if (wireConn?.off !== undefined) {
          wireConn.off("parameterStatus", onParamStatus);
          wireConn.off("readyForQuery", onReadyForQuery);
        } else {
          wireConn?.removeListener?.("parameterStatus", onParamStatus);
          wireConn?.removeListener?.("readyForQuery", onReadyForQuery);
        }
        const sessionGucPoisoned =
          reportedStandardConformingStrings !== undefined &&
          reportedStandardConformingStrings !== "on";
        const shouldDestroy = destroy || asyncFatalError !== undefined || sessionGucPoisoned;
        try {
          client.release(shouldDestroy);
        } catch (releaseErr) {
          // In pg-pool, `this.emit('release', err, client)` fires AFTER the one-shot
          // release guard flips to true and BEFORE `_remove(client)` / `_idle.push(...)`.
          // If an application `'release'` listener throws synchronously, pg-pool strands
          // the client in `_clients` forever (permanently consuming pool capacity and
          // blocking `pool.end()`). Always dispose the abandoned client and reclaim its
          // slot immediately, while preserving the caller's established transaction result.
          const raw = client as unknown as {
            readonly connection?: { readonly stream?: { readonly destroy?: () => void } };
            readonly end?: (cb?: () => void) => unknown;
          };
          const poolInternal = pool as unknown as {
            readonly _clients?: readonly unknown[];
            readonly _remove?: (c: unknown, cb?: () => void) => void;
            readonly _pulseQueue?: () => void;
          };
          if (shouldDestroy) {
            try {
              raw.connection?.stream?.destroy?.();
            } catch {
              // Best-effort immediate abort for tainted sessions.
            }
          }
          let reclaimedViaPool = false;
          if (
            typeof poolInternal._remove === "function" &&
            Array.isArray(poolInternal._clients) &&
            poolInternal._clients.includes(client)
          ) {
            reclaimedViaPool = true;
            try {
              poolInternal._remove(client, () => {
                try {
                  poolInternal._pulseQueue?.();
                } catch {
                  // Best-effort waiter wakeup.
                }
              });
              // `_remove` removes `client` from `_clients` synchronously before `client.end()`,
              // so pulsing immediately lets queued checkouts allocate a replacement right away.
              poolInternal._pulseQueue?.();
            } catch {
              reclaimedViaPool = false;
            }
          }
          if (!reclaimedViaPool) {
            try {
              raw.connection?.stream?.destroy?.();
            } catch {
              // Best-effort abort.
            }
            try {
              const endResult = raw.end?.();
              if (endResult instanceof Promise) {
                void endResult.catch(() => {});
              }
            } catch {
              // Best-effort close.
            }
          }
          throw releaseErr;
        }
      },
    };
  };

  return {
    connect,

    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      assertNoUndefinedParams(params, sql);
      const conn = await connect();
      let destroy = true;
      try {
        const res = await conn.query<TRow>(sql, params);
        // Only return a one-shot connection to the pool when PostgreSQL's wire
        // ReadyForQuery indicator confirms idle ('I') state; unmatched BEGIN or
        // unverified transaction state destroys the connection cleanly.
        destroy = conn.txStatus !== undefined ? conn.txStatus() !== "I" : false;
        return res;
      } finally {
        safeReleaseConnection(conn, destroy);
      }
    },

    async execScript(sql: string): Promise<void> {
      const conn = await connect();
      let destroy = true;
      try {
        await conn.query(sql);
        destroy = conn.txStatus !== undefined ? conn.txStatus() !== "I" : false;
      } finally {
        safeReleaseConnection(conn, destroy);
      }
    },

    async close(): Promise<void> {
      if (closePoolOnClose) {
        await pool.end();
      }
    },
  };
}

/**
 * Wraps an existing application-managed `pg.Pool` (TLS/SSL, custom CAs, IAM
 * dynamic password callbacks, OpenTelemetry instrumentation, etc.) in a
 * `PgDriver`. Managed `pgcanon` queries still apply per-query raw-text decoding
 * while `tx.pgClient` / `queryRaw` preserve the pool's standard `pg` parsers.
 *
 * Security: pools used with `withScope` MUST connect as a least-privilege
 * runtime role (`app_web` or `app_worker` — never a `SUPERUSER` or `BYPASSRLS`
 * role). Defaults `closePool` to `false` and never mutates `pool` listeners.
 */
export function fromPgPool(pool: pg.Pool, options?: FromPgPoolOptions): PgDriver {
  assertNoBinaryMode((pool as { readonly options?: unknown }).options, "fromPgPool");
  return wrapPgPool(pool, options?.closePool === true);
}

export function createPgDriver(config: PgDriverConfig): PgDriver {
  assertNoBinaryMode(config, "createPgDriver");
  const { applicationName, ...rest } = config;
  const poolConfig: pg.PoolConfig = { ...rest };
  if (
    typeof poolConfig.connectionString === "string" &&
    poolConfig.connectionString.trim().length > 0 &&
    !/^postgres(?:ql)?:\/\//i.test(poolConfig.connectionString.trim())
  ) {
    poolConfig.connectionString = normalizePgConnectionString(poolConfig.connectionString);
  }
  if (applicationName !== undefined && poolConfig.application_name === undefined) {
    poolConfig.application_name = applicationName;
  }

  const pool = new pg.Pool(poolConfig);
  // Prevent unhandled EventEmitter errors on owned idle-client disconnects / FATAL timeouts.
  pool.on("error", () => {});

  return wrapPgPool(pool, true);
}

/**
 * Non-throwing connection release boundary shared by transaction, queue, catalog,
 * migration, and test executors so a throwing pool/driver `release()` hook (such
 * as a synchronous `pg.Pool` `'release'` listener error) can never overwrite an
 * already-established transaction outcome (`applied`, `replayed`, `CommitUnknown`,
 * or primary error).
 */
export function safeReleaseConnection(
  conn: PgLeasedConnection | undefined,
  destroy: boolean,
  onReleaseError?: (error: unknown) => void,
): void {
  if (conn === undefined) return;
  try {
    conn.release(destroy);
  } catch (releaseError) {
    if (onReleaseError !== undefined) {
      try {
        onReleaseError(releaseError);
      } catch {
        // Never allow cleanup diagnostic callbacks to mask an established outcome.
      }
      return;
    }
    try {
      const detail = releaseError instanceof Error ? releaseError.message : String(releaseError);
      process.emitWarning(
        `Connection release failed after transaction completion (connection was disposed to preserve pool health): ${detail}`,
        { code: "PGCANON_RELEASE_ERROR" },
      );
    } catch {
      // Never allow cleanup diagnostics to mask an established outcome.
    }
  }
}

export interface SqlMigrationExecutionStep {
  readonly name: string;
  readonly sql: string;
  readonly executionMode?: "auto" | "transactional" | "statement-by-statement" | undefined;
}

async function probeMigrationCatalogContext(
  conn: PgLeasedConnection,
  targets: readonly string[],
): Promise<{ readonly hasPartitionedTarget: boolean; readonly currentSchema: string | null }> {
  try {
    const batch = await conn.query<{
      readonly cur_schema: string | null;
      readonly has_part: string;
    }>(
      `SELECT pg_catalog.current_schema()::text AS cur_schema,
              EXISTS (
                SELECT 1
                  FROM pg_catalog.unnest($1::text[]) AS t(target)
                  JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(t.target)
                 WHERE c.relkind IN ('p', 'I')
              )::text AS has_part`,
      [targets],
    );
    const row = batch.rows[0];
    return {
      hasPartitionedTarget: row?.has_part === "t" || row?.has_part === "true",
      currentSchema: typeof row?.cur_schema === "string" ? row.cur_schema : null,
    };
  } catch {
    // One target may be syntactically invalid for `to_regclass`; fetch `current_schema()`
    // and probe targets individually so PostgreSQL handles malformed SQL during execution.
    let currentSchema: string | null = null;
    try {
      const schemaRes = await conn.query<{ readonly cur_schema: string | null }>(
        "SELECT pg_catalog.current_schema()::text AS cur_schema",
      );
      const raw = schemaRes.rows[0]?.cur_schema;
      currentSchema = typeof raw === "string" ? raw : null;
    } catch {
      // Ignore probe error.
    }
    for (const target of targets) {
      try {
        const res = await conn.query<{ readonly relkind: string }>(
          "SELECT c.relkind::text AS relkind FROM pg_catalog.pg_class c WHERE c.oid = pg_catalog.to_regclass($1::text)",
          [target],
        );
        const rk = res.rows[0]?.relkind;
        if (rk === "p" || rk === "I") {
          return { hasPartitionedTarget: true, currentSchema };
        }
      } catch {
        // Ignore unparseable target identifier.
      }
    }
    return { hasPartitionedTarget: false, currentSchema };
  }
}

interface PreparedXactRow {
  readonly gid: string;
  readonly owner: string | null;
}

async function listDatabasePreparedXacts(
  conn: PgLeasedConnection,
): Promise<{ readonly rows: readonly PreparedXactRow[]; readonly currentUser: string | null }> {
  try {
    const res = await conn.query<{
      readonly gid: string;
      readonly owner: string | null;
      readonly cur_user: string | null;
    }>(
      `SELECT px.gid::text AS gid,
              px.owner::text AS owner,
              pg_catalog.current_user::text AS cur_user
         FROM pg_catalog.pg_prepared_xacts px
        WHERE px.database = pg_catalog.current_database()`,
    );
    const rows: PreparedXactRow[] = [];
    let currentUser: string | null = null;
    for (const row of res.rows) {
      if (typeof row.cur_user === "string") currentUser = row.cur_user;
      if (typeof row.gid === "string" && row.gid.length > 0) {
        rows.push({ gid: row.gid, owner: typeof row.owner === "string" ? row.owner : null });
      }
    }
    return { rows, currentUser };
  } catch {
    return { rows: [], currentUser: null };
  }
}

/**
 * Executes a single SQL migration script on ONE leased connection in a single
 * pass (NEVER replaying after executing any prefix, so non-transactional side
 * effects such as sequence `nextval`/identity advances or `PREPARE` can never
 * execute twice).
 *
 * Mode resolution BEFORE statement 0:
 * - `"statement-by-statement"`: executes each top-level statement in autocommit
 *   mode, throwing `PGCANON_MIGRATION_PARTIALLY_APPLIED` if a statement fails
 *   after prior statements have committed (tracking explicit `BEGIN`/`COMMIT`
 *   and `ReadyForQuery` status so rolled-back explicit blocks report 0 commits).
 * - `"transactional"`: executes the full script once verbatim via Simple Query Protocol.
 * - `"auto"` (default):
 *   1. Scripts with explicit `BEGIN`/`COMMIT` run via Simple Query Protocol as written.
 *   2. Scripts with unconditionally non-transactional DDL (`VACUUM`, `CREATE/DROP INDEX
 *      CONCURRENTLY`, `REINDEX CONCURRENTLY|SCHEMA|DATABASE|SYSTEM`, bare `CLUSTER`,
 *      `ALTER SYSTEM`, `CREATE/DROP DATABASE|TABLESPACE`, `DISCARD ALL`,
 *      `DETACH PARTITION CONCURRENTLY`) run statement-by-statement once.
 *   3. Multi-statement scripts with top-level `REINDEX TABLE|INDEX` or `CLUSTER <table>`
 *      and zero transaction-scoped/advisory-lock statements probe PostgreSQL
 *      `pg_class.relkind` via `to_regclass` BEFORE executing statement 0; if any target
 *      is already a partitioned relation (`'p'`/`'I'`), the script runs statement-by-
 *      statement once. Otherwise it runs atomically in one implicit transaction with no
 *      automatic replay.
 *
 * Always verifies PostgreSQL is back in the idle (`ReadyForQuery` `'I'`) state via
 * `SAVEPOINT` -> `25P01` (`PGCANON_MIGRATION_UNCOMMITTED_TX`) and always disposes
 * the dedicated migration connection so session state never leaks back to a pool.
 */
type StatementTxBoundaryKind =
  | "begin"
  | "commit"
  | "commit_and_chain"
  | "rollback"
  | "rollback_and_chain"
  | "prepared_finish"
  | "other";

function hasAndChainSuffix(
  tokens: readonly { readonly kind: string; readonly upper: string }[],
): boolean {
  for (let i = 1; i < tokens.length - 1; i += 1) {
    if (
      tokens[i]?.kind === "word" &&
      tokens[i]?.upper === "AND" &&
      tokens[i + 1]?.kind === "word" &&
      tokens[i + 1]?.upper === "CHAIN"
    ) {
      return true;
    }
  }
  return false;
}

function classifyStatementTxBoundary(stmt: string): StatementTxBoundaryKind {
  const tokens = lexSqlStatementTokens(stmt, 8);
  const t0 = tokens[0];
  const t1 = tokens[1];
  if (t0?.kind !== "word") return "other";
  const w0 = t0.upper;
  const w1 = t1?.kind === "word" ? t1.upper : undefined;

  if (w0 === "BEGIN" || (w0 === "START" && w1 === "TRANSACTION")) {
    return "begin";
  }
  if ((w0 === "COMMIT" || w0 === "ROLLBACK") && w1 === "PREPARED") {
    return "prepared_finish";
  }
  if (w0 === "COMMIT" || w0 === "END") {
    return hasAndChainSuffix(tokens) ? "commit_and_chain" : "commit";
  }
  if (w0 === "PREPARE" && w1 === "TRANSACTION") {
    return "commit";
  }
  if (w0 === "ROLLBACK") {
    // `ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] name` stays inside the active transaction.
    for (let i = 1; i < tokens.length; i += 1) {
      if (tokens[i]?.kind === "word" && tokens[i]?.upper === "TO") {
        return "other";
      }
    }
    return hasAndChainSuffix(tokens) ? "rollback_and_chain" : "rollback";
  }
  if (w0 === "ABORT") {
    return hasAndChainSuffix(tokens) ? "rollback_and_chain" : "rollback";
  }
  return "other";
}

export async function executeSqlMigrationStep(
  driver: PgDriver,
  step: SqlMigrationExecutionStep,
): Promise<void> {
  // In explicit `"transactional"` mode, never pre-parse or split the SQL — pass
  // the script verbatim to PostgreSQL's Simple Query Protocol.
  const plan =
    step.executionMode === "transactional" ? undefined : planMigrationStatements(step.sql);
  if (plan?.hasPreparedTxControl === true) {
    throw new PgCanonInvariantError(
      "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
      `Migration "${step.name}" contains two-phase transaction control (PREPARE TRANSACTION / COMMIT PREPARED / ROLLBACK PREPARED), which is unsupported in managed single-phase migrations`,
      {
        remediation:
          "Use standard single-phase SQL transactions (or implicit transaction execution) instead of two-phase prepared transactions in migration files.",
      },
    );
  }
  const conn = await driver.connect();
  try {
    const beforePrepared = await listDatabasePreparedXacts(conn);
    const beforePreparedGids = new Set(beforePrepared.rows.map((r) => r.gid));

    let splitStatements = false;
    if (step.executionMode === "statement-by-statement") {
      splitStatements = true;
    } else if (plan !== undefined) {
      if (plan.hasNonTxDirective) {
        splitStatements = true;
      } else if (plan.hasExplicitTxControl) {
        splitStatements = false;
      } else if (plan.hasUnconditionalNonTx) {
        splitStatements = true;
      } else if (plan.statements.length > 1 && !plan.hasTransactionScopedOrAdvisorySql) {
        if (plan.hasSameScriptPartitionedUtility) {
          splitStatements = true;
        } else if (plan.catalogDependentTargets.length > 0) {
          // If the script modifies `search_path`, only probe schema-qualified targets
          // so a stale session `search_path` can never misclassify an unqualified table.
          const probeTargets = [
            ...new Set(
              plan.catalogDependentTargets
                .filter((t) => !plan.setsSearchPath || t.isQualified)
                .map((t) => t.target),
            ),
          ];
          const catalogCtx = await probeMigrationCatalogContext(conn, probeTargets);
          if (catalogCtx.hasPartitionedTarget) {
            splitStatements = true;
          } else if (
            !plan.setsSearchPath &&
            catalogCtx.currentSchema !== null &&
            plan.createdPartitionedRelations.length > 0
          ) {
            // Resolve mixed schema-qualified vs unqualified same-script targets
            // (e.g. `CREATE TABLE items ... PARTITION BY; REINDEX TABLE public.items;`
            // or Drizzle Kit's `CREATE TABLE "public"."ev" ...; REINDEX TABLE "ev";`)
            // against PostgreSQL's real `current_schema()` without conflating distinct schemas.
            const curSchema = catalogCtx.currentSchema;
            for (const dep of plan.catalogDependentTargets) {
              const parsedDep = parseCanonicalRelationIdentity(dep.target);
              const depSchema = parsedDep.schema ?? curSchema;
              const matchesPriorCreated = plan.createdPartitionedRelations.some(
                (created) =>
                  created.statementIndex < dep.statementIndex &&
                  (created.schema ?? curSchema) === depSchema &&
                  created.name === parsedDep.name,
              );
              if (matchesPriorCreated) {
                splitStatements = true;
                break;
              }
            }
          }
        }
      }
    }

    if (splitStatements && plan !== undefined) {
      const stmts = plan.statements;
      let inExplicitTx = false;
      let committedStatements = 0;
      for (let i = 0; i < stmts.length; i += 1) {
        const stmt = stmts[i];
        if (stmt === undefined) continue;
        const txKind = classifyStatementTxBoundary(stmt);
        try {
          await conn.query(stmt);
        } catch (stmtErr) {
          if (committedStatements > 0) {
            const txNote = inExplicitTx ? " (the active explicit transaction was rolled back)" : "";
            throw new PgCanonInvariantError(
              "PGCANON_MIGRATION_PARTIALLY_APPLIED",
              `Migration "${step.name}" failed on statement ${i + 1}/${stmts.length} during statement-by-statement execution after ${committedStatements} prior statement(s) already committed${txNote}: ${stmtErr instanceof Error ? stmtErr.message : String(stmtErr)}`,
              { cause: stmtErr },
            );
          }
          throw stmtErr;
        }
        const serverTxStatus = conn.txStatus?.();
        if (txKind === "prepared_finish") {
          committedStatements += 1;
        } else if (txKind === "commit_and_chain") {
          if (inExplicitTx) committedStatements += 1;
          inExplicitTx = true;
        } else if (txKind === "rollback_and_chain") {
          inExplicitTx = true;
        } else if (txKind === "commit") {
          if (inExplicitTx) committedStatements += 1;
          inExplicitTx = false;
        } else if (txKind === "rollback") {
          inExplicitTx = false;
        } else if (txKind === "begin") {
          inExplicitTx = true;
        } else if (serverTxStatus !== undefined) {
          if (serverTxStatus === "I") {
            committedStatements += 1;
          }
        } else if (!inExplicitTx) {
          committedStatements += 1;
        }
        // Synchronize with PostgreSQL's authoritative wire ReadyForQuery status whenever available.
        if (serverTxStatus !== undefined) {
          inExplicitTx = serverTxStatus !== "I";
        }
      }
    } else {
      try {
        await conn.query(step.sql);
      } catch (err) {
        if (isPgDatabaseError(err) && err.code === "25001" && !err.hint) {
          try {
            Object.defineProperty(err, "hint", {
              value:
                "Split non-transactional DDL (such as partitioned REINDEX/CLUSTER or VACUUM) into its own migration file, add a `-- pgcanon: non-transactional` header comment, schema-qualify targets when setting search_path, or pass executionMode: 'statement-by-statement'.",
              configurable: true,
              enumerable: true,
            });
          } catch {
            // Non-extensible error object; rethrow unchanged.
          }
        }
        throw err;
      }
    }

    // Verify PostgreSQL is NOT inside an open or aborted explicit transaction block:
    // `SAVEPOINT` deterministically raises `25P01` when idle ('I'), succeeds when in
    // an open transaction ('T'), and raises `25P02` when in an aborted transaction ('E').
    let leftInTransaction = false;
    try {
      await conn.query("SAVEPOINT _pgcanon_migration_idle_check");
      leftInTransaction = true;
    } catch (probeErr) {
      if (isPgDatabaseError(probeErr) && probeErr.code === "25P01") {
        leftInTransaction = false;
      } else if (isPgDatabaseError(probeErr) && probeErr.code === "25P02") {
        leftInTransaction = true;
      } else {
        throw probeErr;
      }
    }
    if (leftInTransaction) {
      await conn.query("ROLLBACK").catch(() => {});
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_UNCOMMITTED_TX",
        `Migration "${step.name}" ended with an uncommitted explicit transaction (missing COMMIT); rolling back and aborting so migration effects are never silently discarded on disconnect`,
      );
    }

    // Also verify no new two-phase prepared transaction (`PREPARE TRANSACTION`) was
    // detached into `pg_prepared_xacts` during this step (even in verbatim `"transactional"`
    // mode). Roll back ONLY transactions created by this step's own role so other owners'
    // prepared transactions are never touched and disposable databases can still be dropped.
    const afterPrepared = await listDatabasePreparedXacts(conn);
    const newlyPrepared = afterPrepared.rows.filter((row) => !beforePreparedGids.has(row.gid));
    if (newlyPrepared.length > 0) {
      for (const row of newlyPrepared) {
        if (afterPrepared.currentUser !== null && row.owner === afterPrepared.currentUser) {
          const escapedGid = `'${row.gid.replaceAll("'", "''")}'`;
          await conn.query(`ROLLBACK PREPARED ${escapedGid}`).catch(() => {});
        }
      }
      throw new PgCanonInvariantError(
        "PGCANON_MIGRATION_PREPARED_TX_UNSUPPORTED",
        `Migration "${step.name}" left ${newlyPrepared.length} unresolved prepared transaction(s) (${newlyPrepared.map((r) => JSON.stringify(r.gid)).join(", ")}); two-phase prepared transactions are unsupported in managed migrations`,
        {
          remediation:
            "Replace PREPARE TRANSACTION with standard single-phase SQL transactions so migrations commit deterministically and disposable databases remain droppable.",
        },
      );
    }
  } catch (err) {
    await conn.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    // Always dispose the dedicated migration connection on completion so session-level
    // DDL side effects (`SET search_path`, prepared statements, or DO-block advisory
    // locks) can never leak back into a caller's shared connection pool.
    safeReleaseConnection(conn, true);
  }
}
