/**
 * Core invariant: All database I/O flows through the thin `PgDriver` port.
 * Managed `pgcanon` queries (`conn.query`, `conn.pipeline`, `driver.query`)
 * apply per-query raw-text `types` overrides (never mutating global
 * `pg.types.setTypeParser` and never overriding pool-wide parsing for caller
 * `queryRaw` / `tx.pgClient` queries), omit `values` when `params === undefined`
 * to preserve PostgreSQL Simple Query protocol, and fail closed on `undefined`
 * bind parameters (snapshotting parameters upfront before async dispatches).
 */

import pg from "pg";
import { normalizePgConnectionString } from "./conn-url.js";
import {
  isPgDatabaseError,
  markPgServerError,
  PgCanonInvariantError,
  serverErrorEndsSession,
} from "./errors.js";

export type { AsPgClientOptions, PgClientLike } from "./pg-client.js";
export { asPgClient } from "./pg-client.js";

export interface PgQueryResult<TRow = Record<string, unknown>> {
  readonly rows: readonly TRow[];
  readonly rowCount: number | null;
  /**
   * PostgreSQL command tag verb (`SELECT`, `UPDATE`, `COMMIT`, `ROLLBACK`, ...).
   * Executors verify `COMMIT` answered `COMMIT`: an explicit `ROLLBACK` tag fails
   * closed with `PGCANON_UNEXPECTED_COMMIT_TAG`, whereas an omitted or inconclusive
   * tag poisons the connection and yields `commit_unknown` (with a
   * `PgCanonCommitUnknownError` wrapping `PGCANON_UNEXPECTED_COMMIT_TAG`) so
   * durable commits are never misreported as rolled back. Transactional custom
   * `PgDriver` adapters must populate `command`.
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
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  /** Executes a parameterless multi-statement SQL script via Simple Query protocol. */
  execScript?(sql: string): Promise<void>;
  close(): Promise<void>;
}

/** @internal Optional replica-routing extension used by private `@pgcanon/kernel`. */
export interface PgReplicaRoutingDriver extends PgDriver {
  selectConnectionForLsn?(minLsn: string): Promise<PgLeasedConnection>;
}

export type PgDriverConfig = Omit<pg.PoolConfig, "types" | "binary"> & {
  /** CamelCase alias for `application_name`. */
  readonly applicationName?: string | undefined;
  /** Optional listener invoked when an idle pooled client emits an asynchronous `'error'` event. */
  readonly onError?: ((error: Error) => void) | undefined;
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

/**
 * Validates and deeply snapshots bind-parameter arrays synchronously before any
 * async dispatch so mutating a caller-owned array (or nested PG array) mid-flight
 * cannot introduce `undefined`/sparse slots after validation passed.
 */
function snapshotValidatedArray(
  arr: readonly unknown[],
  path: string,
  sql: string,
  seen: WeakSet<object>,
): unknown[] {
  if (seen.has(arr)) {
    throw new PgCanonInvariantError(
      "PGCANON_CYCLIC_PARAM",
      `Cyclic array bind parameter at ${path} in SQL: ${sql.slice(0, 160)}`,
    );
  }
  seen.add(arr);
  try {
    const len = arr.length;
    const out: unknown[] = new Array(len);
    for (let idx = 0; idx < len; idx += 1) {
      if (!Object.hasOwn(arr, idx)) {
        throw new PgCanonInvariantError(
          "PGCANON_UNDEFINED_PARAM",
          `Bind parameter ${path}[${idx}] is undefined or sparse in SQL: ${sql.slice(0, 160)}`,
          {
            remediation:
              "Replace undefined/sparse array elements with explicit SQL null or omit them before binding.",
          },
        );
      }
      const el = arr[idx];
      if (el === undefined) {
        throw new PgCanonInvariantError(
          "PGCANON_UNDEFINED_PARAM",
          `Bind parameter ${path}[${idx}] is undefined or sparse in SQL: ${sql.slice(0, 160)}`,
          {
            remediation:
              "Replace undefined/sparse array elements with explicit SQL null or omit them before binding.",
          },
        );
      }
      out[idx] = Array.isArray(el)
        ? snapshotValidatedArray(el as readonly unknown[], `${path}[${idx}]`, sql, seen)
        : el;
    }
    return out;
  } finally {
    seen.delete(arr);
  }
}

function validateAndSnapshotParams(
  params: readonly unknown[] | undefined,
  sql: string,
): unknown[] | undefined {
  if (params === undefined) {
    return undefined;
  }
  const seen = new WeakSet<object>();
  const len = params.length;
  const out: unknown[] = new Array(len);
  for (let i = 0; i < len; i += 1) {
    if (!Object.hasOwn(params, i)) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Bind parameter $${i + 1} is undefined in SQL: ${sql.slice(0, 160)}`,
        {
          remediation:
            "Omit optional properties before compilation or pass SQL null explicitly; never bind JS undefined.",
        },
      );
    }
    const val = params[i];
    if (val === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_UNDEFINED_PARAM",
        `Bind parameter $${i + 1} is undefined in SQL: ${sql.slice(0, 160)}`,
        {
          remediation:
            "Omit optional properties before compilation or pass SQL null explicitly; never bind JS undefined.",
        },
      );
    }
    out[i] = Array.isArray(val)
      ? snapshotValidatedArray(val as readonly unknown[], `$${i + 1}`, sql, seen)
      : val;
  }
  return out;
}

/**
 * Builds a per-query `pg.QueryConfig` with `RAW_TEXT_PG_TYPES`. Omits `values`
 * whenever `values === undefined` so `node-postgres` preserves PostgreSQL's
 * Simple Query protocol (required for multi-statement SQL migrations), unless
 * `singleStatement` is `true`, which forces Extended Query Protocol (`queryMode: "extended"`).
 */
function buildRawTextQueryConfig(
  sql: string,
  values?: unknown[],
  singleStatement?: boolean,
): ExtendedPgQueryConfig {
  return {
    text: sql,
    ...(values !== undefined ? { values } : {}),
    types: RAW_TEXT_PG_TYPES,
    ...(singleStatement === true ? { queryMode: "extended" as const } : {}),
  };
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

function tagIfPgWireError(error: unknown): void {
  if (!(error instanceof Error) || !isPgDatabaseError(error)) return;
  const wire = error as { readonly severity?: unknown; readonly length?: unknown };
  if (typeof wire.severity === "string" && typeof wire.length === "number") {
    markPgServerError(error);
  }
}

/** Each bundled-driver lease's latched session-ending error, read by `sessionEndedError`. */
const LEASE_SESSION_ERRORS = new WeakMap<object, () => Error | undefined>();
/** Each bundled-driver lease's `CommandComplete` tags from its latest query, read by `lastQueryCommandTags`. */
const LEASE_COMMAND_TAGS = new WeakMap<object, () => readonly string[] | undefined>();

/**
 * Package-internal: the error after which a lease from this package's pg driver can no
 * longer run anything (a socket error, or an `ErrorResponse` that ended the session), or
 * `undefined` while it is usable or when `conn` comes from another driver. A caller about
 * to send `COMMIT` checks it first: a statement the driver refuses is never sent.
 */
export function sessionEndedError(conn: unknown): Error | undefined {
  if (typeof conn !== "object" || conn === null) return undefined;
  return LEASE_SESSION_ERRORS.get(conn)?.();
}

/**
 * Package-internal: PostgreSQL `CommandComplete` tag texts observed during the latest
 * query on a lease from this package's pg driver (reset at the start of every query),
 * or `undefined` when `conn` comes from another driver without wire-event hooks.
 */
export function lastQueryCommandTags(conn: unknown): readonly string[] | undefined {
  if (typeof conn !== "object" || conn === null) return undefined;
  return LEASE_COMMAND_TAGS.get(conn)?.();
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
    let asyncFatalError: Error | undefined;
    const onClientError = (err: Error): void => {
      tagIfPgWireError(err);
      if (asyncFatalError === undefined) {
        asyncFatalError = err;
      }
    };
    client.on("error", onClientError);

    let reportedStandardConformingStrings: string | undefined;
    let standardConformingStringsPoisoned = false;
    let sessionStateDirty = false;
    let sawDiscardAllInCurrentQuery = false;
    let lastReadyForQueryStatus: PgTxStatus | undefined;
    let currentQueryCommandTags: string[] | undefined;
    const wireConn = (
      client as unknown as {
        readonly connection?: {
          on?(event: string, listener: (msg: unknown) => void): void;
          off?(event: string, listener: (msg: unknown) => void): void;
          removeListener?(event: string, listener: (msg: unknown) => void): void;
          readonly parsedStatements?: Record<string, unknown>;
          readonly submittedNamedStatements?: Record<string, unknown>;
        };
      }
    ).connection;
    const hasCommandCompleteHook = typeof wireConn?.on === "function";
    const onParamStatus = (msg: unknown): void => {
      if (typeof msg !== "object" || msg === null) return;
      const rec = msg as { readonly parameterName?: unknown; readonly parameterValue?: unknown };
      if (
        rec.parameterName === "standard_conforming_strings" &&
        typeof rec.parameterValue === "string"
      ) {
        reportedStandardConformingStrings = rec.parameterValue.toLowerCase();
        if (reportedStandardConformingStrings !== "on") {
          standardConformingStringsPoisoned = true;
        }
      }
    };
    const onReadyForQuery = (msg: unknown): void => {
      if (typeof msg !== "object" || msg === null) return;
      const status = (msg as { readonly status?: unknown }).status;
      if (status === "I" || status === "T" || status === "E") {
        lastReadyForQueryStatus = status;
        if (status === "I" && sawDiscardAllInCurrentQuery) {
          sessionStateDirty = false;
          // `DISCARD ALL` dropped the server's prepared statements. Without this, `pg` skips
          // `Parse` for a named query it sent before, and that query fails with `26000`.
          for (const known of [wireConn?.parsedStatements, wireConn?.submittedNamedStatements]) {
            for (const name of Object.keys(known ?? {})) delete known?.[name];
          }
        }
        sawDiscardAllInCurrentQuery = false;
      }
    };
    const onCommandComplete = (msg: unknown): void => {
      if (typeof msg !== "object" || msg === null) return;
      const text = (msg as { readonly text?: unknown }).text;
      if (typeof text === "string") {
        if (
          text === "DECLARE CURSOR" ||
          text === "PREPARE" ||
          text === "LISTEN" ||
          text === "LOAD"
        ) {
          sessionStateDirty = true;
        } else if (text === "DISCARD ALL") {
          sawDiscardAllInCurrentQuery = true;
        }
        if (currentQueryCommandTags === undefined) {
          currentQueryCommandTags = [text];
        } else {
          currentQueryCommandTags.push(text);
        }
      }
    };
    wireConn?.on?.("parameterStatus", onParamStatus);
    wireConn?.on?.("readyForQuery", onReadyForQuery);
    wireConn?.on?.("commandComplete", onCommandComplete);

    /**
     * Whether the last statement failed without PostgreSQL's answer, as after a client-side
     * `query_timeout`. The server may still be working on it, so nobody else can use the
     * connection, unless a later answer shows that this one was read too.
     */
    let unanswered = false;
    let activeOps = 0;
    let released = false;
    const assertUsable = (action: string): void => {
      if (released) {
        throw new PgCanonInvariantError(
          "PGCANON_RELEASED_CONNECTION",
          `Attempted to execute ${action} on an already released PgLeasedConnection.`,
        );
      }
      if (asyncFatalError !== undefined) {
        throw asyncFatalError;
      }
    };
    const runLeasedOp = async <T>(action: string, fn: () => Promise<T>): Promise<T> => {
      assertUsable(action);
      activeOps += 1;
      currentQueryCommandTags = hasCommandCompleteHook ? [] : undefined;
      sawDiscardAllInCurrentQuery = false;
      try {
        const result = await fn();
        unanswered = false;
        return result;
      } catch (error) {
        sawDiscardAllInCurrentQuery = false;
        tagIfPgWireError(error);
        unanswered = !isPgDatabaseError(error) && !(error instanceof PgCanonInvariantError);
        if (
          asyncFatalError === undefined &&
          error instanceof Error &&
          serverErrorEndsSession(error)
        ) {
          // Every later statement on this connection now fails at once with this error, and
          // closing the socket fails any statement node-postgres already queued behind it.
          asyncFatalError = error;
          try {
            (
              client as unknown as {
                readonly connection?: { readonly stream?: { readonly destroy?: () => void } };
              }
            ).connection?.stream?.destroy?.();
          } catch {
            // The session is already over; the socket is closed on release regardless.
          }
        }
        if (asyncFatalError !== undefined) {
          throw asyncFatalError;
        }
        throw error;
      } finally {
        activeOps -= 1;
      }
    };

    const leased: PgLeasedConnection = {
      txStatus(): PgTxStatus | undefined {
        return lastReadyForQueryStatus;
      },
      async query<TRow = Record<string, unknown>>(
        sql: string,
        params?: readonly unknown[],
      ): Promise<PgQueryResult<TRow>> {
        assertUsable("SQL");
        const snap = validateAndSnapshotParams(params, sql);
        return runLeasedOp("SQL", async () => {
          const result = await client.query(buildRawTextQueryConfig(sql, snap));
          return normalizePgQueryResult<TRow>(result as pg.QueryResult | readonly pg.QueryResult[]);
        });
      },
      async querySingleStatement<TRow = Record<string, unknown>>(
        sql: string,
        params?: readonly unknown[],
      ): Promise<PgQueryResult<TRow>> {
        assertUsable("SQL");
        const snap = validateAndSnapshotParams(params, sql);
        return runLeasedOp("SQL", async () => {
          const result = await client.query(buildRawTextQueryConfig(sql, snap, true));
          return normalizePgQueryResult<TRow>(result as pg.QueryResult | readonly pg.QueryResult[]);
        });
      },
      async execScript(sql: string): Promise<void> {
        await runLeasedOp("SQL script", async () => {
          await client.query(buildRawTextQueryConfig(sql, undefined));
        });
      },
      async queryRaw<TRow = unknown>(
        config: PgRawQueryConfig,
        params?: readonly unknown[],
      ): Promise<PgRawQueryResult<TRow>> {
        assertUsable("SQL");
        const effectiveParams = params ?? config.values;
        const snap = validateAndSnapshotParams(effectiveParams, config.text);
        const queryConfig: ExtendedPgQueryConfig = {
          text: config.text,
          ...(config.name !== undefined && config.singleStatement !== true
            ? { name: config.name }
            : {}),
          ...(config.rowMode !== undefined ? { rowMode: config.rowMode } : {}),
          ...(config.types !== undefined ? { types: config.types } : {}),
          ...(config.singleStatement === true ? { queryMode: "extended" as const } : {}),
        };
        return runLeasedOp("SQL", async () => {
          const result =
            snap === undefined
              ? await client.query(queryConfig)
              : await client.query(queryConfig, snap);
          return normalizePgRawQueryResult<TRow>(
            result as pg.QueryResult | readonly pg.QueryResult[],
          );
        });
      },
      supportsProtocolPipelining: false,
      async pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
        assertUsable("SQL pipeline");
        // Snapshot every statement's SQL, flags, and validated parameters synchronously
        // before the first async boundary so caller mutations cannot corrupt later steps.
        const configs: ExtendedPgQueryConfig[] = [];
        for (const stmt of queries) {
          const snap = validateAndSnapshotParams(stmt.params, stmt.sql);
          configs.push(buildRawTextQueryConfig(stmt.sql, snap, stmt.singleStatement));
        }
        if (configs.length === 0) {
          return [];
        }
        const out: PgQueryResult[] = [];
        for (const cfg of configs) {
          const res = await runLeasedOp("SQL pipeline", async () => {
            const result = await client.query(cfg);
            return normalizePgQueryResult<Record<string, unknown>>(
              result as pg.QueryResult | readonly pg.QueryResult[],
            );
          });
          out.push(res);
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
          wireConn.off("commandComplete", onCommandComplete);
        } else {
          wireConn?.removeListener?.("parameterStatus", onParamStatus);
          wireConn?.removeListener?.("readyForQuery", onReadyForQuery);
          wireConn?.removeListener?.("commandComplete", onCommandComplete);
        }
        const sessionGucPoisoned =
          standardConformingStringsPoisoned ||
          (reportedStandardConformingStrings !== undefined &&
            reportedStandardConformingStrings !== "on");
        const shouldDestroy =
          destroy ||
          activeOps > 0 ||
          (lastReadyForQueryStatus !== undefined && lastReadyForQueryStatus !== "I") ||
          unanswered ||
          asyncFatalError !== undefined ||
          sessionGucPoisoned ||
          sessionStateDirty;
        try {
          client.release(shouldDestroy);
        } catch (releaseErr) {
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
    LEASE_SESSION_ERRORS.set(leased, () => asyncFatalError);
    LEASE_COMMAND_TAGS.set(leased, () => currentQueryCommandTags);
    return leased;
  };

  return {
    connect,

    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      const snap = validateAndSnapshotParams(params, sql);
      const conn = await connect();
      let destroy = true;
      try {
        const res = await conn.query<TRow>(sql, snap);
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
 *
 * Add your own `pool.on("error", ...)` listener. `pg` emits `error` on the pool when an idle
 * connection drops, and Node ends the process if nothing listens. `createPgDriver` adds one.
 */
export function fromPgPool(pool: pg.Pool, options?: FromPgPoolOptions): PgDriver {
  assertNoBinaryMode((pool as { readonly options?: unknown }).options, "fromPgPool");
  return wrapPgPool(pool, options?.closePool === true);
}

export function createPgDriver(config: PgDriverConfig): PgDriver {
  assertNoBinaryMode(config, "createPgDriver");
  const { applicationName, onError, ...rest } = config;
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
  pool.on("error", (err) => {
    onError?.(err);
  });

  return wrapPgPool(pool, true);
}

function emitSafeReleaseWarning(error: unknown, context: string): void {
  try {
    const detail = error instanceof Error ? error.message : String(error);
    process.emitWarning(`${context}: ${detail}`, { code: "PGCANON_RELEASE_ERROR" });
  } catch {
    // Never allow cleanup diagnostics to mask an established outcome.
  }
}

/**
 * Non-throwing connection release boundary shared by transaction, queue, catalog,
 * migration, and test executors so a throwing pool/driver `release()` hook (such
 * as a synchronous `pg.Pool` `'release'` listener error) or an async rejecting
 * `onReleaseError` observer can never overwrite an already-established transaction
 * outcome or trigger an `unhandledRejection` crash.
 */
export function safeReleaseConnection(
  conn: PgLeasedConnection | undefined,
  destroy: boolean,
  onReleaseError?: (error: unknown) => unknown,
): void {
  if (conn === undefined) return;
  try {
    conn.release(destroy);
  } catch (releaseError) {
    if (onReleaseError !== undefined) {
      try {
        const maybePromise: unknown = onReleaseError(releaseError);
        if (
          maybePromise !== null &&
          (typeof maybePromise === "object" || typeof maybePromise === "function") &&
          typeof (maybePromise as PromiseLike<unknown>).then === "function"
        ) {
          (maybePromise as PromiseLike<unknown>).then(undefined, (cbErr: unknown) => {
            emitSafeReleaseWarning(
              cbErr,
              "Async onReleaseError observer rejected after transaction completion",
            );
          });
        }
      } catch {
        // Never allow cleanup diagnostic callbacks to mask an established outcome.
      }
      return;
    }
    emitSafeReleaseWarning(
      releaseError,
      "Connection release failed after transaction completion (connection was disposed to preserve pool health)",
    );
  }
}
