/**
 * Core invariant: Adapts a guarded `PgConnection` into a `pg.PoolClient`-compatible
 * promise-only query facade (`asPgClient`) so third-party query builders
 * (`drizzle(tx.pgClient, { schema })`, Kysely, `sqlc-gen-ts`, raw `pg`) compose
 * inside `withScope` with zero casts while blocking callbacks, streams, binary
 * mode, and manual connection lifecycle calls.
 */

import pg from "pg";
import type { PgConnection, PgRawQueryConfig } from "./driver.js";
import { PgCanonInvariantError } from "./errors.js";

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
 * when `queryRaw` is unavailable, and fails closed with
 * `PGCANON_CLIENT_LIFECYCLE_OWNED` if callers invoke `release()`, `connect()`,
 * or `end()`.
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
          "PgConnection does not implement queryRaw, which is required by asPgClient() for standard pg type parsing (use tx.query(...) for raw-text drivers)",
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
