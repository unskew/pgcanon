/**
 * Core invariant: Pure, zero-I/O PostgreSQL connection string normalizer and
 * rewriter supporting both URI form (`postgres://...` / `postgresql://...`) and
 * libpq keyword=value form (`host=... port=... dbname=... user=... password=...`),
 * emitting canonical `postgresql://` URIs compatible with `node-postgres`.
 */

import { PgCanonInvariantError } from "./errors.js";

export interface PgConnectionStringOverrides {
  readonly database?: string | undefined;
  readonly user?: string | undefined;
  readonly password?: string | undefined;
}

const PG_URI_RE = /^postgres(?:ql)?:\/\//i;
const LIBPQ_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

interface LibpqEntry {
  readonly key: string;
  readonly value: string;
}

function parseLibpqConnString(input: string): LibpqEntry[] {
  const entries: LibpqEntry[] = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    while (i < len && /\s/.test(input[i] ?? "")) i += 1;
    if (i >= len) break;

    const keyStart = i;
    while (i < len && input[i] !== "=" && !/\s/.test(input[i] ?? "")) i += 1;
    const key = input.slice(keyStart, i);
    if (!LIBPQ_KEY_RE.test(key)) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CONN_STRING",
        `Invalid PostgreSQL connection string: expected URI (postgres://...) or libpq key=value syntax near "${key}"`,
      );
    }

    while (i < len && /\s/.test(input[i] ?? "")) i += 1;
    if (input[i] !== "=") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CONN_STRING",
        `Invalid libpq connection string: missing '=' after key "${key}"`,
      );
    }
    i += 1;
    while (i < len && /\s/.test(input[i] ?? "")) i += 1;

    let value = "";
    if (input[i] === "'") {
      i += 1;
      let closed = false;
      while (i < len) {
        const ch = input[i];
        if (ch === "\\" && i + 1 < len) {
          value += input[i + 1];
          i += 2;
          continue;
        }
        if (ch === "'") {
          i += 1;
          closed = true;
          break;
        }
        value += ch;
        i += 1;
      }
      if (!closed) {
        throw new PgCanonInvariantError(
          "PGCANON_INVALID_CONN_STRING",
          `Invalid libpq connection string: unterminated single-quoted value for key "${key}"`,
        );
      }
    } else {
      while (i < len && !/\s/.test(input[i] ?? "")) {
        if (input[i] === "\\" && i + 1 < len) {
          value += input[i + 1];
          i += 2;
          continue;
        }
        value += input[i];
        i += 1;
      }
    }
    entries.push({ key, value });
  }

  if (entries.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CONN_STRING",
      "Invalid PostgreSQL connection string: connection string is empty",
    );
  }
  return entries;
}

function libpqEntriesToUri(entries: readonly LibpqEntry[]): string {
  let host: string | undefined;
  let port: string | undefined;
  let dbname: string | undefined;
  let user: string | undefined;
  let password: string | undefined;
  const queryParams = new URLSearchParams();

  for (const { key, value } of entries) {
    switch (key) {
      case "host":
        host = value;
        break;
      case "port":
        port = value;
        break;
      case "dbname":
        dbname = value;
        break;
      case "user":
        user = value;
        break;
      case "password":
        password = value;
        break;
      default:
        queryParams.set(key, value);
        break;
    }
  }

  let auth = "";
  if (user !== undefined || password !== undefined) {
    auth = `${encodeURIComponent(user ?? "")}${password !== undefined ? `:${encodeURIComponent(password)}` : ""}@`;
  }

  let authority = "";
  if (host?.startsWith("/")) {
    // Unix socket directory path: pass via query param so pg-connection-string preserves it cleanly.
    queryParams.set("host", host);
    if (port !== undefined) queryParams.set("port", port);
  } else {
    const formattedHost =
      host === undefined ? "" : host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    authority = `${formattedHost}${port !== undefined ? `:${port}` : ""}`;
  }

  const path = dbname !== undefined ? `/${encodeURIComponent(dbname)}` : "";
  const qs = queryParams.toString();
  return `postgresql://${auth}${authority}${path}${qs.length > 0 ? `?${qs}` : ""}`;
}

/**
 * Normalizes either a PostgreSQL URI (`postgres://...` / `postgresql://...`) or
 * a libpq keyword=value string (`host=... port=... dbname=...`) into a
 * `node-postgres`-compatible PostgreSQL URI.
 */
export function normalizePgConnectionString(connStr: string): string {
  const trimmed = connStr.trim();
  if (PG_URI_RE.test(trimmed)) {
    return trimmed;
  }
  return libpqEntriesToUri(parseLibpqConnString(trimmed));
}

/**
 * Rewrites `database`, `user`, and/or `password` on either a PostgreSQL URI
 * (`postgres://...` / `postgresql://...`) or a libpq keyword=value string
 * (`host=... port=... dbname=...`), returning a canonical PostgreSQL URI.
 */
export function rewritePgConnectionString(
  baseConnStr: string,
  overrides: PgConnectionStringOverrides,
): string {
  const normalized = normalizePgConnectionString(baseConnStr);
  const url = new URL(normalized);
  if (overrides.database !== undefined) {
    url.pathname = `/${encodeURIComponent(overrides.database)}`;
  }
  if (overrides.user !== undefined) {
    url.username = encodeURIComponent(overrides.user);
  }
  if (overrides.password !== undefined) {
    url.password = encodeURIComponent(overrides.password);
  }
  return url.toString();
}
