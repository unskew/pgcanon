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
const PG_CONN_STR_REENCODE_TRIGGER_RE = / |%[^a-f0-9]|%[a-f0-9][^a-f0-9]/i;

/**
 * Encodes a PostgreSQL database name for a `postgresql://` URI pathname and
 * proves exact round-trip identity under `pg-connection-string`'s parser
 * (`decodeURI(new URL(uri).pathname.slice(1))`).
 *
 * Fails closed (`PGCANON_UNREPRESENTABLE_DATABASE_NAME`) for names that
 * `node-postgres`'s URI parser cannot decode identically (such as `.`, `..`,
 * `?`, `#`, `\`, or literal `%XX` sequences).
 */
function encodePgUriDatabasePath(dbname: string): string {
  if (dbname.length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_UNREPRESENTABLE_DATABASE_NAME",
      "Database name cannot be empty in a PostgreSQL connection URI",
    );
  }
  const encoded = encodeURI(dbname);
  let probeUrl: URL;
  try {
    probeUrl = new URL(`postgresql://probe.invalid/${encoded}`);
  } catch (cause) {
    throw new PgCanonInvariantError(
      "PGCANON_UNREPRESENTABLE_DATABASE_NAME",
      `Database name ${JSON.stringify(dbname)} cannot be represented faithfully in a node-postgres URI`,
      { cause },
    );
  }
  const parsedPath = probeUrl.pathname.slice(1);
  let decoded: string;
  try {
    decoded = decodeURI(parsedPath);
  } catch {
    decoded = "";
  }
  if (
    probeUrl.search !== "" ||
    probeUrl.hash !== "" ||
    PG_CONN_STR_REENCODE_TRIGGER_RE.test(probeUrl.pathname) ||
    decoded !== dbname
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_UNREPRESENTABLE_DATABASE_NAME",
      `Database name ${JSON.stringify(dbname)} cannot round-trip faithfully through node-postgres URI parsing (pg-connection-string decodes pathname with decodeURI); pass structured PgDriverConfig { database } instead`,
    );
  }
  return `/${parsedPath}`;
}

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

  const useQueryCredentials = host === undefined || host.startsWith("/");
  let auth = "";
  let authority = "";
  if (host === undefined || host.startsWith("/")) {
    // Unix socket paths and hostless libpq strings cannot carry authority credentials in
    // WHATWG URLs (`postgresql://user@/db` throws ERR_INVALID_URL). Pass them as query
    // parameters, which both WHATWG URL and node-postgres (`pg-connection-string`) accept.
    if (host !== undefined) queryParams.set("host", host);
    if (port !== undefined) queryParams.set("port", port);
    if (user !== undefined) queryParams.set("user", user);
    if (password !== undefined) queryParams.set("password", password);
  } else {
    if (user !== undefined || password !== undefined) {
      auth = `${encodeURIComponent(user ?? "")}${password !== undefined ? `:${encodeURIComponent(password)}` : ""}@`;
    }
    const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    authority = `${formattedHost}${port !== undefined ? `:${port}` : ""}`;
  }

  const path =
    dbname !== undefined ? encodePgUriDatabasePath(dbname) : useQueryCredentials ? "/" : "";
  const qs = queryParams.toString();
  return `postgresql://${auth}${authority}${path}${qs.length > 0 ? `?${qs}` : ""}`;
}

const EMPTY_HOST_WITH_AUTH_RE = /^(postgres(?:ql)?:\/\/)([^/?#@]*)@(\/|\?|$)(.*)$/i;

function safeDecodeUriComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function hasQueryParamCaseInsensitive(params: URLSearchParams, targetLower: string): boolean {
  for (const key of params.keys()) {
    if (key.toLowerCase() === targetLower) return true;
  }
  return false;
}

function deleteQueryParamsCaseInsensitive(
  params: URLSearchParams,
  targetsLower: readonly string[],
): void {
  const targetSet = new Set(targetsLower);
  const toDelete: string[] = [];
  for (const key of params.keys()) {
    if (targetSet.has(key.toLowerCase())) {
      toDelete.push(key);
    }
  }
  for (const key of toDelete) {
    params.delete(key);
  }
}

function normalizePgUri(uri: string): string {
  const emptyHostMatch = EMPTY_HOST_WITH_AUTH_RE.exec(uri);
  if (emptyHostMatch === null) {
    return uri;
  }
  const scheme = emptyHostMatch[1] ?? "postgresql://";
  const userInfo = emptyHostMatch[2] ?? "";
  const sep = emptyHostMatch[3] ?? "";
  const rest = emptyHostMatch[4] ?? "";
  const baseUri = `${scheme}${sep === "" ? "/" : `${sep}${rest}`}`;
  const url = new URL(baseUri);

  const colonIdx = userInfo.indexOf(":");
  const rawUser = colonIdx === -1 ? userInfo : userInfo.slice(0, colonIdx);
  const rawPassword = colonIdx === -1 ? undefined : userInfo.slice(colonIdx + 1);
  if (rawUser.length > 0 && !hasQueryParamCaseInsensitive(url.searchParams, "user")) {
    url.searchParams.set("user", safeDecodeUriComponent(rawUser));
  }
  if (rawPassword !== undefined && !hasQueryParamCaseInsensitive(url.searchParams, "password")) {
    url.searchParams.set("password", safeDecodeUriComponent(rawPassword));
  }
  return url.toString();
}

/**
 * Normalizes either a PostgreSQL URI (`postgres://...` / `postgresql://...`) or
 * a libpq keyword=value string (`host=... port=... dbname=...`) into a
 * `node-postgres`- and WHATWG-`URL`-compatible PostgreSQL URI.
 */
export function normalizePgConnectionString(connStr: string): string {
  const trimmed = connStr.trim();
  if (PG_URI_RE.test(trimmed)) {
    return normalizePgUri(trimmed);
  }
  return libpqEntriesToUri(parseLibpqConnString(trimmed));
}

/**
 * Rewrites `database`, `user`, and/or `password` on either a PostgreSQL URI
 * (`postgres://...` / `postgresql://...`) or a libpq keyword=value string
 * (`host=... port=... dbname=...`), removing superseded query parameters so
 * `node-postgres` (`pg-connection-string`) always honors the overridden values.
 */
export function rewritePgConnectionString(
  baseConnStr: string,
  overrides: PgConnectionStringOverrides,
): string {
  const normalized = normalizePgConnectionString(baseConnStr);
  const url = new URL(normalized);
  const hasHost = url.hostname.length > 0;

  if (overrides.database !== undefined) {
    deleteQueryParamsCaseInsensitive(url.searchParams, ["dbname", "database"]);
    url.pathname = encodePgUriDatabasePath(overrides.database);
  }
  if (overrides.user !== undefined) {
    deleteQueryParamsCaseInsensitive(url.searchParams, ["user"]);
    if (hasHost) {
      url.username = encodeURIComponent(overrides.user);
    } else {
      url.searchParams.set("user", overrides.user);
    }
  }
  if (overrides.password !== undefined) {
    deleteQueryParamsCaseInsensitive(url.searchParams, ["password"]);
    if (hasHost) {
      url.password = encodeURIComponent(overrides.password);
    } else {
      url.searchParams.set("password", overrides.password);
    }
  }
  return url.toString();
}
