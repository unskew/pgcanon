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

export interface LibpqPasswordSpan {
  readonly keyStart: number;
  readonly valueStart: number;
  readonly valueEnd: number;
  readonly raw: string;
  readonly unescaped: string;
}

const LIBPQ_PASSWORD_HEAD_RE = /\bpassword\s*=\s*/gi;

/**
 * Scans a single libpq value starting at `valueStart` (single-quoted or unquoted),
 * applying libpq backslash-escape decoding in both modes. When `allowUnterminated`
 * is `true` (used for fail-closed redaction on truncated log strings), an unclosed
 * single quote consumes through end-of-string instead of throwing.
 */
function scanLibpqValue(
  input: string,
  valueStart: number,
  key: string,
  allowUnterminated: boolean,
): { readonly valueEnd: number; readonly unescaped: string } {
  const len = input.length;
  let i = valueStart;
  let unescaped = "";
  if (input[i] === "'") {
    i += 1;
    let closed = false;
    while (i < len) {
      const ch = input[i];
      if (ch === "\\" && i + 1 < len) {
        unescaped += input[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") {
        // libpq has no doubled quote, but a mistyped `'a''b'` must be redacted whole.
        if (allowUnterminated && input[i + 1] === "'") {
          unescaped += "'";
          i += 2;
          continue;
        }
        i += 1;
        closed = true;
        break;
      }
      unescaped += ch;
      i += 1;
    }
    if (!closed && !allowUnterminated) {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CONN_STRING",
        `Invalid libpq connection string: unterminated single-quoted value for key "${key}"`,
      );
    }
    return { valueEnd: i, unescaped };
  }
  while (i < len && !/\s/.test(input[i] ?? "")) {
    if (input[i] === "\\" && i + 1 < len) {
      unescaped += input[i + 1];
      i += 2;
      continue;
    }
    unescaped += input[i];
    i += 1;
  }
  return { valueEnd: i, unescaped };
}

/**
 * Locates every `password=...` value span in free-form text or a libpq connection
 * string using the exact same libpq backslash-escape rules as `parseLibpqConnString`,
 * failing closed through end-of-string on unterminated single-quoted values.
 */
export function scanLibpqPasswordSpans(input: string): readonly LibpqPasswordSpan[] {
  const spans: LibpqPasswordSpan[] = [];
  LIBPQ_PASSWORD_HEAD_RE.lastIndex = 0;
  for (;;) {
    const match = LIBPQ_PASSWORD_HEAD_RE.exec(input);
    if (match === null) break;
    const valueStart = match.index + match[0].length;
    const { valueEnd, unescaped } = scanLibpqValue(input, valueStart, "password", true);
    spans.push({
      keyStart: match.index,
      valueStart,
      valueEnd,
      raw: input.slice(valueStart, valueEnd),
      unescaped,
    });
    if (valueEnd > LIBPQ_PASSWORD_HEAD_RE.lastIndex) {
      LIBPQ_PASSWORD_HEAD_RE.lastIndex = valueEnd;
    }
  }
  return spans;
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
        `Invalid PostgreSQL connection string: expected URI (postgres://...) or libpq key=value syntax at offset ${keyStart}`,
      );
    }

    while (i < len && /\s/.test(input[i] ?? "")) i += 1;
    if (input[i] !== "=") {
      throw new PgCanonInvariantError(
        "PGCANON_INVALID_CONN_STRING",
        `Invalid libpq connection string: missing '=' after key at offset ${keyStart}`,
      );
    }
    i += 1;
    while (i < len && /\s/.test(input[i] ?? "")) i += 1;

    const { valueEnd, unescaped } = scanLibpqValue(input, i, key, false);
    i = valueEnd;
    entries.push({ key, value: unescaped });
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

  const useQueryCredentials = host === undefined || host === "" || host.startsWith("/");
  let auth = "";
  let authority = "";
  if (host === undefined || host === "" || host.startsWith("/")) {
    // Unix socket paths and hostless libpq strings cannot carry authority credentials in
    // WHATWG URLs (`postgresql://user@/db` throws ERR_INVALID_URL). Pass them as query
    // parameters, which both WHATWG URL and node-postgres (`pg-connection-string`) accept.
    if (host !== undefined && host !== "") queryParams.set("host", host);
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

/** Mirrors pg-connection-string: exact-case key, last occurrence wins, empty means unset. */
function effectiveQueryParam(params: URLSearchParams, key: string): string | undefined {
  const value = params.getAll(key).at(-1);
  return value === undefined || value === "" ? undefined : value;
}

function parsePgUrl(uri: string): URL {
  try {
    return new URL(uri);
  } catch {
    // Do not attach `cause`: Node's ERR_INVALID_URL retains the raw URL (including credentials) in `.input`.
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_CONN_STRING",
      "Invalid PostgreSQL connection URI: not parseable as a single-host URL",
    );
  }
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
  const url = parsePgUrl(baseUri);

  const colonIdx = userInfo.indexOf(":");
  const rawUser = colonIdx === -1 ? userInfo : userInfo.slice(0, colonIdx);
  const rawPassword = colonIdx === -1 ? undefined : userInfo.slice(colonIdx + 1);
  if (rawUser.length > 0 && effectiveQueryParam(url.searchParams, "user") === undefined) {
    url.searchParams.set("user", safeDecodeUriComponent(rawUser));
  }
  if (
    rawPassword !== undefined &&
    effectiveQueryParam(url.searchParams, "password") === undefined
  ) {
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
  const url = parsePgUrl(normalized);
  const hasHost = url.hostname.length > 0;
  const authorityUser =
    hasHost && url.username.length > 0 ? safeDecodeUriComponent(url.username) : undefined;
  const baseUser = effectiveQueryParam(url.searchParams, "user") ?? authorityUser;

  if (overrides.database !== undefined) {
    deleteQueryParamsCaseInsensitive(url.searchParams, ["dbname", "database"]);
    url.pathname = encodePgUriDatabasePath(overrides.database);
  }
  if (overrides.user !== undefined) {
    const userChanged = baseUser === undefined || overrides.user !== baseUser;
    deleteQueryParamsCaseInsensitive(url.searchParams, ["user"]);
    if (hasHost) {
      url.username = encodeURIComponent(overrides.user);
    } else {
      url.searchParams.set("user", overrides.user);
    }
    if (userChanged && overrides.password === undefined) {
      url.password = "";
      deleteQueryParamsCaseInsensitive(url.searchParams, ["password"]);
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
