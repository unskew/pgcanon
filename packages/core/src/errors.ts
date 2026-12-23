/**
 * Core invariant: Sentinel errors carry `Symbol.for("pgcanon/...")` brands so
 * cross-bundle checks stay reliable, `assertNever` enforces exhaustive
 * tagged-union handling, and driver errors are classified strictly: a
 * PostgreSQL SQLSTATE is never confused with a Node.js errno code (`EPIPE`).
 */

const INVARIANT_ERROR_BRAND = Symbol.for("pgcanon/invariant-error");
const COMMIT_UNKNOWN_ERROR_BRAND = Symbol.for("pgcanon/commit-unknown-error");

export interface PgDatabaseError extends Error {
  readonly code?: string;
  readonly severity?: string;
  readonly detail?: string;
  readonly hint?: string;
  readonly schema?: string;
  readonly table?: string;
  readonly column?: string;
  readonly constraint?: string;
  readonly file?: string;
  readonly routine?: string;
}

export class PgCanonInvariantError extends Error {
  readonly [INVARIANT_ERROR_BRAND] = true;
  readonly code: string;
  readonly remediation?: string;

  constructor(code: string, message: string, options?: { cause?: unknown; remediation?: string }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "PgCanonInvariantError";
    this.code = code;
    if (options?.remediation !== undefined) {
      this.remediation = options.remediation;
    }
  }
}

export function isPgCanonInvariantError(value: unknown): value is PgCanonInvariantError {
  return (
    typeof value === "object" &&
    value !== null &&
    INVARIANT_ERROR_BRAND in value &&
    (value as Record<symbol, unknown>)[INVARIANT_ERROR_BRAND] === true
  );
}

/**
 * Thrown by operation-owned executors (such as queue claim/completion APIs) when
 * `COMMIT` was already dispatched over the wire and PostgreSQL neither confirmed
 * `"COMMIT"` nor returned a definitive server-side abort/rollback. Callers MUST
 * treat the durable transaction outcome as unknown (never assuming rollback).
 */
export class PgCanonCommitUnknownError extends PgCanonInvariantError {
  readonly [COMMIT_UNKNOWN_ERROR_BRAND] = true;
  readonly operation: string;
  readonly phase = "commit" as const;
  readonly commandTag?: string | undefined;

  constructor(
    operation: string,
    message: string,
    options?: { readonly cause?: unknown; readonly commandTag?: string | undefined },
  ) {
    super("PGCANON_COMMIT_UNKNOWN", message, {
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
    this.name = "PgCanonCommitUnknownError";
    this.operation = operation;
    if (options?.commandTag !== undefined) {
      this.commandTag = options.commandTag;
    }
  }
}

export function isPgCanonCommitUnknownError(value: unknown): value is PgCanonCommitUnknownError {
  return (
    typeof value === "object" &&
    value !== null &&
    COMMIT_UNKNOWN_ERROR_BRAND in value &&
    (value as Record<symbol, unknown>)[COMMIT_UNKNOWN_ERROR_BRAND] === true
  );
}

/** SQLSTATE: exactly 5 characters from `[0-9A-Z]`. */
const SQLSTATE_RE = /^[0-9A-Z]{5}$/;

/** Node.js socket / OS errno codes that signal a lost or unusable connection. */
export const NODE_CONNECTION_ERRNOS: ReadonlySet<string> = new Set([
  "EPIPE",
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "ETIMEDOUT",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ENETDOWN",
  "ENOTCONN",
  "EAI_AGAIN",
]);

/** Additional 5-character Node errno codes that would otherwise match the SQLSTATE shape. */
const NODE_FIVE_CHAR_ERRNOS: ReadonlySet<string> = new Set([
  "EPIPE",
  "EPERM",
  "EBADF",
  "EBUSY",
  "EROFS",
  "ESRCH",
  "EXDEV",
  "ENXIO",
  "EFBIG",
  "EMFILE",
  "ENFILE",
  "EINTR",
  "ELOOP",
  "E2BIG",
]);

function isNodeSystemError(value: Error): boolean {
  const maybe = value as {
    readonly code?: unknown;
    readonly errno?: unknown;
    readonly syscall?: unknown;
  };
  if (typeof maybe.errno === "number" || typeof maybe.syscall === "string") return true;
  return (
    typeof maybe.code === "string" &&
    (NODE_FIVE_CHAR_ERRNOS.has(maybe.code) || NODE_CONNECTION_ERRNOS.has(maybe.code))
  );
}

/**
 * True only for errors carrying a genuine PostgreSQL SQLSTATE. Node errno
 * errors (`EPIPE`, `ECONNRESET`, anything with `errno`/`syscall`) are excluded
 * even when their code happens to be five upper-case characters.
 */
export function isPgDatabaseError(value: unknown): value is PgDatabaseError {
  if (!(value instanceof Error)) {
    return false;
  }
  const maybe = value as { readonly code?: unknown };
  if (typeof maybe.code !== "string" || !SQLSTATE_RE.test(maybe.code)) {
    return false;
  }
  return !isNodeSystemError(value);
}

/** True for PostgreSQL-raised kernel security breaches (custom `PGCxx` SQLSTATEs). */
export function isSecurityBreachError(error: unknown): error is PgDatabaseError {
  return isPgDatabaseError(error) && error.code?.startsWith("PGC") === true;
}

/** Wraps a `PGCxx` database error into the thrown kernel invariant error (idempotent). */
export function toSecurityBreachError(error: PgDatabaseError): PgCanonInvariantError {
  if (isPgCanonInvariantError(error)) {
    return error;
  }
  const code = error.code ?? "PGC00";
  const remediation =
    code === "PGC02"
      ? "Connect application pools as least-privilege role app_web or app_worker (never a SUPERUSER or BYPASSRLS role)."
      : code === "PGC01"
        ? "Each transaction can enter a verified scope only once; do not call app.enter_* again inside an already-scoped transaction."
        : undefined;
  return new PgCanonInvariantError(
    code,
    `Security/kernel invariant breach (${code}): ${error.message}`,
    {
      cause: error,
      ...(remediation !== undefined ? { remediation } : {}),
    },
  );
}

export type InsufficientPrivilegeKind = "forbidden" | "misconfig";

/** Broken schema/deployment GRANT errors emitted by PostgreSQL (`42501`). */
const BROKEN_GRANT_RE =
  /\bpermission denied for (?:table|column|function|procedure|routine|schema|sequence|view|materialized view|relation|type|domain|database|language|aggregate|operator|parameter|foreign-data wrapper|foreign server|tablespace|large object)\b/i;

/** Genuine RLS / authorization denial messages (`42501`). */
const AUTH_DENIAL_RE =
  /row-level security policy|does not satisfy required roles|invitation belongs to a different email|system audit proof rejected|system audit record is missing|requires active [a-z_]+ scope|access denied|forbidden|not authorized|unauthorized|app\.enter_[a-z0-9_]+|attach_system_audit/i;

/**
 * Classifies PostgreSQL insufficient-privilege errors (`42501` / `P0403`):
 * returns `"forbidden"` only for genuine RLS or authorization denials and
 * `"misconfig"` for broken schema/deployment `GRANT`s (and unrecognized `42501`
 * messages, failing closed so missing grants are never disguised as HTTP 403).
 */
export function classifyInsufficientPrivilege(error: PgDatabaseError): InsufficientPrivilegeKind {
  if (error.code === "P0403") {
    return "forbidden";
  }
  if (BROKEN_GRANT_RE.test(error.message)) {
    return "misconfig";
  }
  if (AUTH_DENIAL_RE.test(error.message)) {
    return "forbidden";
  }
  return "misconfig";
}

/** Wraps a broken-GRANT `42501` error into a loud kernel invariant error. */
export function toPrivilegeMisconfigError(error: PgDatabaseError): PgCanonInvariantError {
  return new PgCanonInvariantError(
    "PGCANON_PRIVILEGE_MISCONFIG",
    `Database privilege/GRANT misconfiguration (SQLSTATE ${error.code ?? "42501"}): ${error.message}`,
    {
      cause: error,
      remediation:
        "Inspect schema/table/column/function GRANTs and run `pgcanon diff --mode exact` (or `verifyAgainstReference`). Authorization denials should surface as RLS policy violations or SQLSTATE P0403.",
    },
  );
}

/** Shutdowns, a refused connection, and `idle_session_timeout`. */
const CONNECTION_LOSS_SQLSTATES: ReadonlySet<string> = new Set([
  "57P01",
  "57P02",
  "57P03",
  "57P05",
]);

/** Timeouts that end the session together with its open transaction. */
export const FATAL_TIMEOUT_CODES: ReadonlySet<string> = new Set(["25P03", "25P04"]);

/** Matches the entire PostgreSQL SQLSTATE class 08 (Connection Exception, incl. 08006, 08007, 08P01). */
const PG_CLASS_08_SQLSTATE_RE = /^08[0-9A-Z]{3}$/i;

/**
 * Official PostgreSQL 18 SQLSTATE 2-character class prefixes (Appendix A) plus
 * pgcanon's own `PGCxx` kernel security-breach prefix. Unrecognized custom
 * 5-character codes (such as driver-synthesized `"DBERR"`) do NOT prove a
 * PostgreSQL server rollback response unless branded at the `pg` wire boundary.
 */
const KNOWN_PG_SQLSTATE_CLASSES: ReadonlySet<string> = new Set([
  "00",
  "01",
  "02",
  "03",
  "08",
  "09",
  "0A",
  "0B",
  "0F",
  "0L",
  "0P",
  "0Z",
  "20",
  "21",
  "22",
  "23",
  "24",
  "25",
  "26",
  "27",
  "28",
  "2B",
  "2D",
  "2F",
  "34",
  "38",
  "39",
  "3B",
  "3D",
  "3F",
  "40",
  "42",
  "44",
  "53",
  "54",
  "55",
  "57",
  "58",
  "72",
  "F0",
  "HV",
  "P0",
  "XX",
]);

/**
 * Module-private WeakSet branding genuine PostgreSQL server `ErrorResponse`
 * objects observed directly at the `pg` wire-protocol boundary (`createPgDriver`
 * / `fromPgPool`). Unforgeable from outside `@pgcanon/core` (`markPgServerError`
 * is package-internal and omitted from `@pgcanon/core`'s public entrypoint).
 * Note: the WeakSet is per `@pgcanon/core` module instance; if an application
 * bundles duplicate copies, non-standard custom `ERRCODE`s at `COMMIT` fail
 * closed safely as `CommitUnknown`.
 */
const VERIFIED_PG_SERVER_ERRORS = new WeakSet<Error>();

/**
 * Package-internal helper: brands an `Error` originating from a real PostgreSQL
 * wire `ErrorResponse` packet (`severity` + `length` + valid SQLSTATE) so
 * `classifyDispatchedCommitError` and `isConnectionLossError` can distinguish
 * genuine server errors (including custom `RAISE EXCEPTION USING ERRCODE = '...'`)
 * from arbitrary driver-synthesized 5-char codes.
 */
export function markPgServerError(error: unknown): void {
  if (error instanceof Error && isPgDatabaseError(error)) {
    VERIFIED_PG_SERVER_ERRORS.add(error);
  }
}

/** True when `error` was branded as a real PostgreSQL wire `ErrorResponse`. */
export function isVerifiedPgServerError(error: unknown): error is PgDatabaseError {
  return error instanceof Error && VERIFIED_PG_SERVER_ERRORS.has(error) && isPgDatabaseError(error);
}

/** True when `code` belongs to an official PostgreSQL 18 SQLSTATE class or `PGCxx`. */
export function isKnownPgSqlStateClass(code: string | undefined): boolean {
  if (typeof code !== "string" || code.length !== 5) return false;
  const upper = code.toUpperCase();
  return KNOWN_PG_SQLSTATE_CLASSES.has(upper.slice(0, 2)) || upper.startsWith("PGC");
}

/** Exact lower-cased message fragments emitted by node-postgres on connection loss. */
const PG_CONNECTION_LOSS_MESSAGES: readonly string[] = [
  "connection terminated unexpectedly",
  "connection terminated",
  "connection ended",
  "client has encountered a connection error and is not queryable",
  "client was closed and is not queryable",
  "cannot use a pool after calling end on the pool",
];

/**
 * Returns `true` for PostgreSQL SQLSTATE codes whose commit outcome cannot be
 * proven rolled back once `COMMIT` has been dispatched over the wire:
 * - Entire SQLSTATE class `08xxx` (Connection Exception, including PgBouncer `08P01`,
 *   `08006`, `08007`),
 * - `40003` (`statement_completion_unknown`),
 * - `57P01`/`57P02`/`57P03`/`57P05` (shutdowns and `idle_session_timeout`).
 */
export function isCommitOutcomeUnknownSqlState(code: string | undefined): boolean {
  if (typeof code !== "string" || code.length !== 5) return false;
  return (
    PG_CLASS_08_SQLSTATE_RE.test(code) || code === "40003" || CONNECTION_LOSS_SQLSTATES.has(code)
  );
}

/**
 * Classifies a connection drop: PostgreSQL shutdowns (`57P01`/`57P02`/`57P03`),
 * `idle_session_timeout` (`57P05`),
 * the entire SQLSTATE class `08xxx` (including PgBouncer `08P01`), an explicit Node
 * errno allowlist, or node-postgres connection-loss messages (checked for driver
 * errors and unverified non-standard 5-character codes such as `"DBERR"`, but NEVER
 * for genuine PostgreSQL server errors carrying non-connection SQLSTATEs such as
 * `P0001` `RAISE EXCEPTION 'Connection terminated: ...'`). Never a substring match
 * on generic words such as "socket".
 */
export function isConnectionLossError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (isPgDatabaseError(error)) {
    const code = error.code ?? "";
    if (PG_CLASS_08_SQLSTATE_RE.test(code) || CONNECTION_LOSS_SQLSTATES.has(code)) {
      return true;
    }
    if (isVerifiedPgServerError(error) || isKnownPgSqlStateClass(code)) {
      return false;
    }
  }
  const code = (error as { readonly code?: unknown }).code;
  if (typeof code === "string" && NODE_CONNECTION_ERRNOS.has(code)) {
    return true;
  }
  const msg = error.message.toLowerCase();
  return PG_CONNECTION_LOSS_MESSAGES.some((m) => msg === m || msg.startsWith(m));
}

/**
 * Walks the entire `.cause` chain (cycle-safe) and returns `true` if ANY error
 * in the chain represents connection loss OR an unknown-outcome PostgreSQL
 * SQLSTATE (`08xxx` including PgBouncer `08P01`, `40003` `statement_completion_unknown`,
 * or `57P01`/`57P02`/`57P03`/`57P05`). Ensures wrapper errors carrying an outer SQLSTATE
 * (e.g. `40001` or `DBERR`) around an inner `40003` or socket failure can never
 * mask an ambiguous `COMMIT` as a definitive rollback.
 */
export function isCommitOutcomeUnknownError(error: unknown): boolean {
  const seen = new Set<unknown>();
  let cur: unknown = error;
  while (cur !== undefined && cur !== null && !seen.has(cur)) {
    seen.add(cur);
    if (isConnectionLossError(cur)) {
      return true;
    }
    if (isPgDatabaseError(cur) && isCommitOutcomeUnknownSqlState(cur.code)) {
      return true;
    }
    if (typeof cur === "object" && "cause" in cur) {
      cur = (cur as { readonly cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

/** Whether an untranslated severity says that the error ended its backend. */
function raisedAtFatal(error: PgDatabaseError): boolean {
  return error.severity === "FATAL" || error.severity === "PANIC";
}

/** Whether nothing can run on the session that raised `error` any more. */
export function isSessionEndedError(error: unknown): boolean {
  return (
    isConnectionLossError(error) ||
    (isPgDatabaseError(error) &&
      (raisedAtFatal(error) || FATAL_TIMEOUT_CODES.has(error.code ?? "")))
  );
}

/**
 * Whether a server `ErrorResponse` ended its session: it was raised at `FATAL` or `PANIC`
 * (PgBouncer's `08P01` when it drops a client, a protocol violation), or, when the
 * severity is translated by `lc_messages`, carries a SQLSTATE PostgreSQL uses to end one.
 * The same SQLSTATEs at `ERROR` (`RAISE`, a parallel worker, a foreign server) and an
 * `08xxx` at `ERROR` (a bind parameter mismatch) leave the session usable.
 */
export function serverErrorEndsSession(error: unknown): boolean {
  if (!isVerifiedPgServerError(error)) return false;
  if (raisedAtFatal(error)) return true;
  const code = error.code ?? "";
  return (
    error.severity !== "ERROR" &&
    (CONNECTION_LOSS_SQLSTATES.has(code) || FATAL_TIMEOUT_CODES.has(code))
  );
}

/** SQLSTATE classes that `COMMIT` raises only as an `ERROR`, before the commit record. */
const ERROR_ONLY_COMMIT_CLASSES: ReadonlySet<string> = new Set(["23", "40", "P0"]);

/**
 * Whether the backend may have died answering `COMMIT` with `error`, possibly after its
 * commit record reached disk (a failed WAL flush is a `PANIC`). pg passes on only the
 * severity text as `lc_messages` translated it (a German server sends `PANIK`), so any
 * severity but an untranslated `ERROR` counts, unless `COMMIT` raises its SQLSTATE only as
 * an `ERROR`.
 */
export function mayHaveEndedBackend(error: PgDatabaseError): boolean {
  if (error.severity === undefined || error.severity === "ERROR") return false;
  return (
    raisedAtFatal(error) ||
    !ERROR_ONLY_COMMIT_CLASSES.has((error.code ?? "").slice(0, 2).toUpperCase())
  );
}

export function assertNever(value: never, context = "Unexpected union variant"): never {
  throw new PgCanonInvariantError("PGCANON_ASSERT_NEVER", `${context}: ${JSON.stringify(value)}`);
}
