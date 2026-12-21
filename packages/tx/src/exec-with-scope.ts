/**
 * Core invariant: Composable, operation-owned transaction envelope (`withScope`)
 * that enforces `WeakSet`-branded scopes, pre-committed system audit custody,
 * explicit isolation/access-mode `BEGIN`, DB-verified tenant roles, guarded
 * connection lifetimes (no escaped or unawaited queries, no manual transaction
 * or role control statements), optional keyed idempotency receipts, rollback-only
 * preview mode, `COMMIT` tag verification, and `CommitUnknown` preservation —
 * with zero runtime dependency on the AST, expression, projection, or graph
 * compiler modules.
 */

import {
  type AnyScope,
  asPgClient,
  assertValidScope,
  classifyInsufficientPrivilege,
  type IdempotencyDescriptor,
  isConnectionLossError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgClientLike,
  type PgConnection,
  type PgDriver,
  type PgInstant,
  type PgLeasedConnection,
  type PgQueryResult,
  type PgRawQueryConfig,
  type PgRawQueryResult,
  type PgStatement,
  type ReceiptStoreSpec,
  type RoundTripMetrics,
  type ScopeKind,
  type ScopeRuntimeContext,
  type ScopeRuntimeContextFor,
  type SemanticOverlay,
  type TransitionIsolation,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import {
  assertOperationLabel,
  isCommitOutcomeUnknownSqlState,
  lexSqlSegments,
  opComment,
  type ResolvedReceiptStore,
  resolveReceiptStoreSpec,
  safeReleaseConnection,
} from "@pgcanon/core/internal";
import {
  computeCommandFingerprint,
  insertCommandReceiptWithCanonicalJson,
  type KernelReceiptDescriptor,
  lockAndLookupReceipt,
  serializeReceiptOutcome,
} from "./exec-receipts.js";
import {
  enterScopeOnConn,
  FATAL_TIMEOUT_CODES,
  prepareScopedTransaction,
  type ScopeEntryResult,
  type SystemAuditTicket,
  securityBreachToThrow,
  type TraceEvent,
  type TxAccessMode,
  wrapTraceObserver,
} from "./exec-scope.js";
import {
  type AcquiredLockResults,
  acquireLocks,
  type OverlayLockRequest,
  type ValidatedOverlayLockRequests,
} from "./overlay-locks.js";
import { classifyDispatchedCommitError, TxLeaseController } from "./tx-lifecycle.js";

const MAX_RETRY_BACKOFF_MS = 50;

const REJECT_SIGNAL = Symbol("pgcanon/with-scope-reject");

class WithScopeRejectSignal {
  readonly [REJECT_SIGNAL] = true;
  readonly guard: string;
  readonly detail?: string | undefined;

  constructor(guard: string, detail?: string) {
    this.guard = guard;
    this.detail = detail;
  }
}

function findInCauseChain<T>(
  error: unknown,
  match: (candidate: unknown) => T | undefined,
): T | undefined {
  const seen = new Set<unknown>();
  let cur: unknown = error;
  while (cur !== undefined && cur !== null && !seen.has(cur)) {
    seen.add(cur);
    const found = match(cur);
    if (found !== undefined) return found;
    if (typeof cur !== "object" || !("cause" in cur)) break;
    cur = (cur as { readonly cause?: unknown }).cause;
  }
  return undefined;
}

function isRejectSignal(value: unknown): value is WithScopeRejectSignal {
  return (
    typeof value === "object" &&
    value !== null &&
    REJECT_SIGNAL in value &&
    (value as Record<symbol, unknown>)[REJECT_SIGNAL] === true
  );
}

/**
 * Lossless wire codec contract for keyed `withScope` idempotency receipts.
 * Satisfied structurally by `outputShape({ ... })` (`CodecObjectShape`).
 */
export interface ScopeOutputCodec<TValue, TWire = unknown> {
  readonly toWire: (value: TValue) => TWire;
  readonly fromWire: (wire: unknown) => TValue;
}

/**
 * Definitive rollback failure union for `withScope`. Every `status: "rejected"`
 * result guarantees PostgreSQL rolled back the transaction; indeterminate commit
 * outcomes use top-level `status: "commit_unknown"` instead.
 */
export type WithScopeFailure<TGuard extends string = string, TConstraint extends string = never> =
  | { readonly kind: "NotFound" }
  | { readonly kind: "Forbidden" }
  | { readonly kind: "GuardFailed"; readonly guard: TGuard; readonly detail?: string | undefined }
  | {
      readonly kind: "ConstraintViolation";
      readonly code: TConstraint;
      readonly constraint: string;
    }
  | { readonly kind: "IdempotencyConflict"; readonly key: string }
  | { readonly kind: "Contended"; readonly code: "40001" | "40P01" | "55P03" | "23505" }
  | { readonly kind: "TimedOut"; readonly code: "57014" | "25P03" | "25P04" }
  | { readonly kind: "ConnectionLost" };

export interface WithScopeBaseOptions<
  TGuard extends string = string,
  TConstraint extends string = never,
> {
  /** Operation label emitted in `/* pgcanon:op=... *\/` SQL comments and optional `application_name`. */
  readonly operation: string;
  /** Optional allowlist of scope kinds permitted to enter this operation (checked pre-`BEGIN`). */
  readonly allowedScopes?: readonly ScopeKind[] | undefined;
  /** Optional DB-verified tenant roles required for this operation. */
  readonly requiredRoles?: readonly string[] | undefined;
  /**
   * Optional allowlist of domain guard codes accepted by `tx.reject(guard)`.
   * Infers `TGuard` automatically without explicit generic arguments and fails
   * closed at runtime if an undeclared guard code is passed.
   */
  readonly guards?: readonly TGuard[] | undefined;
  /** Bounded retry count on 40001/40P01/55P03/receipt-23505 (default: `2`, or `0` in `preview` mode). */
  readonly maxRetries?: number | undefined;
  /** Optional `SET LOCAL lock_timeout` in milliseconds (default: `500` in `preview` mode). */
  readonly lockTimeoutMs?: number | undefined;
  /** Optional `SET LOCAL application_name` (`true` -> `pgcanon:<operation>`). */
  readonly applicationName?: string | boolean | undefined;
  /** Preview mode: executes body, runs `SET CONSTRAINTS ALL IMMEDIATE`, then `ROLLBACK`. */
  readonly preview?: boolean | undefined;
  /** Explicit `23505`/`23503`/`23514` constraint-name (or `table.constraint` / `schema.table.constraint`) map. */
  readonly onConstraint?: Readonly<Record<string, TConstraint>> | undefined;
  /** Optional custom receipt store (defaults to `overlay.spec.receipts`, then `public.command_receipts`). */
  readonly receipts?: ReceiptStoreSpec | undefined;
  /** Optional `SemanticOverlay` bound to `tx.acquireLocks(...)` and fallback `receipts`. */
  readonly overlay?: SemanticOverlay | undefined;
  /** Optional SQL trace observer (sensitive tokens redacted; async rejections are safely observed). */
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  /** Optional diagnostic callback invoked if pooled connection release throws after an outcome is established (sync throws and async rejections are safely observed). */
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
}

export interface WithScopeUnkeyedOptions<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
> extends WithScopeBaseOptions<TGuard, TConstraint> {
  /** Transaction isolation level (default: `"READ COMMITTED"`). */
  readonly isolation?: TransitionIsolation | undefined;
  /** Access mode (default: `"READ WRITE"`). */
  readonly accessMode?: TxAccessMode | undefined;
  readonly idempotency?: undefined;
  /** Optional canonical output codec shape (applied on initial execution and preview). */
  readonly output?: ScopeOutputCodec<TValue, unknown> | undefined;
}

export interface WithScopeKeyedOptions<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
> extends WithScopeBaseOptions<TGuard, TConstraint> {
  /** Keyed idempotency receipts require `"READ COMMITTED"` (the default). */
  readonly isolation?: "READ COMMITTED" | undefined;
  /** Keyed idempotency receipts require `"READ WRITE"` (the default). */
  readonly accessMode?: "READ WRITE" | undefined;
  /** Keyed idempotency descriptor (requires `output` codec shape, `READ WRITE`, and `READ COMMITTED`). */
  readonly idempotency?:
    | ((ctx: {
        readonly scope: TScope;
        readonly runtime: ScopeRuntimeContextFor<TScope>;
      }) => IdempotencyDescriptor | undefined)
    | undefined;
  /** Required when `idempotency` is provided: canonical lossless codec shape for receipt storage/replay. */
  readonly output: ScopeOutputCodec<TValue, unknown>;
}

export type WithScopeOptions<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
> =
  | WithScopeUnkeyedOptions<TValue, TGuard, TConstraint>
  | WithScopeKeyedOptions<TValue, TGuard, TConstraint, TScope>;

/**
 * Query-and-lock subset of `ScopedTxContext` without guard-rejection variance,
 * safe for helpers (`acquireLocks`, hooks, shared query utilities) that operate
 * inside any narrowly typed `withScope<TValue, TGuard>` transaction.
 */
export interface ScopedTxQueryContext<TScope extends AnyScope = AnyScope> {
  /** Guarded `PgConnection` bound to the active scoped transaction (raw PostgreSQL text decoding). */
  readonly conn: PgConnection;
  /**
   * `pg.PoolClient`-compatible query facade over `conn` for Drizzle (`drizzle(tx.pgClient)`),
   * raw `pg`, or third-party clients. Uses standard `pg` type parsers (real JS `boolean`, `number`,
   * parsed `jsonb`) while blocking manual tx/role control and lifecycle calls (`connect`/`release`/`end`).
   */
  readonly pgClient: PgClientLike;
  /**
   * Convenience parameterized query on `conn`. Returns lossless raw PostgreSQL text values
   * (for pgcanon codecs); use `tx.pgClient.query(...)` when standard `pg` JS type parsing is desired.
   */
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PgQueryResult<TRow>>;
  /**
   * Acquires advisory and row locks in deterministic overlay order using the
   * runner/operation's bound `SemanticOverlay` (or an explicit per-call `overlay`
   * / `null` for overlay-less locking).
   */
  acquireLocks<const TLocks extends readonly OverlayLockRequest[]>(
    locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
    overlay?: SemanticOverlay | null,
  ): Promise<AcquiredLockResults<TLocks>>;
  /** The validated effective scope for this transaction. */
  readonly scope: TScope;
  /** Canonical DB `PgInstant` returned by scope entry. */
  readonly nowUtc: PgInstant;
  /** Scope-narrowed runtime context (`tenantId`, `userId`, `actor`, etc.). */
  readonly runtime: ScopeRuntimeContextFor<TScope>;
  /** DB-verified tenant role (under tenant scope). */
  readonly actorRole?: string | undefined;
  /** Pre-committed `system_access_log` audit ID (under system scope). */
  readonly auditId?: string | undefined;
  /** True when running in rollback-only preview mode. */
  readonly preview: boolean;
}

export interface ScopedTxContext<TGuard extends string = string, TScope extends AnyScope = AnyScope>
  extends ScopedTxQueryContext<TScope> {
  /** Signal a clean domain guard rejection (triggers immediate `ROLLBACK`, never inserts receipt). */
  readonly reject: (guard: TGuard, detail?: string) => never;
}

export type WithScopeResult<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
> =
  | {
      readonly status: "applied";
      readonly value: TValue;
      readonly replayed: boolean;
      readonly metrics: RoundTripMetrics;
    }
  | {
      readonly status: "previewed";
      readonly value: TValue;
      readonly metrics: RoundTripMetrics;
    }
  | {
      readonly status: "rejected";
      readonly reason: WithScopeFailure<TGuard, TConstraint>;
      readonly metrics: RoundTripMetrics;
    }
  | {
      /**
       * Indeterminate commit outcome: `COMMIT` was dispatched and the transport or
       * server answer did not confirm rollback. For keyed idempotent operations,
       * re-run with the same idempotency key to resolve via durable receipt replay.
       */
      readonly status: "commit_unknown";
      readonly cause?: unknown;
      readonly metrics: RoundTripMetrics;
    };

function unexpectedRollbackCommitTagError(operation: string): PgCanonInvariantError {
  return new PgCanonInvariantError(
    "PGCANON_UNEXPECTED_COMMIT_TAG",
    `COMMIT for "${operation}" answered command tag "ROLLBACK" (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
  );
}

function inconclusiveCommitTagError(
  command: string | undefined,
  operation: string,
): PgCanonInvariantError {
  return new PgCanonInvariantError(
    "PGCANON_UNEXPECTED_COMMIT_TAG",
    `COMMIT for "${operation}" returned missing or inconclusive command tag ${JSON.stringify(command ?? null)} (expected "COMMIT"); transaction outcome is unknown (transactional PgDriver adapters must populate PgQueryResult.command)`,
  );
}

function intersectRequiredRoles(
  scope: AnyScope,
  requiredRoles: readonly string[] | undefined,
): AnyScope | null {
  if (scope.kind !== "tenant" || requiredRoles === undefined || requiredRoles.length === 0) {
    return scope;
  }
  const callerRoles = scope.requiredRoles;
  const effective =
    callerRoles === undefined
      ? [...requiredRoles]
      : callerRoles.filter((r) => requiredRoles.includes(r));
  if (effective.length === 0) return null;
  return scope.requireRole(...effective);
}

function actorRoleSatisfiesRoles(
  requiredRoles: readonly string[] | undefined,
  scopeKind: AnyScope["kind"],
  actorRole: string | undefined,
): boolean {
  if (requiredRoles === undefined || requiredRoles.length === 0) return true;
  if (scopeKind !== "tenant") return false;
  return actorRole !== undefined && requiredRoles.includes(actorRole);
}

function mapWriteSqlState<TGuard extends string, TConstraint extends string>(
  error: unknown,
  onConstraint: Readonly<Record<string, TConstraint>> | undefined,
): WithScopeFailure<TGuard, TConstraint> | undefined {
  if (!isPgDatabaseError(error)) return undefined;
  if (
    onConstraint !== undefined &&
    (error.code === "23505" || error.code === "23503" || error.code === "23514") &&
    error.constraint !== undefined
  ) {
    const lookup = (key: string): TConstraint | undefined =>
      Object.hasOwn(onConstraint, key) ? onConstraint[key] : undefined;
    const mapped =
      (error.schema !== undefined && error.table !== undefined
        ? lookup(`${error.schema}.${error.table}.${error.constraint}`)
        : undefined) ??
      (error.table !== undefined ? lookup(`${error.table}.${error.constraint}`) : undefined) ??
      lookup(error.constraint);
    if (mapped !== undefined) {
      return { kind: "ConstraintViolation", code: mapped, constraint: error.constraint };
    }
  }
  switch (error.code) {
    case "P0002":
      return { kind: "NotFound" };
    case "P0403":
      return { kind: "Forbidden" };
    case "42501":
      if (classifyInsufficientPrivilege(error) === "misconfig") {
        throw toPrivilegeMisconfigError(error);
      }
      return { kind: "Forbidden" };
    case "40001":
    case "40P01":
    case "55P03":
      return { kind: "Contended", code: error.code };
    case "57014":
    case "25P03":
    case "25P04":
      return { kind: "TimedOut", code: error.code };
    default:
      return undefined;
  }
}

function toReceiptDescriptor(
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  operation: string,
  idem: IdempotencyDescriptor,
  store: ResolvedReceiptStore,
): KernelReceiptDescriptor {
  if (scope.kind !== "tenant" && scope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_RECEIPT_SCOPE",
      `Idempotency receipts require tenant or system scope, got "${scope.kind}"`,
    );
  }
  const tenantId = runtime.tenantId;
  if (tenantId === undefined) {
    throw new PgCanonInvariantError("PGCANON_MISSING_TENANT_ID", "Missing tenantId for receipt");
  }
  const principalKey =
    idem.scope === "shared"
      ? null
      : scope.kind === "tenant"
        ? `user:${scope.userId}`
        : `actor:${scope.actor}`;
  return {
    tenantId,
    scopeKind: scope.kind,
    principalKey,
    transitionName: operation,
    idempotencyKey: idem.key,
    canonicalInput: idem.canonicalInput,
    outcomeSchemaVersion: idem.outcomeSchemaVersion ?? 1,
    table: store.table,
  };
}

function checkForbiddenStatementHead(words: readonly string[], operation: string): void {
  const [w0, w1, w2, w3, w4] = words;
  if (w0 === undefined) return;

  const reject = (stmt: string): never => {
    throw new PgCanonInvariantError(
      "PGCANON_TX_CONTROL_FORBIDDEN",
      `Operation "${operation}" attempted forbidden transaction/role control statement "${stmt}" inside withScope`,
      {
        remediation:
          "Let withScope manage BEGIN/COMMIT/ROLLBACK and role scoping. Only SAVEPOINT, RELEASE [SAVEPOINT], and ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] are allowed inside the callback.",
      },
    );
  };

  if (w0 === "begin") reject("BEGIN");
  if (w0 === "start" && w1 === "transaction") reject("START TRANSACTION");
  if (w0 === "commit") reject("COMMIT");
  if (w0 === "end") reject("END");
  if (w0 === "abort") reject("ABORT");
  if (w0 === "rollback") {
    const isSavepointRollback =
      w1 === "to" || ((w1 === "work" || w1 === "transaction") && w2 === "to");
    if (!isSavepointRollback) reject("ROLLBACK");
  }
  if (w0 === "prepare" && w1 === "transaction") reject("PREPARE TRANSACTION");
  if (w0 === "set") {
    if (w1 === "role") reject("SET ROLE");
    if (w1 === "transaction") reject("SET TRANSACTION");
    if (w1 === "session_authorization") reject("SET SESSION AUTHORIZATION");
    if (w1 === "standard_conforming_strings") reject("SET standard_conforming_strings");
    if (w1 === "local" && w2 === "role") reject("SET LOCAL ROLE");
    if (w1 === "local" && w2 === "transaction") reject("SET LOCAL TRANSACTION");
    if (w1 === "local" && w2 === "session_authorization") reject("SET LOCAL SESSION AUTHORIZATION");
    if (w1 === "local" && w2 === "standard_conforming_strings") {
      reject("SET LOCAL standard_conforming_strings");
    }
    if (w1 === "session" && w2 === "role") reject("SET SESSION ROLE");
    if (w1 === "session" && w2 === "transaction") reject("SET SESSION TRANSACTION");
    if (w1 === "session" && w2 === "session_authorization") reject("SET SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "authorization") reject("SET SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "standard_conforming_strings") {
      reject("SET SESSION standard_conforming_strings");
    }
    if (w1 === "local" && w2 === "session" && w3 === "authorization") {
      reject("SET LOCAL SESSION AUTHORIZATION");
    }
    if (w1 === "session" && w2 === "characteristics" && w3 === "as" && w4 === "transaction") {
      reject("SET SESSION CHARACTERISTICS AS TRANSACTION");
    }
  }
  if (w0 === "reset") {
    if (w1 === "role") reject("RESET ROLE");
    if (w1 === "all") reject("RESET ALL");
    if (w1 === "session_authorization") reject("RESET SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "authorization") reject("RESET SESSION AUTHORIZATION");
    if (w1 === "standard_conforming_strings") reject("RESET standard_conforming_strings");
  }
}

function decodeUnicodeIdentEscapes(raw: string): string {
  return raw.replace(
    /\\(?:\\|\+([0-9a-fA-F]{6})|([0-9a-fA-F]{4}))/g,
    (_m, hex6?: string, hex4?: string) => {
      if (hex6 !== undefined) return String.fromCodePoint(Number.parseInt(hex6, 16));
      if (hex4 !== undefined) return String.fromCodePoint(Number.parseInt(hex4, 16));
      return "\\";
    },
  );
}

function scanSegmentsForTxOrRoleControl(
  segments: ReturnType<typeof lexSqlSegments>,
  operation: string,
): void {
  let words: string[] = [];
  let nextQuotedIdentIsUnicode = false;

  const flushStatement = (): void => {
    checkForbiddenStatementHead(words, operation);
    words = [];
    nextQuotedIdentIsUnicode = false;
  };

  for (const seg of segments) {
    if (seg.kind === "comment") continue;
    if (seg.kind === "quotedIdent") {
      // Unquote double-quoted identifiers (including `U&"..."` Unicode-escaped forms)
      // so `SET "role" = ...`, `SET U&"rol\0065" = ...`, and `RESET "session_authorization"`
      // match the same head checks as unquoted forms.
      const unquotedRaw = seg.text.slice(1, -1).replaceAll('""', '"');
      const unquoted = nextQuotedIdentIsUnicode
        ? decodeUnicodeIdentEscapes(unquotedRaw)
        : unquotedRaw;
      nextQuotedIdentIsUnicode = false;
      if (words.length < 5) {
        words.push(
          /^[A-Za-z_][A-Za-z0-9_$]*$/.test(unquoted) ? unquoted.toLowerCase() : "<non_keyword>",
        );
      }
      continue;
    }
    nextQuotedIdentIsUnicode = false;
    if (seg.kind !== "code") {
      // Non-keyword tokens (string/dollar) end the leading keyword head.
      if (words.length < 5) words.push("<non_keyword>");
      continue;
    }

    const parts = seg.text.split(";");
    for (let i = 0; i < parts.length; i += 1) {
      if (i > 0) flushStatement();
      let part = parts[i];
      if (part === undefined) continue;
      if (i === parts.length - 1 && /(?:^|[^A-Za-z0-9_$\u0080-\uffff])[Uu]&$/.test(part)) {
        nextQuotedIdentIsUnicode = true;
        part = part.slice(0, -2);
      }
      if (words.length >= 5) continue;
      for (const match of part.matchAll(/[A-Za-z_][A-Za-z0-9_$]*/g)) {
        words.push(match[0].toLowerCase());
        if (words.length >= 5) break;
      }
    }
  }
  flushStatement();
}

/**
 * Blocks manual transaction, role, and `standard_conforming_strings` control
 * statements at the start of any SQL statement (including after comments or `;`),
 * checking both standard and backslash-escape string lexing modes, while
 * allowing `SAVEPOINT`, `RELEASE [SAVEPOINT]`, and `ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT]`.
 *
 * In addition, guarded body queries are sent over PostgreSQL Extended Query
 * Protocol (`singleStatement: true`) so PostgreSQL's own parser rejects any
 * multi-statement SQL string with SQLSTATE `42601` before execution.
 */
function assertNoTxOrRoleControl(sql: string, operation: string): void {
  scanSegmentsForTxOrRoleControl(
    lexSqlSegments(sql, { standardConformingStrings: true }),
    operation,
  );
  let legacySegments: ReturnType<typeof lexSqlSegments> | undefined;
  try {
    legacySegments = lexSqlSegments(sql, { standardConformingStrings: false });
  } catch (err) {
    if (isPgCanonInvariantError(err) && err.code === "PGCANON_SQL_FRAGMENT_UNBALANCED") {
      // Legitimate `standard_conforming_strings = on` literals like `'C:\'` look
      // unclosed under legacy backslash escaping; single-statement Extended Query
      // Protocol and blocking `SET standard_conforming_strings` already enforce the boundary.
      return;
    }
    throw err;
  }
  scanSegmentsForTxOrRoleControl(legacySegments, operation);
}

async function sleepRetryBackoff(attempt: number): Promise<void> {
  const capMs = Math.min(MAX_RETRY_BACKOFF_MS, 10 * (attempt + 1));
  const delayMs = Math.floor(Math.random() * capMs) + 1;
  await new Promise((resolve) => setTimeout(resolve, delayMs));
}

function tagDbOriginError(dbOriginErrors: WeakSet<object>, error: unknown): void {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === "object" && current !== null && !seen.has(current)) {
    seen.add(current);
    dbOriginErrors.add(current);
    current = (current as { readonly cause?: unknown }).cause;
  }
}

/**
 * Wraps a leased connection so every error thrown by this attempt's database
 * connection is recorded in `dbOriginErrors`. Prevents external errors inside
 * the callback (e.g. `fetch` `ECONNRESET`, a secondary DB pool, or a throwing
 * `onTrace` observer) from being misclassified as this connection's socket loss
 * or PostgreSQL SQLSTATE response.
 */
function wrapTrackedConnection(conn: PgConnection, dbOriginErrors: WeakSet<object>): PgConnection {
  const singleStmtFn = conn.querySingleStatement;
  const rawFn = conn.queryRaw;
  const pipelineFn = conn.pipeline;
  const execScriptFn = conn.execScript;
  return {
    async query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      try {
        return await conn.query<TRow>(sql, params);
      } catch (err) {
        tagDbOriginError(dbOriginErrors, err);
        throw err;
      }
    },
    ...(singleStmtFn !== undefined
      ? {
          async querySingleStatement<TRow = Record<string, unknown>>(
            sql: string,
            params?: readonly unknown[],
          ): Promise<PgQueryResult<TRow>> {
            try {
              return (await singleStmtFn.call(conn, sql, params)) as PgQueryResult<TRow>;
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(rawFn !== undefined
      ? {
          async queryRaw<TRow = unknown>(
            config: PgRawQueryConfig,
            params?: readonly unknown[],
          ): Promise<PgRawQueryResult<TRow>> {
            try {
              return (await rawFn.call(conn, config, params)) as PgRawQueryResult<TRow>;
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(conn.supportsProtocolPipelining !== undefined
      ? { supportsProtocolPipelining: conn.supportsProtocolPipelining }
      : {}),
    ...(pipelineFn !== undefined
      ? {
          async pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
            try {
              return await pipelineFn.call(conn, queries);
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
    ...(execScriptFn !== undefined
      ? {
          async execScript(sql: string): Promise<void> {
            try {
              await execScriptFn.call(conn, sql);
            } catch (err) {
              tagDbOriginError(dbOriginErrors, err);
              throw err;
            }
          },
        }
      : {}),
  };
}

function createGuardedConnection(
  conn: PgConnection,
  operation: string,
  onBodyQuery: (count?: number) => void,
  onTrace: ((event: TraceEvent) => void) | undefined,
): {
  readonly guarded: PgConnection;
  markFinished(): void;
  getInFlightCount(): number;
  drainPending(): Promise<readonly PromiseSettledResult<unknown>[]>;
  getFatalBreach(): PgCanonInvariantError | undefined;
} {
  let bodyFinished = false;
  let inFlight = 0;
  const pendingOps = new Set<Promise<unknown>>();
  let fatalBreach: PgCanonInvariantError | undefined;

  const track = <T>(label: string, fn: () => Promise<T>): Promise<T> => {
    if (bodyFinished) {
      return Promise.reject(
        new PgCanonInvariantError(
          "PGCANON_ESCAPED_TRANSACTION",
          `Operation "${operation}" invoked ${label} after its withScope callback already exited`,
        ),
      );
    }
    inFlight += 1;
    let inner: Promise<T>;
    try {
      inner = fn();
    } catch (syncError) {
      inFlight -= 1;
      return Promise.reject(syncError);
    }
    const op = inner.finally(() => {
      inFlight -= 1;
      pendingOps.delete(op);
    });
    pendingOps.add(op);
    void op.catch(() => {});
    return op;
  };

  const captureBreach = (error: unknown): void => {
    const breach = securityBreachToThrow(error);
    if (breach !== undefined && fatalBreach === undefined) {
      fatalBreach = breach;
    }
  };

  const singleStmtFn = conn.querySingleStatement;
  const rawFn = conn.queryRaw;
  const pipelineFn = conn.pipeline;

  const guarded: PgConnection = {
    query<TRow = Record<string, unknown>>(
      sql: string,
      params?: readonly unknown[],
    ): Promise<PgQueryResult<TRow>> {
      return track("tx.query", async () => {
        assertNoTxOrRoleControl(sql, operation);
        onTrace?.({
          operation,
          label: `${operation}.body`,
          sql,
          redactedParams: (params ?? []).map(() => "[REDACTED]"),
          phase: "body",
        });
        onBodyQuery();
        try {
          return singleStmtFn !== undefined
            ? ((await singleStmtFn.call(conn, sql, params)) as PgQueryResult<TRow>)
            : await conn.query<TRow>(sql, params);
        } catch (error) {
          captureBreach(error);
          throw error;
        }
      });
    },
    ...(rawFn !== undefined
      ? {
          queryRaw<TRow = unknown>(
            config: PgRawQueryConfig,
            params?: readonly unknown[],
          ): Promise<PgRawQueryResult<TRow>> {
            return track("tx.queryRaw", async () => {
              assertNoTxOrRoleControl(config.text, operation);
              onTrace?.({
                operation,
                label: `${operation}.body`,
                sql: config.text,
                redactedParams: (params ?? config.values ?? []).map(() => "[REDACTED]"),
                phase: "body",
              });
              onBodyQuery();
              try {
                // Always force single-statement unnamed Extended Query Protocol so
                // PostgreSQL's parser rejects multi-statement smuggling with 42601
                // and PgBouncer transaction pooling never sees named statements.
                const { name: _omitName, ...unnamedConfig } = config;
                return (await rawFn.call(
                  conn,
                  { ...unnamedConfig, singleStatement: true },
                  params,
                )) as PgRawQueryResult<TRow>;
              } catch (error) {
                captureBreach(error);
                throw error;
              }
            });
          },
        }
      : {}),
    ...(conn.supportsProtocolPipelining !== undefined
      ? { supportsProtocolPipelining: conn.supportsProtocolPipelining }
      : {}),
    ...(pipelineFn !== undefined
      ? {
          pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
            return track("tx.pipeline", async () => {
              if (queries.length === 0) {
                return [];
              }
              for (const stmt of queries) {
                assertNoTxOrRoleControl(stmt.sql, operation);
              }
              if (onTrace !== undefined) {
                for (const stmt of queries) {
                  onTrace({
                    operation,
                    label: `${operation}.body.pipeline`,
                    sql: stmt.sql,
                    redactedParams: (stmt.params ?? []).map(() => "[REDACTED]"),
                    phase: "body",
                  });
                }
              }
              // Drivers implementing true single-RTT wire pipelining set
              // `supportsProtocolPipelining: true`; sequential adapters (like
              // node-postgres) execute one round trip per statement.
              onBodyQuery(conn.supportsProtocolPipelining === true ? 1 : queries.length);
              try {
                return await pipelineFn.call(
                  conn,
                  queries.map((stmt) => ({ ...stmt, singleStatement: true })),
                );
              } catch (error) {
                captureBreach(error);
                throw error;
              }
            });
          },
        }
      : {}),
  };

  return {
    guarded,
    markFinished(): void {
      bodyFinished = true;
    },
    getInFlightCount(): number {
      return inFlight;
    },
    drainPending(): Promise<readonly PromiseSettledResult<unknown>[]> {
      return Promise.allSettled([...pendingOps]);
    },
    getFatalBreach(): PgCanonInvariantError | undefined {
      return fatalBreach;
    },
  };
}

/**
 * Runs an arbitrary callback (raw SQL, Drizzle via `tx.pgClient`, Kysely, or
 * custom helpers) inside an operation-owned, scope-enforced PostgreSQL 18+
 * transaction envelope with full retry, idempotency, preview, and breach guards.
 */
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope> & {
    readonly output: ScopeOutputCodec<TValue, unknown>;
  },
  body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<NoInfer<TValue>>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeUnkeyedOptions<TValue, TGuard, TConstraint> & { readonly output?: undefined },
  body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope>,
  body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export async function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope>,
  body: (tx: ScopedTxContext<TGuard, TScope>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>> {
  const validScope = assertValidScope(scope);
  assertOperationLabel(options.operation);

  if (options.allowedScopes !== undefined && !options.allowedScopes.includes(validScope.kind)) {
    throw new PgCanonInvariantError(
      "PGCANON_SCOPE_NOT_ALLOWED",
      `withScope("${options.operation}") does not allow scope kind "${validScope.kind}" (allowed: ${options.allowedScopes.join(", ")})`,
    );
  }

  if (
    options.requiredRoles !== undefined &&
    options.requiredRoles.length > 0 &&
    validScope.kind !== "tenant"
  ) {
    return {
      status: "rejected",
      reason: { kind: "Forbidden" },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  const effectiveScope = intersectRequiredRoles(validScope, options.requiredRoles);
  if (effectiveScope === null) {
    return {
      status: "rejected",
      reason: { kind: "Forbidden" },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  const isolation: TransitionIsolation = options.isolation ?? "READ COMMITTED";
  if (isolation !== "READ COMMITTED" && isolation !== "SERIALIZABLE") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_ISOLATION",
      `withScope("${options.operation}") isolation must be "READ COMMITTED" or "SERIALIZABLE", got ${JSON.stringify(isolation)}`,
    );
  }
  const accessMode: TxAccessMode = options.accessMode ?? "READ WRITE";
  if (accessMode !== "READ WRITE" && accessMode !== "READ ONLY") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_ACCESS_MODE",
      `withScope("${options.operation}") accessMode must be "READ WRITE" or "READ ONLY", got ${JSON.stringify(accessMode)}`,
    );
  }
  const isPreview = options.preview === true;

  if (options.idempotency !== undefined) {
    if (options.output === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
        `withScope("${options.operation}") specified idempotency without a canonical output codec shape`,
      );
    }
    if (accessMode === "READ ONLY") {
      throw new PgCanonInvariantError(
        "PGCANON_IDEMPOTENCY_READ_ONLY",
        `withScope("${options.operation}") cannot use idempotency receipts inside a READ ONLY transaction`,
      );
    }
    if (isolation === "SERIALIZABLE") {
      throw new PgCanonInvariantError(
        "PGCANON_SERIALIZABLE_IDEMPOTENCY_UNSUPPORTED",
        `withScope("${options.operation}") cannot combine isolation: "SERIALIZABLE" with idempotency receipts`,
        {
          remediation:
            'Use isolation: "READ COMMITTED" for keyed idempotent operations; enterScopeOnConn freezes a SERIALIZABLE snapshot before pg_advisory_xact_lock, making receipt lookup blind to concurrent commits.',
        },
      );
    }
  }

  // Snapshot all caller-owned option fields upfront before any async boundary so
  // mutating a shared options object mid-execution can never drop `output`, disable
  // receipt insertion before COMMIT, or alter retry/trace/role behavior mid-flight.
  const operation = options.operation;
  const rawOutputCodec = options.output;
  // Snapshot callable hooks upfront so even a non-frozen custom output codec object
  // mutated mid-execution cannot alter receipt persistence or replay serialization.
  const outputCodec =
    rawOutputCodec !== undefined
      ? Object.freeze({
          toWire: rawOutputCodec.toWire.bind(rawOutputCodec),
          fromWire: rawOutputCodec.fromWire.bind(rawOutputCodec),
        })
      : undefined;
  const idempotencyFn =
    options.idempotency !== undefined ? options.idempotency.bind(options) : undefined;
  const requiredRoles =
    options.requiredRoles !== undefined ? [...options.requiredRoles] : undefined;
  const allowedGuards = options.guards !== undefined ? new Set<string>(options.guards) : undefined;
  const boundOverlay = options.overlay;
  const applicationName = options.applicationName;
  const onTrace = wrapTraceObserver(
    options.onTrace !== undefined ? options.onTrace.bind(options) : undefined,
  );
  const onReleaseError =
    options.onReleaseError !== undefined ? options.onReleaseError.bind(options) : undefined;
  const onConstraint: Readonly<Record<string, TConstraint>> | undefined =
    options.onConstraint !== undefined ? Object.freeze({ ...options.onConstraint }) : undefined;

  const receiptStore = resolveReceiptStoreSpec(options.receipts ?? boundOverlay?.spec.receipts);
  const receiptDot = receiptStore.table.indexOf(".");
  const receiptSchemaName = receiptDot === -1 ? "public" : receiptStore.table.slice(0, receiptDot);
  const receiptTableName =
    receiptDot === -1 ? receiptStore.table : receiptStore.table.slice(receiptDot + 1);
  const maxRetries = options.maxRetries ?? (isPreview ? 0 : 2);
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_MAX_RETRIES",
      `withScope("${operation}") maxRetries must be a non-negative integer, got ${String(maxRetries)}`,
    );
  }
  const lockTimeoutMs = options.lockTimeoutMs ?? (isPreview ? 500 : undefined);
  if (lockTimeoutMs !== undefined && (!Number.isInteger(lockTimeoutMs) || lockTimeoutMs <= 0)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `withScope("${operation}") lockTimeoutMs must be a positive integer, got ${String(lockTimeoutMs)}`,
    );
  }

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  let commitUncertain = false;
  let lastContendedCode: "40001" | "40P01" | "55P03" | "23505" = "40001";
  // Lock resolved idempotency identity, canonical fingerprint, AND output codec on first
  // evaluation so retries or caller options mutation can never skip receipt insertion.
  let lockedIdempotency:
    | {
        readonly hasIdempotency: true;
        readonly desc: KernelReceiptDescriptor;
        readonly fingerprint: string;
        readonly output: NonNullable<typeof outputCodec>;
      }
    | { readonly hasIdempotency: false }
    | undefined;

  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const onBody = (count = 1): void => {
    bodyRoundTrips += count;
  };
  const traceEnvelope = (label: string, sql: string, redactedParams: readonly unknown[]): void => {
    onTrace?.({
      operation,
      label,
      sql,
      redactedParams,
      phase: "envelope",
    });
  };
  const rollbackQuietly = async (conn: PgConnection, label: string): Promise<void> => {
    try {
      traceEnvelope(label, "ROLLBACK", []);
    } catch {
      // A throwing trace observer must never prevent rolling back an open transaction.
    }
    onEnvelope();
    await conn.query("ROLLBACK");
  };

  const RETRY_ATTEMPT = Symbol("pgcanon.retryAttempt");
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let rawConn: PgLeasedConnection | undefined;
    let trackedConn: PgConnection | undefined;
    const dbOriginErrors = new WeakSet<object>();
    const isFromThisConn = (e: unknown): boolean =>
      typeof e === "object" && e !== null && dbOriginErrors.has(e);
    const lease = new TxLeaseController();
    let isKeyedIdempotent = false;
    let insertingReceipt = false;

    const attemptOutcome: WithScopeResult<TValue, TGuard, TConstraint> | typeof RETRY_ATTEMPT =
      await (async () => {
        try {
          rawConn = await driver.connect();
          trackedConn = wrapTrackedConnection(rawConn, dbOriginErrors);

          const plan = await prepareScopedTransaction(trackedConn, effectiveScope, operation, {
            readOnly: accessMode === "READ ONLY",
            ticket: systemTicket,
            onEnvelopeQuery: onEnvelope,
            onTrace,
          });
          systemTicket = plan.ticket;

          const beginLabel = `${operation}${isPreview ? ".preview" : ""}`;
          const beginSql = `${opComment(beginLabel)} BEGIN ISOLATION LEVEL ${isolation} ${accessMode}`;
          traceEnvelope(`${beginLabel}.begin`, beginSql, []);
          onEnvelope();
          lease.markBeginDispatched();
          await (trackedConn.querySingleStatement !== undefined
            ? trackedConn.querySingleStatement(beginSql)
            : trackedConn.query(beginSql));
          lease.markBeginConfirmed();

          onEnvelope();
          const entry: ScopeEntryResult | null = await enterScopeOnConn(
            trackedConn,
            effectiveScope,
            operation,
            onTrace,
            plan.ticket,
            { lockTimeoutMs, applicationName },
          );
          if (entry === null) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() => rollbackQuietly(activeConn, `${operation}.rollback`));
            return commitUncertain
              ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
              : {
                  status: "rejected",
                  reason: { kind: "NotFound" },
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
          }

          if (!actorRoleSatisfiesRoles(requiredRoles, effectiveScope.kind, entry.actorRole)) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() => rollbackQuietly(activeConn, `${operation}.rollback`));
            return commitUncertain
              ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
              : {
                  status: "rejected",
                  reason: { kind: "Forbidden" },
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
          }

          let receiptDesc: KernelReceiptDescriptor | undefined;
          let fingerprint: string | undefined;
          let lockedOutputCodec: NonNullable<typeof outputCodec> | undefined;
          if (lockedIdempotency === undefined) {
            const idem = idempotencyFn?.({
              scope: effectiveScope as TScope,
              runtime: entry.runtimeContext as ScopeRuntimeContextFor<TScope>,
            });
            if (idem !== undefined) {
              if (outputCodec === undefined) {
                throw new PgCanonInvariantError(
                  "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
                  `withScope("${operation}") specified idempotency without a canonical output codec shape`,
                );
              }
              const desc = toReceiptDescriptor(
                effectiveScope,
                entry.runtimeContext,
                operation,
                idem,
                receiptStore,
              );
              const fp = computeCommandFingerprint(desc.canonicalInput);
              lockedIdempotency = {
                hasIdempotency: true,
                desc,
                fingerprint: fp,
                output: outputCodec,
              };
            } else {
              lockedIdempotency = { hasIdempotency: false };
            }
          }
          if (lockedIdempotency.hasIdempotency) {
            const activeOutput = lockedIdempotency.output;
            lockedOutputCodec = activeOutput;
            isKeyedIdempotent = true;
            receiptDesc = lockedIdempotency.desc;
            const lookup = await lockAndLookupReceipt(
              trackedConn,
              receiptDesc,
              (wire) => activeOutput.fromWire(wire),
              {
                preview: isPreview,
                onEnvelopeQuery: onEnvelope,
                onBodyQuery: onBody,
                precomputedFingerprint: lockedIdempotency.fingerprint,
              },
            );
            if (lookup.kind === "contended") {
              const activeConn = trackedConn;
              await lease.rollbackSafe(() => rollbackQuietly(activeConn, `${operation}.rollback`));
              return commitUncertain
                ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
                : {
                    status: "rejected",
                    reason: { kind: "Contended", code: "55P03" },
                    metrics: { envelopeRoundTrips, bodyRoundTrips },
                  };
            }
            if (lookup.kind === "conflict") {
              commitUncertain = false;
              const activeConn = trackedConn;
              // Durable conflict is already confirmed; cleanup failure poisons the connection
              // without altering the logical outcome.
              await lease.rollbackSafe(() => rollbackQuietly(activeConn, `${operation}.rollback`));
              return {
                status: "rejected",
                reason: { kind: "IdempotencyConflict", key: receiptDesc.idempotencyKey },
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            if (lookup.kind === "replay") {
              commitUncertain = false;
              const activeConn = trackedConn;
              // Durable committed receipt is already decoded; cleanup failure poisons the
              // connection but NEVER downgrades a confirmed replay to ConnectionLost.
              await lease.rollbackSafe(() => rollbackQuietly(activeConn, `${operation}.rollback`));
              return {
                status: "applied",
                value: lookup.value,
                replayed: true,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            fingerprint = lockedIdempotency.fingerprint;
          }

          const guard = createGuardedConnection(trackedConn, operation, onBody, onTrace);
          let latchedReject:
            | { readonly guard: string; readonly detail?: string | undefined }
            | undefined;
          const tx: ScopedTxContext<TGuard, TScope> = {
            conn: guard.guarded,
            pgClient: asPgClient(guard.guarded, {
              onQueryPromise(promise) {
                void promise.catch(() => {});
              },
            }),
            query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              return guard.guarded.query<TRow>(sql, params);
            },
            acquireLocks: (<const TLocks extends readonly OverlayLockRequest[]>(
              locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
              lockOverlay?: SemanticOverlay | null,
            ): Promise<AcquiredLockResults<TLocks>> => {
              const effectiveOverlay = lockOverlay !== undefined ? lockOverlay : boundOverlay;
              if (effectiveOverlay === undefined) {
                throw new PgCanonInvariantError(
                  "PGCANON_MISSING_LOCK_OVERLAY",
                  `tx.acquireLocks inside "${operation}" requires a SemanticOverlay (or explicit null for overlay-less locking)`,
                  {
                    remediation:
                      "Pass `overlay` to `createTxRunner(driver, { overlay })` / `withScope(..., { overlay })`, or pass `overlay` (or `null`) to `tx.acquireLocks(locks, overlay)`.",
                  },
                );
              }
              return acquireLocks<TLocks>(tx as ScopedTxQueryContext, locks, effectiveOverlay);
            }) as ScopedTxQueryContext["acquireLocks"],
            scope: effectiveScope as TScope,
            nowUtc: entry.nowUtc,
            runtime: entry.runtimeContext as ScopeRuntimeContextFor<TScope>,
            ...(entry.actorRole !== undefined ? { actorRole: entry.actorRole } : {}),
            ...(entry.auditId !== undefined ? { auditId: entry.auditId } : {}),
            preview: isPreview,
            reject(guardCode: TGuard, detail?: string): never {
              if (allowedGuards !== undefined && !allowedGuards.has(guardCode)) {
                throw new PgCanonInvariantError(
                  "PGCANON_UNKNOWN_GUARD",
                  `withScope("${operation}") rejected with undeclared guard ${JSON.stringify(guardCode)} (declared: ${[...allowedGuards].join(", ")})`,
                );
              }
              if (latchedReject === undefined) {
                latchedReject = { guard: guardCode, detail };
              }
              throw new WithScopeRejectSignal(guardCode, detail);
            },
          };

          const checkDrainedAndBreach = async (cause?: unknown): Promise<void> => {
            guard.markFinished();
            const remaining = guard.getInFlightCount();
            if (remaining > 0) {
              const settled = await guard.drainPending();
              let drainedBreach: PgCanonInvariantError | undefined;
              for (const item of settled) {
                if (item.status === "rejected" && isFromThisConn(item.reason)) {
                  const maybeBreach = securityBreachToThrow(item.reason);
                  if (maybeBreach !== undefined) {
                    lease.markPoisoned();
                    drainedBreach ??= maybeBreach;
                  } else if (
                    isConnectionLossError(item.reason) ||
                    (isPgDatabaseError(item.reason) &&
                      FATAL_TIMEOUT_CODES.has(item.reason.code ?? ""))
                  ) {
                    lease.markPoisoned();
                  }
                }
              }
              const breach = drainedBreach ?? guard.getFatalBreach();
              if (breach !== undefined) {
                lease.markPoisoned();
                throw breach;
              }
              throw new PgCanonInvariantError(
                "PGCANON_UNAWAITED_EFFECT",
                `Operation "${operation}" exited while ${remaining} async query(s) were still in flight`,
                cause !== undefined ? { cause } : undefined,
              );
            }
            const breach = guard.getFatalBreach();
            if (breach !== undefined) {
              lease.markPoisoned();
              throw breach;
            }
          };

          let value: TValue;
          let rejectedSignal: WithScopeRejectSignal | undefined;
          try {
            value = await body(tx);
            await checkDrainedAndBreach();
          } catch (bodyError) {
            await checkDrainedAndBreach(bodyError);
            if (isRejectSignal(bodyError)) {
              rejectedSignal = bodyError;
              value = undefined as TValue;
            } else {
              throw bodyError;
            }
          }

          if (rejectedSignal === undefined && latchedReject !== undefined) {
            rejectedSignal = new WithScopeRejectSignal(latchedReject.guard, latchedReject.detail);
          }

          if (rejectedSignal !== undefined) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(activeConn, `${operation}.reject_rollback`),
            );
            return commitUncertain
              ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
              : {
                  status: "rejected",
                  reason: {
                    kind: "GuardFailed",
                    guard: rejectedSignal.guard as TGuard,
                    ...(rejectedSignal.detail !== undefined
                      ? { detail: rejectedSignal.detail }
                      : {}),
                  },
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
          }

          if (isPreview) {
            let previewValue = value;
            const previewCodec = lockedOutputCodec ?? outputCodec;
            if (previewCodec !== undefined) {
              const serializedOutcome = serializeReceiptOutcome(previewCodec.toWire(value));
              previewValue = previewCodec.fromWire(JSON.parse(serializedOutcome));
            }
            const checkSql = "SET CONSTRAINTS ALL IMMEDIATE";
            traceEnvelope(`${operation}.preview_constraints`, checkSql, []);
            onEnvelope();
            await trackedConn.query(checkSql);
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(activeConn, `${operation}.preview_rollback`),
            );
            return {
              status: "previewed",
              value: previewValue,
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }

          let appliedValue = value;
          if (receiptDesc !== undefined && fingerprint !== undefined) {
            if (lockedOutputCodec === undefined) {
              throw new PgCanonInvariantError(
                "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
                `withScope("${operation}") entered keyed idempotency path without a locked output codec`,
              );
            }
            const wireValue = lockedOutputCodec.toWire(value);
            // Serialize ONCE, validate decode before inserting, persist into JSONB, and decode the
            // returned canonical `outcome_json::text` so initial execution and receipt replay match
            // PostgreSQL's exact JSONB representation (including key ordering) with zero extra RTTs.
            const serializedOutcome = serializeReceiptOutcome(wireValue);
            lockedOutputCodec.fromWire(JSON.parse(serializedOutcome));
            insertingReceipt = true;
            const insertedReceipt = await insertCommandReceiptWithCanonicalJson(
              trackedConn,
              receiptDesc,
              fingerprint,
              wireValue,
              onBody,
              serializedOutcome,
            );
            insertingReceipt = false;
            appliedValue = lockedOutputCodec.fromWire(JSON.parse(insertedReceipt.outcomeJson));
          } else if (outputCodec !== undefined) {
            const serializedOutcome = serializeReceiptOutcome(outputCodec.toWire(value));
            appliedValue = outputCodec.fromWire(JSON.parse(serializedOutcome));
          }

          traceEnvelope(`${operation}.commit`, "COMMIT", []);
          onEnvelope();
          lease.markCommitDispatched();
          const commitRes = await trackedConn.query("COMMIT");
          const commitOutcome = lease.reconcileCommitResult(commitRes.command);
          if (commitOutcome === "rolled_back") {
            throw unexpectedRollbackCommitTagError(operation);
          }
          if (commitOutcome === "unknown") {
            commitUncertain = true;
            return {
              status: "commit_unknown",
              cause: inconclusiveCommitTagError(commitRes.command, operation),
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }
          commitUncertain = false;

          return {
            status: "applied",
            value: appliedValue,
            replayed: false,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        } catch (error) {
          const wasCommitDispatched = lease.isCommitDispatched;
          const breach = findInCauseChain(error, (e) =>
            isFromThisConn(e) ? securityBreachToThrow(e) : undefined,
          );
          if (breach !== undefined) {
            lease.markPoisoned();
            if (commitUncertain) {
              return {
                status: "commit_unknown",
                cause: breach,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            throw breach;
          }

          const connectionLost =
            findInCauseChain(error, (e) =>
              isFromThisConn(e) && isConnectionLossError(e) ? true : undefined,
            ) === true;
          const commitOutcomeUnknownOnConn =
            connectionLost ||
            findInCauseChain(error, (e) =>
              isFromThisConn(e) && isPgDatabaseError(e) && isCommitOutcomeUnknownSqlState(e.code)
                ? true
                : undefined,
            ) === true;
          const pgError = findInCauseChain(error, (e) =>
            isFromThisConn(e) && isPgDatabaseError(e) ? e : undefined,
          );

          // Check kernel invariant errors BEFORE ordinary connection-loss / PG SQLSTATE
          // inspection so PGCANON_UNAWAITED_EFFECT (or wrapped tx-control / escaped errors)
          // can never be masked or retried via its `.cause` — EXCEPT when COMMIT was
          // already dispatched on this attempt without a definitive PostgreSQL SQLSTATE
          // abort response (e.g. a custom PgDriver wrapping a lost COMMIT socket error,
          // `08xxx` including PgBouncer `08P01`, or `40003` in PgCanonInvariantError):
          // in that phase the durable outcome is unknown, so we poison the lease and return
          // CommitUnknown preserving the wrapper in `cause`.
          const dispatchedCommitClass = wasCommitDispatched
            ? classifyDispatchedCommitError(error)
            : undefined;
          const invariant = findInCauseChain(error, (e) =>
            isPgCanonInvariantError(e) ? e : undefined,
          );
          if (invariant !== undefined) {
            if (wasCommitDispatched && dispatchedCommitClass === "commit_unknown") {
              lease.markPoisoned();
              commitUncertain = true;
              if (commitOutcomeUnknownOnConn && isKeyedIdempotent && attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return {
                status: "commit_unknown",
                cause: invariant,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            if (lease.isOpen && trackedConn !== undefined) {
              const activeConn = trackedConn;
              await lease.rollbackSafe(() =>
                rollbackQuietly(activeConn, `${operation}.error_rollback`),
              );
            } else if (lease.phase !== "clean" && lease.phase !== "ended") {
              lease.markPoisoned();
            }
            if (commitUncertain) {
              return {
                status: "commit_unknown",
                cause: invariant,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            throw invariant;
          }

          if (rawConn === undefined || trackedConn === undefined) {
            if (commitUncertain) {
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return {
                status: "commit_unknown",
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            throw error;
          }

          if (connectionLost) {
            lease.markPoisoned();
            if (wasCommitDispatched) {
              commitUncertain = true;
            }
            if (!wasCommitDispatched) {
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return commitUncertain
                ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
                : {
                    status: "rejected",
                    reason: { kind: "ConnectionLost" },
                    metrics: { envelopeRoundTrips, bodyRoundTrips },
                  };
            }
            if (isKeyedIdempotent && attempt < maxRetries) {
              return RETRY_ATTEMPT;
            }
            return {
              status: "commit_unknown",
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }

          if (wasCommitDispatched) {
            if (dispatchedCommitClass === "commit_unknown" || pgError === undefined) {
              commitUncertain = true;
              lease.markPoisoned();
              if (isKeyedIdempotent && attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return {
                status: "commit_unknown",
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            // PostgreSQL already aborted/rolled back a COMMIT that returned a definitive SQLSTATE error.
            if (
              dispatchedCommitClass === "aborted_fatal" ||
              FATAL_TIMEOUT_CODES.has(pgError.code ?? "")
            ) {
              lease.markPoisoned();
            } else {
              lease.markEnded();
            }
          } else if (lease.isOpen) {
            if (pgError !== undefined && FATAL_TIMEOUT_CODES.has(pgError.code ?? "")) {
              lease.markPoisoned();
            } else {
              const activeConn = trackedConn;
              await lease.rollbackSafe(() =>
                rollbackQuietly(activeConn, `${operation}.error_rollback`),
              );
            }
          } else if (lease.phase !== "clean" && lease.phase !== "ended") {
            // Unacknowledged BEGIN (e.g. client-side query_timeout) or already-poisoned state:
            // NEVER return a potentially open transaction to the pool.
            lease.markPoisoned();
          }

          if (pgError !== undefined) {
            const isReceiptCollision =
              insertingReceipt &&
              isKeyedIdempotent &&
              pgError.code === "23505" &&
              pgError.constraint === receiptStore.uniqueConstraint &&
              (pgError.table === undefined || pgError.table === receiptTableName) &&
              (pgError.schema === undefined || pgError.schema === receiptSchemaName);
            if (isReceiptCollision) {
              lastContendedCode = "23505";
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              if (commitUncertain) {
                return {
                  status: "commit_unknown",
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
              }
              const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, onConstraint);
              if (mapped !== undefined) {
                return {
                  status: "rejected",
                  reason: mapped,
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
              }
              return {
                status: "rejected",
                reason: { kind: "Contended", code: "23505" },
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            if (pgError.code === "40001" || pgError.code === "40P01" || pgError.code === "55P03") {
              lastContendedCode = pgError.code;
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
            }
            // Unresolved commit state ALWAYS takes precedence over every subsequent
            // DB-error classifier (including throwing privilege/misconfiguration branches
            // such as `42501 permission denied for table command_receipts`).
            if (commitUncertain) {
              return {
                status: "commit_unknown",
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, onConstraint);
            if (mapped !== undefined) {
              return {
                status: "rejected",
                reason: mapped,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
          }

          // Never discard an unresolved CommitUnknown regardless of what error aborted
          // a subsequent retry (including unmapped DB errors like 42P01 or a throwing
          // trace observer). Retain non-DB failures in `cause` for diagnostics without
          // triggering additional retries on observer bugs.
          if (commitUncertain) {
            return {
              status: "commit_unknown",
              ...(pgError !== undefined || isFromThisConn(error) ? {} : { cause: error }),
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }

          throw error;
        } finally {
          safeReleaseConnection(rawConn, lease.shouldDestroy(), onReleaseError);
        }
      })();
    if (attemptOutcome !== RETRY_ATTEMPT) {
      return attemptOutcome;
    }
    await sleepRetryBackoff(attempt);
  }

  return commitUncertain
    ? { status: "commit_unknown", metrics: { envelopeRoundTrips, bodyRoundTrips } }
    : {
        status: "rejected",
        reason: { kind: "Contended", code: lastContendedCode },
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
}
