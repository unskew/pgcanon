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
  type EffectiveScope,
  type IdempotencyDescriptor,
  isConnectionLossError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  type KeyedScope,
  type PgCanonCommitUnknownError,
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
  type TxIsolation,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import {
  assertOperationLabel,
  FATAL_TIMEOUT_CODES,
  isCommitOutcomeUnknownSqlState,
  isSessionEndedError,
  lastQueryCommandTags,
  lexSqlSegments,
  type ResolvedReceiptStore,
  resolveReceiptStoreSpec,
  safeReleaseConnection,
} from "@pgcanon/core/internal";
import {
  computeCommandFingerprint,
  insertCommandReceiptWithCanonicalJson,
  type KernelReceiptDescriptor,
  lockAndLookupReceipt,
  type ReceiptQueryObserver,
  serializeReceiptOutcome,
} from "./exec-receipts.js";
import {
  assertScopeTextBoundaries,
  assertWellFormedNoNul,
  type SystemAuditTicket,
  securityBreachToThrow,
  type TraceEvent,
  type TxAccessMode,
  wrapTraceObserver,
} from "./exec-scope.js";
import {
  type AcquiredLockResults,
  acquireLocks,
  type OverlayBoundLockRequest,
  type OverlayLockRequest,
  type OverlayTableNameOf,
  type ValidatedOverlayLockRequests,
} from "./overlay-locks.js";
import {
  commitScopedTransaction,
  createCommitUnknownError,
  emitEnvelopeTrace,
  findInCauseChain,
  inconclusiveCommitUnknownError,
  isErrorFromTrackedConn,
  openScopedTransaction,
  registerInternalTxLatch,
  rollbackQuietly,
  sleepRetryBackoff,
  unexpectedRollbackCommitTagError,
  validateRetryAndLockTimeout,
  wrapTrackedConnection,
} from "./tx-attempt.js";
import {
  classifyDispatchedCommitError,
  isSessionLossBeforeCommit,
  TxLeaseController,
} from "./tx-lifecycle.js";
import { assertNoEnclosingScope, createTxNesting, type TxWork } from "./tx-nesting.js";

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
  | { readonly kind: "NotFound"; readonly cause?: unknown }
  | { readonly kind: "Forbidden"; readonly cause?: unknown }
  | { readonly kind: "GuardFailed"; readonly guard: TGuard; readonly detail?: string | undefined }
  | {
      /**
       * An in-transaction `completeQueueItem(tx, ...)` matched 0 rows because the
       * queue lease expired or was already completed by another worker; all domain
       * writes inside this `withScope` callback were rolled back atomically.
       */
      readonly kind: "LeaseLost";
      readonly queue: string;
    }
  | {
      readonly kind: "ConstraintViolation";
      readonly code: TConstraint;
      readonly constraint: string;
      readonly cause?: unknown;
    }
  | { readonly kind: "IdempotencyConflict"; readonly key: string }
  | {
      readonly kind: "Contended";
      readonly code: "40001" | "40P01" | "55P03" | "23505";
      readonly cause?: unknown;
    }
  | {
      readonly kind: "TimedOut";
      readonly code: "57014" | "25P03" | "25P04";
      readonly cause?: unknown;
    }
  | { readonly kind: "ConnectionLost"; readonly cause?: unknown };

export interface WithScopeBaseOptions<
  TGuard extends string = string,
  TConstraint extends string = never,
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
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
  /**
   * Bounded retry count on 40001/40P01/55P03/receipt-23505, on a connection lost before
   * COMMIT, and for keyed operations on an unknown COMMIT (default: `2`, or `0` in `preview` mode).
   */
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
  readonly overlay?: TOverlay;
  /** Optional SQL trace observer (sensitive tokens redacted; async rejections are safely observed). */
  readonly onTrace?: ((event: TraceEvent) => unknown) | undefined;
  /** Optional diagnostic callback invoked if pooled connection release throws after an outcome is established (sync throws and async rejections are safely observed). */
  readonly onReleaseError?: ((error: unknown) => unknown) | undefined;
  /**
   * Allows this operation to run inside another `withScope` callback as its own
   * transaction (default: `false`, which fails with `PGCANON_NESTED_TRANSACTION`).
   * It commits even if the outer operation rolls back, needs a spare pool connection,
   * and must not touch rows the outer transaction has locked. To join the outer
   * transaction instead, pass its `tx` to the inner function.
   */
  readonly independentTransaction?: boolean | undefined;
}

export interface WithScopeUnkeyedOptions<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> extends WithScopeBaseOptions<TGuard, TConstraint, TOverlay> {
  /** Transaction isolation level (default: `"READ COMMITTED"`). */
  readonly isolation?: TxIsolation | undefined;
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
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> extends WithScopeBaseOptions<TGuard, TConstraint, TOverlay> {
  /** Keyed idempotency receipts require `"READ COMMITTED"` (the default). */
  readonly isolation?: "READ COMMITTED" | undefined;
  /** Keyed idempotency receipts require `"READ WRITE"` (the default). */
  readonly accessMode?: "READ WRITE" | undefined;
  /** Keyed idempotency descriptor (requires tenant/system scope, `output` codec shape, `READ WRITE`, and `READ COMMITTED`). */
  readonly idempotency?:
    | ((ctx: {
        readonly scope: EffectiveScope<TScope>;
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
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> = [Extract<TScope, KeyedScope>] extends [never]
  ? WithScopeUnkeyedOptions<TValue, TGuard, TConstraint, TOverlay>
  :
      | WithScopeUnkeyedOptions<TValue, TGuard, TConstraint, TOverlay>
      | WithScopeKeyedOptions<TValue, TGuard, TConstraint, TScope, TOverlay>;

type BoundTxAcquireLocksFn<TOverlay extends SemanticOverlay> = {
  <const TLocks extends readonly OverlayBoundLockRequest<OverlayTableNameOf<TOverlay>>[]>(
    locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
  ): Promise<AcquiredLockResults<TLocks>>;
  <const TLocks extends readonly OverlayLockRequest[]>(
    locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
    overlay: SemanticOverlay | null,
  ): Promise<AcquiredLockResults<TLocks>>;
};

type UnboundTxAcquireLocksFn = <const TLocks extends readonly OverlayLockRequest[]>(
  locks: TLocks & NoInfer<ValidatedOverlayLockRequests<TLocks>>,
  overlay: SemanticOverlay | null,
) => Promise<AcquiredLockResults<TLocks>>;

/**
 * Query-and-lock subset of `ScopedTxContext` without guard-rejection variance,
 * safe for helpers (`acquireLocks`, `completeQueueItem`, hooks, shared query utilities)
 * that operate inside any narrowly typed `withScope<TValue, TGuard>` transaction.
 */
export interface ScopedTxQueryContext<
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> {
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
   * Acquires advisory and row locks in deterministic overlay order.
   * - When bound to a `SemanticOverlay` (via `createTxRunner(driver, { overlay })` or
   *   `withScope(..., { overlay })`), 1-arg `tx.acquireLocks(locks)` validates table names
   *   against that overlay at compile time (and disallows ad-hoc `schema` overrides).
   * - When unbound, pass an explicit `overlay` or `null` as the second argument.
   */
  readonly acquireLocks: [TOverlay] extends [SemanticOverlay]
    ? BoundTxAcquireLocksFn<TOverlay>
    : UnboundTxAcquireLocksFn;
  /**
   * Runs `body` inside a `SAVEPOINT`: if it throws, only its writes are rolled back and the
   * error is rethrown, so the caller can catch it and keep using `tx`. Savepoints nest, but
   * must be awaited one at a time. `tx.reject(...)` inside `body` still rejects the whole operation.
   */
  savepoint<T>(body: () => Promise<T>): Promise<T>;
  /** The validated effective scope for this transaction (reflecting operation role intersection). */
  readonly scope: EffectiveScope<TScope>;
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

export interface ScopedTxContext<
  TGuard extends string = string,
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = SemanticOverlay | undefined,
> extends ScopedTxQueryContext<TScope, TOverlay> {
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
       * server answer did not confirm rollback. Always carries a concrete
       * `PgCanonCommitUnknownError` (safe to `throw res.error` directly). For
       * keyed idempotent operations, re-run with the same idempotency key to
       * resolve via durable receipt replay.
       */
      readonly status: "commit_unknown";
      readonly error: PgCanonCommitUnknownError;
      readonly metrics: RoundTripMetrics;
    };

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
      return {
        kind: "ConstraintViolation",
        code: mapped,
        constraint: error.constraint,
        cause: error,
      };
    }
  }
  switch (error.code) {
    case "P0002":
      return { kind: "NotFound", cause: error };
    case "P0403":
      return { kind: "Forbidden", cause: error };
    case "42501":
      if (classifyInsufficientPrivilege(error) === "misconfig") {
        throw toPrivilegeMisconfigError(error);
      }
      return { kind: "Forbidden", cause: error };
    case "40001":
    case "40P01":
    case "55P03":
      return { kind: "Contended", code: error.code, cause: error };
    case "57014":
    case "25P03":
    case "25P04":
      return { kind: "TimedOut", code: error.code, cause: error };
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
  if (typeof idem.key !== "string" || idem.key.trim().length === 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_KEY",
      `Idempotency key for "${operation}" must be a non-empty string`,
    );
  }
  assertWellFormedNoNul(
    idem.key,
    "PGCANON_INVALID_RECEIPT_KEY",
    `Idempotency key for "${operation}"`,
  );
  if (idem.scope !== undefined && idem.scope !== "principal" && idem.scope !== "shared") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_SCOPE",
      `Idempotency scope for "${operation}" must be "principal" or "shared", got ${JSON.stringify(idem.scope)}`,
    );
  }
  const outcomeSchemaVersion = idem.outcomeSchemaVersion ?? 1;
  if (
    !Number.isInteger(outcomeSchemaVersion) ||
    outcomeSchemaVersion < 1 ||
    outcomeSchemaVersion > 2_147_483_647
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_VERSION",
      `Idempotency outcomeSchemaVersion for "${operation}" must be a positive 32-bit integer (1..2147483647), got ${String(outcomeSchemaVersion)}`,
    );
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
    outcomeSchemaVersion,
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
  if (w0 === "prepare") {
    if (w1 === "transaction") reject("PREPARE TRANSACTION");
    reject("PREPARE");
  }
  if (w0 === "declare") reject("DECLARE");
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
    if (w1 !== "local" && w1 !== "constraints") {
      reject("SET");
    }
  }
  if (w0 === "reset") {
    if (w1 === "role") reject("RESET ROLE");
    if (w1 === "all") reject("RESET ALL");
    if (w1 === "session_authorization") reject("RESET SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "authorization") reject("RESET SESSION AUTHORIZATION");
    if (w1 === "standard_conforming_strings") reject("RESET standard_conforming_strings");
    reject("RESET");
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
  if (!sql.includes("\\")) return;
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

function createGuardedConnection(
  conn: PgConnection,
  operation: string,
  onBodyQuery: (count?: number) => void,
  onTrace: ((event: TraceEvent) => void) | undefined,
  beginWork: () => TxWork,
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

  const track = <T>(label: string, fn: (work: TxWork) => Promise<T>): Promise<T> => {
    if (bodyFinished) {
      return Promise.reject(
        new PgCanonInvariantError(
          "PGCANON_ESCAPED_TRANSACTION",
          `Operation "${operation}" invoked ${label} after its withScope callback already exited`,
        ),
      );
    }
    let work: TxWork;
    try {
      work = beginWork();
    } catch (refusal) {
      // Never an unhandled rejection: the operation fails anyway, or the savepoint this
      // belonged to has already failed.
      const refused = Promise.reject(refusal);
      void refused.catch(() => {});
      return refused;
    }
    inFlight += 1;
    let inner: Promise<T>;
    try {
      inner = fn(work);
    } catch (syncError) {
      inFlight -= 1;
      work.end();
      return Promise.reject(syncError);
    }
    const op = inner.finally(() => {
      inFlight -= 1;
      work.end();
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

  const snapshotPipelineValue = (value: unknown, seen: Set<object>): unknown => {
    if (!Array.isArray(value)) return value;
    if (seen.has(value)) return value;
    seen.add(value);
    try {
      const len = value.length;
      const out = new Array<unknown>(len);
      for (let i = 0; i < len; i += 1) {
        if (Object.hasOwn(value, i)) {
          out[i] = snapshotPipelineValue(value[i], seen);
        }
      }
      return out;
    } finally {
      seen.delete(value);
    }
  };
  const snapshotPipelineParams = (params: readonly unknown[]): readonly unknown[] => {
    const seen = new Set<object>();
    const len = params.length;
    const out = new Array<unknown>(len);
    for (let i = 0; i < len; i += 1) {
      if (Object.hasOwn(params, i)) {
        out[i] = snapshotPipelineValue(params[i], seen);
      }
    }
    return out;
  };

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
            return track("tx.pipeline", async (work) => {
              if (queries.length === 0) {
                return [];
              }
              const snapshot: PgStatement[] = queries.map((stmt) => {
                assertNoTxOrRoleControl(stmt.sql, operation);
                return {
                  sql: stmt.sql,
                  ...(stmt.params !== undefined
                    ? { params: snapshotPipelineParams(stmt.params) }
                    : {}),
                  singleStatement: true as const,
                };
              });
              if (conn.supportsProtocolPipelining === true) {
                if (onTrace !== undefined) {
                  for (const stmt of snapshot) {
                    onTrace({
                      operation,
                      label: `${operation}.body.pipeline`,
                      sql: stmt.sql,
                      redactedParams: (stmt.params ?? []).map(() => "[REDACTED]"),
                      phase: "body",
                    });
                  }
                }
                onBodyQuery(1);
                try {
                  return await pipelineFn.call(conn, snapshot);
                } catch (error) {
                  captureBreach(error);
                  throw error;
                }
              }
              // Sequential adapter: trace, count, and dispatch each statement one by
              // one so bodyRoundTrips and onTrace accurately reflect actual statements
              // sent if an earlier statement fails.
              const results: PgQueryResult[] = [];
              for (const stmt of snapshot) {
                work.assertLevelOpen();
                onTrace?.({
                  operation,
                  label: `${operation}.body.pipeline`,
                  sql: stmt.sql,
                  redactedParams: (stmt.params ?? []).map(() => "[REDACTED]"),
                  phase: "body",
                });
                onBodyQuery(1);
                try {
                  const res =
                    singleStmtFn !== undefined
                      ? await singleStmtFn.call(conn, stmt.sql, stmt.params)
                      : await conn.query(stmt.sql, stmt.params);
                  results.push(res as PgQueryResult);
                } catch (error) {
                  captureBreach(error);
                  throw error;
                }
              }
              return results;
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

async function resetPooledSession(
  conn: PgLeasedConnection,
  operation: string,
  lease: TxLeaseController,
  onEnvelope: () => void,
  onTrace: ((event: TraceEvent) => void) | undefined,
): Promise<void> {
  if (conn.txStatus !== undefined && conn.txStatus() !== "I") {
    lease.markPoisoned();
    return;
  }
  try {
    emitEnvelopeTrace(onTrace, operation, `${operation}.reset_session`, "DISCARD ALL", []);
  } catch {
    // A throwing trace observer must never prevent resetting session state.
  }
  onEnvelope();
  try {
    const res =
      conn.querySingleStatement !== undefined
        ? await conn.querySingleStatement("DISCARD ALL")
        : await conn.query("DISCARD ALL");
    const tags = lastQueryCommandTags(conn);
    const commandOk =
      tags !== undefined
        ? tags.length === 1 && tags[0] === "DISCARD ALL"
        : res.command === "DISCARD" || res.command === "DISCARD ALL";
    if (!commandOk || (conn.txStatus !== undefined && conn.txStatus() !== "I")) {
      lease.markPoisoned();
    }
  } catch {
    // Any failure during session reset destroys the connection without altering
    // an already-established transaction outcome.
    lease.markPoisoned();
  }
}

/**
 * Runs an arbitrary callback (raw SQL, Drizzle via `tx.pgClient`, Kysely, or
 * custom helpers) inside an operation-owned, scope-enforced PostgreSQL 15+
 * transaction envelope with full retry, idempotency, preview, and breach guards.
 */
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = undefined,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TOverlay> & {
    readonly output: ScopeOutputCodec<TValue, unknown>;
  },
  body: (tx: ScopedTxContext<TGuard, TScope, TOverlay>) => Promise<NoInfer<TValue>>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = undefined,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeUnkeyedOptions<TValue, TGuard, TConstraint, TOverlay> & {
    readonly output?: undefined;
  },
  body: (tx: ScopedTxContext<TGuard, TScope, TOverlay>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = undefined,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TOverlay>,
  body: (tx: ScopedTxContext<TGuard, TScope, TOverlay>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>>;
export async function withScope<
  TValue,
  const TGuard extends string = string,
  const TConstraint extends string = never,
  TScope extends AnyScope = AnyScope,
  TOverlay extends SemanticOverlay | undefined = undefined,
>(
  driver: PgDriver,
  scope: TScope,
  options: WithScopeOptions<TValue, TGuard, TConstraint, TScope, TOverlay>,
  body: (tx: ScopedTxContext<TGuard, TScope, TOverlay>) => Promise<TValue>,
): Promise<WithScopeResult<TValue, TGuard, TConstraint>> {
  const validScope = assertValidScope(scope);
  assertScopeTextBoundaries(validScope);
  assertOperationLabel(options.operation);
  assertNoEnclosingScope(
    `withScope("${options.operation}")`,
    options.independentTransaction,
    "Pass the outer tx to the inner function and use it there (tx.savepoint(...) isolates a step that may fail).",
  );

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
  assertScopeTextBoundaries(effectiveScope);

  const isolation: TxIsolation = options.isolation ?? "READ COMMITTED";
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
  const lockTimeoutMs = options.lockTimeoutMs ?? (isPreview ? 500 : undefined);
  validateRetryAndLockTimeout(`withScope("${operation}")`, maxRetries, lockTimeoutMs);

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  let commitUnknownError: PgCanonCommitUnknownError | undefined;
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
  const receiptObserver: ReceiptQueryObserver = {
    operation,
    onTrace,
    onEnvelopeQuery: onEnvelope,
    onBodyQuery: () => onBody(),
  };
  const commitUnknownResult = (
    overrideError?: PgCanonCommitUnknownError,
  ): WithScopeResult<TValue, TGuard, TConstraint> => ({
    status: "commit_unknown",
    error:
      overrideError ??
      commitUnknownError ??
      createCommitUnknownError(
        operation,
        `COMMIT outcome for "${operation}" is unknown; durable outcome could not be confirmed`,
      ),
    metrics: { envelopeRoundTrips, bodyRoundTrips },
  });

  const RETRY_ATTEMPT = Symbol("pgcanon.retryAttempt");
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let rawConn: PgLeasedConnection | undefined;
    let trackedConn: PgConnection | undefined;
    const dbOriginErrors = new WeakSet<object>();
    const isFromThisConn = (e: unknown): boolean => isErrorFromTrackedConn(dbOriginErrors, e);
    const lease = new TxLeaseController();
    let isKeyedIdempotent = false;
    let insertingReceipt = false;
    let bodyStarted = false;
    let sessionResetDone = false;
    const finalizeSession = async (): Promise<void> => {
      if (sessionResetDone || !bodyStarted || rawConn === undefined || lease.shouldDestroy()) {
        return;
      }
      sessionResetDone = true;
      await resetPooledSession(rawConn, operation, lease, onEnvelope, onTrace);
    };

    const attemptOutcome: WithScopeResult<TValue, TGuard, TConstraint> | typeof RETRY_ATTEMPT =
      await (async () => {
        try {
          rawConn = await driver.connect();
          trackedConn = wrapTrackedConnection(rawConn, dbOriginErrors);

          const beginLabel = `${operation}${isPreview ? ".preview" : ""}`;
          const opened = await openScopedTransaction({
            conn: trackedConn,
            scope: effectiveScope,
            operation,
            beginLabel,
            isolation,
            accessMode,
            ticket: systemTicket,
            onTicketIssued(issued) {
              systemTicket = issued;
            },
            localSettings: { lockTimeoutMs, applicationName },
            lease,
            onEnvelope,
            onTrace,
          });
          systemTicket = opened.ticket;
          const entry = opened.entry;
          if (entry === null) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(activeConn, operation, `${operation}.rollback`, onEnvelope, onTrace),
            );
            return commitUnknownError !== undefined
              ? commitUnknownResult()
              : {
                  status: "rejected",
                  reason: { kind: "NotFound" },
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
          }

          if (!actorRoleSatisfiesRoles(requiredRoles, effectiveScope.kind, entry.actorRole)) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(activeConn, operation, `${operation}.rollback`, onEnvelope, onTrace),
            );
            return commitUnknownError !== undefined
              ? commitUnknownResult()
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
              scope: effectiveScope as EffectiveScope<TScope>,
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
                observer: receiptObserver,
                precomputedFingerprint: lockedIdempotency.fingerprint,
              },
            );
            if (lookup.kind === "contended") {
              const activeConn = trackedConn;
              await lease.rollbackSafe(() =>
                rollbackQuietly(
                  activeConn,
                  operation,
                  `${operation}.rollback`,
                  onEnvelope,
                  onTrace,
                ),
              );
              return commitUnknownError !== undefined
                ? commitUnknownResult()
                : {
                    status: "rejected",
                    reason: { kind: "Contended", code: "55P03" },
                    metrics: { envelopeRoundTrips, bodyRoundTrips },
                  };
            }
            if (lookup.kind === "conflict") {
              commitUnknownError = undefined;
              const activeConn = trackedConn;
              // Durable conflict is already confirmed; cleanup failure poisons the connection
              // without altering the logical outcome.
              await lease.rollbackSafe(() =>
                rollbackQuietly(
                  activeConn,
                  operation,
                  `${operation}.rollback`,
                  onEnvelope,
                  onTrace,
                ),
              );
              return {
                status: "rejected",
                reason: { kind: "IdempotencyConflict", key: receiptDesc.idempotencyKey },
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            if (lookup.kind === "replay") {
              commitUnknownError = undefined;
              const activeConn = trackedConn;
              // Durable committed receipt is already decoded; cleanup failure poisons the
              // connection but NEVER downgrades a confirmed replay to ConnectionLost.
              await lease.rollbackSafe(() =>
                rollbackQuietly(
                  activeConn,
                  operation,
                  `${operation}.rollback`,
                  onEnvelope,
                  onTrace,
                ),
              );
              return {
                status: "applied",
                value: lookup.value,
                replayed: true,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            fingerprint = lockedIdempotency.fingerprint;
          }

          let latchedReject:
            | { readonly guard: string; readonly detail?: string | undefined }
            | undefined;
          let latchedLeaseLost: { readonly queue: string } | undefined;
          let hasLatchedFatalError = false;
          let latchedFatalError: unknown;
          const latchFatal = (error: unknown): void => {
            if (hasLatchedFatalError) return;
            hasLatchedFatalError = true;
            latchedFatalError = error;
          };
          const nesting = createTxNesting(operation, latchFatal);
          const guard = createGuardedConnection(
            trackedConn,
            operation,
            onBody,
            onTrace,
            nesting.beginWork,
          );
          const tx: ScopedTxContext<TGuard, TScope, TOverlay> = {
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
            }) as ScopedTxQueryContext<TScope, TOverlay>["acquireLocks"],
            savepoint<T>(savepointBody: () => Promise<T>): Promise<T> {
              return nesting.savepoint(
                (sql) => guard.guarded.query(sql),
                (bodyError, rollbackError) => {
                  // A reject signal already rejects the whole operation via `latchedReject`.
                  if (hasLatchedFatalError || isRejectSignal(bodyError)) return;
                  // If the session ended during the rollback (a lost connection, 25P03/25P04,
                  // or any error raised at FATAL or PANIC), or the rollback got no server
                  // answer at all (a client read timeout), that is why the operation failed:
                  // report that, never the error the body may already have caught and
                  // handled. An ordinary server answer (such as 3B001) keeps the body's error.
                  const fromThisConn = isFromThisConn(rollbackError);
                  const sessionEnded = fromThisConn && isSessionEndedError(rollbackError);
                  const noServerAnswer = fromThisConn && !isPgDatabaseError(rollbackError);
                  latchFatal(sessionEnded || noServerAnswer ? rollbackError : bodyError);
                },
                savepointBody,
              );
            },
            scope: effectiveScope as EffectiveScope<TScope>,
            nowUtc: entry.nowUtc,
            runtime: entry.runtimeContext as ScopeRuntimeContextFor<TScope>,
            ...(entry.actorRole !== undefined ? { actorRole: entry.actorRole } : {}),
            ...(entry.auditId !== undefined ? { auditId: entry.auditId } : {}),
            preview: isPreview,
            reject(guardCode: TGuard, detail?: string): never {
              if (allowedGuards !== undefined && !allowedGuards.has(guardCode)) {
                const unknownErr = new PgCanonInvariantError(
                  "PGCANON_UNKNOWN_GUARD",
                  `withScope("${operation}") rejected with undeclared guard ${JSON.stringify(guardCode)} (declared: ${[...allowedGuards].join(", ")})`,
                );
                latchFatal(unknownErr);
                throw unknownErr;
              }
              if (latchedReject === undefined) {
                latchedReject = { guard: guardCode, detail };
              }
              throw new WithScopeRejectSignal(guardCode, detail);
            },
          };
          registerInternalTxLatch(tx, {
            latchFatal,
            latchLeaseLost(queue: string) {
              if (latchedLeaseLost === undefined) {
                latchedLeaseLost = { queue };
              }
            },
          });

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
                  } else if (isSessionEndedError(item.reason)) {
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
            bodyStarted = true;
            value = await nesting.runBody(() => body(tx));
            await checkDrainedAndBreach();
            if (nesting.hasOpenSavepoint()) {
              throw new PgCanonInvariantError(
                "PGCANON_UNAWAITED_EFFECT",
                `Operation "${operation}" exited while a tx.savepoint(...) was still open`,
              );
            }
          } catch (bodyError) {
            await checkDrainedAndBreach(bodyError);
            if (hasLatchedFatalError) {
              throw latchedFatalError;
            }
            if (isRejectSignal(bodyError)) {
              rejectedSignal = bodyError;
              value = undefined as TValue;
            } else if (
              latchedLeaseLost !== undefined &&
              isPgCanonInvariantError(bodyError) &&
              bodyError.code === "PGCANON_QUEUE_LEASE_LOST"
            ) {
              value = undefined as TValue;
            } else {
              throw bodyError;
            }
          }

          if (hasLatchedFatalError) {
            throw latchedFatalError;
          }

          if (latchedLeaseLost !== undefined) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(
                activeConn,
                operation,
                `${operation}.lease_lost_rollback`,
                onEnvelope,
                onTrace,
              ),
            );
            await finalizeSession();
            return commitUnknownError !== undefined
              ? commitUnknownResult()
              : {
                  status: "rejected",
                  reason: { kind: "LeaseLost", queue: latchedLeaseLost.queue },
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
          }

          if (rejectedSignal === undefined && latchedReject !== undefined) {
            rejectedSignal = new WithScopeRejectSignal(latchedReject.guard, latchedReject.detail);
          }

          if (rejectedSignal !== undefined) {
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(
                activeConn,
                operation,
                `${operation}.reject_rollback`,
                onEnvelope,
                onTrace,
              ),
            );
            await finalizeSession();
            return commitUnknownError !== undefined
              ? commitUnknownResult()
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
            emitEnvelopeTrace(onTrace, operation, `${operation}.preview_constraints`, checkSql, []);
            onEnvelope();
            await trackedConn.query(checkSql);
            const activeConn = trackedConn;
            await lease.rollbackSafe(() =>
              rollbackQuietly(
                activeConn,
                operation,
                `${operation}.preview_rollback`,
                onEnvelope,
                onTrace,
              ),
            );
            await finalizeSession();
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
              serializedOutcome,
              receiptObserver,
            );
            insertingReceipt = false;
            appliedValue = lockedOutputCodec.fromWire(JSON.parse(insertedReceipt.outcomeJson));
          } else if (outputCodec !== undefined) {
            const serializedOutcome = serializeReceiptOutcome(outputCodec.toWire(value));
            appliedValue = outputCodec.fromWire(JSON.parse(serializedOutcome));
          }

          const committed = await commitScopedTransaction({
            conn: trackedConn,
            operation,
            lease,
            onEnvelope,
            onTrace,
          });
          if (committed.outcome === "rolled_back") {
            throw unexpectedRollbackCommitTagError(operation);
          }
          if (committed.outcome === "unknown") {
            const tagErr = inconclusiveCommitUnknownError(operation, committed.command);
            commitUnknownError = tagErr;
            return commitUnknownResult(tagErr);
          }
          commitUnknownError = undefined;
          await finalizeSession();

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
            if (commitUnknownError !== undefined) {
              return commitUnknownResult(
                createCommitUnknownError(
                  operation,
                  `COMMIT outcome for "${operation}" remains unknown; retry resolution hit security breach: ${breach.message}`,
                  { cause: breach },
                ),
              );
            }
            throw breach;
          }

          const connectionLost =
            findInCauseChain(error, (e) =>
              isFromThisConn(e) &&
              (wasCommitDispatched ? isConnectionLossError(e) : isSessionLossBeforeCommit(e))
                ? true
                : undefined,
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

          const dispatchedCommitClass = wasCommitDispatched
            ? classifyDispatchedCommitError(error)
            : undefined;
          const invariant = findInCauseChain(error, (e) =>
            isPgCanonInvariantError(e) ? e : undefined,
          );
          if (invariant !== undefined) {
            if (wasCommitDispatched && dispatchedCommitClass === "commit_unknown") {
              lease.markPoisoned();
              const cuErr = createCommitUnknownError(
                operation,
                `COMMIT for "${operation}" failed after dispatch without a definitive PostgreSQL rollback response: ${invariant.message}`,
                { cause: invariant },
              );
              commitUnknownError ??= cuErr;
              if (commitOutcomeUnknownOnConn && isKeyedIdempotent && attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return commitUnknownResult(cuErr);
            }
            if (lease.isOpen && trackedConn !== undefined) {
              const activeConn = trackedConn;
              await lease.rollbackSafe(() =>
                rollbackQuietly(
                  activeConn,
                  operation,
                  `${operation}.error_rollback`,
                  onEnvelope,
                  onTrace,
                ),
              );
            } else if (lease.phase !== "clean" && lease.phase !== "ended") {
              lease.markPoisoned();
            }
            if (commitUnknownError !== undefined) {
              return commitUnknownResult(
                createCommitUnknownError(
                  operation,
                  `COMMIT outcome for "${operation}" remains unknown; retry resolution failed: ${invariant.message}`,
                  { cause: invariant },
                ),
              );
            }
            throw invariant;
          }

          if (rawConn === undefined || trackedConn === undefined) {
            if (commitUnknownError !== undefined) {
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return commitUnknownResult();
            }
            throw error;
          }

          if (connectionLost) {
            lease.markPoisoned();
            if (wasCommitDispatched) {
              commitUnknownError ??= createCommitUnknownError(
                operation,
                `Connection lost after COMMIT was dispatched for "${operation}"; durable outcome is unknown and the connection was destroyed`,
                { cause: error },
              );
            }
            if (!wasCommitDispatched) {
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return commitUnknownError !== undefined
                ? commitUnknownResult()
                : {
                    status: "rejected",
                    reason: { kind: "ConnectionLost", cause: error },
                    metrics: { envelopeRoundTrips, bodyRoundTrips },
                  };
            }
            if (isKeyedIdempotent && attempt < maxRetries) {
              return RETRY_ATTEMPT;
            }
            return commitUnknownResult();
          }

          if (wasCommitDispatched) {
            if (dispatchedCommitClass === "commit_unknown" || pgError === undefined) {
              commitUnknownError ??= createCommitUnknownError(
                operation,
                `COMMIT for "${operation}" failed after dispatch without a definitive PostgreSQL rollback response: ${error instanceof Error ? error.message : String(error)}`,
                { cause: error },
              );
              lease.markPoisoned();
              if (isKeyedIdempotent && attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              return commitUnknownResult();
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
                rollbackQuietly(
                  activeConn,
                  operation,
                  `${operation}.error_rollback`,
                  onEnvelope,
                  onTrace,
                ),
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
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
              if (commitUnknownError !== undefined) {
                return commitUnknownResult();
              }
              const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, onConstraint);
              if (mapped !== undefined) {
                await finalizeSession();
                return {
                  status: "rejected",
                  reason: mapped,
                  metrics: { envelopeRoundTrips, bodyRoundTrips },
                };
              }
              await finalizeSession();
              return {
                status: "rejected",
                reason: { kind: "Contended", code: "23505", cause: pgError },
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
            if (pgError.code === "40001" || pgError.code === "40P01" || pgError.code === "55P03") {
              if (attempt < maxRetries) {
                return RETRY_ATTEMPT;
              }
            }
            // Unresolved commit state ALWAYS takes precedence over every subsequent
            // DB-error classifier (including throwing privilege/misconfiguration branches
            // such as `42501 permission denied for table command_receipts`).
            if (commitUnknownError !== undefined) {
              return commitUnknownResult();
            }
            const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, onConstraint);
            if (mapped !== undefined) {
              await finalizeSession();
              return {
                status: "rejected",
                reason: mapped,
                metrics: { envelopeRoundTrips, bodyRoundTrips },
              };
            }
          }

          // Never discard an unresolved CommitUnknown regardless of what error aborted
          // a subsequent retry (including unmapped DB errors like 42P01 or a throwing
          // trace observer). Retain non-DB failures in `error.cause` for diagnostics
          // without triggering additional retries on observer bugs.
          if (commitUnknownError !== undefined) {
            return pgError !== undefined || isFromThisConn(error)
              ? commitUnknownResult()
              : commitUnknownResult(
                  createCommitUnknownError(
                    operation,
                    `COMMIT outcome for "${operation}" remains unknown; retry resolution was interrupted: ${error instanceof Error ? error.message : String(error)}`,
                    { cause: error },
                  ),
                );
          }

          throw error;
        } finally {
          await finalizeSession();
          safeReleaseConnection(rawConn, lease.shouldDestroy(), onReleaseError);
        }
      })();
    if (attemptOutcome !== RETRY_ATTEMPT) {
      return attemptOutcome;
    }
    await sleepRetryBackoff(attempt);
  }

  /* c8 ignore next -- loop always returns or throws on final attempt (attempt === maxRetries) */
  throw new PgCanonInvariantError(
    "PGCANON_WITH_SCOPE_RETRY_EXHAUSTED",
    `withScope("${operation}") exhausted retries`,
  );
}
