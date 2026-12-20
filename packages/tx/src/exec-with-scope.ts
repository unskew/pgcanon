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
  assertOperationLabel,
  assertValidScope,
  classifyInsufficientPrivilege,
  type IdempotencyDescriptor,
  isConnectionLossError,
  isPgCanonInvariantError,
  isPgDatabaseError,
  lexSqlSegments,
  opComment,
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
  type TransitionFailure,
  type TransitionIsolation,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import {
  computeCommandFingerprint,
  insertCommandReceipt,
  type KernelReceiptDescriptor,
  lockAndLookupReceipt,
} from "./exec-receipts.js";
import {
  applyLocalApplicationName,
  enterScopeOnConn,
  FATAL_TIMEOUT_CODES,
  prepareScopedTransaction,
  type ReadTraceEvent,
  type ScopeEntryResult,
  type SystemAuditTicket,
  securityBreachToThrow,
  type TxAccessMode,
} from "./exec-scope.js";

const DEFAULT_RECEIPT_TABLE = "public.command_receipts";
const RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_idempotency_unique";
const QUALIFIED_TABLE_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const PLAIN_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;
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
  maxDepth = 5,
): T | undefined {
  let cur: unknown = error;
  for (let i = 0; i <= maxDepth && cur !== undefined && cur !== null; i += 1) {
    const found = match(cur);
    if (found !== undefined) return found;
    if (typeof cur !== "object" || !("cause" in cur)) break;
    const next = (cur as { readonly cause?: unknown }).cause;
    if (next === cur) break;
    cur = next;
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
  toWire(value: TValue): TWire;
  fromWire(wire: unknown): TValue;
}

export type WithScopeFailure<TGuard extends string = string, TConstraint extends string = never> =
  | Exclude<TransitionFailure<TGuard, TConstraint>, { readonly kind: "Contended" }>
  | { readonly kind: "Contended"; readonly code: "40001" | "40P01" | "55P03" | "23505" };

export interface WithScopeOptions<TValue, TConstraint extends string = never> {
  /** Operation label emitted in `/* pgcanon:op=... *\/` SQL comments and optional `application_name`. */
  readonly operation: string;
  /** Optional allowlist of scope kinds permitted to enter this operation (checked pre-`BEGIN`). */
  readonly allowedScopes?: readonly ScopeKind[] | undefined;
  /** Transaction isolation level (default: `"READ COMMITTED"`). */
  readonly isolation?: TransitionIsolation | undefined;
  /** Access mode (default: `"READ WRITE"`). */
  readonly accessMode?: TxAccessMode | undefined;
  /** Optional DB-verified tenant roles required for this operation. */
  readonly requiredRoles?: readonly string[] | undefined;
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
  /** Optional keyed idempotency descriptor (requires `output` codec shape and `READ WRITE`). */
  readonly idempotency?:
    | ((ctx: {
        readonly scope: AnyScope;
        readonly runtime: ScopeRuntimeContext;
      }) => IdempotencyDescriptor | undefined)
    | undefined;
  /** Required when `idempotency` is provided: canonical lossless codec shape for receipt storage/replay. */
  readonly output?: ScopeOutputCodec<TValue, unknown> | undefined;
  /** Optional custom receipt store (defaults to `public.command_receipts` / `command_receipts_idempotency_unique`). */
  readonly receipts?: ReceiptStoreSpec | undefined;
  /** Optional SQL trace observer (sensitive tokens redacted). */
  readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
}

export interface ScopedTxContext<TGuard extends string = string> {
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
  /** The validated effective scope for this transaction. */
  readonly scope: AnyScope;
  /** Canonical DB `PgInstant` returned by scope entry. */
  readonly nowUtc: PgInstant;
  /** Resolved runtime context (`tenantId`, `userId`, `actor`, etc.). */
  readonly runtime: ScopeRuntimeContext;
  /** DB-verified tenant role (under tenant scope). */
  readonly actorRole?: string | undefined;
  /** Pre-committed `system_access_log` audit ID (under system scope). */
  readonly auditId?: string | undefined;
  /** True when running in rollback-only preview mode. */
  readonly preview: boolean;
  /** Signal a clean domain guard rejection (triggers immediate `ROLLBACK`, never inserts receipt). */
  reject(guard: TGuard, detail?: string): never;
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
    };

interface ResolvedReceiptStore {
  readonly table: string;
  readonly uniqueConstraint: string;
}

function resolveReceiptStoreSpec(declared: ReceiptStoreSpec | undefined): ResolvedReceiptStore {
  if (declared === undefined) {
    return { table: DEFAULT_RECEIPT_TABLE, uniqueConstraint: RECEIPT_UNIQUE_CONSTRAINT };
  }
  const table = declared.table ?? DEFAULT_RECEIPT_TABLE;
  const uniqueConstraint = declared.uniqueConstraint ?? RECEIPT_UNIQUE_CONSTRAINT;
  if (typeof table !== "string" || !QUALIFIED_TABLE_RE.test(table)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt table must be a schema-qualified lower-case identifier, got ${JSON.stringify(table)}`,
    );
  }
  if (typeof uniqueConstraint !== "string" || !PLAIN_IDENT_RE.test(uniqueConstraint)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Receipt uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(uniqueConstraint)}`,
    );
  }
  return { table, uniqueConstraint };
}

function assertCommitTag(res: PgQueryResult<unknown>, operation: string): void {
  if (res.command !== "COMMIT") {
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_COMMIT_TAG",
      `COMMIT for "${operation}" answered command tag ${JSON.stringify(res.command ?? null)} (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
    );
  }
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
): TransitionFailure<TGuard, TConstraint> | undefined {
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
    if (w1 === "local" && w2 === "role") reject("SET LOCAL ROLE");
    if (w1 === "local" && w2 === "transaction") reject("SET LOCAL TRANSACTION");
    if (w1 === "local" && w2 === "session_authorization") reject("SET LOCAL SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "role") reject("SET SESSION ROLE");
    if (w1 === "session" && w2 === "transaction") reject("SET SESSION TRANSACTION");
    if (w1 === "session" && w2 === "session_authorization") reject("SET SESSION AUTHORIZATION");
    if (w1 === "session" && w2 === "authorization") reject("SET SESSION AUTHORIZATION");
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
  }
}

/**
 * Blocks manual transaction and role control statements at the start of any
 * SQL statement (including after comments or `;`), while allowing `SAVEPOINT`,
 * `RELEASE [SAVEPOINT]`, and `ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT]`.
 */
function assertNoTxOrRoleControl(sql: string, operation: string): void {
  const segments = lexSqlSegments(sql);
  let words: string[] = [];

  const flushStatement = (): void => {
    checkForbiddenStatementHead(words, operation);
    words = [];
  };

  for (const seg of segments) {
    if (seg.kind === "comment") continue;
    if (seg.kind === "quotedIdent") {
      // Unquote simple double-quoted identifiers so `SET "role" = ...` and
      // `RESET "session_authorization"` match the same head checks as unquoted forms.
      const unquoted = seg.text.slice(1, -1).replaceAll('""', '"');
      if (words.length < 5) {
        words.push(
          /^[A-Za-z_][A-Za-z0-9_$]*$/.test(unquoted) ? unquoted.toLowerCase() : "<non_keyword>",
        );
      }
      continue;
    }
    if (seg.kind !== "code") {
      // Non-keyword tokens (string/dollar) end the leading keyword head.
      if (words.length < 5) words.push("<non_keyword>");
      continue;
    }

    const parts = seg.text.split(";");
    for (let i = 0; i < parts.length; i += 1) {
      if (i > 0) flushStatement();
      const part = parts[i];
      if (part === undefined || words.length >= 5) continue;
      for (const match of part.matchAll(/[A-Za-z_][A-Za-z0-9_$]*/g)) {
        words.push(match[0].toLowerCase());
        if (words.length >= 5) break;
      }
    }
  }
  flushStatement();
}

async function sleepRetryBackoff(attempt: number): Promise<void> {
  const capMs = Math.min(MAX_RETRY_BACKOFF_MS, 10 * (attempt + 1));
  const delayMs = Math.floor(Math.random() * capMs) + 1;
  await new Promise((resolve) => setTimeout(resolve, delayMs));
}

function createGuardedConnection(
  conn: PgConnection,
  operation: string,
  onBodyQuery: () => void,
  onTrace: ((event: ReadTraceEvent) => void) | undefined,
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
          return await conn.query<TRow>(sql, params);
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
                return (await rawFn.call(conn, config, params)) as PgRawQueryResult<TRow>;
              } catch (error) {
                captureBreach(error);
                throw error;
              }
            });
          },
        }
      : {}),
    ...(pipelineFn !== undefined
      ? {
          pipeline(queries: readonly PgStatement[]): Promise<readonly PgQueryResult[]> {
            return track("tx.pipeline", async () => {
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
              onBodyQuery();
              try {
                return await pipelineFn.call(conn, queries);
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
export async function withScope<
  TValue,
  TGuard extends string = string,
  TConstraint extends string = never,
>(
  driver: PgDriver,
  scope: AnyScope,
  options: WithScopeOptions<TValue, TConstraint>,
  body: (tx: ScopedTxContext<TGuard>) => Promise<TValue>,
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
  const accessMode: TxAccessMode = options.accessMode ?? "READ WRITE";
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

  const receiptStore = resolveReceiptStoreSpec(options.receipts);
  const maxRetries = options.maxRetries ?? (isPreview ? 0 : 2);
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_MAX_RETRIES",
      `withScope("${options.operation}") maxRetries must be a non-negative integer, got ${String(maxRetries)}`,
    );
  }
  const lockTimeoutMs = options.lockTimeoutMs ?? (isPreview ? 500 : undefined);
  if (lockTimeoutMs !== undefined && (!Number.isInteger(lockTimeoutMs) || lockTimeoutMs <= 0)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LOCK_TIMEOUT",
      `withScope("${options.operation}") lockTimeoutMs must be a positive integer, got ${String(lockTimeoutMs)}`,
    );
  }

  let envelopeRoundTrips = 0;
  let bodyRoundTrips = 0;
  let systemTicket: SystemAuditTicket | undefined;
  let commitUncertain = false;
  let lastContendedCode: "40001" | "40P01" | "55P03" | "23505" = "40001";
  // Lock resolved idempotency identity + canonical fingerprint on first evaluation so retries
  // (especially after an uncertain commit) can never switch keys, inputs, or disable idempotency.
  let lockedIdempotency:
    | {
        readonly hasIdempotency: true;
        readonly desc: KernelReceiptDescriptor;
        readonly fingerprint: string;
      }
    | { readonly hasIdempotency: false }
    | undefined;

  const onEnvelope = (): void => {
    envelopeRoundTrips += 1;
  };
  const onBody = (): void => {
    bodyRoundTrips += 1;
  };
  const traceEnvelope = (label: string, sql: string, redactedParams: readonly unknown[]): void => {
    options.onTrace?.({
      operation: options.operation,
      label,
      sql,
      redactedParams,
      phase: "envelope",
    });
  };
  const rollbackQuietly = async (conn: PgConnection, label: string): Promise<void> => {
    traceEnvelope(label, "ROLLBACK", []);
    onEnvelope();
    await conn.query("ROLLBACK");
  };

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    let conn: PgLeasedConnection | undefined;
    let destroyOnRelease = false;
    let txOpen = false;
    let commitSent = false;
    let isKeyedIdempotent = false;

    try {
      conn = await driver.connect();

      const plan = await prepareScopedTransaction(conn, effectiveScope, options.operation, {
        readOnly: accessMode === "READ ONLY",
        ticket: systemTicket,
        onEnvelopeQuery: onEnvelope,
        onTrace: options.onTrace,
      });
      systemTicket = plan.ticket;

      const beginLabel = `${options.operation}${isPreview ? ".preview" : ""}`;
      const beginSql = `${opComment(beginLabel)} BEGIN ISOLATION LEVEL ${isolation} ${accessMode}`;
      traceEnvelope(`${beginLabel}.begin`, beginSql, []);
      onEnvelope();
      await conn.query(beginSql);
      txOpen = true;

      if (lockTimeoutMs !== undefined) {
        const timeoutSql = `${opComment(`${options.operation}.lock_timeout`)} SELECT pg_catalog.set_config('lock_timeout', $1::text, true)`;
        const timeoutParams = [`${lockTimeoutMs}ms`];
        traceEnvelope(`${options.operation}.lock_timeout`, timeoutSql, timeoutParams);
        onEnvelope();
        await conn.query(timeoutSql, timeoutParams);
      }

      await applyLocalApplicationName(
        conn,
        options.operation,
        options.applicationName,
        onEnvelope,
        options.onTrace,
      );

      onEnvelope();
      const entry: ScopeEntryResult | null = await enterScopeOnConn(
        conn,
        effectiveScope,
        options.operation,
        options.onTrace,
        plan.ticket,
      );
      if (entry === null) {
        await rollbackQuietly(conn, `${options.operation}.rollback`);
        txOpen = false;
        return {
          status: "rejected",
          reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "NotFound" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      if (!actorRoleSatisfiesRoles(options.requiredRoles, effectiveScope.kind, entry.actorRole)) {
        await rollbackQuietly(conn, `${options.operation}.rollback`);
        txOpen = false;
        return {
          status: "rejected",
          reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "Forbidden" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      let receiptDesc: KernelReceiptDescriptor | undefined;
      let fingerprint: string | undefined;
      if (lockedIdempotency === undefined) {
        const idem = options.idempotency?.({
          scope: effectiveScope,
          runtime: entry.runtimeContext,
        });
        if (idem !== undefined) {
          if (options.output === undefined) {
            throw new PgCanonInvariantError(
              "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
              `withScope("${options.operation}") specified idempotency without a canonical output codec shape`,
            );
          }
          const desc = toReceiptDescriptor(
            effectiveScope,
            entry.runtimeContext,
            options.operation,
            idem,
            receiptStore,
          );
          const fp = computeCommandFingerprint(desc.canonicalInput);
          lockedIdempotency = { hasIdempotency: true, desc, fingerprint: fp };
        } else {
          lockedIdempotency = { hasIdempotency: false };
        }
      }
      if (lockedIdempotency.hasIdempotency) {
        const outputCodec = options.output;
        if (outputCodec === undefined) {
          throw new PgCanonInvariantError(
            "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
            `withScope("${options.operation}") specified idempotency without a canonical output codec shape`,
          );
        }
        isKeyedIdempotent = true;
        receiptDesc = lockedIdempotency.desc;
        const lookup = await lockAndLookupReceipt(
          conn,
          receiptDesc,
          (wire) => outputCodec.fromWire(wire),
          {
            preview: isPreview,
            onEnvelopeQuery: onEnvelope,
            onBodyQuery: onBody,
            precomputedFingerprint: lockedIdempotency.fingerprint,
          },
        );
        if (lookup.kind === "contended") {
          await rollbackQuietly(conn, `${options.operation}.rollback`);
          txOpen = false;
          return {
            status: "rejected",
            reason: commitUncertain
              ? { kind: "CommitUnknown" }
              : { kind: "Contended", code: "55P03" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "conflict") {
          commitUncertain = false;
          await rollbackQuietly(conn, `${options.operation}.rollback`);
          txOpen = false;
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: receiptDesc.idempotencyKey },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (lookup.kind === "replay") {
          commitUncertain = false;
          await rollbackQuietly(conn, `${options.operation}.rollback`);
          txOpen = false;
          return {
            status: "applied",
            value: lookup.value,
            replayed: true,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        fingerprint = lockedIdempotency.fingerprint;
      }

      const guard = createGuardedConnection(conn, options.operation, onBody, options.onTrace);
      let latchedReject:
        | { readonly guard: string; readonly detail?: string | undefined }
        | undefined;
      const tx: ScopedTxContext<TGuard> = {
        conn: guard.guarded,
        pgClient: asPgClient(guard.guarded),
        query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          return guard.guarded.query<TRow>(sql, params);
        },
        scope: effectiveScope,
        nowUtc: entry.nowUtc,
        runtime: entry.runtimeContext,
        ...(entry.actorRole !== undefined ? { actorRole: entry.actorRole } : {}),
        ...(entry.auditId !== undefined ? { auditId: entry.auditId } : {}),
        preview: isPreview,
        reject(guardCode: TGuard, detail?: string): never {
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
            if (item.status === "rejected") {
              const maybeBreach = securityBreachToThrow(item.reason);
              if (maybeBreach !== undefined) {
                destroyOnRelease = true;
                drainedBreach ??= maybeBreach;
              } else if (
                isConnectionLossError(item.reason) ||
                (isPgDatabaseError(item.reason) && FATAL_TIMEOUT_CODES.has(item.reason.code ?? ""))
              ) {
                destroyOnRelease = true;
              }
            }
          }
          const breach = drainedBreach ?? guard.getFatalBreach();
          if (breach !== undefined) {
            destroyOnRelease = true;
            throw breach;
          }
          throw new PgCanonInvariantError(
            "PGCANON_UNAWAITED_EFFECT",
            `Operation "${options.operation}" exited while ${remaining} async query(s) were still in flight`,
            cause !== undefined ? { cause } : undefined,
          );
        }
        const breach = guard.getFatalBreach();
        if (breach !== undefined) {
          destroyOnRelease = true;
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
        await rollbackQuietly(conn, `${options.operation}.reject_rollback`);
        txOpen = false;
        return {
          status: "rejected",
          reason: commitUncertain
            ? { kind: "CommitUnknown" }
            : {
                kind: "GuardFailed",
                guard: rejectedSignal.guard as TGuard,
                ...(rejectedSignal.detail !== undefined ? { detail: rejectedSignal.detail } : {}),
              },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      if (isPreview) {
        if (options.output !== undefined) {
          options.output.toWire(value);
        }
        const checkSql = "SET CONSTRAINTS ALL IMMEDIATE";
        traceEnvelope(`${options.operation}.preview_constraints`, checkSql, []);
        onEnvelope();
        await conn.query(checkSql);
        await rollbackQuietly(conn, `${options.operation}.preview_rollback`);
        txOpen = false;
        return {
          status: "previewed",
          value,
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      if (receiptDesc !== undefined && fingerprint !== undefined && options.output !== undefined) {
        await insertCommandReceipt(
          conn,
          receiptDesc,
          fingerprint,
          options.output.toWire(value),
          onBody,
        );
      }

      commitSent = true;
      traceEnvelope(`${options.operation}.commit`, "COMMIT", []);
      onEnvelope();
      const commitRes = await conn.query("COMMIT");
      txOpen = false;
      assertCommitTag(commitRes, options.operation);
      commitUncertain = false;

      return {
        status: "applied",
        value,
        replayed: false,
        metrics: { envelopeRoundTrips, bodyRoundTrips },
      };
    } catch (error) {
      const breach = findInCauseChain(error, securityBreachToThrow);
      if (breach !== undefined) {
        destroyOnRelease = true;
        txOpen = false;
        throw breach;
      }

      // Check kernel invariant errors BEFORE connection-loss / PG SQLSTATE inspection
      // so PGCANON_UNAWAITED_EFFECT (or wrapped tx-control / escaped errors) can never
      // be masked or retried via its `.cause`.
      const invariant = findInCauseChain(error, (e) =>
        isPgCanonInvariantError(e) ? e : undefined,
      );
      if (invariant !== undefined) {
        if (txOpen && conn !== undefined) {
          if (destroyOnRelease) {
            txOpen = false;
          } else {
            try {
              await rollbackQuietly(conn, `${options.operation}.error_rollback`);
            } catch {
              destroyOnRelease = true;
            }
            txOpen = false;
          }
        }
        throw invariant;
      }

      if (conn === undefined) {
        if (commitUncertain) {
          if (attempt < maxRetries) {
            await sleepRetryBackoff(attempt);
            continue;
          }
          return {
            status: "rejected",
            reason: { kind: "CommitUnknown" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        throw error;
      }

      const connectionLost =
        findInCauseChain(error, (e) => (isConnectionLossError(e) ? true : undefined)) === true;
      if (connectionLost) {
        destroyOnRelease = true;
        txOpen = false;
        if (commitSent) {
          commitUncertain = true;
        }
        if (!commitSent) {
          if (attempt < maxRetries) {
            await sleepRetryBackoff(attempt);
            continue;
          }
          return {
            status: "rejected",
            reason: commitUncertain ? { kind: "CommitUnknown" } : { kind: "ConnectionLost" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (isKeyedIdempotent && attempt < maxRetries) {
          await sleepRetryBackoff(attempt);
          continue;
        }
        return {
          status: "rejected",
          reason: { kind: "CommitUnknown" },
          metrics: { envelopeRoundTrips, bodyRoundTrips },
        };
      }

      const pgError = findInCauseChain(error, (e) => (isPgDatabaseError(e) ? e : undefined));

      if (commitSent) {
        if (pgError === undefined) {
          commitUncertain = true;
          destroyOnRelease = true;
          txOpen = false;
          if (isKeyedIdempotent && attempt < maxRetries) {
            await sleepRetryBackoff(attempt);
            continue;
          }
          return {
            status: "rejected",
            reason: { kind: "CommitUnknown" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        // PostgreSQL already aborted/rolled back a COMMIT that returned a SQLSTATE error.
        if (FATAL_TIMEOUT_CODES.has(pgError.code ?? "")) {
          destroyOnRelease = true;
        }
        txOpen = false;
      }

      if (txOpen) {
        if (
          destroyOnRelease ||
          (pgError !== undefined && FATAL_TIMEOUT_CODES.has(pgError.code ?? ""))
        ) {
          destroyOnRelease = true;
        } else {
          try {
            await rollbackQuietly(conn, `${options.operation}.error_rollback`);
          } catch {
            destroyOnRelease = true;
          }
        }
        txOpen = false;
      }

      if (pgError !== undefined) {
        if (pgError.code === "23505" && pgError.constraint === receiptStore.uniqueConstraint) {
          lastContendedCode = "23505";
          if (attempt < maxRetries) {
            await sleepRetryBackoff(attempt);
            continue;
          }
          const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, options.onConstraint);
          if (mapped !== undefined) {
            return {
              status: "rejected",
              reason: commitUncertain ? { kind: "CommitUnknown" } : mapped,
              metrics: { envelopeRoundTrips, bodyRoundTrips },
            };
          }
          return {
            status: "rejected",
            reason: commitUncertain
              ? { kind: "CommitUnknown" }
              : { kind: "Contended", code: "23505" },
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
        if (pgError.code === "40001" || pgError.code === "40P01" || pgError.code === "55P03") {
          lastContendedCode = pgError.code;
          if (attempt < maxRetries) {
            await sleepRetryBackoff(attempt);
            continue;
          }
        }
        const mapped = mapWriteSqlState<TGuard, TConstraint>(pgError, options.onConstraint);
        if (mapped !== undefined) {
          const preserveUnknown =
            commitUncertain &&
            (mapped.kind === "Contended" ||
              mapped.kind === "TimedOut" ||
              mapped.kind === "ConnectionLost" ||
              mapped.kind === "NotFound" ||
              mapped.kind === "Forbidden" ||
              mapped.kind === "ConstraintViolation");
          return {
            status: "rejected",
            reason: preserveUnknown ? { kind: "CommitUnknown" } : mapped,
            metrics: { envelopeRoundTrips, bodyRoundTrips },
          };
        }
      }

      throw error;
    } finally {
      conn?.release(destroyOnRelease);
    }
  }

  return {
    status: "rejected",
    reason: commitUncertain
      ? { kind: "CommitUnknown" }
      : { kind: "Contended", code: lastContendedCode },
    metrics: { envelopeRoundTrips, bodyRoundTrips },
  };
}
