/**
 * Core invariant: Shared transaction-envelope and capability-scope entry helpers
 * enforcing pre-committed `app.issue_system_audit` + `app.attach_system_audit`
 * custody, folded `lock_timeout`/`application_name` GUCs (3 envelope round trips),
 * actionable missing-bootstrap diagnostics, redacted tracing, and `PGCxx`
 * security-breach wrapping.
 */

import {
  type AnyScope,
  assertCanonicalPgInstant,
  assertValidScope,
  isPgDatabaseError,
  PgCanonInvariantError,
  type PgConnection,
  type PgInstant,
  type PgStatement,
  type ScopeRuntimeContext,
} from "@pgcanon/core";
import {
  assertNever,
  assertOperationLabel,
  isSecurityBreachError,
  opComment,
  toSecurityBreachError,
  UTF8,
} from "@pgcanon/core/internal";

export interface ScopeEntryResult {
  readonly nowUtc: PgInstant;
  readonly runtimeContext: ScopeRuntimeContext;
  readonly actorRole?: string | undefined;
  readonly auditId?: string | undefined;
}

/**
 * Pre-committed system audit ticket issued OUTSIDE any transaction by
 * `app.issue_system_audit(...)`, so the `system_access_log` row survives every
 * later `ROLLBACK` (preview, explain, rejected transitions, `can()`).
 */
export interface SystemAuditTicket {
  readonly tenantId: string;
  readonly actor: string;
  readonly auditId: string;
  readonly proof: string;
}

export type TxAccessMode = "READ ONLY" | "READ WRITE";

export interface ScopedTxPlan {
  readonly accessMode: TxAccessMode;
  readonly ticket?: SystemAuditTicket | undefined;
}

/**
 * Diagnostic SQL trace event emitted for envelope and body queries.
 * Secret tokens (`asShareToken`, `withInvitation`, `attach_system_audit` proofs),
 * sensitive queue columns, `lastError` payloads, and all receipt parameters are replaced with `"[REDACTED]"`;
 * non-secret structural identifiers (`tenantId`, `userId`, `actor`, `reason`) remain visible.
 */
export interface TraceEvent {
  readonly operation: string;
  readonly label: string;
  readonly sql: string;
  readonly redactedParams: readonly unknown[];
  readonly phase?: "envelope" | "body" | undefined;
}

/** @internal Legacy alias retained for private `@pgcanon/kernel`. */
export type ReadTraceEvent = TraceEvent;

export interface LocalTxSettings {
  readonly lockTimeoutMs?: number | undefined;
  readonly applicationName?: string | boolean | undefined;
}

export interface PreparedScopeEntryStatement extends PgStatement {
  readonly label: string;
  readonly redactedParams: readonly unknown[];
  decodeRow(row: Readonly<Record<string, unknown>>): ScopeEntryResult;
}

/**
 * Shared observer wrapper ensuring async `onTrace` callbacks that return a
 * rejecting `Promise` never trigger Node `unhandledRejection` crashes.
 */
export function wrapTraceObserver(
  observer: ((event: TraceEvent) => unknown) | undefined,
): ((event: TraceEvent) => void) | undefined {
  if (observer === undefined) return undefined;
  return (event: TraceEvent): void => {
    const result: unknown = observer(event);
    if (
      result !== null &&
      (typeof result === "object" || typeof result === "function") &&
      typeof (result as PromiseLike<unknown>).then === "function"
    ) {
      (result as PromiseLike<unknown>).then(undefined, (cbErr: unknown) => {
        try {
          const detail = cbErr instanceof Error ? cbErr.message : String(cbErr);
          process.emitWarning(`Async onTrace observer rejected: ${detail}`, {
            code: "PGCANON_TRACE_ERROR",
          });
        } catch {
          // Never allow warning emission to mask a transaction outcome.
        }
      });
    }
  };
}

/**
 * Maps missing PostgreSQL bootstrap schema (`3F000`) or missing `app.enter_*` /
 * `app.issue_system_audit` / `app.attach_system_audit` (`42883`) errors during
 * scope entry into an actionable `PGCANON_BOOTSTRAP_MISSING` invariant error.
 */
function rethrowIfMissingBootstrap(error: unknown, scopeKind: AnyScope["kind"]): void {
  if (!isPgDatabaseError(error)) return;
  const msg = error.message.toLowerCase();
  if (error.code === "3F000" && msg.includes('"app"')) {
    throw new PgCanonInvariantError(
      "PGCANON_BOOTSTRAP_MISSING",
      `pgcanon bootstrap schema "app" does not exist in this database (${error.message})`,
      {
        cause: error,
        remediation:
          "Run `pgcanon bootstrap --out sql/0001_bootstrap.sql` (or apply `emitBootstrapSql()` from `@pgcanon/verify`) in your database migrations before calling `withScope`.",
      },
    );
  }
  if (
    error.code === "42883" &&
    (msg.includes("app.enter_") ||
      msg.includes("app.issue_system_audit") ||
      msg.includes("app.attach_system_audit"))
  ) {
    const needsTenantEntry = scopeKind === "user" || scopeKind === "tenant";
    const needsCustomTokenFn = scopeKind === "invite" || scopeKind === "share";
    const remediation = needsTenantEntry
      ? "Run `pgcanon bootstrap --tenants-table ... --users-table ... --members-table ...` (or apply `emitTenantEntrySql(...)` from `@pgcanon/verify`) after creating your users/tenants/members tables."
      : needsCustomTokenFn
        ? `Define the application-owned \`app.enter_${scopeKind === "invite" ? "invitation" : "share_token"}\` SECURITY DEFINER function in your SQL migrations (see @pgcanon/tx README).`
        : "Run `pgcanon bootstrap --out sql/0001_bootstrap.sql` (or apply `emitBootstrapSql()` from `@pgcanon/verify`) in your database migrations.";
    throw new PgCanonInvariantError(
      "PGCANON_BOOTSTRAP_MISSING",
      `pgcanon scope-entry function is missing for scope "${scopeKind}" (${error.message})`,
      { cause: error, remediation },
    );
  }
}

/**
 * Wraps a caught error for rethrow: `PGCxx` security breaches become
 * `PgCanonInvariantError` and ALWAYS require destroying the connection (the
 * transaction is aborted and was never rolled back, so it must never return to
 * the pool). Returns `undefined` for every other error.
 */
export function securityBreachToThrow(error: unknown): PgCanonInvariantError | undefined {
  return isSecurityBreachError(error) ? toSecurityBreachError(error) : undefined;
}

/**
 * Returns the compile-time-known `ScopeRuntimeContext` for scopes whose runtime
 * context does not depend on DB token lookup or pre-`BEGIN` audit tickets.
 * Used to compile single-statement `READ ONLY` pipelined queries up front.
 */
export function buildPreEntryRuntimeContext(scope: AnyScope): ScopeRuntimeContext | null {
  const validScope = assertValidScope(scope);
  switch (validScope.kind) {
    case "user":
      return { userId: validScope.userId };
    case "tenant":
      return { tenantId: validScope.tenantId, userId: validScope.userId };
    case "worker":
      return { actor: validScope.actor };
    case "guest":
      return {};
    case "actor":
      return { actor: validScope.actorId };
    case "share":
    case "invite":
    case "system":
      return null;
    default:
      return assertNever(validScope);
  }
}

function truncateUtf8Bytes(value: string, maxBytes: number): string {
  if (UTF8.encode(value).length <= maxBytes) return value;
  let out = "";
  let used = 0;
  for (const ch of value) {
    const chBytes = UTF8.encode(ch).length;
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

function resolveApplicationName(
  safeOp: string,
  applicationName: string | boolean | undefined,
): string | undefined {
  if (applicationName === undefined || applicationName === false) return undefined;
  return truncateUtf8Bytes(applicationName === true ? `pgcanon:${safeOp}` : applicationName, 63);
}

function requireNonEmptyEntryField(
  row: Readonly<Record<string, unknown>>,
  field: string,
  fnName: string,
): string {
  const raw = Object.hasOwn(row, field) ? row[field] : undefined;
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ENTRY",
      `${fnName} returned missing or empty "${field}" value`,
    );
  }
  return raw;
}

/**
 * Folds optional transaction-local `lock_timeout` and `application_name`
 * `set_config(..., true)` calls into a `WITH _cfg AS MATERIALIZED (...)` CTE
 * joined via `CROSS JOIN LATERAL (... WHERE _cfg._ok)` so PostgreSQL always
 * applies transaction-local GUCs before invoking `app.enter_*` / `attach_system_audit`,
 * cutting envelope round trips from 5 to 3.
 */
function foldLocalSettingsIntoEntrySql(
  labelComment: string,
  selectColumnsSql: string,
  fromTargetCallSql: string,
  fromTargetAlias: string,
  baseParams: readonly unknown[],
  baseRedactedParams: readonly unknown[],
  safeOp: string,
  localSettings?: LocalTxSettings,
): {
  readonly sql: string;
  readonly params: readonly unknown[];
  readonly redactedParams: readonly unknown[];
} {
  const lockTimeoutMs = localSettings?.lockTimeoutMs;
  const appName = resolveApplicationName(safeOp, localSettings?.applicationName);
  if (lockTimeoutMs === undefined && appName === undefined) {
    return {
      sql: `${labelComment}\n         SELECT ${selectColumnsSql}\n           FROM ${fromTargetCallSql} AS ${fromTargetAlias}`,
      params: baseParams,
      redactedParams: baseRedactedParams,
    };
  }
  const params = [...baseParams];
  const redactedParams = [...baseRedactedParams];
  const cfgCalls: string[] = ["true AS _ok"];
  if (lockTimeoutMs !== undefined) {
    params.push(`${lockTimeoutMs}ms`);
    redactedParams.push(`${lockTimeoutMs}ms`);
    cfgCalls.push(`pg_catalog.set_config('lock_timeout', $${params.length}::text, true) AS _lt`);
  }
  if (appName !== undefined) {
    params.push(appName);
    redactedParams.push(appName);
    cfgCalls.push(
      `pg_catalog.set_config('application_name', $${params.length}::text, true) AS _an`,
    );
  }
  return {
    sql: `${labelComment}
         WITH _cfg AS MATERIALIZED (
           SELECT ${cfgCalls.join(", ")}
         )
         SELECT ${selectColumnsSql}
           FROM _cfg
           CROSS JOIN LATERAL (
             SELECT * FROM ${fromTargetCallSql} WHERE _cfg._ok
           ) AS ${fromTargetAlias}`,
    params,
    redactedParams,
  };
}

/**
 * Rejects unpaired UTF-16 surrogates and embedded NUL (U+0000) bytes before any
 * boundary string is UTF-8 encoded or sent to PostgreSQL, preventing silent
 * U+FFFD aliasing and NUL truncation/errors.
 */
export function assertWellFormedNoNul(value: string, code: string, label: string): string {
  if (!value.isWellFormed()) {
    throw new PgCanonInvariantError(code, `${label} contains an unpaired UTF-16 surrogate`);
  }
  if (value.includes("\0")) {
    throw new PgCanonInvariantError(code, `${label} must not contain NUL (U+0000) bytes`);
  }
  return value;
}

/**
 * Validates all free-form text fields carried by a branded scope descriptor
 * (`actor`, `reason`, `token`, `requiredRoles`) before touching the database.
 */
export function assertScopeTextBoundaries(scope: AnyScope): void {
  switch (scope.kind) {
    case "system":
      assertWellFormedNoNul(scope.actor, "PGCANON_INVALID_SCOPE_ARG", 'Scope argument "actor"');
      assertWellFormedNoNul(scope.reason, "PGCANON_INVALID_SCOPE_ARG", 'Scope argument "reason"');
      break;
    case "worker":
      assertWellFormedNoNul(scope.actor, "PGCANON_INVALID_SCOPE_ARG", 'Scope argument "actor"');
      break;
    case "share":
    case "invite":
      assertWellFormedNoNul(scope.token, "PGCANON_INVALID_SCOPE_ARG", 'Scope argument "token"');
      break;
    case "tenant":
      if (scope.requiredRoles !== undefined) {
        for (const role of scope.requiredRoles) {
          assertWellFormedNoNul(role, "PGCANON_INVALID_SCOPE_ARG", 'Scope argument "role"');
        }
      }
      break;
    case "user":
    case "guest":
    case "actor":
      break;
    default:
      assertNever(scope);
  }
}

/**
 * Step 1 (pre-`BEGIN`, autocommit): issues a committed `system_access_log` row
 * and returns its HMAC proof. MUST run outside any transaction.
 */
export async function issueSystemAuditTicket(
  conn: PgConnection,
  scope: Extract<AnyScope, { readonly kind: "system" }>,
  operation: string,
  onEnvelopeQuery: () => void,
  onTrace?: (event: TraceEvent) => void,
): Promise<SystemAuditTicket> {
  const validScope = assertValidScope(scope);
  if (validScope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      `issueSystemAuditTicket requires a branded system scope, got "${validScope.kind}"`,
    );
  }
  assertScopeTextBoundaries(validScope);
  const safeOp = assertOperationLabel(operation);
  const sql = `${opComment(`${safeOp}.issue_system_audit`)}
         SELECT audit_id::text AS audit_id, proof
           FROM app.issue_system_audit($1::uuid, $2::text, $3::text)`;
  onTrace?.({
    operation: safeOp,
    label: `${safeOp}.issue_system_audit`,
    sql,
    redactedParams: [validScope.tenantId, validScope.actor, validScope.reason],
    phase: "envelope",
  });
  onEnvelopeQuery();
  const res = await conn
    .query<{ readonly audit_id: string; readonly proof: string }>(sql, [
      validScope.tenantId,
      validScope.actor,
      validScope.reason,
    ])
    .catch((err: unknown) => {
      rethrowIfMissingBootstrap(err, "system");
      throw err;
    });
  const row = res.rows[0];
  if (row === undefined || typeof row.audit_id !== "string" || typeof row.proof !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_NOT_ISSUED",
      `app.issue_system_audit returned no audit ticket for operation "${safeOp}"`,
    );
  }
  return {
    tenantId: validScope.tenantId,
    actor: validScope.actor,
    auditId: row.audit_id,
    proof: row.proof,
  };
}

/**
 * Step 2 (inside the operation's transaction, `READ ONLY`-safe): attaches the
 * pre-committed audit ticket via `app.attach_system_audit(...)`, which verifies
 * the committed row + proof and pins tx-local system scope GUCs.
 */
export async function enterSystemScopeWithAudit(
  conn: PgConnection,
  scope: Extract<AnyScope, { readonly kind: "system" }>,
  ticket: SystemAuditTicket,
  operation: string,
  onTrace?: (event: TraceEvent) => void,
  localSettings?: LocalTxSettings,
): Promise<ScopeEntryResult | null> {
  const validScope = assertValidScope(scope);
  if (validScope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      `enterSystemScopeWithAudit requires a branded system scope, got "${validScope.kind}"`,
    );
  }
  assertScopeTextBoundaries(validScope);
  const safeOp = assertOperationLabel(operation);
  if (ticket.tenantId !== validScope.tenantId || ticket.actor !== validScope.actor) {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_MISMATCH",
      `System audit ticket does not match scope (tenant/actor) for operation "${safeOp}"`,
    );
  }
  const folded = foldLocalSettingsIntoEntrySql(
    opComment(`${safeOp}.attach_system_audit`),
    `app.canonical_instant(pg_catalog.transaction_timestamp()) AS now_utc,
                a.tenant_id::text AS tenant_id,
                a.actor AS actor,
                a.audit_id::text AS audit_id`,
    "app.attach_system_audit($1::uuid, $2::text, $3::uuid, $4::text)",
    "a",
    [ticket.tenantId, ticket.actor, ticket.auditId, ticket.proof],
    [ticket.tenantId, ticket.actor, ticket.auditId, "[REDACTED]"],
    safeOp,
    localSettings,
  );
  onTrace?.({
    operation: safeOp,
    label: `${safeOp}.attach_system_audit`,
    sql: folded.sql,
    redactedParams: folded.redactedParams,
    phase: "envelope",
  });
  const res = await conn
    .query<{
      readonly now_utc: string;
      readonly tenant_id: string;
      readonly actor: string;
      readonly audit_id: string;
    }>(folded.sql, folded.params)
    .catch((err: unknown) => {
      rethrowIfMissingBootstrap(err, "system");
      throw err;
    });
  const row = res.rows[0];
  if (row === undefined) return null;
  if (
    row.tenant_id !== ticket.tenantId ||
    row.actor !== ticket.actor ||
    row.audit_id !== ticket.auditId
  ) {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_MISMATCH",
      "app.attach_system_audit returned a different (tenant, actor, audit_id) than the issued ticket",
    );
  }
  return {
    nowUtc: assertCanonicalPgInstant(row.now_utc, "attach_system_audit.now_utc"),
    runtimeContext: { tenantId: validScope.tenantId, actor: validScope.actor },
    auditId: row.audit_id,
  };
}

/**
 * Pre-`BEGIN` planning for an operation-owned transaction: resolves the access
 * mode and, for `system` scope, issues (once per operation, reused across
 * retries) the pre-committed audit ticket so `READ ONLY` transactions work and
 * the audit row survives `ROLLBACK`.
 */
export async function prepareScopedTransaction(
  conn: PgConnection,
  scope: AnyScope,
  operation: string,
  options: {
    readonly readOnly: boolean;
    readonly ticket?: SystemAuditTicket | undefined;
    readonly onEnvelopeQuery: () => void;
    readonly onTrace?: ((event: TraceEvent) => void) | undefined;
  },
): Promise<ScopedTxPlan> {
  const validScope = assertValidScope(scope);
  const safeOp = assertOperationLabel(operation);
  const requested: TxAccessMode = options.readOnly ? "READ ONLY" : "READ WRITE";
  if (validScope.kind !== "system") {
    return { accessMode: requested };
  }
  if (options.ticket !== undefined) {
    return { accessMode: requested, ticket: options.ticket };
  }
  const ticket = await issueSystemAuditTicket(
    conn,
    validScope,
    safeOp,
    options.onEnvelopeQuery,
    options.onTrace,
  );
  return { accessMode: requested, ticket };
}

export function buildApplicationNameStatement(
  operation: string,
  applicationName: string | boolean | undefined,
): { readonly label: string; readonly sql: string; readonly params: readonly unknown[] } | null {
  const safeOp = assertOperationLabel(operation);
  const resolved = resolveApplicationName(safeOp, applicationName);
  if (resolved === undefined) return null;
  return {
    label: `${safeOp}.application_name`,
    sql: `${opComment(`${safeOp}.application_name`)} SELECT pg_catalog.set_config('application_name', $1::text, true)`,
    params: [resolved],
  };
}

export async function applyLocalApplicationName(
  conn: PgConnection,
  operation: string,
  applicationName: string | boolean | undefined,
  onEnvelopeQuery: () => void,
  onTrace?: (event: TraceEvent) => void,
): Promise<void> {
  const safeOp = assertOperationLabel(operation);
  const stmt = buildApplicationNameStatement(safeOp, applicationName);
  if (stmt === null) return;
  onTrace?.({
    operation: safeOp,
    label: stmt.label,
    sql: stmt.sql,
    redactedParams: stmt.params,
    phase: "envelope",
  });
  onEnvelopeQuery();
  await conn.query(stmt.sql, stmt.params);
}

/**
 * Builds the SQL, bound params, redacted params, and row decoder for entering a
 * non-`system` scope inside an open transaction (optionally folding `lock_timeout`
 * and `application_name` into one CTE round trip).
 */
export function buildScopeEntryStatement(
  scope: Exclude<AnyScope, { readonly kind: "system" }>,
  operation: string,
  localSettings?: LocalTxSettings,
): PreparedScopeEntryStatement {
  const validScope = assertValidScope(scope);
  if (validScope.kind === "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      "buildScopeEntryStatement does not accept system scopes; use issueSystemAuditTicket + enterSystemScopeWithAudit",
    );
  }
  assertScopeTextBoundaries(validScope);
  const safeOp = assertOperationLabel(operation);
  const wrap = (
    suffix: string,
    selectCols: string,
    fromTargetCall: string,
    params: readonly unknown[],
    redactedParams: readonly unknown[],
    decodeRow: PreparedScopeEntryStatement["decodeRow"],
  ): PreparedScopeEntryStatement => {
    const label = `${safeOp}.${suffix}`;
    const folded = foldLocalSettingsIntoEntrySql(
      opComment(label),
      selectCols,
      fromTargetCall,
      "e",
      params,
      redactedParams,
      safeOp,
      localSettings,
    );
    return {
      label,
      sql: folded.sql,
      params: folded.params,
      redactedParams: folded.redactedParams,
      decodeRow,
    };
  };

  switch (validScope.kind) {
    case "user":
      return wrap(
        "enter_user",
        "e.now_utc, e.user_id::text AS user_id",
        "app.enter_user($1::uuid)",
        [validScope.userId],
        [validScope.userId],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_user.now_utc"),
          runtimeContext: { userId: requireNonEmptyEntryField(row, "user_id", "app.enter_user") },
        }),
      );

    case "tenant":
      return wrap(
        "enter_tenant_user",
        "e.now_utc, e.actor_role",
        "app.enter_tenant_user($1::uuid, $2::uuid, $3::text[])",
        [validScope.tenantId, validScope.userId, validScope.requiredRoles ?? null],
        [validScope.tenantId, validScope.userId, validScope.requiredRoles ?? null],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_tenant_user.now_utc",
          ),
          runtimeContext: { tenantId: validScope.tenantId, userId: validScope.userId },
          actorRole: requireNonEmptyEntryField(row, "actor_role", "app.enter_tenant_user"),
        }),
      );

    case "share":
      return wrap(
        "enter_share_token",
        "e.now_utc, e.tenant_id::text AS tenant_id, e.resource_id::text AS resource_id",
        "app.enter_share_token($1::text)",
        [validScope.token],
        ["[REDACTED]"],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_share_token.now_utc",
          ),
          runtimeContext: {
            tenantId: requireNonEmptyEntryField(row, "tenant_id", "app.enter_share_token"),
            shareResourceId: requireNonEmptyEntryField(row, "resource_id", "app.enter_share_token"),
          },
        }),
      );

    case "invite":
      return wrap(
        "enter_invitation",
        "e.now_utc, e.tenant_id::text AS tenant_id, e.invitation_id::text AS invitation_id",
        "app.enter_invitation($1::uuid, $2::text)",
        [validScope.userId, validScope.token],
        [validScope.userId, "[REDACTED]"],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_invitation.now_utc",
          ),
          runtimeContext: {
            tenantId: requireNonEmptyEntryField(row, "tenant_id", "app.enter_invitation"),
            userId: validScope.userId,
            inviteId: requireNonEmptyEntryField(row, "invitation_id", "app.enter_invitation"),
          },
        }),
      );

    case "worker":
      return wrap(
        "enter_worker",
        "e.now_utc",
        "app.enter_worker($1::text)",
        [validScope.actor],
        [validScope.actor],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_worker.now_utc"),
          runtimeContext: { actor: validScope.actor },
        }),
      );

    case "guest":
      return wrap("enter_guest", "e.now_utc", "app.enter_guest()", [], [], (row) => ({
        nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_guest.now_utc"),
        runtimeContext: {},
      }));

    case "actor":
      return wrap(
        "enter_actor",
        "e.now_utc",
        "app.enter_actor($1::uuid)",
        [validScope.actorId],
        [validScope.actorId],
        (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_actor.now_utc"),
          runtimeContext: { actor: validScope.actorId },
        }),
      );

    default:
      return assertNever(validScope);
  }
}

export async function enterScopeOnConn(
  conn: PgConnection,
  scope: AnyScope,
  operation: string,
  onTrace?: (event: TraceEvent) => void,
  systemTicket?: SystemAuditTicket,
  localSettings?: LocalTxSettings,
): Promise<ScopeEntryResult | null> {
  const validScope = assertValidScope(scope);
  const safeOp = assertOperationLabel(operation);
  if (validScope.kind === "system") {
    if (systemTicket === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_SYSTEM_AUDIT_MISSING",
        `Operation "${safeOp}" attempted to enter system scope without a pre-committed audit ticket from app.issue_system_audit`,
      );
    }
    return await enterSystemScopeWithAudit(
      conn,
      validScope,
      systemTicket,
      safeOp,
      onTrace,
      localSettings,
    );
  }

  const stmt = buildScopeEntryStatement(validScope, safeOp, localSettings);
  onTrace?.({
    operation: safeOp,
    label: stmt.label,
    sql: stmt.sql,
    redactedParams: stmt.redactedParams,
    phase: "envelope",
  });
  const res = await conn
    .query<Readonly<Record<string, unknown>>>(stmt.sql, stmt.params)
    .catch((err: unknown) => {
      rethrowIfMissingBootstrap(err, validScope.kind);
      throw err;
    });
  const row = res.rows[0];
  if (row === undefined) return null;
  return stmt.decodeRow(row);
}
