/**
 * Core invariant: Shared transaction-envelope and capability-scope entry helpers
 * enforcing pre-committed `app.issue_system_audit` + `app.attach_system_audit`
 * custody, redacted tracing, and `PGCxx` security-breach wrapping.
 */

import {
  type AnyScope,
  assertCanonicalPgInstant,
  assertNever,
  assertValidScope,
  PgCanonInvariantError,
  type PgConnection,
  type PgInstant,
  type PgStatement,
  type ScopeRuntimeContext,
} from "@pgcanon/core";
import {
  assertOperationLabel,
  isSecurityBreachError,
  opComment,
  toSecurityBreachError,
  UTF8,
} from "@pgcanon/core/internal";

export const FATAL_TIMEOUT_CODES = new Set(["25P03", "25P04"]);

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

export interface ReadTraceEvent {
  readonly operation: string;
  readonly label: string;
  readonly sql: string;
  readonly redactedParams: readonly unknown[];
  readonly phase?: "envelope" | "body" | undefined;
}

export interface PreparedScopeEntryStatement extends PgStatement {
  readonly label: string;
  readonly redactedParams: readonly unknown[];
  decodeRow(row: Readonly<Record<string, unknown>>): ScopeEntryResult;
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
      return { actor: validScope.actorId, userId: validScope.actorId };
    case "share":
    case "invite":
    case "system":
      return null;
    default:
      return assertNever(validScope);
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
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<SystemAuditTicket> {
  const validScope = assertValidScope(scope);
  if (validScope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      `issueSystemAuditTicket requires a branded system scope, got "${validScope.kind}"`,
    );
  }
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
  const res = await conn.query<{ readonly audit_id: string; readonly proof: string }>(sql, [
    validScope.tenantId,
    validScope.actor,
    validScope.reason,
  ]);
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
  onTrace?: (event: ReadTraceEvent) => void,
): Promise<ScopeEntryResult | null> {
  const validScope = assertValidScope(scope);
  if (validScope.kind !== "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      `enterSystemScopeWithAudit requires a branded system scope, got "${validScope.kind}"`,
    );
  }
  const safeOp = assertOperationLabel(operation);
  if (ticket.tenantId !== validScope.tenantId || ticket.actor !== validScope.actor) {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_MISMATCH",
      `System audit ticket does not match scope (tenant/actor) for operation "${safeOp}"`,
    );
  }
  const sql = `${opComment(`${safeOp}.attach_system_audit`)}
         SELECT app.canonical_instant(pg_catalog.transaction_timestamp()) AS now_utc,
                a.tenant_id::text AS tenant_id,
                a.actor AS actor,
                a.audit_id::text AS audit_id
           FROM app.attach_system_audit($1::uuid, $2::text, $3::uuid, $4::text) AS a`;
  onTrace?.({
    operation: safeOp,
    label: `${safeOp}.attach_system_audit`,
    sql,
    redactedParams: [ticket.tenantId, ticket.actor, ticket.auditId, "[REDACTED]"],
    phase: "envelope",
  });
  const res = await conn.query<{
    readonly now_utc: string;
    readonly tenant_id: string;
    readonly actor: string;
    readonly audit_id: string;
  }>(sql, [ticket.tenantId, ticket.actor, ticket.auditId, ticket.proof]);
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
    readonly onTrace?: ((event: ReadTraceEvent) => void) | undefined;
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

export function buildApplicationNameStatement(
  operation: string,
  applicationName: string | boolean | undefined,
): { readonly label: string; readonly sql: string; readonly params: readonly unknown[] } | null {
  const safeOp = assertOperationLabel(operation);
  if (applicationName === undefined || applicationName === false) return null;
  const resolved = truncateUtf8Bytes(
    applicationName === true ? `pgcanon:${safeOp}` : applicationName,
    63,
  );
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
  onTrace?: (event: ReadTraceEvent) => void,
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
 * non-`system` scope inside an open transaction. Shared between sequential
 * `enterScopeOnConn` and pipelined single-statement `run()`.
 */
export function buildScopeEntryStatement(
  scope: Exclude<AnyScope, { readonly kind: "system" }>,
  operation: string,
): PreparedScopeEntryStatement {
  const validScope = assertValidScope(scope);
  if (validScope.kind === "system") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE",
      "buildScopeEntryStatement does not accept system scopes; use issueSystemAuditTicket + enterSystemScopeWithAudit",
    );
  }
  const safeOp = assertOperationLabel(operation);
  switch (validScope.kind) {
    case "user":
      return {
        label: `${safeOp}.enter_user`,
        sql: `${opComment(`${safeOp}.enter_user`)}
         SELECT now_utc, user_id::text AS user_id
           FROM app.enter_user($1::uuid)`,
        params: [validScope.userId],
        redactedParams: [validScope.userId],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_user.now_utc"),
          runtimeContext: { userId: String(row["user_id"] ?? "") },
        }),
      };

    case "tenant":
      return {
        label: `${safeOp}.enter_tenant_user`,
        sql: `${opComment(`${safeOp}.enter_tenant_user`)}
         SELECT now_utc, actor_role
           FROM app.enter_tenant_user($1::uuid, $2::uuid, $3::text[])`,
        params: [validScope.tenantId, validScope.userId, validScope.requiredRoles ?? null],
        redactedParams: [validScope.tenantId, validScope.userId, validScope.requiredRoles ?? null],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_tenant_user.now_utc",
          ),
          runtimeContext: { tenantId: validScope.tenantId, userId: validScope.userId },
          actorRole: String(row["actor_role"] ?? ""),
        }),
      };

    case "share":
      return {
        label: `${safeOp}.enter_share_token`,
        sql: `${opComment(`${safeOp}.enter_share_token`)}
         SELECT now_utc, tenant_id::text AS tenant_id, resource_id::text AS resource_id
           FROM app.enter_share_token($1::text)`,
        params: [validScope.token],
        redactedParams: ["[REDACTED]"],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_share_token.now_utc",
          ),
          runtimeContext: {
            tenantId: String(row["tenant_id"] ?? ""),
            shareResourceId: String(row["resource_id"] ?? ""),
          },
        }),
      };

    case "invite":
      return {
        label: `${safeOp}.enter_invitation`,
        sql: `${opComment(`${safeOp}.enter_invitation`)}
         SELECT now_utc, tenant_id::text AS tenant_id, invitation_id::text AS invitation_id
           FROM app.enter_invitation($1::uuid, $2::text)`,
        params: [validScope.userId, validScope.token],
        redactedParams: [validScope.userId, "[REDACTED]"],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_invitation.now_utc",
          ),
          runtimeContext: {
            tenantId: String(row["tenant_id"] ?? ""),
            userId: validScope.userId,
            inviteId: String(row["invitation_id"] ?? ""),
          },
        }),
      };

    case "worker":
      return {
        label: `${safeOp}.enter_worker`,
        sql: `${opComment(`${safeOp}.enter_worker`)}
         SELECT now_utc FROM app.enter_worker($1::text)`,
        params: [validScope.actor],
        redactedParams: [validScope.actor],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_worker.now_utc"),
          runtimeContext: { actor: validScope.actor },
        }),
      };

    case "guest":
      return {
        label: `${safeOp}.enter_guest`,
        sql: `${opComment(`${safeOp}.enter_guest`)}
         SELECT now_utc FROM app.enter_guest()`,
        params: [],
        redactedParams: [],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_guest.now_utc"),
          runtimeContext: {},
        }),
      };

    case "actor":
      return {
        label: `${safeOp}.enter_actor`,
        sql: `${opComment(`${safeOp}.enter_actor`)}
         SELECT now_utc FROM app.enter_actor($1::uuid)`,
        params: [validScope.actorId],
        redactedParams: [validScope.actorId],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_actor.now_utc"),
          runtimeContext: { actor: validScope.actorId, userId: validScope.actorId },
        }),
      };

    default:
      return assertNever(validScope);
  }
}

export async function enterScopeOnConn(
  conn: PgConnection,
  scope: AnyScope,
  operation: string,
  onTrace?: (event: ReadTraceEvent) => void,
  systemTicket?: SystemAuditTicket,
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
    return await enterSystemScopeWithAudit(conn, validScope, systemTicket, safeOp, onTrace);
  }

  const stmt = buildScopeEntryStatement(validScope, safeOp);
  onTrace?.({
    operation: safeOp,
    label: stmt.label,
    sql: stmt.sql,
    redactedParams: stmt.redactedParams,
    phase: "envelope",
  });
  const res = await conn.query<Readonly<Record<string, unknown>>>(stmt.sql, stmt.params);
  const row = res.rows[0];
  if (row === undefined) return null;
  return stmt.decodeRow(row);
}
