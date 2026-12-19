/**
 * Core invariant: Shared transaction-envelope and capability-scope entry helpers
 * used identically by read (`exec-read`, `explain`), write (`exec-transition`,
 * `exec-atomic`), and queue (`exec-queues`) executors — breaking the inverted
 * `exec-transition -> exec-read` dependency while enforcing pre-committed
 * `app.issue_system_audit` + `app.attach_system_audit` custody, redacted tracing,
 * and `PGCxx` security-breach wrapping.
 */

import { assertCanonicalPgInstant } from "./canonical-json.js";
import type { PgConnection, PgStatement } from "./driver.js";
import {
  assertNever,
  isSecurityBreachError,
  PgCanonInvariantError,
  toSecurityBreachError,
} from "./errors.js";
import type { AnyScope } from "./scopes.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type { PgInstant } from "./types.js";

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
  switch (scope.kind) {
    case "user":
      return { userId: scope.userId };
    case "tenant":
      return { tenantId: scope.tenantId, userId: scope.userId };
    case "worker":
      return { actor: scope.actor };
    case "guest":
      return {};
    case "actor":
      return { actor: scope.actorId, userId: scope.actorId };
    case "share":
    case "invite":
    case "system":
      return null;
    default:
      return assertNever(scope);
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
  const sql = `/* pgcanon:op=${operation}.issue_system_audit */
         SELECT audit_id::text AS audit_id, proof
           FROM app.issue_system_audit($1::uuid, $2::text, $3::text)`;
  onTrace?.({
    operation,
    label: `${operation}.issue_system_audit`,
    sql,
    redactedParams: [scope.tenantId, scope.actor, scope.reason],
    phase: "envelope",
  });
  onEnvelopeQuery();
  const res = await conn.query<{ readonly audit_id: string; readonly proof: string }>(sql, [
    scope.tenantId,
    scope.actor,
    scope.reason,
  ]);
  const row = res.rows[0];
  if (row === undefined || typeof row.audit_id !== "string" || typeof row.proof !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_NOT_ISSUED",
      `app.issue_system_audit returned no audit ticket for operation "${operation}"`,
    );
  }
  return { tenantId: scope.tenantId, actor: scope.actor, auditId: row.audit_id, proof: row.proof };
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
  if (ticket.tenantId !== scope.tenantId || ticket.actor !== scope.actor) {
    throw new PgCanonInvariantError(
      "PGCANON_SYSTEM_AUDIT_MISMATCH",
      `System audit ticket does not match scope (tenant/actor) for operation "${operation}"`,
    );
  }
  const sql = `/* pgcanon:op=${operation}.attach_system_audit */
         SELECT app.canonical_instant(pg_catalog.transaction_timestamp()) AS now_utc,
                a.tenant_id::text AS tenant_id,
                a.actor AS actor,
                a.audit_id::text AS audit_id
           FROM app.attach_system_audit($1::uuid, $2::text, $3::uuid, $4::text) AS a`;
  onTrace?.({
    operation,
    label: `${operation}.attach_system_audit`,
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
    runtimeContext: { tenantId: scope.tenantId, actor: scope.actor },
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
  const requested: TxAccessMode = options.readOnly ? "READ ONLY" : "READ WRITE";
  if (scope.kind !== "system") {
    return { accessMode: requested };
  }
  if (options.ticket !== undefined) {
    return { accessMode: requested, ticket: options.ticket };
  }
  const ticket = await issueSystemAuditTicket(
    conn,
    scope,
    operation,
    options.onEnvelopeQuery,
    options.onTrace,
  );
  return { accessMode: requested, ticket };
}

export function buildApplicationNameStatement(
  operation: string,
  applicationName: string | boolean | undefined,
): { readonly label: string; readonly sql: string; readonly params: readonly unknown[] } | null {
  if (applicationName === undefined || applicationName === false) return null;
  const resolved = (applicationName === true ? `pgcanon:${operation}` : applicationName).slice(
    0,
    63,
  );
  return {
    label: `${operation}.application_name`,
    sql: `/* pgcanon:op=${operation}.application_name */ SELECT pg_catalog.set_config('application_name', $1::text, true)`,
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
  const stmt = buildApplicationNameStatement(operation, applicationName);
  if (stmt === null) return;
  onTrace?.({
    operation,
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
  switch (scope.kind) {
    case "user":
      return {
        label: `${operation}.enter_user`,
        sql: `/* pgcanon:op=${operation}.enter_user */
         SELECT now_utc, user_id::text AS user_id
           FROM app.enter_user($1::uuid)`,
        params: [scope.userId],
        redactedParams: [scope.userId],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_user.now_utc"),
          runtimeContext: { userId: String(row["user_id"] ?? "") },
        }),
      };

    case "tenant":
      return {
        label: `${operation}.enter_tenant_user`,
        sql: `/* pgcanon:op=${operation}.enter_tenant_user */
         SELECT now_utc, actor_role
           FROM app.enter_tenant_user($1::uuid, $2::uuid, $3::text[])`,
        params: [scope.tenantId, scope.userId, scope.requiredRoles ?? null],
        redactedParams: [scope.tenantId, scope.userId, scope.requiredRoles ?? null],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_tenant_user.now_utc",
          ),
          runtimeContext: { tenantId: scope.tenantId, userId: scope.userId },
          actorRole: String(row["actor_role"] ?? ""),
        }),
      };

    case "share":
      return {
        label: `${operation}.enter_share_token`,
        sql: `/* pgcanon:op=${operation}.enter_share_token */
         SELECT now_utc, tenant_id::text AS tenant_id, proposal_id::text AS proposal_id
           FROM app.enter_share_token($1::text)`,
        params: [scope.token],
        redactedParams: ["[REDACTED]"],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_share_token.now_utc",
          ),
          runtimeContext: {
            tenantId: String(row["tenant_id"] ?? ""),
            shareProposalId: String(row["proposal_id"] ?? ""),
          },
        }),
      };

    case "invite":
      return {
        label: `${operation}.enter_invitation`,
        sql: `/* pgcanon:op=${operation}.enter_invitation */
         SELECT now_utc, tenant_id::text AS tenant_id, invitation_id::text AS invitation_id
           FROM app.enter_invitation($1::uuid, $2::text)`,
        params: [scope.userId, scope.token],
        redactedParams: [scope.userId, "[REDACTED]"],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(
            String(row["now_utc"] ?? ""),
            "enter_invitation.now_utc",
          ),
          runtimeContext: {
            tenantId: String(row["tenant_id"] ?? ""),
            userId: scope.userId,
            inviteId: String(row["invitation_id"] ?? ""),
          },
        }),
      };

    case "worker":
      return {
        label: `${operation}.enter_worker`,
        sql: `/* pgcanon:op=${operation}.enter_worker */
         SELECT now_utc FROM app.enter_worker($1::text)`,
        params: [scope.actor],
        redactedParams: [scope.actor],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_worker.now_utc"),
          runtimeContext: { actor: scope.actor },
        }),
      };

    case "guest":
      return {
        label: `${operation}.enter_guest`,
        sql: `/* pgcanon:op=${operation}.enter_guest */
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
        label: `${operation}.enter_actor`,
        sql: `/* pgcanon:op=${operation}.enter_actor */
         SELECT now_utc FROM app.enter_actor($1::uuid)`,
        params: [scope.actorId],
        redactedParams: [scope.actorId],
        decodeRow: (row) => ({
          nowUtc: assertCanonicalPgInstant(String(row["now_utc"] ?? ""), "enter_actor.now_utc"),
          runtimeContext: { actor: scope.actorId, userId: scope.actorId },
        }),
      };

    default:
      return assertNever(scope);
  }
}

export async function enterScopeOnConn(
  conn: PgConnection,
  scope: AnyScope,
  operation: string,
  onTrace?: (event: ReadTraceEvent) => void,
  systemTicket?: SystemAuditTicket,
): Promise<ScopeEntryResult | null> {
  if (scope.kind === "system") {
    if (systemTicket === undefined) {
      throw new PgCanonInvariantError(
        "PGCANON_SYSTEM_AUDIT_MISSING",
        `Operation "${operation}" attempted to enter system scope without a pre-committed audit ticket from app.issue_system_audit`,
      );
    }
    return await enterSystemScopeWithAudit(conn, scope, systemTicket, operation, onTrace);
  }

  const stmt = buildScopeEntryStatement(scope, operation);
  onTrace?.({
    operation,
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
