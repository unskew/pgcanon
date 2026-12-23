/**
 * Core invariant: Shared write-execution core for `Transition` runners —
 * receipt-store config, `COMMIT` tag verification, `requiredRoles` intersection,
 * strict SQLSTATE/constraint mapping (distinguishing RLS denials from broken
 * `GRANT`s), and receipt descriptor building. Lock and body execution live in
 * `exec-locks.ts` and `exec-effects.ts` (re-exported here for compatibility).
 */

import type { AnyScope, PgConnection, PgQueryResult } from "@pgcanon/core";
import {
  classifyInsufficientPrivilege,
  isPgCanonCommitUnknownError,
  isPgDatabaseError,
  PgCanonCommitUnknownError,
  PgCanonInvariantError,
  toPrivilegeMisconfigError,
} from "@pgcanon/core";
import { sessionEndedError } from "@pgcanon/core/internal";
import type { KernelReceiptDescriptor } from "@pgcanon/tx/internal";
import { classifyDispatchedCommitError } from "@pgcanon/tx/internal";
import type { Graph } from "./types/graph-types.js";
import type { TransitionFailure } from "./types/kernel-result-types.js";
import type { ScopeRuntimeContext } from "./types/projection-types.js";
import type { AnyTransition, IdempotencyDescriptor } from "./types/transition-types.js";

export { FATAL_TIMEOUT_CODES } from "@pgcanon/core/internal";
export { type BodyOutcome, executeTransitionBody } from "./exec-effects.js";
export {
  assertCounterAnchorsLocked,
  executeLocksOnConn,
  getBackendPidOnConn,
  resolveFootprintAnchorKey,
} from "./exec-locks.js";

/**
 * Ends the transaction once a committed receipt has decided the outcome (a replay or an
 * idempotency conflict). A failed cleanup costs only the connection, never that outcome.
 * Returns whether the connection is still clean.
 */
export async function rollbackAfterDurableOutcome(conn: PgConnection): Promise<boolean> {
  try {
    await conn.query("ROLLBACK");
    return true;
  } catch {
    return false;
  }
}

/** Default receipt table + `UNIQUE NULLS NOT DISTINCT` idempotency constraint name. */
export const DEFAULT_RECEIPT_TABLE = "public.command_receipts";
export const RECEIPT_UNIQUE_CONSTRAINT = "command_receipts_idempotency_unique";

export interface ReceiptStoreConfig {
  /** Schema-qualified receipt table (`schema.table`). */
  readonly table: string;
  /** Unique constraint whose `23505` signals a concurrent receipt insert (safe replay retry). */
  readonly uniqueConstraint: string;
}

const QUALIFIED_TABLE_RE = /^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$/;
const PLAIN_IDENT_RE = /^[a-z_][a-z0-9_]{0,62}$/;

/**
 * Resolves the receipt store from the optional Graph-level
 * `receipts: { table?, uniqueConstraint? }` declaration (validated identifiers),
 * defaulting to `public.command_receipts` / `command_receipts_idempotency_unique`.
 */
export function resolveReceiptStore(graph: Graph): ReceiptStoreConfig {
  const declared = graph.spec.receipts;
  if (declared === undefined) {
    return { table: DEFAULT_RECEIPT_TABLE, uniqueConstraint: RECEIPT_UNIQUE_CONSTRAINT };
  }
  if (typeof declared !== "object" || declared === null) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      "Graph receipts declaration must be an object { table?, uniqueConstraint? }",
    );
  }
  const { table, uniqueConstraint } = declared;
  const resolvedTable = table === undefined ? DEFAULT_RECEIPT_TABLE : table;
  const resolvedConstraint =
    uniqueConstraint === undefined ? RECEIPT_UNIQUE_CONSTRAINT : uniqueConstraint;
  if (typeof resolvedTable !== "string" || !QUALIFIED_TABLE_RE.test(resolvedTable)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Graph receipts.table must be a schema-qualified lower-case identifier, got ${JSON.stringify(resolvedTable)}`,
    );
  }
  if (typeof resolvedConstraint !== "string" || !PLAIN_IDENT_RE.test(resolvedConstraint)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_RECEIPT_STORE",
      `Graph receipts.uniqueConstraint must be a lower-case identifier, got ${JSON.stringify(resolvedConstraint)}`,
    );
  }
  return { table: resolvedTable, uniqueConstraint: resolvedConstraint };
}

/**
 * Asserts PostgreSQL answered `COMMIT` with the `COMMIT` command tag. A `ROLLBACK` tag
 * is a definite rollback (`PGCANON_UNEXPECTED_COMMIT_TAG`); a missing or other tag
 * settles nothing, so it throws `PgCanonCommitUnknownError`.
 */
export function assertCommitTag(res: PgQueryResult<unknown>, operation: string): void {
  if (res.command === "COMMIT") return;
  const tag = JSON.stringify(res.command ?? null);
  if (res.command === "ROLLBACK") {
    throw new PgCanonInvariantError(
      "PGCANON_UNEXPECTED_COMMIT_TAG",
      `COMMIT for "${operation}" answered command tag ${tag} (expected "COMMIT"); the transaction was aborted and rolled back by PostgreSQL`,
    );
  }
  throw new PgCanonCommitUnknownError(
    operation,
    `COMMIT for "${operation}" answered command tag ${tag} (expected "COMMIT"); its durable outcome is unknown`,
    { commandTag: res.command },
  );
}

/**
 * Throws the error that already ended this connection's session, if its driver
 * recorded one. Called just before `COMMIT` counts as sent: the driver would refuse
 * to send it, so PostgreSQL has rolled the transaction back.
 */
export function throwIfSessionEnded(conn: unknown): void {
  const ended = sessionEndedError(conn);
  if (ended !== undefined) throw ended;
}

/**
 * Whether an attempt failed after sending `COMMIT` in a way that leaves the outcome
 * unknown. While its reply is outstanding, `classifyDispatchedCommitError` decides (a
 * lost connection, a client read timeout, `40003`, `FATAL` or `PANIC`); once a reply
 * arrived, only a missing command tag does.
 */
export function commitOutcomeUnknown(
  error: unknown,
  commitSent: boolean,
  awaitingCommitReply: boolean,
): boolean {
  if (!commitSent) return false;
  return awaitingCommitReply
    ? classifyDispatchedCommitError(error) === "commit_unknown"
    : isPgCanonCommitUnknownError(error);
}

/**
 * Enforces `transition.requiredRoles` on the role actually resolved by the DB
 * entry function. Applies to tenant scope (the only scope with tenant roles);
 * a missing actor role under tenant scope fails closed.
 */
export function actorRoleSatisfies(
  transition: Pick<AnyTransition, "requiredRoles">,
  scopeKind: AnyScope["kind"],
  actorRole: string | undefined,
): boolean {
  const required = transition.requiredRoles;
  if (required === undefined || required.length === 0) return true;
  if (scopeKind !== "tenant") return true;
  return actorRole !== undefined && required.includes(actorRole);
}

/**
 * Intersects caller `requireRole(...)` roles with `transition.requiredRoles`.
 * Returns `null` when the intersection is empty (statically `Forbidden`).
 */
export function intersectRequiredRoles(
  scope: AnyScope,
  transitionRoles: readonly string[] | undefined,
): AnyScope | null {
  if (scope.kind !== "tenant" || transitionRoles === undefined || transitionRoles.length === 0) {
    return scope;
  }
  const callerRoles = scope.requiredRoles;
  const effective =
    callerRoles === undefined
      ? [...transitionRoles]
      : callerRoles.filter((r) => transitionRoles.includes(r));
  if (effective.length === 0) return null;
  return scope.requireRole(...effective);
}

export function mapWriteSqlState<TGuard extends string, TConstraint extends string>(
  error: unknown,
  onConstraint: Readonly<Record<string, TConstraint>>,
): TransitionFailure<TGuard, TConstraint> | undefined {
  if (!isPgDatabaseError(error)) return undefined;
  if (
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

export function toKernelReceiptDescriptor(
  scope: AnyScope,
  runtime: ScopeRuntimeContext,
  transitionName: string,
  idem: IdempotencyDescriptor,
  store: ReceiptStoreConfig = {
    table: DEFAULT_RECEIPT_TABLE,
    uniqueConstraint: RECEIPT_UNIQUE_CONSTRAINT,
  },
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
    transitionName,
    idempotencyKey: idem.key,
    canonicalInput: idem.canonicalInput,
    outcomeSchemaVersion: idem.outcomeSchemaVersion ?? 1,
    table: store.table,
  };
}
