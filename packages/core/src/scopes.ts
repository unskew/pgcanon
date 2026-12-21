/**
 * Core invariant: Scope/capability descriptors (`asUser`, `asTenant`, `asWorker`,
 * `asSystem`, `asShareToken`, `asGuest`, `asActor`) are pure immutable values
 * branded strictly via a module-private `WeakSet` (never `Symbol.for`), making
 * forged plain objects or duplicate bundle copies fail closed loudly before
 * touching the database.
 */

import { PgCanonInvariantError } from "./errors.js";
import type { ScopeRuntimeContext } from "./types.js";

/** Module-private brand registry — unforgeable outside this `@pgcanon/core` module instance. */
const VALID_SCOPES = new WeakSet<object>();

// Diagnostic-only duplicate-instance detection (never used as a brand; branding remains strictly WeakSet).
const CORE_INSTANCE_COUNT_SYMBOL = Symbol.for("pgcanon/core-scopes-instance-count");
const globalRecord = globalThis as Record<symbol, unknown>;
const prevInstances =
  typeof globalRecord[CORE_INSTANCE_COUNT_SYMBOL] === "number"
    ? (globalRecord[CORE_INSTANCE_COUNT_SYMBOL] as number)
    : 0;
globalRecord[CORE_INSTANCE_COUNT_SYMBOL] = prevInstances + 1;
if (prevInstances === 1) {
  console.warn(
    "[pgcanon] Multiple physical copies of @pgcanon/core were loaded in this runtime. " +
      "Scope and codec WeakSet brands are per-instance; deduplicate @pgcanon/core versions in your lockfile.",
  );
}

export interface UserScope {
  readonly kind: "user";
  readonly roleTier: "app_web";
  readonly userId: string;
  withInvitation(token: string): InviteScope;
}

export interface InviteScope {
  readonly kind: "invite";
  readonly roleTier: "app_web";
  readonly userId: string;
  readonly token: string;
}

export interface TenantScope<TRequiredRoles extends readonly string[] | undefined = undefined> {
  readonly kind: "tenant";
  readonly roleTier: "app_web";
  readonly tenantId: string;
  readonly userId: string;
  readonly requiredRoles: TRequiredRoles;
  requireRole<const TRoles extends readonly string[]>(...roles: TRoles): TenantScope<TRoles>;
}

export interface ShareTokenScope {
  readonly kind: "share";
  readonly roleTier: "app_web";
  readonly token: string;
}

export interface WorkerScope {
  readonly kind: "worker";
  readonly roleTier: "app_worker";
  readonly actor: string;
  forTenant(tenantId: string, reason: string): SystemTenantScope;
}

export interface SystemTenantScope {
  readonly kind: "system";
  readonly roleTier: "app_worker";
  readonly tenantId: string;
  readonly actor: string;
  readonly reason: string;
}

export interface GuestScope {
  readonly kind: "guest";
  readonly roleTier: "app_web";
}

export interface ActorScope {
  readonly kind: "actor";
  readonly roleTier: "app_web";
  readonly actorId: string;
}

export type AnyScope =
  | UserScope
  | InviteScope
  | TenantScope<readonly string[] | undefined>
  | ShareTokenScope
  | WorkerScope
  | SystemTenantScope
  | GuestScope
  | ActorScope;

/**
 * Scope kinds capable of owning tenant-scoped idempotency receipts (`command_receipts`).
 */
export type KeyedScope = TenantScope<readonly string[] | undefined> | SystemTenantScope;

/**
 * Effective scope type observed inside `withScope` callbacks and idempotency hooks
 * after operation-level `requiredRoles` intersection (widening `TenantScope`'s
 * `requiredRoles` so callbacks never see a falsely `undefined` role tuple).
 */
export type EffectiveScope<TScope extends AnyScope> =
  TScope extends TenantScope<readonly string[] | undefined>
    ? TenantScope<readonly string[] | undefined>
    : TScope;

/**
 * Scope-narrowed runtime context populated after DB scope entry. Eliminates
 * unnecessary `undefined` checks on guaranteed fields (e.g. `tx.runtime.tenantId`
 * and `tx.runtime.userId` are `string` under `TenantScope`).
 */
export type ScopeRuntimeContextFor<TScope extends AnyScope> =
  TScope extends TenantScope<readonly string[] | undefined>
    ? {
        readonly tenantId: string;
        readonly userId: string;
        readonly shareResourceId?: undefined;
        readonly inviteId?: undefined;
        readonly actor?: undefined;
      }
    : TScope extends UserScope
      ? {
          readonly tenantId?: undefined;
          readonly userId: string;
          readonly shareResourceId?: undefined;
          readonly inviteId?: undefined;
          readonly actor?: undefined;
        }
      : TScope extends InviteScope
        ? {
            readonly tenantId: string;
            readonly userId: string;
            readonly inviteId: string;
            readonly shareResourceId?: undefined;
            readonly actor?: undefined;
          }
        : TScope extends ShareTokenScope
          ? {
              readonly tenantId: string;
              readonly shareResourceId: string;
              readonly userId?: undefined;
              readonly inviteId?: undefined;
              readonly actor?: undefined;
            }
          : TScope extends SystemTenantScope
            ? {
                readonly tenantId: string;
                readonly actor: string;
                readonly userId?: undefined;
                readonly shareResourceId?: undefined;
                readonly inviteId?: undefined;
              }
            : TScope extends WorkerScope
              ? {
                  readonly actor: string;
                  readonly tenantId?: undefined;
                  readonly userId?: undefined;
                  readonly shareResourceId?: undefined;
                  readonly inviteId?: undefined;
                }
              : TScope extends ActorScope
                ? {
                    readonly actor: string;
                    readonly tenantId?: undefined;
                    readonly userId?: undefined;
                    readonly shareResourceId?: undefined;
                    readonly inviteId?: undefined;
                  }
                : ScopeRuntimeContext;

/**
 * Matches every PostgreSQL `uuid` input spelling accepted by `string_to_uuid`:
 * 16 hex byte pairs with optional single hyphens between pairs (covering
 * standard `8-4-4-4-12`, compact 32-hex, and group-hyphenated forms), optionally
 * wrapped in matching `{...}` braces.
 */
const PG_UUID_BODY_RE = /^[0-9a-f]{2}(?:-?[0-9a-f]{2}){15}$/i;

function assertNonEmpty(value: string, field: string): string {
  if (typeof value !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a non-empty string`,
    );
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a non-empty string`,
    );
  }
  return trimmed;
}

function assertExactSecretToken(value: string, field: string): string {
  if (typeof value !== "string" || value.length === 0 || value.trim() === "") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a non-empty string`,
    );
  }
  if (value.trim() !== value) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must not contain leading or trailing whitespace`,
    );
  }
  return value;
}

/**
 * Validates and canonicalizes PostgreSQL UUID identity scope arguments
 * (`tenantId`, `userId`, `actorId`): accepts every PostgreSQL-accepted UUID
 * spelling (hyphenated, uppercase, 32-hex compact, `{...}` braced, or
 * group-hyphenated), normalizes to canonical lowercase `8-4-4-4-12`, and fails
 * closed with `PGCANON_INVALID_SCOPE_ARG` on non-UUID inputs before touching DB.
 */
export function canonicalizeIdentityArg(value: string, field: string): string {
  const trimmed = assertNonEmpty(value, field);
  const startsBrace = trimmed.startsWith("{");
  const endsBrace = trimmed.endsWith("}");
  if (startsBrace !== endsBrace) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a valid PostgreSQL UUID (got ${JSON.stringify(value)})`,
    );
  }
  const body = startsBrace ? trimmed.slice(1, -1) : trimmed;
  if (!PG_UUID_BODY_RE.test(body)) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "${field}" must be a valid PostgreSQL UUID (got ${JSON.stringify(value)})`,
    );
  }
  const hex = body.replaceAll("-", "").toLowerCase();
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function brandScope<T extends object>(descriptor: T): T {
  const frozen = Object.freeze(descriptor);
  VALID_SCOPES.add(frozen);
  return frozen;
}

export function asUser(userId: string): UserScope {
  const cleanUserId = canonicalizeIdentityArg(userId, "userId");
  return brandScope<UserScope>({
    kind: "user",
    roleTier: "app_web",
    userId: cleanUserId,
    withInvitation(token: string): InviteScope {
      const cleanToken = assertExactSecretToken(token, "token");
      return brandScope<InviteScope>({
        kind: "invite",
        roleTier: "app_web",
        userId: cleanUserId,
        token: cleanToken,
      });
    },
  });
}

function assertCanonicalRoleName(value: string): string {
  if (typeof value !== "string") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "role" must be a non-empty string`,
    );
  }
  const trimmed = value.trim();
  if (trimmed === "") {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "role" must be a non-empty string`,
    );
  }
  if (trimmed !== value) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_SCOPE_ARG",
      `Scope argument "role" must not contain leading or trailing whitespace: ${JSON.stringify(value)}`,
    );
  }
  return value;
}

function createTenantScope<TRoles extends readonly string[] | undefined>(
  tenantId: string,
  userId: string,
  requiredRoles: TRoles,
): TenantScope<TRoles> {
  return brandScope<TenantScope<TRoles>>({
    kind: "tenant",
    roleTier: "app_web",
    tenantId,
    userId,
    requiredRoles,
    requireRole<const TNext extends readonly string[]>(...roles: TNext): TenantScope<TNext> {
      if (roles.length === 0) {
        throw new PgCanonInvariantError(
          "PGCANON_EMPTY_REQUIRED_ROLES",
          "requireRole(...) requires at least one role name",
        );
      }
      for (const role of roles) {
        assertCanonicalRoleName(role);
      }
      const frozenRoles = Object.freeze([...roles]) as unknown as TNext;
      return createTenantScope(tenantId, userId, frozenRoles);
    },
  });
}

export function asTenant(tenantId: string, userId: string): TenantScope<undefined> {
  return createTenantScope(
    canonicalizeIdentityArg(tenantId, "tenantId"),
    canonicalizeIdentityArg(userId, "userId"),
    undefined,
  );
}

export function asShareToken(token: string): ShareTokenScope {
  return brandScope<ShareTokenScope>({
    kind: "share",
    roleTier: "app_web",
    token: assertExactSecretToken(token, "token"),
  });
}

/**
 * Constructs a background worker scope (`kind: "worker"`, `app_worker` role tier)
 * for cross-tenant `sink` and `system` tables. Call `.forTenant(tenantId, reason)`
 * (or construct `asSystem(actor, tenantId, reason)`) for audited tenant-scoped access.
 */
export function asWorker(actor: string): WorkerScope {
  const cleanActor = assertNonEmpty(actor, "actor");
  return brandScope<WorkerScope>({
    kind: "worker",
    roleTier: "app_worker",
    actor: cleanActor,
    forTenant(tenantId: string, reason: string): SystemTenantScope {
      return asSystem(cleanActor, tenantId, reason);
    },
  });
}

/**
 * Constructs an audited tenant-scoped system scope (`kind: "system"`, `app_worker`
 * role tier) that writes a pre-committed `system_access_log` audit ticket before
 * entering tenant RLS scope.
 */
export function asSystem(actor: string, tenantId: string, reason: string): SystemTenantScope {
  return brandScope<SystemTenantScope>({
    kind: "system",
    roleTier: "app_worker",
    tenantId: canonicalizeIdentityArg(tenantId, "tenantId"),
    actor: assertNonEmpty(actor, "actor"),
    reason: assertNonEmpty(reason, "reason"),
  });
}

export function asGuest(): GuestScope {
  return brandScope<GuestScope>({
    kind: "guest",
    roleTier: "app_web",
  });
}

export function asActor(actorId: string): ActorScope {
  return brandScope<ActorScope>({
    kind: "actor",
    roleTier: "app_web",
    actorId: canonicalizeIdentityArg(actorId, "actorId"),
  });
}

export function isValidScope(value: unknown): value is AnyScope {
  return typeof value === "object" && value !== null && VALID_SCOPES.has(value);
}

export function assertValidScope(value: unknown): AnyScope {
  if (!isValidScope(value)) {
    throw new PgCanonInvariantError(
      "PGCANON_FORGED_SCOPE",
      "Invalid or forged scope descriptor: construct scopes exclusively via asUser/asTenant/asWorker/asSystem/asShareToken/asGuest/asActor from the active @pgcanon/core (or @pgcanon/tx) instance.",
      {
        remediation:
          "Never pass plain object literals as scopes, and ensure no duplicate @pgcanon/core bundles are loaded.",
      },
    );
  }
  return value;
}
