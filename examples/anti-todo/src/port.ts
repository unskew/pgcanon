/**
 * Core invariant: Typed domain port for Iteration 0a scenarios (R3, R5, W0, W1, W2)
 * using plain readonly interfaces and kernel discriminated-union outcomes, designed
 * to be extended without breaking changes in Iteration 0b and shared across all 4
 * Rosetta baselines in Iteration 5.
 */

import type { PgInstant, ReadResult, RoundTripMetrics, TransitionResult } from "@pgcanon/kernel";

export type TenantRole = "owner" | "member" | "viewer";

export interface OracleHookContext {
  getBackendPid(): Promise<number>;
}

export interface OracleTestHooks {
  readonly afterEntry?: (hookCtx: OracleHookContext) => Promise<void>;
  readonly afterAnchorLock?: (hookCtx: OracleHookContext) => Promise<void>;
  readonly beforeCommit?: (hookCtx: OracleHookContext) => Promise<void>;
}

export interface OracleCallOptions {
  readonly testHooks?: OracleTestHooks;
}

export interface WithMetrics {
  readonly metrics: RoundTripMetrics;
}

// ---------------------------------------------------------------------------
// R3 — Cross-Tenant User Workspace List
// ---------------------------------------------------------------------------
export interface UserWorkspaceItem {
  readonly tenantId: string;
  readonly tenantName: string;
  readonly role: TenantRole;
  readonly joinedAt: PgInstant;
}

export interface PendingInvitationItem {
  readonly invitationId: string;
  readonly tenantId: string;
  readonly tenantName: string;
  readonly role: TenantRole;
  readonly expiresAt: PgInstant;
}

export interface UserWorkspacesView {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
  };
  readonly workspaces: readonly UserWorkspaceItem[];
  readonly pendingInvitations: readonly PendingInvitationItem[];
}

// ---------------------------------------------------------------------------
// R5 — System Webhook Routing, Proven Audited Read, Outbox Lease & Retention
// ---------------------------------------------------------------------------
export interface WebhookEventView {
  readonly id: string;
  readonly provider: string;
  readonly eventId: string;
  readonly payload: unknown;
  readonly receivedAt: PgInstant;
}

export interface SystemAccessLogEntry {
  readonly id: string;
  readonly actor: string;
  readonly reason: string;
  readonly enteredAt: PgInstant;
}

export interface TenantSystemOverview {
  readonly auditId: string;
  readonly tenantId: string;
  readonly tenantName: string;
  readonly ownerCount: number;
  readonly memberCount: number;
  readonly recentAuditEntries: readonly SystemAccessLogEntry[];
}

export interface ClaimedOutboxMessage {
  readonly tenantId: string;
  readonly id: string;
  readonly topic: string;
  readonly payload: unknown;
  readonly status: "pending" | "processing" | "delivered" | "failed";
  readonly attempts: number;
  readonly availableAt: PgInstant;
  readonly createdAt: PgInstant;
}

// ---------------------------------------------------------------------------
// W0 — Bootstrap Create Tenant + Initial Owner
// ---------------------------------------------------------------------------
export interface CreatedTenantValue {
  readonly tenantId: string;
  readonly name: string;
  readonly ownerCount: number;
  readonly createdAt: PgInstant;
}

// ---------------------------------------------------------------------------
// W1 — Demote or Remove Member (LAST_OWNER + 3-Owner Stale-Role Race)
// ---------------------------------------------------------------------------
export type MemberMutationGuard = "lastOwner" | "sameRole";
export type MemberMutationConstraint = "LastOwnerViolation";

export interface MemberRoleChangedValue {
  readonly tenantId: string;
  readonly targetUserId: string;
  readonly previousRole: TenantRole;
  readonly newRole: TenantRole;
}

export interface MemberRemovedValue {
  readonly tenantId: string;
  readonly targetUserId: string;
  readonly previousRole: TenantRole;
}

export interface MemberMutationAvailability {
  readonly allowed: boolean;
  readonly reason?: "NotFound" | "Forbidden" | MemberMutationGuard;
}

// ---------------------------------------------------------------------------
// W2 — Preview & Accept Invitation (1 Spec -> preview + apply)
// ---------------------------------------------------------------------------
export type InvitationAcceptGuard = "alreadyAccepted" | "revoked" | "expired" | "alreadyMember";
export type InvitationAcceptConstraint = "AlreadyMember" | "InvalidInvitationState";

export interface AcceptedInvitationValue {
  readonly tenantId: string;
  readonly tenantName: string;
  readonly invitationId: string;
  readonly userId: string;
  readonly role: TenantRole;
  readonly acceptedAt: PgInstant;
  readonly preview: boolean;
}

export interface CreatedInvitationValue {
  readonly tenantId: string;
  readonly invitationId: string;
  readonly email: string;
  readonly role: TenantRole;
  readonly expiresAt: PgInstant;
}

// ---------------------------------------------------------------------------
// Iteration 0a Scenario Port
// ---------------------------------------------------------------------------
export interface AntiTodoPort0a {
  // R3
  listUserWorkspaces(input: {
    readonly userId: string;
  }): Promise<ReadResult<UserWorkspacesView> & WithMetrics>;

  // R5
  listRecentWebhooks(input: {
    readonly actor: string;
    readonly provider?: string;
    readonly limit: number;
  }): Promise<ReadResult<readonly WebhookEventView[]> & WithMetrics>;

  ingestWebhookEvent(input: {
    readonly actor: string;
    readonly provider: string;
    readonly eventId: string;
    readonly payload: Record<string, unknown>;
  }): Promise<TransitionResult<WebhookEventView, never, "DuplicateWebhookEvent"> & WithMetrics>;

  readTenantSystemOverview(input: {
    readonly tenantId: string;
    readonly actor: string;
    readonly reason: string;
  }): Promise<ReadResult<TenantSystemOverview> & WithMetrics>;

  claimOutboxBatch(
    input: {
      readonly actor: string;
      readonly limit: number;
      readonly leaseSeconds: number;
    },
    opts?: OracleCallOptions,
  ): Promise<ReadResult<readonly ClaimedOutboxMessage[]> & WithMetrics>;

  markOutboxDelivered(input: {
    readonly actor: string;
    readonly tenantId: string;
    readonly messageId: string;
  }): Promise<TransitionResult<{ readonly deliveredAt: PgInstant }, never> & WithMetrics>;

  pruneExpiredWebhooks(input: {
    readonly batchLimit?: number;
  }): Promise<ReadResult<{ readonly deletedCount: number }> & WithMetrics>;

  // W0
  createTenant(input: {
    readonly userId: string;
    readonly name: string;
    readonly tenantId?: string;
  }): Promise<TransitionResult<CreatedTenantValue, never, "DuplicateTenantId"> & WithMetrics>;

  // W1
  canChangeMemberRole(input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly targetUserId: string;
    readonly newRole: TenantRole;
  }): Promise<ReadResult<MemberMutationAvailability> & WithMetrics>;

  changeMemberRole(
    input: {
      readonly tenantId: string;
      readonly actorUserId: string;
      readonly targetUserId: string;
      readonly newRole: TenantRole;
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<MemberRoleChangedValue, MemberMutationGuard, MemberMutationConstraint> &
      WithMetrics
  >;

  removeMember(
    input: {
      readonly tenantId: string;
      readonly actorUserId: string;
      readonly targetUserId: string;
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<MemberRemovedValue, MemberMutationGuard, MemberMutationConstraint> &
      WithMetrics
  >;

  // W2
  createInvitation(input: {
    readonly tenantId: string;
    readonly actorUserId: string;
    readonly email: string;
    readonly role: TenantRole;
    readonly token: string;
    readonly expiresAt: PgInstant;
  }): Promise<TransitionResult<CreatedInvitationValue, never, "DuplicateToken"> & WithMetrics>;

  previewAcceptInvitation(
    input: {
      readonly userId: string;
      readonly token: string;
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
      WithMetrics
  >;

  acceptInvitation(
    input: {
      readonly userId: string;
      readonly token: string;
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<AcceptedInvitationValue, InvitationAcceptGuard, InvitationAcceptConstraint> &
      WithMetrics
  >;
}
