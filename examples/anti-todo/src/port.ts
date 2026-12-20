/**
 * Core invariant: Complete typed 12-scenario domain port (`R1–R5`, `W0–W6`) shared
 * identically by the raw-PG 18 SQL oracles and all Iteration 5 Rosetta baselines,
 * using plain readonly interfaces, canonical `PgInstant`, lossless `bigint`, and
 * exact fixed-4 half-even rounding.
 */

import type { PgInstant, ReadResult, RoundTripMetrics, TransitionResult } from "@pgcanon/kernel";
import { PgCanonInvariantError } from "@pgcanon/kernel";

export type TenantRole = "owner" | "member" | "viewer";
export type AccountType = "asset" | "liability" | "equity" | "revenue" | "expense";
export type ProposalStatus = "draft" | "sent" | "approved";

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

/**
 * Exact fixed-4 half-even rounding of `(qtyFixed4 * unitPriceMinor) / 10_000`
 * in pure bigint arithmetic (zero IEEE-754 floating-point drift).
 */
export function roundLineTotalMinor(qtyFixed4: bigint, unitPriceMinor: bigint): bigint {
  if (qtyFixed4 <= 0n || unitPriceMinor < 0n) {
    throw new PgCanonInvariantError(
      "PGCANON_INVALID_LINE_MATH",
      `qtyFixed4 must be > 0 and unitPriceMinor >= 0 (got ${qtyFixed4}, ${unitPriceMinor})`,
    );
  }
  const SCALE = 10_000n;
  const HALF = 5_000n;
  const product = qtyFixed4 * unitPriceMinor;
  const quotient = product / SCALE;
  const remainder = product % SCALE;
  if (remainder > HALF) {
    return quotient + 1n;
  }
  if (remainder < HALF) {
    return quotient;
  }
  // Exact tie (0.5): round to even.
  return quotient % 2n === 0n ? quotient : quotient + 1n;
}

// ---------------------------------------------------------------------------
// R1 — Proposal Detail with Sibling has-many Branches, Aggregate & Codecs
// ---------------------------------------------------------------------------
export interface ProposalLineView {
  readonly id: string;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: bigint;
  readonly unitPriceMinor: bigint;
  readonly lineTotalMinor: bigint;
  readonly internalCostMinor: bigint | null;
  readonly marginNotes: string | null;
  readonly createdAt: PgInstant;
}

export interface CreditAdjustmentView {
  readonly id: string;
  readonly amountMinor: bigint;
  readonly reason: string;
  readonly supersedesId: string | null;
  readonly createdAt: PgInstant;
  readonly exportBatch: {
    readonly batchId: string;
    readonly batchCode: string;
    readonly sealedAt: PgInstant | null;
  } | null;
}

export interface ProposalDetailView {
  readonly id: string;
  readonly tenantId: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes: string | null;
  readonly status: ProposalStatus;
  readonly version: number;
  readonly totalMinor: bigint;
  readonly creditedMinor: bigint;
  readonly activeCreditsSumMinor: bigint;
  readonly createdAt: PgInstant;
  readonly updatedAt: PgInstant;
  readonly lines: readonly ProposalLineView[];
  readonly creditAdjustments: readonly CreditAdjustmentView[];
}

export interface ProposalDetailWire {
  readonly id: string;
  readonly tenantId: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes: string | null;
  readonly status: ProposalStatus;
  readonly version: number;
  readonly totalMinor: string;
  readonly creditedMinor: string;
  readonly activeCreditsSumMinor: string;
  readonly createdAt: PgInstant;
  readonly updatedAt: PgInstant;
  readonly lines: readonly {
    readonly id: string;
    readonly position: number;
    readonly description: string;
    readonly qtyFixed4: string;
    readonly unitPriceMinor: string;
    readonly lineTotalMinor: string;
    readonly internalCostMinor: string | null;
    readonly marginNotes: string | null;
    readonly createdAt: PgInstant;
  }[];
  readonly creditAdjustments: readonly {
    readonly id: string;
    readonly amountMinor: string;
    readonly reason: string;
    readonly supersedesId: string | null;
    readonly createdAt: PgInstant;
    readonly exportBatch: {
      readonly batchId: string;
      readonly batchCode: string;
      readonly sealedAt: PgInstant | null;
    } | null;
  }[];
}

export function proposalDetailToWire(detail: ProposalDetailView): ProposalDetailWire {
  return {
    id: detail.id,
    tenantId: detail.tenantId,
    customerCode: detail.customerCode,
    title: detail.title,
    notes: detail.notes,
    status: detail.status,
    version: detail.version,
    totalMinor: detail.totalMinor.toString(),
    creditedMinor: detail.creditedMinor.toString(),
    activeCreditsSumMinor: detail.activeCreditsSumMinor.toString(),
    createdAt: detail.createdAt,
    updatedAt: detail.updatedAt,
    lines: detail.lines.map((line) => ({
      id: line.id,
      position: line.position,
      description: line.description,
      qtyFixed4: line.qtyFixed4.toString(),
      unitPriceMinor: line.unitPriceMinor.toString(),
      lineTotalMinor: line.lineTotalMinor.toString(),
      internalCostMinor: line.internalCostMinor === null ? null : line.internalCostMinor.toString(),
      marginNotes: line.marginNotes,
      createdAt: line.createdAt,
    })),
    creditAdjustments: detail.creditAdjustments.map((adj) => ({
      id: adj.id,
      amountMinor: adj.amountMinor.toString(),
      reason: adj.reason,
      supersedesId: adj.supersedesId,
      createdAt: adj.createdAt,
      exportBatch: adj.exportBatch,
    })),
  };
}

// ---------------------------------------------------------------------------
// R2 — Customer-Safe Proposal View (visibleTo + Verified Share Token)
// ---------------------------------------------------------------------------
export interface SharedProposalLineView {
  readonly id: string;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: bigint;
  readonly unitPriceMinor: bigint;
  readonly lineTotalMinor: bigint;
}

export interface SharedProposalView {
  readonly id: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes: string | null;
  readonly status: ProposalStatus;
  readonly totalMinor: bigint;
  readonly creditedMinor: bigint;
  readonly updatedAt: PgInstant;
  readonly lines: readonly SharedProposalLineView[];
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
// R4 — Dynamic Ledger Explorer (Soft-Archive, search_owner & Microsecond Keyset)
// ---------------------------------------------------------------------------
export interface LedgerKeysetCursor {
  readonly createdAt: PgInstant;
  readonly id: string;
}

export interface LedgerAccountView {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly type: AccountType;
  readonly currency: string;
  readonly archivedAt: PgInstant | null;
}

export interface LedgerEntryView {
  readonly id: string;
  readonly accountId: string;
  readonly accountCode: string;
  readonly accountName: string;
  readonly accountArchivedAt: PgInstant | null;
  readonly amountMinor: bigint;
  readonly currency: string;
}

export interface LedgerTransactionView {
  readonly id: string;
  readonly description: string;
  readonly externalRef: string | null;
  readonly entryCount: number;
  readonly reversesTxId: string | null;
  readonly createdAt: PgInstant;
  readonly entries: readonly LedgerEntryView[];
}

export interface LedgerExplorerView {
  readonly accounts: readonly LedgerAccountView[];
  readonly transactions: readonly LedgerTransactionView[];
  readonly nextCursor: LedgerKeysetCursor | null;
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
// W3 — Post Double-Entry Ledger Transaction + Advisory Idempotency
// ---------------------------------------------------------------------------
export type LedgerScope =
  | { readonly kind: "tenant"; readonly tenantId: string; readonly userId: string }
  | {
      readonly kind: "system";
      readonly tenantId: string;
      readonly actor: string;
      readonly reason: string;
    };

export interface LedgerLegInput {
  readonly accountId: string;
  readonly amountMinor: bigint;
  readonly currency: string;
}

export type PostLedgerGuard =
  "accountNotFound" | "accountArchived" | "currencyMismatch" | "unbalanced" | "minLegs";

export type PostLedgerConstraint =
  | "DuplicateExternalRef"
  | "AlreadyReversed"
  | "CurrencyMismatch"
  | "AccountArchived"
  | "Unbalanced";

export interface PostedLedgerTransactionValue {
  readonly transactionId: string;
  readonly tenantId: string;
  readonly description: string;
  readonly externalRef: string | null;
  readonly entryCount: number;
  readonly totalDebitMinor: bigint;
  readonly createdAt: PgInstant;
}

// ---------------------------------------------------------------------------
// W4 — Issue Capped Credit Adjustment on Proposal (draft | sent)
// ---------------------------------------------------------------------------
export type CreditGuard =
  "proposalNotCreditable" | "exceedsProposalTotal" | "supersedesNotFound" | "alreadySuperseded";

export type CreditConstraint = "CreditExceedsTotal" | "AlreadySuperseded" | "ProposalNotCreditable";

export interface CreditAvailability {
  readonly allowed: boolean;
  readonly remainingCreditMinor: bigint;
  readonly reason?: "NotFound" | "Forbidden" | "proposalNotCreditable" | "noRemainingCredit";
}

export interface IssuedCreditAdjustmentValue {
  readonly adjustmentId: string;
  readonly tenantId: string;
  readonly proposalId: string;
  readonly amountMinor: bigint;
  readonly creditedMinorAfter: bigint;
  readonly supersedesId: string | null;
  readonly createdAt: PgInstant;
}

// ---------------------------------------------------------------------------
// W5 — Seal Export Batch & Emit Outbox (Bulk unnest Transition)
// ---------------------------------------------------------------------------
export type SealBatchGuard = "nothingToSeal";
export type SealBatchConstraint = "DuplicateBatchCode" | "AlreadyExported";

export interface SealedExportBatchValue {
  readonly batchId: string;
  readonly tenantId: string;
  readonly batchCode: string;
  readonly itemCount: number;
  readonly totalAmountMinor: bigint;
  readonly sealedAt: PgInstant;
}

// ---------------------------------------------------------------------------
// W6 — Edit Draft Proposal & Reconcile Line Items (OCC + Scoped PG 18 MERGE)
// ---------------------------------------------------------------------------
export type EditProposalGuard = "proposalNotDraft" | "belowCreditedAmount";
export type EditProposalConstraint = "BelowCreditedAmount" | "ProposalFrozen";

export interface ProposalLinePatchInput {
  readonly id?: string;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: bigint;
  readonly unitPriceMinor: bigint;
  readonly internalCostMinor?: bigint | null;
  readonly marginNotes?: string | null;
}

export interface EditedProposalValue {
  readonly proposalId: string;
  readonly tenantId: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes: string | null;
  readonly version: number;
  readonly totalMinor: bigint;
  readonly creditedMinor: bigint;
  readonly lineCount: number;
  readonly updatedAt: PgInstant;
}

// ---------------------------------------------------------------------------
// Iteration 0a Subset & Complete 12-Scenario Port
// ---------------------------------------------------------------------------
export interface AntiTodoPort0a {
  listUserWorkspaces(input: {
    readonly userId: string;
  }): Promise<ReadResult<UserWorkspacesView> & WithMetrics>;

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
    readonly expectedAttempts?: number;
  }): Promise<TransitionResult<{ readonly deliveredAt: PgInstant }, never> & WithMetrics>;

  pruneExpiredWebhooks(input: {
    readonly batchLimit?: number;
  }): Promise<ReadResult<{ readonly deletedCount: number }> & WithMetrics>;

  createTenant(input: {
    readonly userId: string;
    readonly name: string;
    readonly tenantId?: string;
  }): Promise<TransitionResult<CreatedTenantValue, never, "DuplicateTenantId"> & WithMetrics>;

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

export interface AntiTodoPort extends AntiTodoPort0a {
  // R1
  getProposalDetail(input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly strategy?: "lateral" | "batched";
  }): Promise<ReadResult<ProposalDetailView> & WithMetrics>;

  // R2
  getSharedProposal(input: {
    readonly token: string;
  }): Promise<ReadResult<SharedProposalView> & WithMetrics>;

  // R4
  exploreLedger(input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly searchQuery?: string;
    readonly accountId?: string;
    readonly currency?: string;
    readonly includeArchivedAccounts?: boolean;
    readonly limit: number;
    readonly cursor?: LedgerKeysetCursor;
  }): Promise<ReadResult<LedgerExplorerView> & WithMetrics>;

  // W3
  postLedgerTransaction(
    input: {
      readonly scope: LedgerScope;
      readonly description: string;
      readonly externalRef?: string | null;
      readonly reversesTxId?: string | null;
      readonly legs: readonly LedgerLegInput[];
      readonly idempotencyKey?: string;
      readonly idempotencyScope?: "principal" | "shared";
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<PostedLedgerTransactionValue, PostLedgerGuard, PostLedgerConstraint> &
      WithMetrics
  >;

  // W4
  canIssueCreditAdjustment(input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
  }): Promise<ReadResult<CreditAvailability> & WithMetrics>;

  issueCreditAdjustment(
    input: {
      readonly tenantId: string;
      readonly userId: string;
      readonly proposalId: string;
      readonly amountMinor: bigint;
      readonly reason: string;
      readonly supersedesId?: string | null;
      readonly idempotencyKey?: string;
      readonly idempotencyScope?: "principal" | "shared";
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<IssuedCreditAdjustmentValue, CreditGuard, CreditConstraint> & WithMetrics
  >;

  // W5
  sealExportBatch(
    input: {
      readonly tenantId: string;
      readonly userId: string;
      readonly batchCode: string;
      readonly idempotencyKey?: string;
      readonly idempotencyScope?: "principal" | "shared";
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<SealedExportBatchValue, SealBatchGuard, SealBatchConstraint> & WithMetrics
  >;

  // W6
  editDraftProposal(
    input: {
      readonly tenantId: string;
      readonly userId: string;
      readonly proposalId: string;
      readonly expectedVersion: number;
      readonly customerCode?: string;
      readonly title?: string;
      readonly notes?: string | null;
      readonly lines?: readonly ProposalLinePatchInput[];
      readonly reconcileMode?: "merge" | "three-step";
    },
    opts?: OracleCallOptions,
  ): Promise<
    TransitionResult<EditedProposalValue, EditProposalGuard, EditProposalConstraint> & WithMetrics
  >;
}
