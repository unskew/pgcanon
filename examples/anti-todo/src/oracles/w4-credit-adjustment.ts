/**
 * Core invariant: W4 issues capped credit adjustments on `draft | sent` proposals
 * via `lockedTransition`: advisory-locked receipt lookup, mandatory `proposals`
 * anchor pre-lock (`FOR NO KEY UPDATE`, serializing cleanly against W6 edits),
 * pure deterministic `decideCreditAdjustment()`, `invariant_owner` counter sync
 * (`credited_minor <= total_minor`), and read-only derived `canIssueCreditAdjustment()`.
 */

import type { PgDriver, ReadResult, TransitionResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  CreditAvailability,
  CreditConstraint,
  CreditGuard,
  IssuedCreditAdjustmentValue,
  OracleCallOptions,
  ProposalStatus,
  WithMetrics,
} from "../port.js";
import { runReadTx, runWriteTx } from "./envelope.js";
import { insertCommandReceipt, lockAndLookupReceipt, type ReceiptDescriptor } from "./receipts.js";

export interface LockedProposalForCredit {
  readonly id: string;
  readonly status: ProposalStatus;
  readonly totalMinor: bigint;
  readonly creditedMinor: bigint;
}

export interface LockedSupersededCredit {
  readonly id: string;
  readonly amountMinor: bigint;
  readonly alreadySuperseded: boolean;
}

export type DecideCreditResult =
  | { readonly ok: true; readonly deltaMinor: bigint; readonly creditedMinorAfter: bigint }
  | { readonly ok: false; readonly guard: CreditGuard; readonly detail?: string };

/**
 * Pure, deterministic <1ms decision function for W4 credit cap math.
 */
export function decideCreditAdjustment(args: {
  readonly proposal: LockedProposalForCredit;
  readonly amountMinor: bigint;
  readonly supersedesId: string | null;
  readonly superseded: LockedSupersededCredit | null;
}): DecideCreditResult {
  if (args.proposal.status !== "draft" && args.proposal.status !== "sent") {
    return {
      ok: false,
      guard: "proposalNotCreditable",
      detail: `Proposal status is ${args.proposal.status}`,
    };
  }

  let priorMinor = 0n;
  if (args.supersedesId !== null) {
    if (args.superseded === null) {
      return {
        ok: false,
        guard: "supersedesNotFound",
        detail: `Superseded credit ${args.supersedesId} not found on proposal`,
      };
    }
    if (args.superseded.alreadySuperseded) {
      return {
        ok: false,
        guard: "alreadySuperseded",
        detail: `Credit ${args.supersedesId} was already superseded`,
      };
    }
    priorMinor = args.superseded.amountMinor;
  }

  const deltaMinor = args.amountMinor - priorMinor;
  const creditedMinorAfter = args.proposal.creditedMinor + deltaMinor;
  if (creditedMinorAfter > args.proposal.totalMinor) {
    return {
      ok: false,
      guard: "exceedsProposalTotal",
      detail: `Credited total ${creditedMinorAfter.toString()} exceeds proposal total ${args.proposal.totalMinor.toString()}`,
    };
  }

  return { ok: true, deltaMinor, creditedMinorAfter };
}

interface IssuedCreditWire {
  readonly adjustmentId: string;
  readonly tenantId: string;
  readonly proposalId: string;
  readonly amountMinor: string;
  readonly creditedMinorAfter: string;
  readonly supersedesId: string | null;
  readonly createdAt: string;
}

function encodeCreditWire(val: IssuedCreditAdjustmentValue): IssuedCreditWire {
  return {
    adjustmentId: val.adjustmentId,
    tenantId: val.tenantId,
    proposalId: val.proposalId,
    amountMinor: val.amountMinor.toString(),
    creditedMinorAfter: val.creditedMinorAfter.toString(),
    supersedesId: val.supersedesId,
    createdAt: val.createdAt,
  };
}

function decodeCreditWire(raw: unknown): IssuedCreditAdjustmentValue {
  const wire = raw as IssuedCreditWire;
  return {
    adjustmentId: wire.adjustmentId,
    tenantId: wire.tenantId,
    proposalId: wire.proposalId,
    amountMinor: parsePgBigInt(wire.amountMinor, "amountMinor"),
    creditedMinorAfter: parsePgBigInt(wire.creditedMinorAfter, "creditedMinorAfter"),
    supersedesId: wire.supersedesId,
    createdAt: assertCanonicalPgInstant(wire.createdAt, "createdAt"),
  };
}

/**
 * Derived read-only `can` predicate (no locks, `READ COMMITTED READ ONLY`):
 * evaluates capability + proposal status + remaining credit from `proposals.credited_minor`.
 */
export async function runW4CanIssueCreditAdjustment(
  webDriver: PgDriver,
  input: { readonly tenantId: string; readonly userId: string; readonly proposalId: string },
): Promise<ReadResult<CreditAvailability> & WithMetrics> {
  return await runReadTx<CreditAvailability>(
    webDriver,
    { operation: "w4.can_issue_credit_adjustment", accessMode: "READ ONLY" },
    async (ctx) => {
      const entry = await ctx.envelopeQuery<{ readonly actor_role: string }>(
        `/* pgcanon:op=w4.enter_tenant_user */
         SELECT actor_role FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])`,
        [input.tenantId, input.userId],
      );
      const role = entry.rows[0]?.actor_role;
      if (role !== "owner" && role !== "member") {
        return {
          status: "ok",
          value: { allowed: false, remainingCreditMinor: 0n, reason: "Forbidden" },
        };
      }

      const res = await ctx.bodyQuery<{
        readonly status: ProposalStatus;
        readonly total_minor: string;
        readonly credited_minor: string;
      }>(
        `/* pgcanon:op=w4.can_issue_credit */
         SELECT
           p.status,
           p.total_minor::text AS total_minor,
           p.credited_minor::text AS credited_minor
         FROM public.proposals p
         WHERE p.tenant_id = $1::uuid
           AND p.id = $2::uuid
         LIMIT 1`,
        [input.tenantId, input.proposalId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return {
          status: "ok",
          value: { allowed: false, remainingCreditMinor: 0n, reason: "NotFound" },
        };
      }
      const totalMinor = parsePgBigInt(row.total_minor, "totalMinor");
      const creditedMinor = parsePgBigInt(row.credited_minor, "creditedMinor");
      const remaining = totalMinor > creditedMinor ? totalMinor - creditedMinor : 0n;

      if (row.status !== "draft" && row.status !== "sent") {
        return {
          status: "ok",
          value: { allowed: false, remainingCreditMinor: 0n, reason: "proposalNotCreditable" },
        };
      }
      if (remaining <= 0n) {
        return {
          status: "ok",
          value: { allowed: false, remainingCreditMinor: 0n, reason: "noRemainingCredit" },
        };
      }
      return {
        status: "ok",
        value: { allowed: true, remainingCreditMinor: remaining },
      };
    },
  );
}

export async function runW4IssueCreditAdjustment(
  webDriver: PgDriver,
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
> {
  const reason = input.reason.trim();
  if (input.amountMinor <= 0n || reason === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [
          { path: ["amountMinor"], message: "amountMinor must be > 0 and reason non-empty" },
        ],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  const supersedesId = input.supersedesId ?? null;

  return await runWriteTx<IssuedCreditAdjustmentValue, CreditGuard, CreditConstraint>(
    webDriver,
    {
      operation: "w4.issue_credit_adjustment",
      accessMode: "READ WRITE",
      constraintMap: {
        proposals_credited_le_total: "CreditExceedsTotal",
        credit_adjustments_tenant_supersedes_unique: "AlreadySuperseded",
        credit_adjustments_proposal_status: "ProposalNotCreditable",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w4.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner', 'member']::text[])`,
        [input.tenantId, input.userId],
      );

      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      let receiptDesc: ReceiptDescriptor | undefined;
      let fingerprint: string | undefined;

      if (input.idempotencyKey !== undefined) {
        receiptDesc = {
          tenantId: input.tenantId,
          scopeKind: "tenant",
          principalKey: input.idempotencyScope === "shared" ? null : `user:${input.userId}`,
          transitionName: "w4.issue_credit_adjustment",
          idempotencyKey: input.idempotencyKey,
          canonicalInput: {
            proposalId: input.proposalId,
            amountMinor: input.amountMinor,
            reason,
            supersedesId,
          },
        };

        const lookup = await lockAndLookupReceipt(ctx, receiptDesc, decodeCreditWire);
        if (lookup.kind === "conflict") {
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: input.idempotencyKey },
          };
        }
        if (lookup.kind === "replay") {
          return { status: "replayed", value: lookup.value, receiptId: lookup.receiptId };
        }
        fingerprint = lookup.fingerprint;
      }

      // Phase 6: Mandatory anchor pre-lock on `proposals` (`FOR NO KEY UPDATE`) serializing W4 vs W6.
      const propRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly status: ProposalStatus;
        readonly total_minor: string;
        readonly credited_minor: string;
      }>(
        `/* pgcanon:op=w4.anchor_lock_proposal */
         SELECT
           p.id::text AS id,
           p.status,
           p.total_minor::text AS total_minor,
           p.credited_minor::text AS credited_minor
         FROM public.proposals p
         WHERE p.tenant_id = $1::uuid
           AND p.id = $2::uuid
           FOR NO KEY UPDATE`,
        [input.tenantId, input.proposalId],
      );

      const propRow = propRes.rows[0];
      if (propRow === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      let superseded: LockedSupersededCredit | null = null;
      if (supersedesId !== null) {
        const supRes = await ctx.bodyQuery<{
          readonly id: string;
          readonly amount_minor: string;
          readonly already_superseded: string;
        }>(
          `/* pgcanon:op=w4.load_superseded_credit */
           SELECT
             ca.id::text AS id,
             ca.amount_minor::text AS amount_minor,
             EXISTS (
               SELECT 1
                 FROM public.credit_adjustments newer
                WHERE newer.tenant_id = ca.tenant_id
                  AND newer.supersedes_id = ca.id
             )::text AS already_superseded
           FROM public.credit_adjustments ca
           WHERE ca.tenant_id = $1::uuid
             AND ca.proposal_id = $2::uuid
             AND ca.id = $3::uuid
           LIMIT 1`,
          [input.tenantId, input.proposalId, supersedesId],
        );
        const supRow = supRes.rows[0];
        if (supRow !== undefined) {
          superseded = {
            id: supRow.id,
            amountMinor: parsePgBigInt(supRow.amount_minor, "superseded.amountMinor"),
            alreadySuperseded: supRow.already_superseded === "true",
          };
        }
      }

      const decision = decideCreditAdjustment({
        proposal: {
          id: propRow.id,
          status: propRow.status,
          totalMinor: parsePgBigInt(propRow.total_minor, "totalMinor"),
          creditedMinor: parsePgBigInt(propRow.credited_minor, "creditedMinor"),
        },
        amountMinor: input.amountMinor,
        supersedesId,
        superseded,
      });

      if (!decision.ok) {
        return {
          status: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: decision.guard,
            ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
          },
        };
      }

      const insertRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly created_at: string;
      }>(
        `/* pgcanon:op=w4.insert_credit_adjustment */
         INSERT INTO public.credit_adjustments (
           tenant_id,
           proposal_id,
           amount_minor,
           reason,
           supersedes_id,
           created_by
         )
         VALUES (
           $1::uuid,
           $2::uuid,
           $3::bigint,
           $4::text,
           $5::uuid,
           $6::uuid
         )
         RETURNING id::text AS id, app.canonical_instant(created_at) AS created_at`,
        [
          input.tenantId,
          input.proposalId,
          input.amountMinor.toString(),
          reason,
          supersedesId,
          input.userId,
        ],
      );
      const inserted = insertRes.rows[0];
      if (inserted === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      const value: IssuedCreditAdjustmentValue = {
        adjustmentId: inserted.id,
        tenantId: input.tenantId,
        proposalId: input.proposalId,
        amountMinor: input.amountMinor,
        creditedMinorAfter: decision.creditedMinorAfter,
        supersedesId,
        createdAt: assertCanonicalPgInstant(inserted.created_at, "createdAt"),
      };

      let receiptId: string | undefined;
      if (receiptDesc !== undefined && fingerprint !== undefined) {
        receiptId = await insertCommandReceipt(
          ctx,
          receiptDesc,
          fingerprint,
          encodeCreditWire(value),
        );
      }

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return receiptId === undefined
        ? { status: "applied", value }
        : { status: "applied", value, receiptId };
    },
  );
}
