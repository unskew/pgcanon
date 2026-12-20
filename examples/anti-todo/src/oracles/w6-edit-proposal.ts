/**
 * Core invariant: W6 edits draft proposals via `lockedTransition` (`FOR NO KEY UPDATE`
 * on `proposals`), enforcing OCC `version` (`StaleVersion`), runtime `undefined`-omit
 * vs `null`-clear patch semantics, server-minted line IDs (`InvalidInput` on unknown/
 * foreign IDs), deferred position swap uniqueness, `credited_minor <= total_minor`
 * safety, and empirically comparable PG 18 scoped `MERGE` vs `three-step` line reconciliation.
 */

import type { PgDriver, TransitionResult, ValidationIssue } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  EditedProposalValue,
  EditProposalConstraint,
  EditProposalGuard,
  OracleCallOptions,
  ProposalLinePatchInput,
  ProposalStatus,
  WithMetrics,
} from "../port.js";
import { roundLineTotalMinor } from "../port.js";
import { runWriteTx } from "./envelope.js";

export interface LockedDraftProposal {
  readonly id: string;
  readonly customerCode: string;
  readonly title: string;
  readonly notes: string | null;
  readonly status: ProposalStatus;
  readonly version: number;
  readonly totalMinor: bigint;
  readonly creditedMinor: bigint;
  readonly existingLineIds: readonly string[];
}

export interface ComputedProposalLine {
  readonly id: string | null;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: bigint;
  readonly unitPriceMinor: bigint;
  readonly lineTotalMinor: bigint;
  readonly internalCostMinor: bigint | null;
  readonly marginNotes: string | null;
}

export type DecideEditProposalResult =
  | {
      readonly kind: "apply";
      readonly customerCode: string;
      readonly title: string;
      readonly notes: string | null;
      readonly nextVersion: number;
      readonly totalMinor: bigint;
      readonly linesToReconcile: readonly ComputedProposalLine[] | null;
      readonly isEmptyPatch: boolean;
    }
  | { readonly kind: "stale"; readonly expected: number; readonly current: number }
  | { readonly kind: "invalid"; readonly issues: readonly ValidationIssue[] }
  | { readonly kind: "guard"; readonly guard: EditProposalGuard; readonly detail?: string };

/**
 * Pure, deterministic <1ms decision function for W6 OCC, patch semantics,
 * server-minted line ID verification, and half-even total recomputation.
 */
export function decideEditDraftProposal(args: {
  readonly proposal: LockedDraftProposal;
  readonly expectedVersion: number;
  readonly customerCode?: string;
  readonly title?: string;
  readonly notes?: string | null;
  readonly lines?: readonly ProposalLinePatchInput[];
}): DecideEditProposalResult {
  if (args.proposal.status !== "draft") {
    return {
      kind: "guard",
      guard: "proposalNotDraft",
      detail: `Proposal is in status ${args.proposal.status}`,
    };
  }

  if (args.proposal.version !== args.expectedVersion) {
    return {
      kind: "stale",
      expected: args.expectedVersion,
      current: args.proposal.version,
    };
  }

  const issues: ValidationIssue[] = [];
  const nextCustomerCode =
    args.customerCode === undefined ? args.proposal.customerCode : args.customerCode.trim();
  const nextTitle = args.title === undefined ? args.proposal.title : args.title.trim();
  // Runtime `undefined`-omit preserves existing notes; explicit `null` clears to SQL NULL!
  const nextNotes = args.notes === undefined ? args.proposal.notes : args.notes;

  if (nextCustomerCode === "") {
    issues.push({ path: ["customerCode"], message: "customerCode must be non-empty" });
  }
  if (nextTitle === "") {
    issues.push({ path: ["title"], message: "title must be non-empty" });
  }

  const isEmptyPatch =
    args.customerCode === undefined &&
    args.title === undefined &&
    args.notes === undefined &&
    args.lines === undefined;

  if (args.lines === undefined) {
    if (issues.length > 0) {
      return { kind: "invalid", issues };
    }
    return {
      kind: "apply",
      customerCode: nextCustomerCode,
      title: nextTitle,
      notes: nextNotes,
      nextVersion: isEmptyPatch ? args.proposal.version : args.proposal.version + 1,
      totalMinor: args.proposal.totalMinor,
      linesToReconcile: null,
      isEmptyPatch,
    };
  }

  const existingSet = new Set(args.proposal.existingLineIds);
  const seenIds = new Set<string>();
  const seenPositions = new Set<number>();
  const computed: ComputedProposalLine[] = [];
  let nextTotalMinor = 0n;

  for (let i = 0; i < args.lines.length; i += 1) {
    const line = args.lines[i];
    if (!(i in args.lines) || typeof line !== "object" || line === null) {
      issues.push({
        path: ["lines", i],
        message: "Line item must be a valid object",
      });
      continue;
    }

    if (line.id !== undefined) {
      if (!existingSet.has(line.id)) {
        issues.push({
          path: ["lines", i, "id"],
          message: `Unknown or foreign line id ${line.id}; client-invented IDs are forbidden`,
        });
      } else if (seenIds.has(line.id)) {
        issues.push({
          path: ["lines", i, "id"],
          message: `Duplicate line id ${line.id} in patch`,
        });
      } else {
        seenIds.add(line.id);
      }
    }

    if (!Number.isInteger(line.position) || line.position < 1) {
      issues.push({ path: ["lines", i, "position"], message: "position must be integer >= 1" });
    } else if (seenPositions.has(line.position)) {
      issues.push({
        path: ["lines", i, "position"],
        message: `Duplicate position ${line.position}`,
      });
    } else {
      seenPositions.add(line.position);
    }

    const desc = line.description.trim();
    if (desc === "") {
      issues.push({ path: ["lines", i, "description"], message: "description must be non-empty" });
    }
    if (line.qtyFixed4 <= 0n) {
      issues.push({ path: ["lines", i, "qtyFixed4"], message: "qtyFixed4 must be > 0" });
    }
    if (line.unitPriceMinor < 0n) {
      issues.push({ path: ["lines", i, "unitPriceMinor"], message: "unitPriceMinor must be >= 0" });
    }

    if (issues.length === 0) {
      const lineTotal = roundLineTotalMinor(line.qtyFixed4, line.unitPriceMinor);
      nextTotalMinor += lineTotal;
      computed.push({
        id: line.id ?? null,
        position: line.position,
        description: desc,
        qtyFixed4: line.qtyFixed4,
        unitPriceMinor: line.unitPriceMinor,
        lineTotalMinor: lineTotal,
        internalCostMinor: line.internalCostMinor ?? null,
        marginNotes: line.marginNotes ?? null,
      });
    }
  }

  if (issues.length > 0) {
    return { kind: "invalid", issues };
  }

  if (nextTotalMinor < args.proposal.creditedMinor) {
    return {
      kind: "guard",
      guard: "belowCreditedAmount",
      detail: `Recomputed total ${nextTotalMinor.toString()} is below active credited_minor ${args.proposal.creditedMinor.toString()}`,
    };
  }

  return {
    kind: "apply",
    customerCode: nextCustomerCode,
    title: nextTitle,
    notes: nextNotes,
    nextVersion: args.proposal.version + 1,
    totalMinor: nextTotalMinor,
    linesToReconcile: computed,
    isEmptyPatch: false,
  };
}

export async function runW6EditDraftProposal(
  webDriver: PgDriver,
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
> {
  if (!Number.isInteger(input.expectedVersion) || input.expectedVersion < 1) {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["expectedVersion"], message: "expectedVersion must be integer >= 1" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  // Empirical PG 18.7 EXPLAIN verdict (Iteration 0b): scoped 3-step avoids MERGE's
  // full-tenant target scan under `WHEN NOT MATCHED BY SOURCE`, hitting the proposal index cleanly.
  const reconcileMode = input.reconcileMode ?? "three-step";

  return await runWriteTx<EditedProposalValue, EditProposalGuard, EditProposalConstraint>(
    webDriver,
    {
      operation: `w6.edit_draft_proposal.${reconcileMode}`,
      accessMode: "READ WRITE",
      constraintMap: {
        proposals_credited_le_total: "BelowCreditedAmount",
        proposals_frozen_after_draft: "ProposalFrozen",
        proposal_lines_parent_not_draft: "ProposalFrozen",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w6.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner', 'member']::text[])`,
        [input.tenantId, input.userId],
      );

      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Phase 6: Lock proposal anchor (`FOR NO KEY UPDATE`), serializing with W4 credits & concurrent W6 edits.
      const propRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly customer_code: string;
        readonly title: string;
        readonly notes: string | null;
        readonly status: ProposalStatus;
        readonly version: string;
        readonly total_minor: string;
        readonly credited_minor: string;
        readonly updated_at: string;
      }>(
        `/* pgcanon:op=w6.lock_proposal */
         SELECT
           p.id::text AS id,
           p.customer_code,
           p.title,
           p.notes,
           p.status,
           p.version::text AS version,
           p.total_minor::text AS total_minor,
           p.credited_minor::text AS credited_minor,
           app.canonical_instant(p.updated_at) AS updated_at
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

      const existingLinesRes = await ctx.bodyQuery<{ readonly id: string }>(
        `/* pgcanon:op=w6.load_existing_line_ids */
         SELECT pl.id::text AS id
           FROM public.proposal_lines pl
          WHERE pl.tenant_id = $1::uuid
            AND pl.proposal_id = $2::uuid
          ORDER BY pl.position ASC, pl.id ASC`,
        [input.tenantId, input.proposalId],
      );
      const existingLineIds = existingLinesRes.rows.map((r) => r.id);

      const decision = decideEditDraftProposal({
        proposal: {
          id: propRow.id,
          customerCode: propRow.customer_code,
          title: propRow.title,
          notes: propRow.notes,
          status: propRow.status,
          version: Number.parseInt(propRow.version, 10),
          totalMinor: parsePgBigInt(propRow.total_minor, "totalMinor"),
          creditedMinor: parsePgBigInt(propRow.credited_minor, "creditedMinor"),
          existingLineIds,
        },
        expectedVersion: input.expectedVersion,
        ...(input.customerCode !== undefined ? { customerCode: input.customerCode } : {}),
        ...(input.title !== undefined ? { title: input.title } : {}),
        ...(input.notes !== undefined ? { notes: input.notes } : {}),
        ...(input.lines !== undefined ? { lines: input.lines } : {}),
      });

      if (decision.kind === "stale") {
        return {
          status: "rejected",
          reason: {
            kind: "StaleVersion",
            expected: decision.expected,
            current: decision.current,
          },
        };
      }
      if (decision.kind === "invalid") {
        return {
          status: "rejected",
          reason: { kind: "InvalidInput", issues: decision.issues },
        };
      }
      if (decision.kind === "guard") {
        return {
          status: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: decision.guard,
            ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
          },
        };
      }

      if (decision.isEmptyPatch) {
        return {
          status: "applied",
          value: {
            proposalId: propRow.id,
            tenantId: input.tenantId,
            customerCode: decision.customerCode,
            title: decision.title,
            notes: decision.notes,
            version: decision.nextVersion,
            totalMinor: decision.totalMinor,
            creditedMinor: parsePgBigInt(propRow.credited_minor, "creditedMinor"),
            lineCount: existingLineIds.length,
            updatedAt: assertCanonicalPgInstant(propRow.updated_at, "updatedAt"),
          },
        };
      }

      if (decision.linesToReconcile !== null) {
        const lines = decision.linesToReconcile;
        // Defer position unique strictly across reconciliation so position swaps (1 <-> 2) succeed cleanly.
        await ctx.bodyQuery("SET CONSTRAINTS public.proposal_lines_position_unique DEFERRED");

        if (reconcileMode === "merge") {
          await ctx.bodyQuery(
            `/* pgcanon:op=w6.reconcile_lines_merge */
             WITH incoming (
               id, position, description, qty_fixed4, unit_price_minor,
               line_total_minor, internal_cost_minor, margin_notes
             ) AS (
               SELECT *
                 FROM unnest(
                   $3::uuid[],
                   $4::int[],
                   $5::text[],
                   $6::bigint[],
                   $7::bigint[],
                   $8::bigint[],
                   $9::bigint[],
                   $10::text[]
                 )
             )
             MERGE INTO public.proposal_lines AS target
             USING incoming AS src
                ON target.tenant_id = $1::uuid
               AND target.proposal_id = $2::uuid
               AND src.id IS NOT NULL
               AND target.id = src.id
             WHEN MATCHED THEN
               UPDATE SET
                 position = src.position,
                 description = src.description,
                 qty_fixed4 = src.qty_fixed4,
                 unit_price_minor = src.unit_price_minor,
                 line_total_minor = src.line_total_minor,
                 internal_cost_minor = src.internal_cost_minor,
                 margin_notes = src.margin_notes
             WHEN NOT MATCHED BY TARGET THEN
               INSERT (
                 tenant_id, proposal_id, position, description, qty_fixed4,
                 unit_price_minor, line_total_minor, internal_cost_minor, margin_notes
               )
               VALUES (
                 $1::uuid, $2::uuid, src.position, src.description, src.qty_fixed4,
                 src.unit_price_minor, src.line_total_minor, src.internal_cost_minor, src.margin_notes
               )
             WHEN NOT MATCHED BY SOURCE
                  AND target.tenant_id = $1::uuid
                  AND target.proposal_id = $2::uuid THEN
               DELETE
             RETURNING merge_action(), target.id::text AS id`,
            [
              input.tenantId,
              input.proposalId,
              lines.map((l) => l.id),
              lines.map((l) => l.position),
              lines.map((l) => l.description),
              lines.map((l) => l.qtyFixed4.toString()),
              lines.map((l) => l.unitPriceMinor.toString()),
              lines.map((l) => l.lineTotalMinor.toString()),
              lines.map((l) =>
                l.internalCostMinor === null ? null : l.internalCostMinor.toString(),
              ),
              lines.map((l) => l.marginNotes),
            ],
          );
        } else {
          // 3-step scoped reconciliation (DELETE missing + UPDATE matched via unnest + INSERT new via unnest).
          const keepIds = lines.map((l) => l.id).filter((id): id is string => id !== null);
          await ctx.bodyQuery(
            `/* pgcanon:op=w6.reconcile_lines_3step.delete */
             DELETE FROM public.proposal_lines pl
              WHERE pl.tenant_id = $1::uuid
                AND pl.proposal_id = $2::uuid
                AND NOT (pl.id = ANY($3::uuid[]))`,
            [input.tenantId, input.proposalId, keepIds],
          );

          const toUpdate = lines.filter(
            (l): l is ComputedProposalLine & { readonly id: string } => l.id !== null,
          );
          if (toUpdate.length > 0) {
            await ctx.bodyQuery(
              `/* pgcanon:op=w6.reconcile_lines_3step.update */
               UPDATE public.proposal_lines target
                  SET position = src.position,
                      description = src.description,
                      qty_fixed4 = src.qty_fixed4,
                      unit_price_minor = src.unit_price_minor,
                      line_total_minor = src.line_total_minor,
                      internal_cost_minor = src.internal_cost_minor,
                      margin_notes = src.margin_notes
                 FROM unnest(
                   $3::uuid[],
                   $4::int[],
                   $5::text[],
                   $6::bigint[],
                   $7::bigint[],
                   $8::bigint[],
                   $9::bigint[],
                   $10::text[]
                 ) AS src(
                   id, position, description, qty_fixed4, unit_price_minor,
                   line_total_minor, internal_cost_minor, margin_notes
                 )
                WHERE target.tenant_id = $1::uuid
                  AND target.proposal_id = $2::uuid
                  AND target.id = src.id`,
              [
                input.tenantId,
                input.proposalId,
                toUpdate.map((l) => l.id),
                toUpdate.map((l) => l.position),
                toUpdate.map((l) => l.description),
                toUpdate.map((l) => l.qtyFixed4.toString()),
                toUpdate.map((l) => l.unitPriceMinor.toString()),
                toUpdate.map((l) => l.lineTotalMinor.toString()),
                toUpdate.map((l) =>
                  l.internalCostMinor === null ? null : l.internalCostMinor.toString(),
                ),
                toUpdate.map((l) => l.marginNotes),
              ],
            );
          }

          const toInsert = lines.filter((l) => l.id === null);
          if (toInsert.length > 0) {
            await ctx.bodyQuery(
              `/* pgcanon:op=w6.reconcile_lines_3step.insert */
               INSERT INTO public.proposal_lines (
                 tenant_id, proposal_id, position, description, qty_fixed4,
                 unit_price_minor, line_total_minor, internal_cost_minor, margin_notes
               )
               SELECT
                 $1::uuid, $2::uuid, src.position, src.description, src.qty_fixed4,
                 src.unit_price_minor, src.line_total_minor, src.internal_cost_minor, src.margin_notes
               FROM unnest(
                 $3::int[],
                 $4::text[],
                 $5::bigint[],
                 $6::bigint[],
                 $7::bigint[],
                 $8::bigint[],
                 $9::text[]
               ) AS src(
                 position, description, qty_fixed4, unit_price_minor,
                 line_total_minor, internal_cost_minor, margin_notes
               )`,
              [
                input.tenantId,
                input.proposalId,
                toInsert.map((l) => l.position),
                toInsert.map((l) => l.description),
                toInsert.map((l) => l.qtyFixed4.toString()),
                toInsert.map((l) => l.unitPriceMinor.toString()),
                toInsert.map((l) => l.lineTotalMinor.toString()),
                toInsert.map((l) =>
                  l.internalCostMinor === null ? null : l.internalCostMinor.toString(),
                ),
                toInsert.map((l) => l.marginNotes),
              ],
            );
          }
        }

        await ctx.bodyQuery("SET CONSTRAINTS public.proposal_lines_position_unique IMMEDIATE");
      }

      // CAS update on proposals (`WHERE version = $expectedVersion`, bumping version & recomputed total).
      const updatedRes = await ctx.bodyQuery<{
        readonly version: string;
        readonly total_minor: string;
        readonly credited_minor: string;
        readonly updated_at: string;
      }>(
        `/* pgcanon:op=w6.update_proposal_header */
         UPDATE public.proposals
            SET customer_code = $3::text,
                title = $4::text,
                notes = $5::text,
                total_minor = $6::bigint,
                version = version + 1,
                updated_at = pg_catalog.now()
          WHERE tenant_id = $1::uuid
            AND id = $2::uuid
            AND version = $7::int
         RETURNING
           NEW.version::text AS version,
           NEW.total_minor::text AS total_minor,
           NEW.credited_minor::text AS credited_minor,
           app.canonical_instant(NEW.updated_at) AS updated_at`,
        [
          input.tenantId,
          input.proposalId,
          decision.customerCode,
          decision.title,
          decision.notes,
          decision.totalMinor.toString(),
          input.expectedVersion,
        ],
      );

      const updatedRow = updatedRes.rows[0];
      if (updatedRow === undefined) {
        return {
          status: "rejected",
          reason: {
            kind: "StaleVersion",
            expected: input.expectedVersion,
            current: Number.parseInt(propRow.version, 10),
          },
        };
      }

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return {
        status: "applied",
        value: {
          proposalId: propRow.id,
          tenantId: input.tenantId,
          customerCode: decision.customerCode,
          title: decision.title,
          notes: decision.notes,
          version: Number.parseInt(updatedRow.version, 10),
          totalMinor: parsePgBigInt(updatedRow.total_minor, "totalMinor"),
          creditedMinor: parsePgBigInt(updatedRow.credited_minor, "creditedMinor"),
          lineCount:
            decision.linesToReconcile === null
              ? existingLineIds.length
              : decision.linesToReconcile.length,
          updatedAt: assertCanonicalPgInstant(updatedRow.updated_at, "updatedAt"),
        },
      };
    },
  );
}
