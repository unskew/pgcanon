/**
 * Core invariant: R1 fetches a proposal with two sibling `has-many` branches
 * (`proposal_lines` and `credit_adjustments -> export_batches`) plus active-credit
 * aggregate with zero N+1 and zero Cartesian blowup, supporting both `lateral`
 * (`READ COMMITTED READ ONLY`, 1 body query) and `batched` (`REPEATABLE READ READ ONLY`,
 * 3 body queries) with identical lossless `bigint` and canonical `PgInstant` decoding
 * and SQL role masking on `visibleTo` internal columns.
 */

import type { PgDriver, ReadResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import type {
  CreditAdjustmentView,
  ProposalDetailView,
  ProposalLineView,
  ProposalStatus,
  WithMetrics,
} from "../port.js";
import { runReadTx } from "./envelope.js";

interface RawLineJson {
  readonly id: string;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: string;
  readonly unitPriceMinor: string;
  readonly lineTotalMinor: string;
  readonly internalCostMinor: string | null;
  readonly marginNotes: string | null;
  readonly createdAt: string;
}

interface RawCreditJson {
  readonly id: string;
  readonly amountMinor: string;
  readonly reason: string;
  readonly supersedesId: string | null;
  readonly createdAt: string;
  readonly exportBatch: {
    readonly batchId: string;
    readonly batchCode: string;
    readonly sealedAt: string | null;
  } | null;
}

function decodeLineJson(raw: RawLineJson): ProposalLineView {
  return {
    id: raw.id,
    position: raw.position,
    description: raw.description,
    qtyFixed4: parsePgBigInt(raw.qtyFixed4, "qtyFixed4"),
    unitPriceMinor: parsePgBigInt(raw.unitPriceMinor, "unitPriceMinor"),
    lineTotalMinor: parsePgBigInt(raw.lineTotalMinor, "lineTotalMinor"),
    internalCostMinor:
      raw.internalCostMinor === null
        ? null
        : parsePgBigInt(raw.internalCostMinor, "internalCostMinor"),
    marginNotes: raw.marginNotes,
    createdAt: assertCanonicalPgInstant(raw.createdAt, "line.createdAt"),
  };
}

function decodeCreditJson(raw: RawCreditJson): CreditAdjustmentView {
  return {
    id: raw.id,
    amountMinor: parsePgBigInt(raw.amountMinor, "amountMinor"),
    reason: raw.reason,
    supersedesId: raw.supersedesId,
    createdAt: assertCanonicalPgInstant(raw.createdAt, "credit.createdAt"),
    exportBatch:
      raw.exportBatch === null
        ? null
        : {
            batchId: raw.exportBatch.batchId,
            batchCode: raw.exportBatch.batchCode,
            sealedAt:
              raw.exportBatch.sealedAt === null
                ? null
                : assertCanonicalPgInstant(raw.exportBatch.sealedAt, "exportBatch.sealedAt"),
          },
  };
}

export async function runR1GetProposalDetail(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly strategy?: "lateral" | "batched";
  },
): Promise<ReadResult<ProposalDetailView> & WithMetrics> {
  const strategy = input.strategy ?? "lateral";

  if (strategy === "batched") {
    return await runReadTx<ProposalDetailView>(
      webDriver,
      {
        operation: "r1.get_proposal_detail.batched",
        accessMode: "READ ONLY",
        isolationLevel: "REPEATABLE READ",
      },
      async (ctx) => {
        await ctx.envelopeQuery(
          `/* pgcanon:op=r1.enter_tenant_user */
           SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])`,
          [input.tenantId, input.userId],
        );

        const propRes = await ctx.bodyQuery<{
          readonly id: string;
          readonly tenant_id: string;
          readonly customer_code: string;
          readonly title: string;
          readonly notes: string | null;
          readonly status: ProposalStatus;
          readonly version: string;
          readonly total_minor: string;
          readonly credited_minor: string;
          readonly active_credits_sum_minor: string;
          readonly created_at: string;
          readonly updated_at: string;
        }>(
          `/* pgcanon:op=r1.batched.proposal */
           SELECT
             p.id::text AS id,
             p.tenant_id::text AS tenant_id,
             p.customer_code,
             p.title,
             p.notes,
             p.status,
             p.version::text AS version,
             p.total_minor::text AS total_minor,
             p.credited_minor::text AS credited_minor,
             s.recomputed_credited_minor::text AS active_credits_sum_minor,
             app.canonical_instant(p.created_at) AS created_at,
             app.canonical_instant(p.updated_at) AS updated_at
           FROM public.proposals p
           INNER JOIN public.proposal_credit_summary s
             ON s.tenant_id = p.tenant_id AND s.proposal_id = p.id
           WHERE p.tenant_id = $1::uuid
             AND p.id = $2::uuid
           LIMIT 1`,
          [input.tenantId, input.proposalId],
        );

        const prop = propRes.rows[0];
        if (prop === undefined) {
          return { status: "failed", reason: { kind: "NotFound" } };
        }

        const linesRes = await ctx.bodyQuery<{
          readonly id: string;
          readonly position: string;
          readonly description: string;
          readonly qty_fixed4: string;
          readonly unit_price_minor: string;
          readonly line_total_minor: string;
          readonly internal_cost_minor: string | null;
          readonly margin_notes: string | null;
          readonly created_at: string;
        }>(
          `/* pgcanon:op=r1.batched.lines */
           SELECT
             pl.id::text AS id,
             pl.position::text AS position,
             pl.description,
             pl.qty_fixed4::text AS qty_fixed4,
             pl.unit_price_minor::text AS unit_price_minor,
             pl.line_total_minor::text AS line_total_minor,
             CASE
               WHEN (SELECT app.actor_role()) IN ('owner', 'member') THEN pl.internal_cost_minor::text
               ELSE NULL
             END AS internal_cost_minor,
             CASE
               WHEN (SELECT app.actor_role()) IN ('owner', 'member') THEN pl.margin_notes
               ELSE NULL
             END AS margin_notes,
             app.canonical_instant(pl.created_at) AS created_at
           FROM public.proposal_lines pl
           WHERE pl.tenant_id = $1::uuid
             AND pl.proposal_id = $2::uuid
           ORDER BY pl.position ASC, pl.id ASC`,
          [input.tenantId, input.proposalId],
        );

        const creditsRes = await ctx.bodyQuery<{
          readonly id: string;
          readonly amount_minor: string;
          readonly reason: string;
          readonly supersedes_id: string | null;
          readonly created_at: string;
          readonly batch_id: string | null;
          readonly batch_code: string | null;
          readonly batch_sealed_at: string | null;
        }>(
          `/* pgcanon:op=r1.batched.credits */
           SELECT
             ca.id::text AS id,
             ca.amount_minor::text AS amount_minor,
             ca.reason,
             ca.supersedes_id::text AS supersedes_id,
             app.canonical_instant(ca.created_at) AS created_at,
             eb.id::text AS batch_id,
             eb.batch_code,
             app.canonical_instant(eb.sealed_at) AS batch_sealed_at
           FROM public.credit_adjustments ca
           LEFT JOIN public.export_batch_items ebi
             ON ebi.tenant_id = ca.tenant_id AND ebi.credit_adjustment_id = ca.id
           LEFT JOIN public.export_batches eb
             ON eb.tenant_id = ebi.tenant_id AND eb.id = ebi.export_batch_id
           WHERE ca.tenant_id = $1::uuid
             AND ca.proposal_id = $2::uuid
           ORDER BY ca.created_at ASC, ca.id ASC`,
          [input.tenantId, input.proposalId],
        );

        return {
          status: "ok",
          value: {
            id: prop.id,
            tenantId: prop.tenant_id,
            customerCode: prop.customer_code,
            title: prop.title,
            notes: prop.notes,
            status: prop.status,
            version: Number.parseInt(prop.version, 10),
            totalMinor: parsePgBigInt(prop.total_minor, "totalMinor"),
            creditedMinor: parsePgBigInt(prop.credited_minor, "creditedMinor"),
            activeCreditsSumMinor: parsePgBigInt(
              prop.active_credits_sum_minor,
              "activeCreditsSumMinor",
            ),
            createdAt: assertCanonicalPgInstant(prop.created_at, "createdAt"),
            updatedAt: assertCanonicalPgInstant(prop.updated_at, "updatedAt"),
            lines: linesRes.rows.map((line) => ({
              id: line.id,
              position: Number.parseInt(line.position, 10),
              description: line.description,
              qtyFixed4: parsePgBigInt(line.qty_fixed4, "qtyFixed4"),
              unitPriceMinor: parsePgBigInt(line.unit_price_minor, "unitPriceMinor"),
              lineTotalMinor: parsePgBigInt(line.line_total_minor, "lineTotalMinor"),
              internalCostMinor:
                line.internal_cost_minor === null
                  ? null
                  : parsePgBigInt(line.internal_cost_minor, "internalCostMinor"),
              marginNotes: line.margin_notes,
              createdAt: assertCanonicalPgInstant(line.created_at, "line.createdAt"),
            })),
            creditAdjustments: creditsRes.rows.map((adj) => ({
              id: adj.id,
              amountMinor: parsePgBigInt(adj.amount_minor, "amountMinor"),
              reason: adj.reason,
              supersedesId: adj.supersedes_id,
              createdAt: assertCanonicalPgInstant(adj.created_at, "credit.createdAt"),
              exportBatch:
                adj.batch_id === null || adj.batch_code === null
                  ? null
                  : {
                      batchId: adj.batch_id,
                      batchCode: adj.batch_code,
                      sealedAt:
                        adj.batch_sealed_at === null
                          ? null
                          : assertCanonicalPgInstant(adj.batch_sealed_at, "batch.sealedAt"),
                    },
            })),
          },
        };
      },
    );
  }

  return await runReadTx<ProposalDetailView>(
    webDriver,
    { operation: "r1.get_proposal_detail.lateral", accessMode: "READ ONLY" },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=r1.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])`,
        [input.tenantId, input.userId],
      );

      const res = await ctx.bodyQuery<{
        readonly id: string;
        readonly tenant_id: string;
        readonly customer_code: string;
        readonly title: string;
        readonly notes: string | null;
        readonly status: ProposalStatus;
        readonly version: string;
        readonly total_minor: string;
        readonly credited_minor: string;
        readonly active_credits_sum_minor: string;
        readonly created_at: string;
        readonly updated_at: string;
        readonly lines_json: string;
        readonly credits_json: string;
      }>(
        `/* pgcanon:op=r1.get_proposal_detail.lateral */
         SELECT
           p.id::text AS id,
           p.tenant_id::text AS tenant_id,
           p.customer_code,
           p.title,
           p.notes,
           p.status,
           p.version::text AS version,
           p.total_minor::text AS total_minor,
           p.credited_minor::text AS credited_minor,
           s.recomputed_credited_minor::text AS active_credits_sum_minor,
           app.canonical_instant(p.created_at) AS created_at,
           app.canonical_instant(p.updated_at) AS updated_at,
           proposal_lines_branch.lines_json::text AS lines_json,
           credit_adjustments_branch.credits_json::text AS credits_json
         FROM public.proposals p
         INNER JOIN public.proposal_credit_summary s
           ON s.tenant_id = p.tenant_id AND s.proposal_id = p.id
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'id', pl.id::text,
                 'position', pl.position,
                 'description', pl.description,
                 'qtyFixed4', pl.qty_fixed4::text,
                 'unitPriceMinor', pl.unit_price_minor::text,
                 'lineTotalMinor', pl.line_total_minor::text,
                 'internalCostMinor',
                   CASE
                     WHEN (SELECT app.actor_role()) IN ('owner', 'member') THEN pl.internal_cost_minor::text
                     ELSE NULL
                   END,
                 'marginNotes',
                   CASE
                     WHEN (SELECT app.actor_role()) IN ('owner', 'member') THEN pl.margin_notes
                     ELSE NULL
                   END,
                 'createdAt', app.canonical_instant(pl.created_at)
               )
               ORDER BY pl.position ASC, pl.id ASC
             ),
             '[]'::json
           ) AS lines_json
           FROM public.proposal_lines pl
           WHERE pl.tenant_id = p.tenant_id
             AND pl.proposal_id = p.id
         ) proposal_lines_branch ON true
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'id', ca.id::text,
                 'amountMinor', ca.amount_minor::text,
                 'reason', ca.reason,
                 'supersedesId', ca.supersedes_id::text,
                 'createdAt', app.canonical_instant(ca.created_at),
                 'exportBatch',
                   CASE
                     WHEN eb.id IS NULL THEN NULL
                     ELSE pg_catalog.json_build_object(
                       'batchId', eb.id::text,
                       'batchCode', eb.batch_code,
                       'sealedAt', app.canonical_instant(eb.sealed_at)
                     )
                   END
               )
               ORDER BY ca.created_at ASC, ca.id ASC
             ),
             '[]'::json
           ) AS credits_json
           FROM public.credit_adjustments ca
           LEFT JOIN public.export_batch_items ebi
             ON ebi.tenant_id = ca.tenant_id AND ebi.credit_adjustment_id = ca.id
           LEFT JOIN public.export_batches eb
             ON eb.tenant_id = ebi.tenant_id AND eb.id = ebi.export_batch_id
           WHERE ca.tenant_id = p.tenant_id
             AND ca.proposal_id = p.id
         ) credit_adjustments_branch ON true
         WHERE p.tenant_id = $1::uuid
           AND p.id = $2::uuid
         LIMIT 1`,
        [input.tenantId, input.proposalId],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const rawLines = JSON.parse(row.lines_json) as readonly RawLineJson[];
      const rawCredits = JSON.parse(row.credits_json) as readonly RawCreditJson[];

      return {
        status: "ok",
        value: {
          id: row.id,
          tenantId: row.tenant_id,
          customerCode: row.customer_code,
          title: row.title,
          notes: row.notes,
          status: row.status,
          version: Number.parseInt(row.version, 10),
          totalMinor: parsePgBigInt(row.total_minor, "totalMinor"),
          creditedMinor: parsePgBigInt(row.credited_minor, "creditedMinor"),
          activeCreditsSumMinor: parsePgBigInt(
            row.active_credits_sum_minor,
            "activeCreditsSumMinor",
          ),
          createdAt: assertCanonicalPgInstant(row.created_at, "createdAt"),
          updatedAt: assertCanonicalPgInstant(row.updated_at, "updatedAt"),
          lines: rawLines.map(decodeLineJson),
          creditAdjustments: rawCredits.map(decodeCreditJson),
        },
      };
    },
  );
}
