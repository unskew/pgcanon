/**
 * Core invariant: R2 enters via `SECURITY DEFINER app.enter_share_token(token)`
 * (zero attacker-supplied tenant prefix) and projects only customer-safe proposal
 * and line fields, strictly omitting `visibleTo`-gated internal columns.
 */

import type { PgDriver, ReadResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import type {
  ProposalStatus,
  SharedProposalLineView,
  SharedProposalView,
  WithMetrics,
} from "../port.js";
import { runReadTx } from "./envelope.js";

interface RawSharedLineJson {
  readonly id: string;
  readonly position: number;
  readonly description: string;
  readonly qtyFixed4: string;
  readonly unitPriceMinor: string;
  readonly lineTotalMinor: string;
}

export async function runR2GetSharedProposal(
  webDriver: PgDriver,
  input: { readonly token: string },
): Promise<ReadResult<SharedProposalView> & WithMetrics> {
  return await runReadTx<SharedProposalView>(
    webDriver,
    { operation: "r2.get_shared_proposal", accessMode: "READ ONLY" },
    async (ctx) => {
      const entry = await ctx.envelopeQuery<{
        readonly tenant_id: string;
        readonly proposal_id: string;
      }>(
        `/* pgcanon:op=r2.enter_share_token */
         SELECT tenant_id::text AS tenant_id, proposal_id::text AS proposal_id
           FROM app.enter_share_token($1::text)`,
        [input.token],
      );
      const scope = entry.rows[0];
      if (scope === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const res = await ctx.bodyQuery<{
        readonly id: string;
        readonly customer_code: string;
        readonly title: string;
        readonly notes: string | null;
        readonly status: ProposalStatus;
        readonly total_minor: string;
        readonly credited_minor: string;
        readonly updated_at: string;
        readonly lines_json: string;
      }>(
        `/* pgcanon:op=r2.get_shared_proposal */
         SELECT
           p.id::text AS id,
           p.customer_code,
           p.title,
           p.notes,
           p.status,
           p.total_minor::text AS total_minor,
           p.credited_minor::text AS credited_minor,
           app.canonical_instant(p.updated_at) AS updated_at,
           shared_lines.lines_json::text AS lines_json
         FROM public.proposals p
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'id', pl.id::text,
                 'position', pl.position,
                 'description', pl.description,
                 'qtyFixed4', pl.qty_fixed4::text,
                 'unitPriceMinor', pl.unit_price_minor::text,
                 'lineTotalMinor', pl.line_total_minor::text
               )
               ORDER BY pl.position ASC, pl.id ASC
             ),
             '[]'::json
           ) AS lines_json
           FROM public.proposal_lines pl
           WHERE pl.tenant_id = p.tenant_id
             AND pl.proposal_id = p.id
         ) shared_lines ON true
         WHERE p.tenant_id = $1::uuid
           AND p.id = $2::uuid
         LIMIT 1`,
        [scope.tenant_id, scope.proposal_id],
      );

      const row = res.rows[0];
      if (row === undefined) {
        return { status: "failed", reason: { kind: "NotFound" } };
      }

      const rawLines = JSON.parse(row.lines_json) as readonly RawSharedLineJson[];
      const lines: readonly SharedProposalLineView[] = rawLines.map((line) => ({
        id: line.id,
        position: line.position,
        description: line.description,
        qtyFixed4: parsePgBigInt(line.qtyFixed4, "qtyFixed4"),
        unitPriceMinor: parsePgBigInt(line.unitPriceMinor, "unitPriceMinor"),
        lineTotalMinor: parsePgBigInt(line.lineTotalMinor, "lineTotalMinor"),
      }));

      return {
        status: "ok",
        value: {
          id: row.id,
          customerCode: row.customer_code,
          title: row.title,
          notes: row.notes,
          status: row.status,
          totalMinor: parsePgBigInt(row.total_minor, "totalMinor"),
          creditedMinor: parsePgBigInt(row.credited_minor, "creditedMinor"),
          updatedAt: assertCanonicalPgInstant(row.updated_at, "updatedAt"),
          lines,
        },
      };
    },
  );
}
