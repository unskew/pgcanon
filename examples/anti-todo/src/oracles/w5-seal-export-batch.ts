/**
 * Core invariant: W5 seals unbatched `credit_adjustments` into a new export batch
 * under a namespaced tenant `pg_advisory_xact_lock`, bulk-inserts `export_batch_items`
 * via `unnest(...)` (keeping `credit_adjustments` strictly `appendOnly`), seals the
 * batch, emits an `outbox_messages` event with ZERO `RETURNING` on `sink`, and records
 * an advisory-locked applied-only receipt.
 */

import type { PgDriver, TransitionResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  OracleCallOptions,
  SealBatchConstraint,
  SealBatchGuard,
  SealedExportBatchValue,
  WithMetrics,
} from "../port.js";
import { runWriteTx } from "./envelope.js";
import { insertCommandReceipt, lockAndLookupReceipt, type ReceiptDescriptor } from "./receipts.js";

interface SealedBatchWire {
  readonly batchId: string;
  readonly tenantId: string;
  readonly batchCode: string;
  readonly itemCount: number;
  readonly totalAmountMinor: string;
  readonly sealedAt: string;
}

function encodeSealedBatchWire(val: SealedExportBatchValue): SealedBatchWire {
  return {
    batchId: val.batchId,
    tenantId: val.tenantId,
    batchCode: val.batchCode,
    itemCount: val.itemCount,
    totalAmountMinor: val.totalAmountMinor.toString(),
    sealedAt: val.sealedAt,
  };
}

function decodeSealedBatchWire(raw: unknown): SealedExportBatchValue {
  const wire = raw as SealedBatchWire;
  return {
    batchId: wire.batchId,
    tenantId: wire.tenantId,
    batchCode: wire.batchCode,
    itemCount: wire.itemCount,
    totalAmountMinor: parsePgBigInt(wire.totalAmountMinor, "totalAmountMinor"),
    sealedAt: assertCanonicalPgInstant(wire.sealedAt, "sealedAt"),
  };
}

export async function runW5SealExportBatch(
  webDriver: PgDriver,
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
> {
  const batchCode = input.batchCode.trim();
  if (batchCode === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["batchCode"], message: "batchCode must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }

  return await runWriteTx<SealedExportBatchValue, SealBatchGuard, SealBatchConstraint>(
    webDriver,
    {
      operation: "w5.seal_export_batch",
      accessMode: "READ WRITE",
      constraintMap: {
        export_batches_tenant_code_unique: "DuplicateBatchCode",
        export_batch_items_tenant_adjustment_unique: "AlreadyExported",
      },
    },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=w5.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner', 'member']::text[])`,
        [input.tenantId, input.userId],
      );

      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Phases 4–5: Advisory idempotency lock + receipt lookup.
      let receiptDesc: ReceiptDescriptor | undefined;
      let fingerprint: string | undefined;

      if (input.idempotencyKey !== undefined) {
        receiptDesc = {
          tenantId: input.tenantId,
          scopeKind: "tenant",
          principalKey: input.idempotencyScope === "shared" ? null : `user:${input.userId}`,
          transitionName: "w5.seal_export_batch",
          idempotencyKey: input.idempotencyKey,
          canonicalInput: { batchCode },
        };

        const lookup = await lockAndLookupReceipt(ctx, receiptDesc, decodeSealedBatchWire);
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

      // Phase 6: Namespaced tenant export-seal advisory footprint anchor.
      await ctx.bodyQuery(
        `/* pgcanon:op=w5.anchor_export_seal */
         SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))`,
        [`pgcanon:export_seal:${input.tenantId}`],
      );

      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      // Fresh READ COMMITTED snapshot after anchor lock: find all unbatched credit adjustments.
      const unbatchedRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly amount_minor: string;
      }>(
        `/* pgcanon:op=w5.select_unbatched_credits */
         SELECT ca.id::text AS id, ca.amount_minor::text AS amount_minor
           FROM public.credit_adjustments ca
          WHERE ca.tenant_id = $1::uuid
            AND NOT EXISTS (
              SELECT 1
                FROM public.export_batch_items ebi
               WHERE ebi.tenant_id = ca.tenant_id
                 AND ebi.credit_adjustment_id = ca.id
            )
          ORDER BY ca.created_at ASC, ca.id ASC`,
        [input.tenantId],
      );

      if (unbatchedRes.rows.length === 0) {
        return {
          status: "rejected",
          reason: {
            kind: "GuardFailed",
            guard: "nothingToSeal",
            detail: "No unbatched credit adjustments available to seal",
          },
        };
      }

      const adjustmentIds = unbatchedRes.rows.map((r) => r.id);
      let totalAmountMinor = 0n;
      for (const row of unbatchedRes.rows) {
        totalAmountMinor += parsePgBigInt(row.amount_minor, "amountMinor");
      }

      // Create unsealed batch -> bulk unnest insert items -> seal batch -> emit sink outbox (NO RETURNING!).
      const batchRes = await ctx.bodyQuery<{ readonly id: string }>(
        `/* pgcanon:op=w5.insert_export_batch */
         INSERT INTO public.export_batches (tenant_id, batch_code, created_by)
         VALUES ($1::uuid, $2::text, $3::uuid)
         RETURNING id::text AS id`,
        [input.tenantId, batchCode, input.userId],
      );
      const batchId = batchRes.rows[0]?.id;
      if (batchId === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      await ctx.bodyQuery(
        `/* pgcanon:op=w5.bulk_insert_batch_items_unnest */
         INSERT INTO public.export_batch_items (tenant_id, export_batch_id, credit_adjustment_id)
         SELECT $1::uuid, $2::uuid, u.adjustment_id
           FROM unnest($3::uuid[]) AS u(adjustment_id)`,
        [input.tenantId, batchId, adjustmentIds],
      );

      const sealRes = await ctx.bodyQuery<{ readonly sealed_at: string }>(
        `/* pgcanon:op=w5.seal_and_emit_outbox */
         WITH sealed AS (
           UPDATE public.export_batches
              SET sealed_at = pg_catalog.now()
            WHERE tenant_id = $1::uuid
              AND id = $2::uuid
           RETURNING id, batch_code, app.canonical_instant(NEW.sealed_at) AS sealed_at
         ),
         emit_outbox AS (
           INSERT INTO public.outbox_messages (tenant_id, topic, payload_json)
           SELECT
             $1::uuid,
             'export.batch.sealed'::text,
             pg_catalog.jsonb_build_object(
               'tenantId', $1::uuid::text,
               'batchId', s.id::text,
               'batchCode', s.batch_code,
               'itemCount', $3::int,
               'totalAmountMinor', $4::text,
               'sealedAt', s.sealed_at
             )
           FROM sealed s
         )
         SELECT sealed_at FROM sealed`,
        [input.tenantId, batchId, adjustmentIds.length, totalAmountMinor.toString()],
      );

      const sealedAtRaw = sealRes.rows[0]?.sealed_at;
      if (sealedAtRaw === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      const value: SealedExportBatchValue = {
        batchId,
        tenantId: input.tenantId,
        batchCode,
        itemCount: adjustmentIds.length,
        totalAmountMinor,
        sealedAt: assertCanonicalPgInstant(sealedAtRaw, "sealedAt"),
      };

      let receiptId: string | undefined;
      if (receiptDesc !== undefined && fingerprint !== undefined) {
        receiptId = await insertCommandReceipt(
          ctx,
          receiptDesc,
          fingerprint,
          encodeSealedBatchWire(value),
        );
      }

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return receiptId === undefined
        ? { status: "applied", value }
        : { status: "applied", value, receiptId };
    },
  );
}
