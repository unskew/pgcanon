/**
 * Core invariant: Advisory-locked, applied-only command receipt helper shared by
 * W3, W4, and W5. Acquires `pg_advisory_xact_lock(hashtextextended(...))` before
 * reading `command_receipts` on a fresh `READ COMMITTED` snapshot, fingerprints
 * normalized commands via pure canonical JSON + SHA-256, and restores exact
 * lossless codecs (`bigint`, `PgInstant`) on replay.
 */

import { createHash } from "node:crypto";
import { CANONICAL_FINGERPRINT_VERSION, canonicalJsonStringify } from "@pgcanon/kernel";
import type { TxContext } from "./envelope.js";

export interface ReceiptDescriptor {
  readonly tenantId: string;
  readonly scopeKind: "tenant" | "system";
  readonly principalKey: string | null;
  readonly transitionName: string;
  readonly idempotencyKey: string;
  readonly canonicalInput: unknown;
  readonly outcomeSchemaVersion?: number;
}

export type ReceiptLookupResult<TValue> =
  | { readonly kind: "miss"; readonly fingerprint: string }
  | { readonly kind: "replay"; readonly receiptId: string; readonly value: TValue }
  | { readonly kind: "conflict" };

export function computeCommandFingerprint(canonicalInput: unknown): string {
  const canonicalJson = canonicalJsonStringify(canonicalInput);
  return createHash("sha256")
    .update(`v${CANONICAL_FINGERPRINT_VERSION}:${canonicalJson}`, "utf8")
    .digest("hex");
}

function receiptLockKey(desc: ReceiptDescriptor): string {
  return [
    "pgcanon:receipt",
    desc.tenantId,
    desc.scopeKind,
    desc.principalKey ?? "*",
    desc.transitionName,
    desc.idempotencyKey,
  ].join("|");
}

/**
 * Phases 4–5 of operation-owned execution: acquire advisory lock on the exact
 * idempotency tuple, then read `command_receipts` on a fresh READ COMMITTED snapshot.
 */
export async function lockAndLookupReceipt<TValue>(
  ctx: TxContext,
  desc: ReceiptDescriptor,
  decodeOutcome: (wire: unknown) => TValue,
): Promise<ReceiptLookupResult<TValue>> {
  const fingerprint = computeCommandFingerprint(desc.canonicalInput);

  await ctx.envelopeQuery(
    `/* pgcanon:op=receipt.advisory_lock */
     SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))`,
    [receiptLockKey(desc)],
  );

  const existing = await ctx.bodyQuery<{
    readonly id: string;
    readonly command_fingerprint: string;
    readonly fingerprint_version: string;
    readonly outcome_json: string;
  }>(
    `/* pgcanon:op=receipt.lookup */
     SELECT
       id::text AS id,
       command_fingerprint,
       fingerprint_version::text AS fingerprint_version,
       outcome_json::text AS outcome_json
     FROM public.command_receipts
     WHERE tenant_id = $1::uuid
       AND scope_kind = $2::text
       AND principal_key IS NOT DISTINCT FROM $3::text
       AND transition_name = $4::text
       AND idempotency_key = $5::text
     LIMIT 1`,
    [desc.tenantId, desc.scopeKind, desc.principalKey, desc.transitionName, desc.idempotencyKey],
  );

  const row = existing.rows[0];
  if (row === undefined) {
    return { kind: "miss", fingerprint };
  }

  if (
    row.command_fingerprint !== fingerprint ||
    Number.parseInt(row.fingerprint_version, 10) !== CANONICAL_FINGERPRINT_VERSION
  ) {
    return { kind: "conflict" };
  }

  const wire = JSON.parse(row.outcome_json) as unknown;
  return {
    kind: "replay",
    receiptId: row.id,
    value: decodeOutcome(wire),
  };
}

export async function insertCommandReceipt(
  ctx: TxContext,
  desc: ReceiptDescriptor,
  fingerprint: string,
  wireOutcome: unknown,
): Promise<string> {
  const res = await ctx.bodyQuery<{ readonly id: string }>(
    `/* pgcanon:op=receipt.insert */
     INSERT INTO public.command_receipts (
       tenant_id,
       scope_kind,
       principal_key,
       transition_name,
       idempotency_key,
       command_fingerprint,
       fingerprint_version,
       outcome_schema_version,
       outcome_json
     )
     VALUES (
       $1::uuid,
       $2::text,
       $3::text,
       $4::text,
       $5::text,
       $6::text,
       $7::int,
       $8::int,
       $9::jsonb
     )
     RETURNING id::text AS id`,
    [
      desc.tenantId,
      desc.scopeKind,
      desc.principalKey,
      desc.transitionName,
      desc.idempotencyKey,
      fingerprint,
      CANONICAL_FINGERPRINT_VERSION,
      desc.outcomeSchemaVersion ?? 1,
      JSON.stringify(wireOutcome),
    ],
  );
  const id = res.rows[0]?.id;
  if (id === undefined) {
    throw new Error("Failed to insert command_receipts row");
  }
  return id;
}
