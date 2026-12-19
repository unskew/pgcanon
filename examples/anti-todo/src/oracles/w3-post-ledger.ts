/**
 * Core invariant: W3 posts a double-entry ledger transaction via `lockedTransition`:
 * advisory-locked applied-only receipt lookup, `ORDER BY id ASC FOR SHARE` on
 * `ledger_accounts` (blocking archival without serializing hot accounts), pure
 * synchronous `decideLedgerTransaction()`, single multi-row `unnest` leg insert
 * verified by statement-level zero-sum + deferred header triggers, and verified
 * constraint mapping (`DuplicateExternalRef`, `CurrencyMismatch`, etc.).
 */

import { randomBytes } from "node:crypto";
import type { PgDriver, PgInstant, TransitionResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import { getBackendPid } from "@pgcanon/kernel/testing";
import type {
  LedgerLegInput,
  LedgerScope,
  OracleCallOptions,
  PostedLedgerTransactionValue,
  PostLedgerConstraint,
  PostLedgerGuard,
  WithMetrics,
} from "../port.js";
import { runWriteTx } from "./envelope.js";
import { insertCommandReceipt, lockAndLookupReceipt, type ReceiptDescriptor } from "./receipts.js";

export interface LockedLedgerAccount {
  readonly id: string;
  readonly currency: string;
  readonly archivedAt: PgInstant | null;
}

export type DecideLedgerResult =
  | {
      readonly ok: true;
      readonly transactionId: string;
      readonly totalDebitMinor: bigint;
      readonly entries: readonly {
        readonly id: string;
        readonly accountId: string;
        readonly amountMinor: bigint;
        readonly currency: string;
      }[];
    }
  | { readonly ok: false; readonly guard: PostLedgerGuard; readonly detail?: string };

/** Minimal RFC 9562 UUIDv7 generator for pure kernel/oracle decide() calls. */
export function mintUuidV7(nowMs = Date.now()): string {
  const bytes = randomBytes(16);
  const ts = BigInt(nowMs);
  bytes[0] = Number((ts >> 40n) & 0xffn);
  bytes[1] = Number((ts >> 32n) & 0xffn);
  bytes[2] = Number((ts >> 24n) & 0xffn);
  bytes[3] = Number((ts >> 16n) & 0xffn);
  bytes[4] = Number((ts >> 8n) & 0xffn);
  bytes[5] = Number(ts & 0xffn);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Pure, deterministic <1ms decision function for W3 (zero DB/network I/O).
 */
export function decideLedgerTransaction(args: {
  readonly accounts: readonly LockedLedgerAccount[];
  readonly legs: readonly LedgerLegInput[];
  readonly newId: () => string;
}): DecideLedgerResult {
  if (args.legs.length < 2) {
    return { ok: false, guard: "minLegs", detail: "At least 2 ledger legs are required" };
  }

  const accountById = new Map(args.accounts.map((a) => [a.id, a]));
  const sumsByCurrency = new Map<string, bigint>();
  let totalDebitMinor = 0n;

  for (const leg of args.legs) {
    const account = accountById.get(leg.accountId);
    if (account === undefined) {
      return { ok: false, guard: "accountNotFound", detail: `Account ${leg.accountId} not found` };
    }
    if (account.archivedAt !== null) {
      return {
        ok: false,
        guard: "accountArchived",
        detail: `Account ${leg.accountId} is archived`,
      };
    }
    if (account.currency !== leg.currency) {
      return {
        ok: false,
        guard: "currencyMismatch",
        detail: `Account ${leg.accountId} currency ${account.currency} != leg ${leg.currency}`,
      };
    }
    sumsByCurrency.set(leg.currency, (sumsByCurrency.get(leg.currency) ?? 0n) + leg.amountMinor);
    if (leg.amountMinor > 0n) {
      totalDebitMinor += leg.amountMinor;
    }
  }

  for (const [currency, sum] of sumsByCurrency.entries()) {
    if (sum !== 0n) {
      return {
        ok: false,
        guard: "unbalanced",
        detail: `Currency ${currency} legs sum to ${sum.toString()}, expected 0`,
      };
    }
  }

  return {
    ok: true,
    transactionId: args.newId(),
    totalDebitMinor,
    entries: args.legs.map((leg) => ({
      id: args.newId(),
      accountId: leg.accountId,
      amountMinor: leg.amountMinor,
      currency: leg.currency,
    })),
  };
}

interface PostedLedgerWire {
  readonly transactionId: string;
  readonly tenantId: string;
  readonly description: string;
  readonly externalRef: string | null;
  readonly entryCount: number;
  readonly totalDebitMinor: string;
  readonly createdAt: string;
}

function encodePostedLedgerWire(val: PostedLedgerTransactionValue): PostedLedgerWire {
  return {
    transactionId: val.transactionId,
    tenantId: val.tenantId,
    description: val.description,
    externalRef: val.externalRef,
    entryCount: val.entryCount,
    totalDebitMinor: val.totalDebitMinor.toString(),
    createdAt: val.createdAt,
  };
}

function decodePostedLedgerWire(raw: unknown): PostedLedgerTransactionValue {
  const wire = raw as PostedLedgerWire;
  return {
    transactionId: wire.transactionId,
    tenantId: wire.tenantId,
    description: wire.description,
    externalRef: wire.externalRef,
    entryCount: wire.entryCount,
    totalDebitMinor: parsePgBigInt(wire.totalDebitMinor, "totalDebitMinor"),
    createdAt: assertCanonicalPgInstant(wire.createdAt, "createdAt"),
  };
}

export async function runW3PostLedgerTransaction(
  drivers: { readonly web: PgDriver; readonly worker: PgDriver },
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
> {
  // Phase 1: Pre-BEGIN input validation (zero DB round trips).
  const description = input.description.trim();
  if (description === "") {
    return {
      status: "rejected",
      reason: {
        kind: "InvalidInput",
        issues: [{ path: ["description"], message: "Description must be non-empty" }],
      },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    };
  }
  for (let i = 0; i < input.legs.length; i += 1) {
    const leg = input.legs[i];
    if (leg !== undefined && leg.amountMinor === 0n) {
      return {
        status: "rejected",
        reason: {
          kind: "InvalidInput",
          issues: [{ path: ["legs", i, "amountMinor"], message: "Leg amount must be non-zero" }],
        },
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      };
    }
  }

  const driver = input.scope.kind === "tenant" ? drivers.web : drivers.worker;
  const externalRef =
    input.externalRef === undefined || input.externalRef === null
      ? null
      : input.externalRef.trim() === ""
        ? null
        : input.externalRef.trim();
  const reversesTxId = input.reversesTxId ?? null;

  return await runWriteTx<PostedLedgerTransactionValue, PostLedgerGuard, PostLedgerConstraint>(
    driver,
    {
      operation: "w3.post_ledger_transaction",
      accessMode: "READ WRITE",
      ...(input.scope.kind === "system"
        ? {
            systemAudit: {
              tenantId: input.scope.tenantId,
              actor: input.scope.actor,
              reason: input.scope.reason,
            },
          }
        : {}),
      constraintMap: {
        ledger_transactions_tenant_external_ref_unique: "DuplicateExternalRef",
        ledger_transactions_tenant_reverses_unique: "AlreadyReversed",
        ledger_entries_account_currency_fk: "CurrencyMismatch",
        ledger_entries_archived_account: "AccountArchived",
        ledger_entries_zero_sum: "Unbalanced",
      },
    },
    async (ctx) => {
      // Phase 3: Scope entry (system scope already issued pre-BEGIN and attached on entry).
      if (input.scope.kind === "tenant") {
        await ctx.envelopeQuery(
          `/* pgcanon:op=w3.enter_tenant_user */
           SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner', 'member']::text[])`,
          [input.scope.tenantId, input.scope.userId],
        );
      }

      const hookCtx = { getBackendPid: () => getBackendPid(ctx.conn) };
      await opts?.testHooks?.afterEntry?.(hookCtx);

      // Phases 4–5: Advisory idempotency lock + receipt lookup.
      let receiptDesc: ReceiptDescriptor | undefined;
      let fingerprint: string | undefined;

      if (input.idempotencyKey !== undefined) {
        const scopeKind = input.scope.kind === "tenant" ? "tenant" : "system";
        const principalKey =
          input.idempotencyScope === "shared"
            ? null
            : input.scope.kind === "tenant"
              ? `user:${input.scope.userId}`
              : `actor:${input.scope.actor}`;

        receiptDesc = {
          tenantId: input.scope.tenantId,
          scopeKind,
          principalKey,
          transitionName: "w3.post_ledger_transaction",
          idempotencyKey: input.idempotencyKey,
          canonicalInput: {
            description,
            externalRef,
            reversesTxId,
            legs: input.legs.map((l) => ({
              accountId: l.accountId,
              amountMinor: l.amountMinor,
              currency: l.currency,
            })),
          },
        };

        const lookup = await lockAndLookupReceipt(ctx, receiptDesc, decodePostedLedgerWire);
        if (lookup.kind === "conflict") {
          return {
            status: "rejected",
            reason: { kind: "IdempotencyConflict", key: input.idempotencyKey },
          };
        }
        if (lookup.kind === "replay") {
          return {
            status: "replayed",
            value: lookup.value,
            receiptId: lookup.receiptId,
          };
        }
        fingerprint = lookup.fingerprint;
      }

      // Phase 7: Lock referenced accounts in deterministic UUID order using FOR SHARE
      // (blocks concurrent archival without serializing concurrent postings to hot accounts!).
      const distinctAccountIds = [...new Set(input.legs.map((l) => l.accountId))].sort();
      const lockedRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly currency: string;
        readonly archived_at: string | null;
      }>(
        `/* pgcanon:op=w3.lock_accounts_for_share */
         SELECT
           a.id::text AS id,
           a.currency,
           app.canonical_instant(a.archived_at) AS archived_at
         FROM public.ledger_accounts a
         WHERE a.tenant_id = $1::uuid
           AND a.id = ANY($2::uuid[])
         ORDER BY a.id ASC
           FOR SHARE`,
        [input.scope.tenantId, distinctAccountIds],
      );

      await opts?.testHooks?.afterAnchorLock?.(hookCtx);

      const lockedAccounts: readonly LockedLedgerAccount[] = lockedRes.rows.map((r) => ({
        id: r.id,
        currency: r.currency,
        archivedAt: r.archived_at,
      }));

      // Phase 8a: Pure synchronous decide().
      const decision = decideLedgerTransaction({
        accounts: lockedAccounts,
        legs: input.legs,
        newId: () => mintUuidV7(),
      });

      if (!decision.ok) {
        return {
          status: "rejected",
          reason:
            decision.guard === "accountNotFound"
              ? { kind: "NotFound" }
              : {
                  kind: "GuardFailed",
                  guard: decision.guard,
                  ...(decision.detail !== undefined ? { detail: decision.detail } : {}),
                },
        };
      }

      // Phase 8b: Insert header + single multi-row unnest INSERT for all legs.
      const recordedByUserId = input.scope.kind === "tenant" ? input.scope.userId : null;
      const recordedByActor = input.scope.kind === "system" ? input.scope.actor : null;

      const headerRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly created_at: string;
      }>(
        `/* pgcanon:op=w3.insert_ledger_header */
         INSERT INTO public.ledger_transactions (
           tenant_id,
           id,
           description,
           external_ref,
           entry_count,
           reverses_tx_id,
           recorded_by_user_id,
           recorded_by_actor
         )
         VALUES (
           $1::uuid,
           $2::uuid,
           $3::text,
           $4::text,
           $5::int,
           $6::uuid,
           $7::uuid,
           $8::text
         )
         RETURNING id::text AS id, app.canonical_instant(created_at) AS created_at`,
        [
          input.scope.tenantId,
          decision.transactionId,
          description,
          externalRef,
          decision.entries.length,
          reversesTxId,
          recordedByUserId,
          recordedByActor,
        ],
      );
      const headerRow = headerRes.rows[0];
      if (headerRow === undefined) {
        return { status: "rejected", reason: { kind: "NotFound" } };
      }

      await ctx.bodyQuery(
        `/* pgcanon:op=w3.insert_ledger_entries_unnest */
         INSERT INTO public.ledger_entries (
           tenant_id,
           id,
           transaction_id,
           account_id,
           amount_minor,
           currency
         )
         SELECT
           $1::uuid,
           u.entry_id,
           $2::uuid,
           u.account_id,
           u.amount_minor,
           u.currency
         FROM unnest(
           $3::uuid[],
           $4::uuid[],
           $5::bigint[],
           $6::text[]
         ) AS u(entry_id, account_id, amount_minor, currency)`,
        [
          input.scope.tenantId,
          headerRow.id,
          decision.entries.map((e) => e.id),
          decision.entries.map((e) => e.accountId),
          decision.entries.map((e) => e.amountMinor.toString()),
          decision.entries.map((e) => e.currency),
        ],
      );

      const value: PostedLedgerTransactionValue = {
        transactionId: headerRow.id,
        tenantId: input.scope.tenantId,
        description,
        externalRef,
        entryCount: decision.entries.length,
        totalDebitMinor: decision.totalDebitMinor,
        createdAt: assertCanonicalPgInstant(headerRow.created_at, "createdAt"),
      };

      // Phase 9: Persist applied-only command receipt before COMMIT.
      let receiptId: string | undefined;
      if (receiptDesc !== undefined && fingerprint !== undefined) {
        receiptId = await insertCommandReceipt(
          ctx,
          receiptDesc,
          fingerprint,
          encodePostedLedgerWire(value),
        );
      }

      await opts?.testHooks?.beforeCommit?.(hookCtx);

      return receiptId === undefined
        ? { status: "applied", value }
        : { status: "applied", value, receiptId };
    },
  );
}
