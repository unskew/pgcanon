/**
 * Direct `createTxRunner` + Drizzle ORM service layer — zero custom `envelope.ts`
 * wrapper, zero `Graph` / `Projection` AST imports, zero `@pgcanon/verify`
 * runtime imports.
 */

import {
  asWorker,
  codecs,
  createTxRunner,
  outputShape,
  type PgDriver,
  type PgInstant,
  type QueueCompletionOutcome,
  type ScopedTxQueryContext,
  type SystemTenantScope,
  type TenantScope,
  type WithScopeResult,
} from "@pgcanon/tx";
import { and, eq, inArray, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { billingOverlay, webhookOutboxQueue } from "./overlay.js";
import { billingSchema, walletEvents, wallets } from "./schema.js";

const transferOutputShape = outputShape({
  fromBalanceMinor: codecs.bigint,
  toBalanceMinor: codecs.bigint,
  transferredAt: codecs.timestamptz,
});

export interface TransferInput {
  readonly fromWalletId: string;
  readonly toWalletId: string;
  readonly amountMinor: bigint;
  readonly reason?: string;
  readonly idempotencyKey?: string;
}

export interface TransferOutput {
  readonly fromBalanceMinor: bigint;
  readonly toBalanceMinor: bigint;
  readonly transferredAt: PgInstant;
}

export interface TransferOptions {
  readonly maxRetries?: number;
  readonly preview?: boolean;
  /** Optional synchronization hook invoked after canonical row locks are held. */
  readonly afterLocks?: (tx: ScopedTxQueryContext) => Promise<void>;
}

export type TransferGuard = "InvalidAmount" | "SameWallet" | "WalletNotFound";
export type TransferConstraint = "InsufficientFunds";

export async function transferBetweenWallets(
  driver: PgDriver,
  scope: TenantScope<readonly string[] | undefined>,
  input: TransferInput,
  options?: TransferOptions,
): Promise<WithScopeResult<TransferOutput, TransferGuard, TransferConstraint>> {
  // Snapshot & canonicalize caller inputs upfront so case variants (e.g. uppercase UUIDs)
  // match PostgreSQL's canonical lowercase UUIDs and mid-flight mutations cannot skew receipts.
  const fromWalletId = String(codecs.uuid.encode(input.fromWalletId));
  const toWalletId = String(codecs.uuid.encode(input.toWalletId));
  const amountMinor = input.amountMinor;
  const reason = input.reason ?? "transfer";
  const idempotencyKey = input.idempotencyKey;
  const maxRetries = options?.maxRetries;
  const preview = options?.preview;
  const afterLocks = options?.afterLocks;

  const runner = createTxRunner(driver, { overlay: billingOverlay });
  return await runner.withScope(
    scope,
    {
      operation: "billing.transfer",
      allowedScopes: ["tenant"],
      requiredRoles: ["owner", "admin"],
      guards: ["InvalidAmount", "SameWallet", "WalletNotFound"],
      isolation: "READ COMMITTED",
      ...(maxRetries !== undefined ? { maxRetries } : {}),
      ...(preview !== undefined ? { preview } : {}),
      onConstraint: {
        "public.wallets.wallets_balance_nonnegative": "InsufficientFunds",
      },
      output: transferOutputShape,
      idempotency:
        idempotencyKey !== undefined
          ? () => ({
              key: idempotencyKey,
              canonicalInput: {
                fromWalletId,
                toWalletId,
                amountMinor,
                reason,
              },
            })
          : undefined,
    },
    async (tx): Promise<TransferOutput> => {
      if (amountMinor <= 0n) {
        return tx.reject("InvalidAmount", "Transfer amount must be positive");
      }
      if (fromWalletId === toWalletId) {
        return tx.reject("SameWallet", "Source and destination wallets must differ");
      }

      const tenantId = tx.runtime.tenantId;

      // 1. Acquire both wallet locks in deadlock-free canonical UUID order before DML.
      const [walletLock] = await tx.acquireLocks([
        {
          kind: "rows",
          table: "wallets",
          keys: [{ id: fromWalletId }, { id: toWalletId }],
          keyCodecs: { id: codecs.uuid },
          returning: { id: codecs.uuid, balance_minor: codecs.bigint },
          strength: "FOR NO KEY UPDATE",
        },
      ]);

      if (afterLocks !== undefined) {
        await afterLocks(tx);
      }

      const lockedRows = walletLock.rows;
      const fromRow = lockedRows.find((r) => r.id === fromWalletId);
      const toRow = lockedRows.find((r) => r.id === toWalletId);
      if (fromRow === undefined || toRow === undefined) {
        return tx.reject("WalletNotFound");
      }

      const amountLiteral = amountMinor.toString();
      const db = drizzle(tx.pgClient, { schema: billingSchema });

      // 2. Apply debit + credit in a single conditional two-row UPDATE (`wallets_balance_nonnegative` enforces >= 0 in PG).
      const updatedWallets = await db
        .update(wallets)
        .set({
          balanceMinor: sql`CASE WHEN ${wallets.id} = ${fromWalletId}::uuid THEN ${wallets.balanceMinor} - ${amountLiteral}::bigint ELSE ${wallets.balanceMinor} + ${amountLiteral}::bigint END`,
          version: sql`${wallets.version} + 1`,
          updatedAt: sql`pg_catalog.now()`,
        })
        .where(and(eq(wallets.tenantId, tenantId), inArray(wallets.id, [fromWalletId, toWalletId])))
        .returning({ id: wallets.id, balanceMinor: wallets.balanceMinor });

      const debited = updatedWallets.find((w) => w.id === fromWalletId);
      const credited = updatedWallets.find((w) => w.id === toWalletId);
      if (debited === undefined || credited === undefined) {
        return tx.reject("WalletNotFound");
      }

      // 3. Record double-entry append-only ledger rows via Drizzle.
      await db.insert(walletEvents).values([
        {
          tenantId,
          walletId: fromWalletId,
          deltaMinor: -amountMinor,
          reason: `${reason}:debit`,
        },
        {
          tenantId,
          walletId: toWalletId,
          deltaMinor: amountMinor,
          reason: `${reason}:credit`,
        },
      ]);

      // 4. Mix raw 3-column INSERT on the same guarded tx for webhook_outbox's sink grant
      //    (app_web holds INSERT (tenant_id, topic, payload_json) only — no SELECT/DEFAULT).
      await tx.query(
        `INSERT INTO public.webhook_outbox (tenant_id, topic, payload_json)
         VALUES ($1::uuid, $2::text, $3::jsonb)`,
        [
          tenantId,
          "billing.wallet.transferred",
          JSON.stringify({
            fromWalletId,
            toWalletId,
            amountMinor: amountLiteral,
            reason,
            transferredAt: tx.nowUtc,
          }),
        ],
      );

      return {
        fromBalanceMinor: debited.balanceMinor,
        toBalanceMinor: credited.balanceMinor,
        transferredAt: tx.nowUtc,
      };
    },
  );
}

export interface WalletEventSummary {
  readonly id: string;
  readonly deltaMinor: bigint;
  readonly reason: string;
  readonly createdAt: string;
}

export interface WalletSummary {
  readonly id: string;
  readonly tenantId: string;
  readonly code: string;
  readonly balanceMinor: bigint;
  readonly version: number;
  readonly events: readonly WalletEventSummary[];
}

export async function getWalletSummary(
  driver: PgDriver,
  scope: TenantScope<readonly string[] | undefined> | SystemTenantScope,
  walletId: string,
): Promise<WithScopeResult<WalletSummary | null>> {
  const canonicalWalletId = String(codecs.uuid.encode(walletId));
  const runner = createTxRunner(driver, { overlay: billingOverlay });
  return await runner.withScope(
    scope,
    {
      operation: "billing.wallet_summary",
      allowedScopes: ["tenant", "system"],
      accessMode: "READ ONLY",
    },
    async (tx): Promise<WalletSummary | null> => {
      const db = drizzle(tx.pgClient, { schema: billingSchema });
      const found = await db.query.wallets.findFirst({
        where: eq(wallets.id, canonicalWalletId),
        with: {
          events: {
            orderBy: (e, { asc }) => [asc(e.createdAt), asc(e.id)],
            extras: (cols, { sql: rqbSql }) => ({
              // Drizzle RQB parses nested JSON via JS JSON.parse, so cast int8 to ::text.
              deltaMinorText: rqbSql<string>`${cols.deltaMinor}::text`.as("delta_minor_text"),
            }),
          },
        },
      });
      if (found === undefined) {
        return null;
      }
      return {
        id: found.id,
        tenantId: found.tenantId,
        code: found.code,
        balanceMinor: found.balanceMinor,
        version: found.version,
        events: found.events.map((ev) => ({
          id: ev.id,
          deltaMinor: BigInt(ev.deltaMinorText),
          reason: ev.reason,
          createdAt: ev.createdAt,
        })),
      };
    },
  );
}

export interface OutboxDeliveryItem {
  readonly tenantId: string;
  readonly id: string;
  readonly topic: string;
  readonly payloadJson: unknown;
  readonly attempts: number;
}

export interface ProcessedOutboxItem {
  readonly tenantId: string;
  readonly id: string;
  readonly topic: string;
  readonly outcome: "delivered" | "retry" | "failed";
  readonly updated: boolean;
  readonly deliveredAt?: PgInstant | null | undefined;
}

const MAX_OUTBOX_ATTEMPTS = 3;
const MAX_OUTBOX_BATCH_SIZE = 20;

/**
 * Claims and delivers up to `Math.min(limit, MAX_OUTBOX_BATCH_SIZE)` webhook outbox items.
 *
 * Delivery semantics: at-least-once — external webhook receivers must deduplicate on
 * `(tenantId, id)` (e.g. via an `Idempotency-Key` header). Per-item `deliverFn` rejections
 * are isolated so remaining claimed items still complete, and the attempt budget is enforced
 * after reclamation so an expired final-attempt lease is fenced-terminalized to `"failed"`
 * rather than stranded in `processing`.
 */
export async function processOutboxBatch(
  workerDriver: PgDriver,
  actor: string,
  limit: number,
  deliverFn: (item: OutboxDeliveryItem) => Promise<"delivered" | "retry" | "failed">,
): Promise<readonly ProcessedOutboxItem[]> {
  const workerScope = asWorker(actor);
  const runner = createTxRunner(workerDriver, { overlay: billingOverlay });
  const boundedLimit = Math.max(1, Math.min(limit, MAX_OUTBOX_BATCH_SIZE));
  const { items } = await runner.claimQueueBatch(webhookOutboxQueue, {
    scope: workerScope,
    limit: boundedLimit,
    leaseSeconds: 30,
  });

  const processed: ProcessedOutboxItem[] = [];
  for (const { row, claim } of items) {
    let effectiveOutcome: "delivered" | "retry" | "failed";
    if (row.attempts > MAX_OUTBOX_ATTEMPTS) {
      // Previous worker crashed or timed out on its final attempt; terminalize without redelivery.
      effectiveOutcome = "failed";
    } else {
      let requestedOutcome: "delivered" | "retry" | "failed";
      try {
        requestedOutcome = await deliverFn({
          tenantId: row.tenant_id,
          id: row.id,
          topic: row.topic,
          payloadJson: row.payload_json,
          attempts: row.attempts,
        });
      } catch {
        requestedOutcome = "retry";
      }
      // Transition terminal retries (attempts >= MAX_OUTBOX_ATTEMPTS) to "failed" rather than
      // leaving an unclaimable "pending" row in the outbox.
      effectiveOutcome =
        requestedOutcome === "retry" && row.attempts >= MAX_OUTBOX_ATTEMPTS
          ? "failed"
          : requestedOutcome;
    }

    const completion: QueueCompletionOutcome =
      effectiveOutcome === "retry"
        ? { outcome: "retry", retryDelaySeconds: 5 }
        : { outcome: effectiveOutcome };
    const completed = await runner.completeQueueItem(webhookOutboxQueue, {
      scope: workerScope,
      claim,
      ...completion,
    });
    processed.push({
      tenantId: row.tenant_id,
      id: row.id,
      topic: row.topic,
      outcome: effectiveOutcome,
      updated: completed.updated,
      ...(completed.updated && completed.deliveredAt !== undefined
        ? { deliveredAt: completed.deliveredAt }
        : {}),
    });
  }
  return processed;
}
