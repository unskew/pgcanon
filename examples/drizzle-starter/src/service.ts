/**
 * Direct `withScope` + Drizzle ORM service layer — zero custom `envelope.ts`
 * wrapper, zero `Graph` / `Projection` AST imports.
 */

import {
  type AnyScope,
  acquireLocks,
  asSystem,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  outputShape,
  type PgDriver,
  type PgInstant,
  type ScopedTxContext,
  type SystemTenantScope,
  type TenantScope,
  type WithScopeResult,
  withScope,
} from "@pgcanon/tx";
import { and, eq, sql } from "drizzle-orm";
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
  readonly afterLocks?: (tx: ScopedTxContext) => Promise<void>;
}

export type TransferGuard = "InvalidAmount" | "SameWallet" | "WalletNotFound";
export type TransferConstraint = "InsufficientFunds";

export async function transferBetweenWallets(
  driver: PgDriver,
  scope: TenantScope<readonly string[] | undefined>,
  input: TransferInput,
  options?: TransferOptions,
): Promise<WithScopeResult<TransferOutput, TransferGuard, TransferConstraint>> {
  return await withScope(
    driver,
    scope,
    {
      operation: "billing.transfer",
      allowedScopes: ["tenant"],
      requiredRoles: ["owner", "admin"],
      isolation: "READ COMMITTED",
      ...(options?.maxRetries !== undefined ? { maxRetries: options.maxRetries } : {}),
      ...(options?.preview !== undefined ? { preview: options.preview } : {}),
      onConstraint: {
        "public.wallets.wallets_balance_nonnegative": "InsufficientFunds",
      },
      ...(input.idempotencyKey !== undefined
        ? {
            idempotency: () => ({
              key: input.idempotencyKey as string,
              canonicalInput: {
                fromWalletId: input.fromWalletId,
                toWalletId: input.toWalletId,
                amountMinor: input.amountMinor,
                reason: input.reason ?? "transfer",
              },
            }),
            output: transferOutputShape,
          }
        : {}),
    },
    async (tx): Promise<TransferOutput> => {
      if (input.amountMinor <= 0n) {
        return tx.reject("InvalidAmount", "Transfer amount must be positive");
      }
      if (input.fromWalletId === input.toWalletId) {
        return tx.reject("SameWallet", "Source and destination wallets must differ");
      }

      const tenantId = tx.runtime.tenantId;
      if (tenantId === undefined) {
        return tx.reject("WalletNotFound", "Missing tenant scope");
      }

      // 1. Acquire both wallet locks in deadlock-free canonical UUID order before CTE/DML.
      const [walletLock] = await acquireLocks(
        tx,
        [
          {
            kind: "rows",
            table: "wallets",
            keys: [{ id: input.fromWalletId }, { id: input.toWalletId }],
            keyCodecs: { id: codecs.uuid },
            returning: { id: codecs.uuid, balance_minor: codecs.bigint },
            strength: "FOR NO KEY UPDATE",
          },
        ],
        billingOverlay,
      );

      if (options?.afterLocks !== undefined) {
        await options.afterLocks(tx);
      }

      const lockedRows = walletLock?.kind === "rows" ? walletLock.rows : [];
      const fromRow = lockedRows.find((r) => r["id"] === input.fromWalletId);
      const toRow = lockedRows.find((r) => r["id"] === input.toWalletId);
      if (fromRow === undefined || toRow === undefined) {
        return tx.reject("WalletNotFound");
      }

      const amountLiteral = input.amountMinor.toString();
      const db = drizzle(tx.pgClient as never, { schema: billingSchema });

      // 2. Update balances via Drizzle (`wallets_balance_nonnegative` enforces >= 0 in PG).
      const [debited] = await db
        .update(wallets)
        .set({
          balanceMinor: sql`${wallets.balanceMinor} - ${amountLiteral}::bigint`,
          version: sql`${wallets.version} + 1`,
          updatedAt: sql`pg_catalog.now()`,
        })
        .where(and(eq(wallets.tenantId, tenantId), eq(wallets.id, input.fromWalletId)))
        .returning({ balanceMinor: wallets.balanceMinor });

      const [credited] = await db
        .update(wallets)
        .set({
          balanceMinor: sql`${wallets.balanceMinor} + ${amountLiteral}::bigint`,
          version: sql`${wallets.version} + 1`,
          updatedAt: sql`pg_catalog.now()`,
        })
        .where(and(eq(wallets.tenantId, tenantId), eq(wallets.id, input.toWalletId)))
        .returning({ balanceMinor: wallets.balanceMinor });

      if (debited === undefined || credited === undefined) {
        return tx.reject("WalletNotFound");
      }

      // 3. Record double-entry append-only ledger rows via Drizzle.
      const reason = input.reason ?? "transfer";
      await db.insert(walletEvents).values([
        {
          tenantId,
          walletId: input.fromWalletId,
          deltaMinor: -input.amountMinor,
          reason: `${reason}:debit`,
        },
        {
          tenantId,
          walletId: input.toWalletId,
          deltaMinor: input.amountMinor,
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
            fromWalletId: input.fromWalletId,
            toWalletId: input.toWalletId,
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
  return await withScope(
    driver,
    scope as AnyScope,
    {
      operation: "billing.wallet_summary",
      allowedScopes: ["tenant", "system"],
      accessMode: "READ ONLY",
    },
    async (tx): Promise<WalletSummary | null> => {
      const db = drizzle(tx.pgClient as never, { schema: billingSchema });
      const found = await db.query.wallets.findFirst({
        where: eq(wallets.id, walletId),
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
  readonly outcome: "delivered" | "retry";
  readonly updated: boolean;
  readonly deliveredAt?: PgInstant | null | undefined;
}

export async function processOutboxBatch(
  workerDriver: PgDriver,
  actor: string,
  limit: number,
  deliverFn: (item: OutboxDeliveryItem) => Promise<"delivered" | "retry">,
): Promise<readonly ProcessedOutboxItem[]> {
  const workerScope = asSystem(actor);
  const { items } = await claimQueueBatch(workerDriver, webhookOutboxQueue, {
    scope: workerScope,
    limit,
    leaseSeconds: 30,
    maxAttempts: 3,
  });

  const processed: ProcessedOutboxItem[] = [];
  for (const row of items) {
    const tenantId = String(row["tenant_id"] ?? "");
    const id = String(row["id"] ?? "");
    const topic = String(row["topic"] ?? "");
    const attempts = Number(row["attempts"] ?? 0);
    const outcome = await deliverFn({
      tenantId,
      id,
      topic,
      payloadJson: row["payload_json"],
      attempts,
    });
    const completed = await completeQueueItem(workerDriver, webhookOutboxQueue, {
      scope: workerScope,
      key: { tenant_id: tenantId, id },
      outcome,
      expectedAttempts: attempts,
    });
    processed.push({
      tenantId,
      id,
      topic,
      outcome,
      updated: completed.updated,
      ...(completed.deliveredAt !== undefined ? { deliveredAt: completed.deliveredAt } : {}),
    });
  }
  return processed;
}
