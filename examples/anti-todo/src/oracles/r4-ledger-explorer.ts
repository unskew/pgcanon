/**
 * Core invariant: R4 explores tenant ledger transactions in `READ COMMITTED READ ONLY`
 * using allowlisted `search_owner` (`app.search_ledger_transaction_ids`) for non-LEAKPROOF
 * GIN FTS while re-applying `app_web` RLS on the outer query, hiding archived accounts
 * by default on the account list while preserving archived accounts on historical entries,
 * and paginating losslessly across same-millisecond microsecond ties on `(created_at, id)`.
 */

import type { PgDriver, ReadResult } from "@pgcanon/kernel";
import { assertCanonicalPgInstant, parsePgBigInt } from "@pgcanon/kernel";
import type {
  AccountType,
  LedgerAccountView,
  LedgerEntryView,
  LedgerExplorerView,
  LedgerKeysetCursor,
  LedgerTransactionView,
  WithMetrics,
} from "../port.js";
import { runReadTx } from "./envelope.js";

interface RawEntryJson {
  readonly id: string;
  readonly accountId: string;
  readonly accountCode: string;
  readonly accountName: string;
  readonly accountArchivedAt: string | null;
  readonly amountMinor: string;
  readonly currency: string;
}

export async function runR4ExploreLedger(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly searchQuery?: string;
    readonly accountId?: string;
    readonly currency?: string;
    readonly includeArchivedAccounts?: boolean;
    readonly limit: number;
    readonly cursor?: LedgerKeysetCursor;
  },
): Promise<ReadResult<LedgerExplorerView> & WithMetrics> {
  const safeLimit = Math.min(Math.max(Math.trunc(input.limit), 1), 200);
  const fetchLimit = safeLimit + 1;

  return await runReadTx<LedgerExplorerView>(
    webDriver,
    { operation: "r4.explore_ledger", accessMode: "READ ONLY" },
    async (ctx) => {
      await ctx.envelopeQuery(
        `/* pgcanon:op=r4.enter_tenant_user */
         SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])`,
        [input.tenantId, input.userId],
      );

      // Query 1 — Accounts list (weaves `archived_at IS NULL` by default unless includeArchivedAccounts=true).
      const includeArchived = input.includeArchivedAccounts === true;
      const accountsRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly code: string;
        readonly name: string;
        readonly type: AccountType;
        readonly currency: string;
        readonly archived_at: string | null;
      }>(
        `/* pgcanon:op=r4.accounts */
         SELECT
           a.id::text AS id,
           a.code,
           a.name,
           a.type,
           a.currency,
           app.canonical_instant(a.archived_at) AS archived_at
         FROM public.ledger_accounts a
         WHERE a.tenant_id = $1::uuid
           AND ($2::boolean OR a.archived_at IS NULL)
           AND ($3::text IS NULL OR a.currency = $3::text)
         ORDER BY a.code COLLATE "C" ASC, a.id ASC`,
        [input.tenantId, includeArchived, input.currency ?? null],
      );

      // Query 2 — Root-limited transactions + LATERAL entries (preserving archived historical accounts!).
      const trimmedQuery = input.searchQuery?.trim() ?? "";
      const hasSearch = trimmedQuery !== "";
      const cursorCreatedAt = input.cursor?.createdAt ?? null;
      const cursorId = input.cursor?.id ?? null;

      const txRes = await ctx.bodyQuery<{
        readonly id: string;
        readonly description: string;
        readonly external_ref: string | null;
        readonly entry_count: string;
        readonly reverses_tx_id: string | null;
        readonly created_at: string;
        readonly entries_json: string;
      }>(
        `/* pgcanon:op=r4.transactions */
         WITH root_txs AS (
           SELECT
             lt.tenant_id,
             lt.id,
             lt.description,
             lt.external_ref,
             lt.entry_count,
             lt.reverses_tx_id,
             lt.created_at
           FROM public.ledger_transactions lt
           WHERE lt.tenant_id = $1::uuid
             AND (
               NOT $2::boolean
               OR lt.id IN (SELECT id FROM app.search_ledger_transaction_ids($3::text, 500))
             )
             AND (
               $4::uuid IS NULL
               OR EXISTS (
                 SELECT 1
                   FROM public.ledger_entries fe
                  WHERE fe.tenant_id = lt.tenant_id
                    AND fe.transaction_id = lt.id
                    AND fe.account_id = $4::uuid
               )
             )
             AND (
               $5::text IS NULL
               OR EXISTS (
                 SELECT 1
                   FROM public.ledger_entries ce
                  WHERE ce.tenant_id = lt.tenant_id
                    AND ce.transaction_id = lt.id
                    AND ce.currency = $5::text
               )
             )
             AND (
               $6::timestamptz IS NULL
               OR (lt.created_at, lt.id) < ($6::timestamptz, $7::uuid)
             )
           ORDER BY lt.created_at DESC, lt.id DESC
           LIMIT $8::int
         )
         SELECT
           rt.id::text AS id,
           rt.description,
           rt.external_ref,
           rt.entry_count::text AS entry_count,
           rt.reverses_tx_id::text AS reverses_tx_id,
           app.canonical_instant(rt.created_at) AS created_at,
           tx_entries.entries_json::text AS entries_json
         FROM root_txs rt
         LEFT JOIN LATERAL (
           SELECT coalesce(
             pg_catalog.json_agg(
               pg_catalog.json_build_object(
                 'id', e.id::text,
                 'accountId', e.account_id::text,
                 'accountCode', a.code,
                 'accountName', a.name,
                 'accountArchivedAt', app.canonical_instant(a.archived_at),
                 'amountMinor', e.amount_minor::text,
                 'currency', e.currency
               )
               ORDER BY e.id ASC
             ),
             '[]'::json
           ) AS entries_json
           FROM public.ledger_entries e
           INNER JOIN public.ledger_accounts a
             ON a.tenant_id = e.tenant_id AND a.id = e.account_id
           WHERE e.tenant_id = rt.tenant_id
             AND e.transaction_id = rt.id
         ) tx_entries ON true
         ORDER BY rt.created_at DESC, rt.id DESC`,
        [
          input.tenantId,
          hasSearch,
          hasSearch ? trimmedQuery : null,
          input.accountId ?? null,
          input.currency ?? null,
          cursorCreatedAt,
          cursorId,
          fetchLimit,
        ],
      );

      const hasMore = txRes.rows.length > safeLimit;
      const pageRows = hasMore ? txRes.rows.slice(0, safeLimit) : txRes.rows;

      const accounts: readonly LedgerAccountView[] = accountsRes.rows.map((a) => ({
        id: a.id,
        code: a.code,
        name: a.name,
        type: a.type,
        currency: a.currency,
        archivedAt:
          a.archived_at === null ? null : assertCanonicalPgInstant(a.archived_at, "archivedAt"),
      }));

      const transactions: readonly LedgerTransactionView[] = pageRows.map((row) => {
        const rawEntries = JSON.parse(row.entries_json) as readonly RawEntryJson[];
        const entries: readonly LedgerEntryView[] = rawEntries.map((entry) => ({
          id: entry.id,
          accountId: entry.accountId,
          accountCode: entry.accountCode,
          accountName: entry.accountName,
          accountArchivedAt:
            entry.accountArchivedAt === null
              ? null
              : assertCanonicalPgInstant(entry.accountArchivedAt, "accountArchivedAt"),
          amountMinor: parsePgBigInt(entry.amountMinor, "amountMinor"),
          currency: entry.currency,
        }));
        return {
          id: row.id,
          description: row.description,
          externalRef: row.external_ref,
          entryCount: Number.parseInt(row.entry_count, 10),
          reversesTxId: row.reverses_tx_id,
          createdAt: assertCanonicalPgInstant(row.created_at, "tx.createdAt"),
          entries,
        };
      });

      const lastTx = hasMore ? transactions[transactions.length - 1] : undefined;
      const nextCursor: LedgerKeysetCursor | null =
        lastTx === undefined ? null : { createdAt: lastTx.createdAt, id: lastTx.id };

      return {
        status: "ok",
        value: {
          accounts,
          transactions,
          nextCursor,
        },
      };
    },
  );
}
