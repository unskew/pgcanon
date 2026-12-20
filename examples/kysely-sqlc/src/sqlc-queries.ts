/**
 * Authentic `sqlc-gen-ts` (`pg` driver) generated-code interface & queries.
 * `sqlc-gen-ts` emits functions taking a minimal `Client` interface matching
 * `pg.PoolClient` (`query({ text, values, rowMode: "array" })` or object rows) —
 * `tx.pgClient` passes directly with zero casts or wrappers!
 */

import type { QueryArrayConfig, QueryArrayResult } from "pg";

/** Exact minimal `Client` interface emitted by `sqlc-gen-ts` for the `pg` driver. */
export interface SqlcPgClient {
  query: (config: QueryArrayConfig) => Promise<QueryArrayResult>;
}

export interface CreateItemArgs {
  readonly tenantId: string;
  readonly id: string;
  readonly title: string;
  readonly isActive: boolean;
  readonly qty: number;
  readonly memo: string | null;
  readonly meta: Record<string, unknown>;
}

export interface ItemRow {
  readonly tenantId: string;
  readonly id: string;
  readonly title: string;
  readonly isActive: boolean;
  readonly qty: number;
  readonly memo: string | null;
  readonly meta: Record<string, unknown>;
  readonly createdAt: Date;
}

const CREATE_ITEM_SQL = `-- name: CreateItem :one
INSERT INTO public.items (tenant_id, id, title, is_active, qty, memo, meta)
VALUES ($1::uuid, $2::uuid, $3::text, $4::boolean, $5::integer, $6::text, $7::jsonb)
RETURNING tenant_id, id, title, is_active, qty, memo, meta, created_at`;

const LIST_ITEMS_SQL = `-- name: ListItems :many
SELECT tenant_id, id, title, is_active, qty, memo, meta, created_at
FROM public.items
ORDER BY id ASC`;

function decodeItemArrayRow(row: unknown[]): ItemRow {
  return {
    tenantId: row[0] as string,
    id: row[1] as string,
    title: row[2] as string,
    isActive: row[3] as boolean,
    qty: row[4] as number,
    memo: row[5] as string | null,
    meta: row[6] as Record<string, unknown>,
    createdAt: row[7] as Date,
  };
}

export async function createItem(
  client: SqlcPgClient,
  args: CreateItemArgs,
): Promise<ItemRow | null> {
  const result = await client.query({
    text: CREATE_ITEM_SQL,
    values: [
      args.tenantId,
      args.id,
      args.title,
      args.isActive,
      args.qty,
      args.memo,
      JSON.stringify(args.meta),
    ],
    rowMode: "array",
  });
  const first = result.rows[0];
  return first !== undefined ? decodeItemArrayRow(first) : null;
}

export async function listItems(client: SqlcPgClient): Promise<readonly ItemRow[]> {
  const result = await client.query({
    text: LIST_ITEMS_SQL,
    values: [],
    rowMode: "array",
  });
  return result.rows.map(decodeItemArrayRow);
}
