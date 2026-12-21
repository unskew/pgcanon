/**
 * Core invariant: Complete declarative `Projection` definitions for all 5
 * Anti-Todo read torture scenarios (`R1–R5`), replacing ~1,000 lines of
 * hand-written SQL, manual JSON decoders, and DTO wire converters while
 * producing bit-for-bit identical domain values and `.toWire()` outputs.
 */

import {
  asShareToken,
  asSystem,
  asTenant,
  asUser,
  asWorker,
  codecs,
  defineProjection,
  type PgDriver,
  type ReadResult,
  run,
  runAll,
  type StandardSchemaV1,
} from "@pgcanon/kernel";
import { antiTodoGraph } from "../graph/index.js";
import type {
  LedgerExplorerView,
  LedgerKeysetCursor,
  ProposalDetailView,
  SharedProposalView,
  TenantSystemOverview,
  UserWorkspacesView,
  WebhookEventView,
  WithMetrics,
} from "../port.js";

const T = antiTodoGraph.tables;

// ---------------------------------------------------------------------------
// R1 — Proposal Detail (Sibling has-many Branches, Aggregate, SQL Role Mask,
//      Canonical Codecs, lateral & batched strategies, auto-derived .toWire())
// ---------------------------------------------------------------------------
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const proposalIdSchema: StandardSchemaV1<{ readonly proposalId: string }> = {
  "~standard": {
    version: 1,
    vendor: "pgcanon-anti-todo",
    validate(value) {
      if (
        typeof value !== "object" ||
        value === null ||
        !("proposalId" in value) ||
        typeof (value as { readonly proposalId?: unknown }).proposalId !== "string" ||
        !UUID_RE.test((value as { readonly proposalId: string }).proposalId)
      ) {
        return { issues: [{ path: ["proposalId"], message: "Expected valid UUID proposalId" }] };
      }
      return { value: { proposalId: (value as { readonly proposalId: string }).proposalId } };
    },
  },
};

export const proposalDetailProjection = defineProjection(antiTodoGraph, {
  name: "r1.get_proposal_detail",
  from: "proposals",
  alias: "p",
  cardinality: "one",
  strategy: "lateral",
  scopes: ["tenant"],
  inputSchema: proposalIdSchema,
  where: ({ cols, params, expr }) => expr.eq(cols.id, expr.param(params.proposalId, codecs.uuid)),
  select: ({ cols, expr, many, group }) => ({
    id: cols.id,
    tenantId: cols.tenant_id,
    customerCode: cols.customer_code,
    title: cols.title,
    notes: cols.notes,
    status: cols.status,
    version: cols.version,
    totalMinor: cols.total_minor,
    creditedMinor: cols.credited_minor,
    activeCreditsSumMinor: expr.coalesce(
      expr.scalarSubquery({
        table: T.credit_adjustments,
        alias: "ca_sum",
        codec: codecs.bigint,
        nullable: true,
        select: (sc) => expr.sum(sc.amount_minor, { codec: codecs.bigint, castPgType: "bigint" }),
        where: (sc) =>
          expr.and(
            expr.eq(sc.proposal_id, cols.id),
            expr.not(
              expr.exists({
                table: T.credit_adjustments,
                alias: "ca_newer",
                where: (nc) =>
                  expr.and(
                    expr.eq(nc.proposal_id, sc.proposal_id),
                    expr.eq(nc.supersedes_id, sc.id),
                  ),
              }),
            ),
          ),
      }),
      0n,
      codecs.bigint,
    ),
    createdAt: cols.created_at,
    updatedAt: cols.updated_at,
    lines: many("lines", {
      table: T.proposal_lines,
      alias: "pl",
      orderBy: ({ cols: lc }) => [expr.asc(lc.position), expr.asc(lc.id)],
      select: ({ cols: lc }) => ({
        id: lc.id,
        position: lc.position,
        description: lc.description,
        qtyFixed4: lc.qty_fixed4,
        unitPriceMinor: lc.unit_price_minor,
        lineTotalMinor: lc.line_total_minor,
        internalCostMinor: lc.internal_cost_minor,
        marginNotes: lc.margin_notes,
        createdAt: lc.created_at,
      }),
    }),
    creditAdjustments: many("creditAdjustments", {
      table: T.credit_adjustments,
      alias: "ca",
      joins: {
        exportItem: { relation: "exportItem", table: T.export_batch_items, alias: "ebi" },
        batch: {
          relation: "batch",
          table: T.export_batches,
          alias: "eb",
          fromJoin: "exportItem",
        },
      },
      orderBy: ({ cols: cc }) => [expr.asc(cc.created_at), expr.asc(cc.id)],
      select: ({ cols: cc, joined }) => ({
        id: cc.id,
        amountMinor: cc.amount_minor,
        reason: cc.reason,
        supersedesId: cc.supersedes_id,
        createdAt: cc.created_at,
        exportBatch: group(joined.batch.id, {
          batchId: joined.batch.id,
          batchCode: joined.batch.batch_code,
          sealedAt: joined.batch.sealed_at,
        }),
      }),
    }),
  }),
});

export async function runR1Projection(
  webDriver: PgDriver,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
    readonly strategy?: "lateral" | "batched";
  },
): Promise<ReadResult<ProposalDetailView> & WithMetrics> {
  const res = await run(
    webDriver,
    proposalDetailProjection,
    asTenant(input.tenantId, input.userId),
    { proposalId: input.proposalId },
    { strategy: input.strategy },
  );
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }
  return { status: "ok", value: res.value, metrics: res.metrics };
}

// ---------------------------------------------------------------------------
// R2 — Customer-Safe Proposal View (`asShareToken` + static & AST `visibleTo`)
// ---------------------------------------------------------------------------
export const sharedProposalProjection = defineProjection(antiTodoGraph, {
  name: "r2.get_shared_proposal",
  from: "proposals",
  alias: "p",
  cardinality: "one",
  scopes: ["share"],
  select: ({ cols, expr, many }) => ({
    id: cols.id,
    customerCode: cols.customer_code,
    title: cols.title,
    notes: cols.notes,
    status: cols.status,
    totalMinor: cols.total_minor,
    creditedMinor: cols.credited_minor,
    updatedAt: cols.updated_at,
    lines: many("lines", {
      table: T.proposal_lines,
      alias: "pl",
      orderBy: ({ cols: lc }) => [expr.asc(lc.position), expr.asc(lc.id)],
      select: ({ cols: lc }) => ({
        id: lc.id,
        position: lc.position,
        description: lc.description,
        qtyFixed4: lc.qty_fixed4,
        unitPriceMinor: lc.unit_price_minor,
        lineTotalMinor: lc.line_total_minor,
      }),
    }),
  }),
});

export async function runR2Projection(
  webDriver: PgDriver,
  input: { readonly token: string },
): Promise<ReadResult<SharedProposalView> & WithMetrics> {
  const res = await run(webDriver, sharedProposalProjection, asShareToken(input.token), {});
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }
  return { status: "ok", value: res.value, metrics: res.metrics };
}

// ---------------------------------------------------------------------------
// R3 — Cross-Tenant User Workspace List (`asUser` + `memberUser` bridges)
// ---------------------------------------------------------------------------
export const userWorkspacesProjection = defineProjection(antiTodoGraph, {
  name: "r3.list_user_workspaces",
  from: "users",
  alias: "u",
  cardinality: "one",
  scopes: ["user"],
  select: ({ cols, expr, group, many }) => ({
    user: group({
      id: cols.id,
      email: cols.email,
      name: cols.name,
    }),
    workspaces: many("memberships", {
      table: T.tenant_members,
      alias: "tm",
      joins: {
        tenant: { relation: "tenant", table: T.tenants, alias: "t_ws", inner: true },
      },
      orderBy: ({ cols: mc, joined }) => [
        expr.asc(expr.collateC(joined.tenant.name)),
        expr.asc(mc.tenant_id),
      ],
      select: ({ cols: mc, joined }) => ({
        tenantId: mc.tenant_id,
        tenantName: joined.tenant.name,
        role: mc.role,
        joinedAt: mc.created_at,
      }),
    }),
    pendingInvitations: many("invitationsByEmail", {
      table: T.tenant_invitations,
      alias: "ti",
      joins: {
        tenant: { relation: "tenant", table: T.tenants, alias: "t_inv", inner: true },
      },
      where: ({ cols: ic }) =>
        expr.and(expr.eq(ic.status, "pending"), expr.gt(ic.expires_at, expr.now())),
      orderBy: ({ cols: ic }) => [expr.asc(ic.expires_at), expr.asc(ic.id)],
      select: ({ cols: ic, joined }) => ({
        invitationId: ic.id,
        tenantId: ic.tenant_id,
        tenantName: joined.tenant.name,
        role: ic.role,
        expiresAt: ic.expires_at,
      }),
    }),
  }),
});

export async function runR3Projection(
  webDriver: PgDriver,
  input: { readonly userId: string },
): Promise<ReadResult<UserWorkspacesView> & WithMetrics> {
  const res = await run(webDriver, userWorkspacesProjection, asUser(input.userId), {});
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }
  return { status: "ok", value: res.value, metrics: res.metrics };
}

// ---------------------------------------------------------------------------
// R4 — Dynamic Ledger Explorer via `runAll` (Soft-Archive, `search_owner` GIN,
//      Historical Archived Accounts on `one`, & Microsecond Keyset Pagination)
// ---------------------------------------------------------------------------
export interface LedgerAccountsParams {
  readonly currency?: string | undefined;
  readonly includeArchivedAccounts?: boolean | undefined;
}

export const ledgerAccountsProjection = defineProjection(antiTodoGraph, {
  name: "r4.accounts",
  from: "ledger_accounts",
  alias: "a",
  cardinality: "many",
  scopes: ["tenant"],
  limit: 1000,
  includeArchived: (params: LedgerAccountsParams) => params.includeArchivedAccounts === true,
  where: ({ cols, params, expr }) =>
    params.currency !== undefined
      ? expr.eq(cols.currency, expr.param(params.currency, codecs.text))
      : undefined,
  orderBy: ({ cols, expr }) => [expr.asc(expr.collateC(cols.code)), expr.asc(cols.id)],
  select: ({ cols }) => ({
    id: cols.id,
    code: cols.code,
    name: cols.name,
    type: cols.type,
    currency: cols.currency,
    archivedAt: cols.archived_at,
  }),
});

export interface LedgerTransactionsParams {
  readonly searchQuery?: string | undefined;
  readonly accountId?: string | undefined;
  readonly currency?: string | undefined;
  readonly limit: number;
  readonly cursor?: LedgerKeysetCursor | undefined;
}

export const ledgerTransactionsProjection = defineProjection(antiTodoGraph, {
  name: "r4.transactions",
  from: "ledger_transactions",
  alias: "lt",
  cardinality: "many",
  scopes: ["tenant"],
  limit: (params: LedgerTransactionsParams) =>
    Math.min(Math.max(Math.trunc(params.limit), 1), 200) + 1,
  where: ({ cols, params, expr }) => {
    const trimmed = params.searchQuery?.trim() ?? "";
    return expr.and(
      trimmed !== ""
        ? expr.inSetFunction({
            left: cols.id,
            functionName: "app.search_ledger_transaction_ids",
            returnColumn: "id",
            args: [expr.param(trimmed, codecs.text), expr.lit(500, codecs.integer)],
          })
        : undefined,
      params.accountId !== undefined
        ? expr.exists({
            table: T.ledger_entries,
            alias: "fe",
            where: (ec) =>
              expr.and(
                expr.eq(ec.transaction_id, cols.id),
                expr.eq(ec.account_id, expr.param(params.accountId as string, codecs.uuid)),
              ),
          })
        : undefined,
      params.currency !== undefined
        ? expr.exists({
            table: T.ledger_entries,
            alias: "ce",
            where: (ec) =>
              expr.and(
                expr.eq(ec.transaction_id, cols.id),
                expr.eq(ec.currency, expr.param(params.currency as string, codecs.text)),
              ),
          })
        : undefined,
      params.cursor !== undefined
        ? expr.keyset([
            { expr: cols.created_at, value: params.cursor.createdAt, direction: "DESC" },
            { expr: cols.id, value: params.cursor.id, direction: "DESC" },
          ])
        : undefined,
    );
  },
  orderBy: ({ cols, expr }) => [expr.desc(cols.created_at), expr.desc(cols.id)],
  select: ({ cols, expr, many }) => ({
    id: cols.id,
    description: cols.description,
    externalRef: cols.external_ref,
    entryCount: cols.entry_count,
    reversesTxId: cols.reverses_tx_id,
    createdAt: cols.created_at,
    entries: many("entries", {
      table: T.ledger_entries,
      alias: "e",
      joins: {
        account: { relation: "account", table: T.ledger_accounts, alias: "acc", inner: true },
      },
      orderBy: ({ cols: ec }) => [expr.asc(ec.id)],
      select: ({ cols: ec, joined }) => ({
        id: ec.id,
        accountId: ec.account_id,
        accountCode: joined.account.code,
        accountName: joined.account.name,
        accountArchivedAt: joined.account.archived_at,
        amountMinor: ec.amount_minor,
        currency: ec.currency,
      }),
    }),
  }),
});

export async function runR4Projection(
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
  const res = await runAll(
    webDriver,
    asTenant(input.tenantId, input.userId),
    {
      accounts: [
        ledgerAccountsProjection,
        {
          currency: input.currency,
          includeArchivedAccounts: input.includeArchivedAccounts,
        },
      ],
      transactions: [
        ledgerTransactionsProjection,
        {
          searchQuery: input.searchQuery,
          accountId: input.accountId,
          currency: input.currency,
          limit: safeLimit,
          cursor: input.cursor,
        },
      ],
    },
    { operation: "r4.explore_ledger" },
  );
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }

  const allTxs = res.value.transactions;
  const hasMore = allTxs.length > safeLimit;
  const pageTxs = hasMore ? allTxs.slice(0, safeLimit) : allTxs;
  const lastTx = hasMore ? pageTxs[pageTxs.length - 1] : undefined;
  return {
    status: "ok",
    value: {
      accounts: res.value.accounts,
      transactions: pageTxs,
      nextCursor: lastTx === undefined ? null : { createdAt: lastTx.createdAt, id: lastTx.id },
    },
    metrics: res.metrics,
  };
}

// ---------------------------------------------------------------------------
// R5 — System Webhook List & Audited Tenant System Overview (`app_worker`)
// ---------------------------------------------------------------------------
export interface RecentWebhooksParams {
  readonly provider?: string | undefined;
  readonly limit: number;
}

export const recentWebhooksProjection = defineProjection(antiTodoGraph, {
  name: "r5.list_recent_webhooks",
  from: "webhook_events",
  alias: "w",
  cardinality: "many",
  scopes: ["worker"],
  limit: (params: RecentWebhooksParams) => params.limit,
  where: ({ cols, params, expr }) =>
    params.provider !== undefined
      ? expr.eq(cols.provider, expr.param(params.provider, codecs.text))
      : undefined,
  orderBy: ({ cols, expr }) => [expr.desc(cols.received_at), expr.desc(cols.id)],
  select: ({ cols }) => ({
    id: cols.id,
    provider: cols.provider,
    eventId: cols.event_id,
    payload: cols.payload_json,
    receivedAt: cols.received_at,
  }),
});

export async function runR5WebhooksProjection(
  workerDriver: PgDriver,
  input: { readonly actor: string; readonly provider?: string; readonly limit: number },
): Promise<ReadResult<readonly WebhookEventView[]> & WithMetrics> {
  const res = await run(workerDriver, recentWebhooksProjection, asWorker(input.actor), {
    provider: input.provider,
    limit: input.limit,
  });
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }
  return { status: "ok", value: res.value, metrics: res.metrics };
}

export const tenantSystemOverviewProjection = defineProjection(antiTodoGraph, {
  name: "r5.read_tenant_system_overview",
  from: "tenants",
  alias: "t",
  cardinality: "one",
  scopes: ["system"],
  select: ({ cols, expr, many }) => ({
    tenantId: cols.id,
    tenantName: cols.name,
    ownerCount: cols.owner_count,
    memberCount: expr.scalarSubquery({
      table: T.tenant_members,
      alias: "tm_cnt",
      codec: codecs.countNumber,
      nullable: false,
      select: () => expr.count({ as: "number" }),
      where: (mc) => expr.eq(mc.tenant_id, cols.id),
    }),
    recentAuditEntries: many("auditLogs", {
      table: T.system_access_log,
      alias: "sal",
      orderBy: ({ cols: ac }) => [expr.desc(ac.entered_at), expr.desc(ac.id)],
      limit: 10,
      select: ({ cols: ac }) => ({
        id: ac.id,
        actor: ac.actor,
        reason: ac.reason,
        enteredAt: ac.entered_at,
      }),
    }),
  }),
});

export async function runR5TenantOverviewProjection(
  workerDriver: PgDriver,
  input: { readonly tenantId: string; readonly actor: string; readonly reason: string },
): Promise<ReadResult<TenantSystemOverview> & WithMetrics> {
  const res = await run(
    workerDriver,
    tenantSystemOverviewProjection,
    asSystem(input.actor, input.tenantId, input.reason),
    {},
  );
  if (res.status === "failed") {
    return { status: "failed", reason: res.reason, metrics: res.metrics };
  }
  return {
    status: "ok",
    value: {
      auditId: res.entry?.auditId ?? "",
      ...res.value,
    },
    metrics: res.metrics,
  };
}
