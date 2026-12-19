/**
 * Core invariant: Idiomatic Drizzle `R1–R5` read queries using `db.select()`,
 * `and`/`eq`/`asc`/`desc`/`inArray`/`isNull`/`sql`, canonical `PgInstant` via
 * `app.canonical_instant(...)`, lossless `bigint`, and manual role masking for
 * `visibleTo`-gated proposal margin columns.
 */

import type {
  AccountType,
  ClaimedOutboxMessage,
  CreditAdjustmentView,
  LedgerAccountView,
  LedgerEntryView,
  LedgerExplorerView,
  LedgerKeysetCursor,
  LedgerTransactionView,
  OracleCallOptions,
  PendingInvitationItem,
  ProposalDetailView,
  ProposalLineView,
  ProposalStatus,
  SharedProposalView,
  SystemAccessLogEntry,
  TenantRole,
  TenantSystemOverview,
  UserWorkspaceItem,
  UserWorkspacesView,
  WebhookEventView,
  WithMetrics,
} from "@pgcanon/example-anti-todo";
import {
  assertCanonicalPgInstant,
  type PgInstant,
  parsePgBigInt,
  type ReadResult,
} from "@pgcanon/kernel";
import { and, asc, desc, eq, inArray, isNull, lte, sql } from "drizzle-orm";
import type pg from "pg";
import { withDrizzleRead } from "./envelope.js";
import {
  creditAdjustments,
  exportBatches,
  exportBatchItems,
  ledgerAccounts,
  ledgerEntries,
  ledgerTransactions,
  outboxMessages,
  proposalLines,
  proposals,
  systemAccessLog,
  tenantInvitations,
  tenantMembers,
  tenants,
  users,
  webhookEvents,
} from "./schema.js";

function toInstant(raw: unknown, label: string): PgInstant {
  return assertCanonicalPgInstant(String(raw ?? ""), label);
}

function toBigInt(raw: unknown, label: string): bigint {
  return typeof raw === "bigint" ? raw : parsePgBigInt(String(raw ?? "0"), label);
}

export async function drizzleR1ProposalDetail(
  webPool: pg.Pool,
  input: {
    readonly tenantId: string;
    readonly userId: string;
    readonly proposalId: string;
  },
): Promise<ReadResult<ProposalDetailView> & WithMetrics> {
  return await withDrizzleRead(webPool, { isolation: "REPEATABLE READ" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly actor_role: string }>(
      "SELECT actor_role FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.userId],
    );
    const actorRole = entry.rows[0]?.actor_role;
    if (actorRole === undefined) return { status: "failed", reason: { kind: "NotFound" } };
    const canSeeMargin = actorRole === "owner" || actorRole === "member";

    ctx.countBodyQuery();
    const propRows = await ctx.db
      .select({
        id: proposals.id,
        tenantId: proposals.tenantId,
        customerCode: proposals.customerCode,
        title: proposals.title,
        notes: proposals.notes,
        status: proposals.status,
        version: proposals.version,
        totalMinor: proposals.totalMinor,
        creditedMinor: proposals.creditedMinor,
        createdAt: sql<string>`app.canonical_instant(${proposals.createdAt})`,
        updatedAt: sql<string>`app.canonical_instant(${proposals.updatedAt})`,
      })
      .from(proposals)
      .where(and(eq(proposals.tenantId, input.tenantId), eq(proposals.id, input.proposalId)))
      .limit(1);

    const p = propRows[0];
    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const lineRows = await ctx.db
      .select({
        id: proposalLines.id,
        position: proposalLines.position,
        description: proposalLines.description,
        qtyFixed4: proposalLines.qtyFixed4,
        unitPriceMinor: proposalLines.unitPriceMinor,
        lineTotalMinor: proposalLines.lineTotalMinor,
        internalCostMinor: sql<
          string | null
        >`CASE WHEN ${canSeeMargin} THEN ${proposalLines.internalCostMinor}::text ELSE NULL END`,
        marginNotes: sql<
          string | null
        >`CASE WHEN ${canSeeMargin} THEN ${proposalLines.marginNotes} ELSE NULL END`,
        createdAt: sql<string>`app.canonical_instant(${proposalLines.createdAt})`,
      })
      .from(proposalLines)
      .where(
        and(
          eq(proposalLines.tenantId, input.tenantId),
          eq(proposalLines.proposalId, input.proposalId),
        ),
      )
      .orderBy(asc(proposalLines.position), asc(proposalLines.id));

    ctx.countBodyQuery();
    const creditRows = await ctx.db
      .select({
        id: creditAdjustments.id,
        amountMinor: creditAdjustments.amountMinor,
        reason: creditAdjustments.reason,
        supersedesId: creditAdjustments.supersedesId,
        createdAt: sql<string>`app.canonical_instant(${creditAdjustments.createdAt})`,
        batchId: exportBatches.id,
        batchCode: exportBatches.batchCode,
        sealedAt: sql<
          string | null
        >`CASE WHEN ${exportBatches.sealedAt} IS NULL THEN NULL ELSE app.canonical_instant(${exportBatches.sealedAt}) END`,
      })
      .from(creditAdjustments)
      .leftJoin(
        exportBatchItems,
        and(
          eq(exportBatchItems.tenantId, creditAdjustments.tenantId),
          eq(exportBatchItems.creditAdjustmentId, creditAdjustments.id),
        ),
      )
      .leftJoin(
        exportBatches,
        and(
          eq(exportBatches.tenantId, exportBatchItems.tenantId),
          eq(exportBatches.id, exportBatchItems.exportBatchId),
        ),
      )
      .where(
        and(
          eq(creditAdjustments.tenantId, input.tenantId),
          eq(creditAdjustments.proposalId, input.proposalId),
        ),
      )
      .orderBy(asc(creditAdjustments.createdAt), asc(creditAdjustments.id));

    const supersededIds = new Set(
      creditRows.map((c) => c.supersedesId).filter((s): s is string => s !== null),
    );
    let activeSum = 0n;
    const credits: CreditAdjustmentView[] = creditRows.map((c) => {
      const amt = toBigInt(c.amountMinor, "amountMinor");
      if (!supersededIds.has(c.id)) activeSum += amt;
      return {
        id: c.id,
        amountMinor: amt,
        reason: c.reason,
        supersedesId: c.supersedesId,
        createdAt: toInstant(c.createdAt, "createdAt"),
        exportBatch:
          c.batchId !== null && c.batchCode !== null
            ? {
                batchId: c.batchId,
                batchCode: c.batchCode,
                sealedAt: c.sealedAt === null ? null : toInstant(c.sealedAt, "sealedAt"),
              }
            : null,
      };
    });

    const lines: ProposalLineView[] = lineRows.map((l) => ({
      id: l.id,
      position: Number(l.position),
      description: l.description,
      qtyFixed4: toBigInt(l.qtyFixed4, "qtyFixed4"),
      unitPriceMinor: toBigInt(l.unitPriceMinor, "unitPriceMinor"),
      lineTotalMinor: toBigInt(l.lineTotalMinor, "lineTotalMinor"),
      internalCostMinor:
        l.internalCostMinor === null ? null : toBigInt(l.internalCostMinor, "internalCostMinor"),
      marginNotes: l.marginNotes,
      createdAt: toInstant(l.createdAt, "line.createdAt"),
    }));

    return {
      status: "ok",
      value: {
        id: p.id,
        tenantId: p.tenantId,
        customerCode: p.customerCode,
        title: p.title,
        notes: p.notes,
        status: p.status as ProposalStatus,
        version: Number(p.version),
        totalMinor: toBigInt(p.totalMinor, "totalMinor"),
        creditedMinor: toBigInt(p.creditedMinor, "creditedMinor"),
        activeCreditsSumMinor: activeSum,
        createdAt: toInstant(p.createdAt, "createdAt"),
        updatedAt: toInstant(p.updatedAt, "updatedAt"),
        lines,
        creditAdjustments: credits,
      },
    };
  });
}

export async function drizzleR2SharedProposal(
  webPool: pg.Pool,
  input: { readonly token: string },
): Promise<ReadResult<SharedProposalView> & WithMetrics> {
  return await withDrizzleRead(webPool, { isolation: "REPEATABLE READ" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{
      readonly tenant_id: string;
      readonly proposal_id: string;
    }>("SELECT tenant_id::text, proposal_id::text FROM app.enter_share_token($1::text)", [
      input.token,
    ]);
    const e = entry.rows[0];
    if (e === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const propRows = await ctx.db
      .select({
        id: proposals.id,
        customerCode: proposals.customerCode,
        title: proposals.title,
        notes: proposals.notes,
        status: proposals.status,
        totalMinor: proposals.totalMinor,
        creditedMinor: proposals.creditedMinor,
        updatedAt: sql<string>`app.canonical_instant(${proposals.updatedAt})`,
      })
      .from(proposals)
      .where(and(eq(proposals.tenantId, e.tenant_id), eq(proposals.id, e.proposal_id)))
      .limit(1);

    const p = propRows[0];
    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const lineRows = await ctx.db
      .select({
        id: proposalLines.id,
        position: proposalLines.position,
        description: proposalLines.description,
        qtyFixed4: proposalLines.qtyFixed4,
        unitPriceMinor: proposalLines.unitPriceMinor,
        lineTotalMinor: proposalLines.lineTotalMinor,
      })
      .from(proposalLines)
      .where(
        and(eq(proposalLines.tenantId, e.tenant_id), eq(proposalLines.proposalId, e.proposal_id)),
      )
      .orderBy(asc(proposalLines.position), asc(proposalLines.id));

    return {
      status: "ok",
      value: {
        id: p.id,
        customerCode: p.customerCode,
        title: p.title,
        notes: p.notes,
        status: p.status as ProposalStatus,
        totalMinor: toBigInt(p.totalMinor, "totalMinor"),
        creditedMinor: toBigInt(p.creditedMinor, "creditedMinor"),
        updatedAt: toInstant(p.updatedAt, "updatedAt"),
        lines: lineRows.map((l) => ({
          id: l.id,
          position: Number(l.position),
          description: l.description,
          qtyFixed4: toBigInt(l.qtyFixed4, "qtyFixed4"),
          unitPriceMinor: toBigInt(l.unitPriceMinor, "unitPriceMinor"),
          lineTotalMinor: toBigInt(l.lineTotalMinor, "lineTotalMinor"),
        })),
      },
    };
  });
}

export async function drizzleR3UserWorkspaces(
  webPool: pg.Pool,
  input: { readonly userId: string },
): Promise<ReadResult<UserWorkspacesView> & WithMetrics> {
  return await withDrizzleRead(webPool, { isolation: "REPEATABLE READ" }, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_user($1::uuid)", [input.userId]);

    ctx.countBodyQuery();
    const uRows = await ctx.db
      .select({ id: users.id, email: users.email, name: users.name })
      .from(users)
      .where(eq(users.id, input.userId))
      .limit(1);
    const user = uRows[0];
    if (user === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const wsRows = await ctx.db
      .select({
        tenantId: tenantMembers.tenantId,
        tenantName: tenants.name,
        role: tenantMembers.role,
        joinedAt: sql<string>`app.canonical_instant(${tenantMembers.createdAt})`,
      })
      .from(tenantMembers)
      .innerJoin(tenants, eq(tenants.id, tenantMembers.tenantId))
      .where(eq(tenantMembers.userId, input.userId))
      .orderBy(sql`${tenants.name} COLLATE "C" ASC`, asc(tenantMembers.tenantId));

    ctx.countBodyQuery();
    const invRows = await ctx.db
      .select({
        invitationId: tenantInvitations.id,
        tenantId: tenantInvitations.tenantId,
        tenantName: tenants.name,
        role: tenantInvitations.role,
        expiresAt: sql<string>`app.canonical_instant(${tenantInvitations.expiresAt})`,
      })
      .from(tenantInvitations)
      .innerJoin(tenants, eq(tenants.id, tenantInvitations.tenantId))
      .where(
        and(
          sql`lower(${tenantInvitations.email}) = lower(${user.email})`,
          eq(tenantInvitations.status, "pending"),
          sql`${tenantInvitations.expiresAt} > pg_catalog.now()`,
        ),
      )
      .orderBy(asc(tenantInvitations.expiresAt), asc(tenantInvitations.id));

    return {
      status: "ok",
      value: {
        user: { id: user.id, email: user.email, name: user.name },
        workspaces: wsRows.map(
          (w): UserWorkspaceItem => ({
            tenantId: w.tenantId,
            tenantName: w.tenantName,
            role: w.role as TenantRole,
            joinedAt: toInstant(w.joinedAt, "joinedAt"),
          }),
        ),
        pendingInvitations: invRows.map(
          (i): PendingInvitationItem => ({
            invitationId: i.invitationId,
            tenantId: i.tenantId,
            tenantName: i.tenantName,
            role: i.role as TenantRole,
            expiresAt: toInstant(i.expiresAt, "expiresAt"),
          }),
        ),
      },
    };
  });
}

export async function drizzleR4ExploreLedger(
  webPool: pg.Pool,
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
  return await withDrizzleRead(webPool, { isolation: "REPEATABLE READ" }, async (ctx) => {
    await ctx.envelopeQuery(
      "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.userId],
    );

    const acctConds = [eq(ledgerAccounts.tenantId, input.tenantId)];
    if (input.includeArchivedAccounts !== true) {
      acctConds.push(isNull(ledgerAccounts.archivedAt));
    }
    if (input.currency !== undefined) {
      acctConds.push(eq(ledgerAccounts.currency, input.currency));
    }

    ctx.countBodyQuery();
    const acctRows = await ctx.db
      .select({
        id: ledgerAccounts.id,
        code: ledgerAccounts.code,
        name: ledgerAccounts.name,
        type: ledgerAccounts.type,
        currency: ledgerAccounts.currency,
        archivedAt: sql<
          string | null
        >`CASE WHEN ${ledgerAccounts.archivedAt} IS NULL THEN NULL ELSE app.canonical_instant(${ledgerAccounts.archivedAt}) END`,
      })
      .from(ledgerAccounts)
      .where(and(...acctConds))
      .orderBy(sql`${ledgerAccounts.code} COLLATE "C" ASC`, asc(ledgerAccounts.id));

    const txConds = [eq(ledgerTransactions.tenantId, input.tenantId)];
    if (input.searchQuery !== undefined && input.searchQuery.trim() !== "") {
      txConds.push(
        sql`${ledgerTransactions.id} = ANY(ARRAY(SELECT id FROM app.search_ledger_transaction_ids(${input.searchQuery.trim()}::text, 500::int)))`,
      );
    }
    if (input.accountId !== undefined || input.currency !== undefined) {
      const subConds = [
        sql`le.tenant_id = ${ledgerTransactions.tenantId}`,
        sql`le.transaction_id = ${ledgerTransactions.id}`,
      ];
      if (input.accountId !== undefined)
        subConds.push(sql`le.account_id = ${input.accountId}::uuid`);
      if (input.currency !== undefined) subConds.push(sql`le.currency = ${input.currency}::text`);
      txConds.push(
        sql`EXISTS (SELECT 1 FROM public.ledger_entries le WHERE ${sql.join(subConds, sql` AND `)})`,
      );
    }
    if (input.cursor !== undefined) {
      txConds.push(
        sql`(${ledgerTransactions.createdAt}, ${ledgerTransactions.id}) < (${input.cursor.createdAt}::timestamptz, ${input.cursor.id}::uuid)`,
      );
    }

    ctx.countBodyQuery();
    const txRows = await ctx.db
      .select({
        id: ledgerTransactions.id,
        description: ledgerTransactions.description,
        externalRef: ledgerTransactions.externalRef,
        entryCount: ledgerTransactions.entryCount,
        reversesTxId: ledgerTransactions.reversesTxId,
        createdAt: sql<string>`app.canonical_instant(${ledgerTransactions.createdAt})`,
      })
      .from(ledgerTransactions)
      .where(and(...txConds))
      .orderBy(desc(ledgerTransactions.createdAt), desc(ledgerTransactions.id))
      .limit(input.limit + 1);

    const hasMore = txRows.length > input.limit;
    const pageRows = hasMore ? txRows.slice(0, input.limit) : txRows;
    const txIds = pageRows.map((t) => t.id);

    const entriesByTx = new Map<string, LedgerEntryView[]>();
    if (txIds.length > 0) {
      ctx.countBodyQuery();
      const entRows = await ctx.db
        .select({
          id: ledgerEntries.id,
          transactionId: ledgerEntries.transactionId,
          accountId: ledgerEntries.accountId,
          accountCode: ledgerAccounts.code,
          accountName: ledgerAccounts.name,
          accountArchivedAt: sql<
            string | null
          >`CASE WHEN ${ledgerAccounts.archivedAt} IS NULL THEN NULL ELSE app.canonical_instant(${ledgerAccounts.archivedAt}) END`,
          amountMinor: ledgerEntries.amountMinor,
          currency: ledgerEntries.currency,
        })
        .from(ledgerEntries)
        .innerJoin(
          ledgerAccounts,
          and(
            eq(ledgerAccounts.tenantId, ledgerEntries.tenantId),
            eq(ledgerAccounts.id, ledgerEntries.accountId),
          ),
        )
        .where(
          and(
            eq(ledgerEntries.tenantId, input.tenantId),
            inArray(ledgerEntries.transactionId, txIds),
          ),
        )
        .orderBy(asc(ledgerEntries.id));

      for (const e of entRows) {
        const list = entriesByTx.get(e.transactionId) ?? [];
        list.push({
          id: e.id,
          accountId: e.accountId,
          accountCode: e.accountCode,
          accountName: e.accountName,
          accountArchivedAt:
            e.accountArchivedAt === null ? null : toInstant(e.accountArchivedAt, "archivedAt"),
          amountMinor: toBigInt(e.amountMinor, "amountMinor"),
          currency: e.currency,
        });
        entriesByTx.set(e.transactionId, list);
      }
    }

    const transactions: LedgerTransactionView[] = pageRows.map((t) => ({
      id: t.id,
      description: t.description,
      externalRef: t.externalRef,
      entryCount: Number(t.entryCount),
      reversesTxId: t.reversesTxId,
      createdAt: toInstant(t.createdAt, "tx.createdAt"),
      entries: entriesByTx.get(t.id) ?? [],
    }));
    const last = transactions[transactions.length - 1];

    return {
      status: "ok",
      value: {
        accounts: acctRows.map(
          (a): LedgerAccountView => ({
            id: a.id,
            code: a.code,
            name: a.name,
            type: a.type as AccountType,
            currency: a.currency,
            archivedAt: a.archivedAt === null ? null : toInstant(a.archivedAt, "archivedAt"),
          }),
        ),
        transactions,
        nextCursor:
          hasMore && last !== undefined ? { createdAt: last.createdAt, id: last.id } : null,
      },
    };
  });
}

export async function drizzleR5ListRecentWebhooks(
  workerPool: pg.Pool,
  input: { readonly actor: string; readonly provider?: string; readonly limit: number },
): Promise<ReadResult<readonly WebhookEventView[]> & WithMetrics> {
  return await withDrizzleRead(workerPool, {}, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
    ctx.countBodyQuery();
    const rows = await ctx.db
      .select({
        id: webhookEvents.id,
        provider: webhookEvents.provider,
        eventId: webhookEvents.eventId,
        payloadJson: sql<string>`${webhookEvents.payloadJson}::text`,
        receivedAt: sql<string>`app.canonical_instant(${webhookEvents.receivedAt})`,
      })
      .from(webhookEvents)
      .where(input.provider !== undefined ? eq(webhookEvents.provider, input.provider) : undefined)
      .orderBy(desc(webhookEvents.receivedAt), desc(webhookEvents.id))
      .limit(input.limit);

    return {
      status: "ok",
      value: rows.map((r) => ({
        id: r.id,
        provider: r.provider,
        eventId: r.eventId,
        payload: JSON.parse(r.payloadJson) as unknown,
        receivedAt: toInstant(r.receivedAt, "receivedAt"),
      })),
    };
  });
}

export async function drizzleR5TenantSystemOverview(
  workerPool: pg.Pool,
  input: { readonly tenantId: string; readonly actor: string; readonly reason: string },
): Promise<ReadResult<TenantSystemOverview> & WithMetrics> {
  return await withDrizzleRead(workerPool, { accessMode: "READ WRITE" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly audit_id: string }>(
      "SELECT audit_id::text FROM app.enter_tenant_system($1::uuid, $2::text, $3::text)",
      [input.tenantId, input.actor, input.reason],
    );
    const auditId = entry.rows[0]?.audit_id;
    if (auditId === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const tRows = await ctx.db
      .select({
        id: tenants.id,
        name: tenants.name,
        ownerCount: tenants.ownerCount,
      })
      .from(tenants)
      .where(eq(tenants.id, input.tenantId))
      .limit(1);
    const t = tRows[0];
    if (t === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const mCountRows = await ctx.db
      .select({ cnt: sql<string>`pg_catalog.count(*)::text` })
      .from(tenantMembers)
      .where(eq(tenantMembers.tenantId, input.tenantId));

    ctx.countBodyQuery();
    const logRows = await ctx.db
      .select({
        id: systemAccessLog.id,
        actor: systemAccessLog.actor,
        reason: systemAccessLog.reason,
        enteredAt: sql<string>`app.canonical_instant(${systemAccessLog.enteredAt})`,
      })
      .from(systemAccessLog)
      .where(eq(systemAccessLog.tenantId, input.tenantId))
      .orderBy(desc(systemAccessLog.enteredAt), desc(systemAccessLog.id))
      .limit(10);

    return {
      status: "ok",
      value: {
        auditId,
        tenantId: t.id,
        tenantName: t.name,
        ownerCount: Number(t.ownerCount),
        memberCount: Number.parseInt(mCountRows[0]?.cnt ?? "0", 10),
        recentAuditEntries: logRows.map(
          (l): SystemAccessLogEntry => ({
            id: l.id,
            actor: l.actor,
            reason: l.reason,
            enteredAt: toInstant(l.enteredAt, "enteredAt"),
          }),
        ),
      },
    };
  });
}

export async function drizzleR5ClaimOutbox(
  workerPool: pg.Pool,
  input: { readonly actor: string; readonly limit: number; readonly leaseSeconds: number },
  opts?: OracleCallOptions,
): Promise<ReadResult<readonly ClaimedOutboxMessage[]> & WithMetrics> {
  return await withDrizzleRead(workerPool, { accessMode: "READ WRITE" }, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
    await opts?.testHooks?.afterEntry?.({ getBackendPid: ctx.getBackendPid });

    // Drizzle lacks FOR NO KEY UPDATE SKIP LOCKED CTE UPDATE, so drop cleanly to SQL.
    const res = await ctx.bodyQuery<{
      readonly tenant_id: string;
      readonly id: string;
      readonly topic: string;
      readonly payload_json: string;
      readonly status: ClaimedOutboxMessage["status"];
      readonly attempts: string;
      readonly available_at: string;
      readonly created_at: string;
    }>(
      `WITH claimed AS (
         SELECT tenant_id, id
           FROM public.outbox_messages
          WHERE status = 'pending' AND available_at <= pg_catalog.now()
          ORDER BY available_at ASC, id ASC
          LIMIT $1::int
            FOR NO KEY UPDATE SKIP LOCKED
       )
       UPDATE public.outbox_messages o
          SET status = 'processing',
              attempts = o.attempts + 1,
              available_at = pg_catalog.now() + pg_catalog.make_interval(secs => $2::double precision)
         FROM claimed c
        WHERE o.tenant_id = c.tenant_id AND o.id = c.id
       RETURNING o.tenant_id::text, o.id::text, o.topic, o.payload_json::text,
                 o.status, o.attempts::text,
                 app.canonical_instant(o.available_at) AS available_at,
                 app.canonical_instant(o.created_at) AS created_at`,
      [input.limit, input.leaseSeconds],
    );
    void lte;
    void outboxMessages;

    return {
      status: "ok",
      value: res.rows.map((r) => ({
        tenantId: r.tenant_id,
        id: r.id,
        topic: r.topic,
        payload: JSON.parse(r.payload_json) as unknown,
        status: r.status,
        attempts: Number.parseInt(r.attempts, 10),
        availableAt: toInstant(r.available_at, "availableAt"),
        createdAt: toInstant(r.created_at, "createdAt"),
      })),
    };
  });
}
