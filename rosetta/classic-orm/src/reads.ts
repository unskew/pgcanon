/**
 * Core invariant: Idiomatic TypeORM `R1–R5` read queries using
 * `EntityManager.createQueryBuilder()` (explicitly projecting
 * `app.canonical_instant(...)` to avoid TypeORM's JS `Date` microsecond loss
 * and manually applying role masks for `visibleTo`-gated margin columns).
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
import type { DataSource } from "typeorm";
import {
  CreditAdjustmentEntity,
  LedgerAccountEntity,
  LedgerEntryEntity,
  LedgerTransactionEntity,
  ProposalEntity,
  ProposalLineEntity,
  SystemAccessLogEntity,
  TenantEntity,
  TenantInvitationEntity,
  TenantMemberEntity,
  UserEntity,
  WebhookEventEntity,
} from "./entities.js";
import { withOrmRead } from "./envelope.js";

function toInstant(raw: unknown, label: string): PgInstant {
  return assertCanonicalPgInstant(String(raw ?? ""), label);
}

function toBigInt(raw: unknown, label: string): bigint {
  return typeof raw === "bigint" ? raw : parsePgBigInt(String(raw ?? "0"), label);
}

export async function ormR1ProposalDetail(
  webDs: DataSource,
  input: { readonly tenantId: string; readonly userId: string; readonly proposalId: string },
): Promise<ReadResult<ProposalDetailView> & WithMetrics> {
  return await withOrmRead(webDs, { isolation: "REPEATABLE READ" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly actor_role: string }>(
      "SELECT actor_role FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.userId],
    );
    const role = entry[0]?.actor_role;
    if (role === undefined) return { status: "failed", reason: { kind: "NotFound" } };
    const canSeeMargin = role === "owner" || role === "member";

    ctx.countBodyQuery();
    const p = await ctx.manager
      .createQueryBuilder(ProposalEntity, "p")
      .select([
        'p.id::text AS "id"',
        'p.tenant_id::text AS "tenantId"',
        'p.customer_code AS "customerCode"',
        'p.title AS "title"',
        'p.notes AS "notes"',
        'p.status AS "status"',
        'p.version AS "version"',
        'p.total_minor::text AS "totalMinor"',
        'p.credited_minor::text AS "creditedMinor"',
        'app.canonical_instant(p.created_at) AS "createdAt"',
        'app.canonical_instant(p.updated_at) AS "updatedAt"',
      ])
      .where("p.tenant_id = :tenantId AND p.id = :proposalId", {
        tenantId: input.tenantId,
        proposalId: input.proposalId,
      })
      .getRawOne<Record<string, unknown>>();

    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const rawLines = await ctx.manager
      .createQueryBuilder(ProposalLineEntity, "pl")
      .select([
        'pl.id::text AS "id"',
        'pl.position AS "position"',
        'pl.description AS "description"',
        'pl.qty_fixed4::text AS "qtyFixed4"',
        'pl.unit_price_minor::text AS "unitPriceMinor"',
        'pl.line_total_minor::text AS "lineTotalMinor"',
        'CASE WHEN :canSeeMargin THEN pl.internal_cost_minor::text ELSE NULL END AS "internalCostMinor"',
        'CASE WHEN :canSeeMargin THEN pl.margin_notes ELSE NULL END AS "marginNotes"',
        'app.canonical_instant(pl.created_at) AS "createdAt"',
      ])
      .setParameter("canSeeMargin", canSeeMargin)
      .where("pl.tenant_id = :tenantId AND pl.proposal_id = :proposalId", {
        tenantId: input.tenantId,
        proposalId: input.proposalId,
      })
      .orderBy("pl.position", "ASC")
      .addOrderBy("pl.id", "ASC")
      .getRawMany<Record<string, unknown>>();

    ctx.countBodyQuery();
    const rawCredits = await ctx.manager
      .createQueryBuilder(CreditAdjustmentEntity, "ca")
      .leftJoin(
        "export_batch_items",
        "ebi",
        "ebi.tenant_id = ca.tenant_id AND ebi.credit_adjustment_id = ca.id",
      )
      .leftJoin(
        "export_batches",
        "eb",
        "eb.tenant_id = ebi.tenant_id AND eb.id = ebi.export_batch_id",
      )
      .select([
        'ca.id::text AS "id"',
        'ca.amount_minor::text AS "amountMinor"',
        'ca.reason AS "reason"',
        'ca.supersedes_id::text AS "supersedesId"',
        'app.canonical_instant(ca.created_at) AS "createdAt"',
        'eb.id::text AS "batchId"',
        'eb.batch_code AS "batchCode"',
        'CASE WHEN eb.sealed_at IS NULL THEN NULL ELSE app.canonical_instant(eb.sealed_at) END AS "sealedAt"',
      ])
      .where("ca.tenant_id = :tenantId AND ca.proposal_id = :proposalId", {
        tenantId: input.tenantId,
        proposalId: input.proposalId,
      })
      .orderBy("ca.created_at", "ASC")
      .addOrderBy("ca.id", "ASC")
      .getRawMany<Record<string, unknown>>();

    const superseded = new Set(
      rawCredits.map((c) => c["supersedesId"]).filter((s): s is string => typeof s === "string"),
    );
    let activeSum = 0n;
    const creditAdjustments: CreditAdjustmentView[] = rawCredits.map((c) => {
      const id = String(c["id"]);
      const amt = toBigInt(c["amountMinor"], "amountMinor");
      if (!superseded.has(id)) activeSum += amt;
      return {
        id,
        amountMinor: amt,
        reason: String(c["reason"]),
        supersedesId: (c["supersedesId"] as string | null) ?? null,
        createdAt: toInstant(c["createdAt"], "createdAt"),
        exportBatch:
          c["batchId"] !== null && c["batchId"] !== undefined
            ? {
                batchId: String(c["batchId"]),
                batchCode: String(c["batchCode"]),
                sealedAt:
                  c["sealedAt"] === null || c["sealedAt"] === undefined
                    ? null
                    : toInstant(c["sealedAt"], "sealedAt"),
              }
            : null,
      };
    });

    const lines: ProposalLineView[] = rawLines.map((l) => ({
      id: String(l["id"]),
      position: Number(l["position"]),
      description: String(l["description"]),
      qtyFixed4: toBigInt(l["qtyFixed4"], "qtyFixed4"),
      unitPriceMinor: toBigInt(l["unitPriceMinor"], "unitPriceMinor"),
      lineTotalMinor: toBigInt(l["lineTotalMinor"], "lineTotalMinor"),
      internalCostMinor:
        l["internalCostMinor"] === null || l["internalCostMinor"] === undefined
          ? null
          : toBigInt(l["internalCostMinor"], "internalCostMinor"),
      marginNotes: (l["marginNotes"] as string | null) ?? null,
      createdAt: toInstant(l["createdAt"], "line.createdAt"),
    }));

    return {
      status: "ok",
      value: {
        id: String(p["id"]),
        tenantId: String(p["tenantId"]),
        customerCode: String(p["customerCode"]),
        title: String(p["title"]),
        notes: (p["notes"] as string | null) ?? null,
        status: String(p["status"]) as ProposalStatus,
        version: Number(p["version"]),
        totalMinor: toBigInt(p["totalMinor"], "totalMinor"),
        creditedMinor: toBigInt(p["creditedMinor"], "creditedMinor"),
        activeCreditsSumMinor: activeSum,
        createdAt: toInstant(p["createdAt"], "createdAt"),
        updatedAt: toInstant(p["updatedAt"], "updatedAt"),
        lines,
        creditAdjustments,
      },
    };
  });
}

export async function ormR2SharedProposal(
  webDs: DataSource,
  input: { readonly token: string },
): Promise<ReadResult<SharedProposalView> & WithMetrics> {
  return await withOrmRead(webDs, { isolation: "REPEATABLE READ" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{
      readonly tenant_id: string;
      readonly proposal_id: string;
    }>("SELECT tenant_id::text, proposal_id::text FROM app.enter_share_token($1::text)", [
      input.token,
    ]);
    const e = entry[0];
    if (e === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const p = await ctx.manager
      .createQueryBuilder(ProposalEntity, "p")
      .select([
        'p.id::text AS "id"',
        'p.customer_code AS "customerCode"',
        'p.title AS "title"',
        'p.notes AS "notes"',
        'p.status AS "status"',
        'p.total_minor::text AS "totalMinor"',
        'p.credited_minor::text AS "creditedMinor"',
        'app.canonical_instant(p.updated_at) AS "updatedAt"',
      ])
      .where("p.tenant_id = :tenantId AND p.id = :proposalId", {
        tenantId: e.tenant_id,
        proposalId: e.proposal_id,
      })
      .getRawOne<Record<string, unknown>>();
    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const rawLines = await ctx.manager
      .createQueryBuilder(ProposalLineEntity, "pl")
      .select([
        'pl.id::text AS "id"',
        'pl.position AS "position"',
        'pl.description AS "description"',
        'pl.qty_fixed4::text AS "qtyFixed4"',
        'pl.unit_price_minor::text AS "unitPriceMinor"',
        'pl.line_total_minor::text AS "lineTotalMinor"',
      ])
      .where("pl.tenant_id = :tenantId AND pl.proposal_id = :proposalId", {
        tenantId: e.tenant_id,
        proposalId: e.proposal_id,
      })
      .orderBy("pl.position", "ASC")
      .addOrderBy("pl.id", "ASC")
      .getRawMany<Record<string, unknown>>();

    return {
      status: "ok",
      value: {
        id: String(p["id"]),
        customerCode: String(p["customerCode"]),
        title: String(p["title"]),
        notes: (p["notes"] as string | null) ?? null,
        status: String(p["status"]) as ProposalStatus,
        totalMinor: toBigInt(p["totalMinor"], "totalMinor"),
        creditedMinor: toBigInt(p["creditedMinor"], "creditedMinor"),
        updatedAt: toInstant(p["updatedAt"], "updatedAt"),
        lines: rawLines.map((l) => ({
          id: String(l["id"]),
          position: Number(l["position"]),
          description: String(l["description"]),
          qtyFixed4: toBigInt(l["qtyFixed4"], "qtyFixed4"),
          unitPriceMinor: toBigInt(l["unitPriceMinor"], "unitPriceMinor"),
          lineTotalMinor: toBigInt(l["lineTotalMinor"], "lineTotalMinor"),
        })),
      },
    };
  });
}

export async function ormR3UserWorkspaces(
  webDs: DataSource,
  input: { readonly userId: string },
): Promise<ReadResult<UserWorkspacesView> & WithMetrics> {
  return await withOrmRead(webDs, { isolation: "REPEATABLE READ" }, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_user($1::uuid)", [input.userId]);

    ctx.countBodyQuery();
    const u = await ctx.manager
      .createQueryBuilder(UserEntity, "u")
      .select(['u.id::text AS "id"', 'u.email AS "email"', 'u.name AS "name"'])
      .where("u.id = :userId", { userId: input.userId })
      .getRawOne<Record<string, unknown>>();
    if (u === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const ws = await ctx.manager
      .createQueryBuilder(TenantMemberEntity, "tm")
      .innerJoin("tenants", "t", "t.id = tm.tenant_id")
      .select([
        'tm.tenant_id::text AS "tenantId"',
        't.name AS "tenantName"',
        'tm.role AS "role"',
        'app.canonical_instant(tm.created_at) AS "joinedAt"',
      ])
      .where("tm.user_id = :userId", { userId: input.userId })
      .orderBy('t.name COLLATE "C"', "ASC")
      .addOrderBy("tm.tenant_id", "ASC")
      .getRawMany<Record<string, unknown>>();

    ctx.countBodyQuery();
    const invs = await ctx.manager
      .createQueryBuilder(TenantInvitationEntity, "ti")
      .innerJoin("tenants", "t", "t.id = ti.tenant_id")
      .select([
        'ti.id::text AS "invitationId"',
        'ti.tenant_id::text AS "tenantId"',
        't.name AS "tenantName"',
        'ti.role AS "role"',
        'app.canonical_instant(ti.expires_at) AS "expiresAt"',
      ])
      .where(
        "lower(ti.email) = lower(:email) AND ti.status = 'pending' AND ti.expires_at > pg_catalog.now()",
        { email: String(u["email"]) },
      )
      .orderBy("ti.expires_at", "ASC")
      .addOrderBy("ti.id", "ASC")
      .getRawMany<Record<string, unknown>>();

    return {
      status: "ok",
      value: {
        user: { id: String(u["id"]), email: String(u["email"]), name: String(u["name"]) },
        workspaces: ws.map(
          (w): UserWorkspaceItem => ({
            tenantId: String(w["tenantId"]),
            tenantName: String(w["tenantName"]),
            role: String(w["role"]) as TenantRole,
            joinedAt: toInstant(w["joinedAt"], "joinedAt"),
          }),
        ),
        pendingInvitations: invs.map(
          (i): PendingInvitationItem => ({
            invitationId: String(i["invitationId"]),
            tenantId: String(i["tenantId"]),
            tenantName: String(i["tenantName"]),
            role: String(i["role"]) as TenantRole,
            expiresAt: toInstant(i["expiresAt"], "expiresAt"),
          }),
        ),
      },
    };
  });
}

export async function ormR4ExploreLedger(
  webDs: DataSource,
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
  return await withOrmRead(webDs, { isolation: "REPEATABLE READ" }, async (ctx) => {
    await ctx.envelopeQuery(
      "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
      [input.tenantId, input.userId],
    );

    const acctQb = ctx.manager
      .createQueryBuilder(LedgerAccountEntity, "la")
      .select([
        'la.id::text AS "id"',
        'la.code AS "code"',
        'la.name AS "name"',
        'la.type AS "type"',
        'la.currency AS "currency"',
        'CASE WHEN la.archived_at IS NULL THEN NULL ELSE app.canonical_instant(la.archived_at) END AS "archivedAt"',
      ])
      .where("la.tenant_id = :tenantId", { tenantId: input.tenantId });
    if (input.includeArchivedAccounts !== true) acctQb.andWhere("la.archived_at IS NULL");
    if (input.currency !== undefined)
      acctQb.andWhere("la.currency = :currency", { currency: input.currency });
    ctx.countBodyQuery();
    const rawAccts = await acctQb
      .orderBy('la.code COLLATE "C"', "ASC")
      .addOrderBy("la.id", "ASC")
      .getRawMany<Record<string, unknown>>();

    const txQb = ctx.manager
      .createQueryBuilder(LedgerTransactionEntity, "lt")
      .select([
        'lt.id::text AS "id"',
        'lt.description AS "description"',
        'lt.external_ref AS "externalRef"',
        'lt.entry_count AS "entryCount"',
        'lt.reverses_tx_id::text AS "reversesTxId"',
        'app.canonical_instant(lt.created_at) AS "createdAt"',
      ])
      .where("lt.tenant_id = :tenantId", { tenantId: input.tenantId });

    if (input.searchQuery !== undefined && input.searchQuery.trim() !== "") {
      txQb.andWhere(
        "lt.id = ANY(ARRAY(SELECT id FROM app.search_ledger_transaction_ids(:q::text, 500::int)))",
        { q: input.searchQuery.trim() },
      );
    }
    if (input.accountId !== undefined || input.currency !== undefined) {
      const subParts = ["le.tenant_id = lt.tenant_id", "le.transaction_id = lt.id"];
      if (input.accountId !== undefined) subParts.push("le.account_id = :accountId");
      if (input.currency !== undefined) subParts.push("le.currency = :txCurrency");
      txQb.andWhere(
        `EXISTS (SELECT 1 FROM public.ledger_entries le WHERE ${subParts.join(" AND ")})`,
        {
          accountId: input.accountId,
          txCurrency: input.currency,
        },
      );
    }
    if (input.cursor !== undefined) {
      txQb.andWhere("(lt.created_at, lt.id) < (:cAt::timestamptz, :cId::uuid)", {
        cAt: input.cursor.createdAt,
        cId: input.cursor.id,
      });
    }

    ctx.countBodyQuery();
    const rawTxs = await txQb
      .orderBy("lt.created_at", "DESC")
      .addOrderBy("lt.id", "DESC")
      .limit(input.limit + 1)
      .getRawMany<Record<string, unknown>>();

    const hasMore = rawTxs.length > input.limit;
    const pageRows = hasMore ? rawTxs.slice(0, input.limit) : rawTxs;
    const txIds = pageRows.map((t) => String(t["id"]));

    const entriesByTx = new Map<string, LedgerEntryView[]>();
    if (txIds.length > 0) {
      ctx.countBodyQuery();
      const rawEntries = await ctx.manager
        .createQueryBuilder(LedgerEntryEntity, "le")
        .innerJoin("ledger_accounts", "la", "la.tenant_id = le.tenant_id AND la.id = le.account_id")
        .select([
          'le.id::text AS "id"',
          'le.transaction_id::text AS "transactionId"',
          'le.account_id::text AS "accountId"',
          'la.code AS "accountCode"',
          'la.name AS "accountName"',
          'CASE WHEN la.archived_at IS NULL THEN NULL ELSE app.canonical_instant(la.archived_at) END AS "accountArchivedAt"',
          'le.amount_minor::text AS "amountMinor"',
          'le.currency AS "currency"',
        ])
        .where("le.tenant_id = :tenantId AND le.transaction_id = ANY(:txIds::uuid[])", {
          tenantId: input.tenantId,
          txIds,
        })
        .orderBy("le.id", "ASC")
        .getRawMany<Record<string, unknown>>();

      for (const e of rawEntries) {
        const tid = String(e["transactionId"]);
        const arr = entriesByTx.get(tid) ?? [];
        arr.push({
          id: String(e["id"]),
          accountId: String(e["accountId"]),
          accountCode: String(e["accountCode"]),
          accountName: String(e["accountName"]),
          accountArchivedAt:
            e["accountArchivedAt"] === null || e["accountArchivedAt"] === undefined
              ? null
              : toInstant(e["accountArchivedAt"], "archivedAt"),
          amountMinor: toBigInt(e["amountMinor"], "amountMinor"),
          currency: String(e["currency"]),
        });
        entriesByTx.set(tid, arr);
      }
    }

    const transactions: LedgerTransactionView[] = pageRows.map((t) => ({
      id: String(t["id"]),
      description: String(t["description"]),
      externalRef: (t["externalRef"] as string | null) ?? null,
      entryCount: Number(t["entryCount"]),
      reversesTxId: (t["reversesTxId"] as string | null) ?? null,
      createdAt: toInstant(t["createdAt"], "tx.createdAt"),
      entries: entriesByTx.get(String(t["id"])) ?? [],
    }));
    const last = transactions[transactions.length - 1];

    return {
      status: "ok",
      value: {
        accounts: rawAccts.map(
          (a): LedgerAccountView => ({
            id: String(a["id"]),
            code: String(a["code"]),
            name: String(a["name"]),
            type: String(a["type"]) as AccountType,
            currency: String(a["currency"]),
            archivedAt:
              a["archivedAt"] === null || a["archivedAt"] === undefined
                ? null
                : toInstant(a["archivedAt"], "archivedAt"),
          }),
        ),
        transactions,
        nextCursor:
          hasMore && last !== undefined ? { createdAt: last.createdAt, id: last.id } : null,
      },
    };
  });
}

export async function ormR5ListRecentWebhooks(
  workerDs: DataSource,
  input: { readonly actor: string; readonly provider?: string; readonly limit: number },
): Promise<ReadResult<readonly WebhookEventView[]> & WithMetrics> {
  return await withOrmRead(workerDs, {}, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
    const qb = ctx.manager
      .createQueryBuilder(WebhookEventEntity, "w")
      .select([
        'w.id::text AS "id"',
        'w.provider AS "provider"',
        'w.event_id AS "eventId"',
        'w.payload_json::text AS "payloadJson"',
        'app.canonical_instant(w.received_at) AS "receivedAt"',
      ]);
    if (input.provider !== undefined)
      qb.where("w.provider = :provider", { provider: input.provider });
    ctx.countBodyQuery();
    const rows = await qb
      .orderBy("w.received_at", "DESC")
      .addOrderBy("w.id", "DESC")
      .limit(input.limit)
      .getRawMany<Record<string, unknown>>();
    return {
      status: "ok",
      value: rows.map((r) => ({
        id: String(r["id"]),
        provider: String(r["provider"]),
        eventId: String(r["eventId"]),
        payload: JSON.parse(String(r["payloadJson"])) as unknown,
        receivedAt: toInstant(r["receivedAt"], "receivedAt"),
      })),
    };
  });
}

export async function ormR5TenantSystemOverview(
  workerDs: DataSource,
  input: { readonly tenantId: string; readonly actor: string; readonly reason: string },
): Promise<ReadResult<TenantSystemOverview> & WithMetrics> {
  return await withOrmRead(workerDs, { accessMode: "READ WRITE" }, async (ctx) => {
    const entry = await ctx.envelopeQuery<{ readonly audit_id: string }>(
      "SELECT audit_id::text FROM app.enter_tenant_system($1::uuid, $2::text, $3::text)",
      [input.tenantId, input.actor, input.reason],
    );
    const auditId = entry[0]?.audit_id;
    if (auditId === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const t = await ctx.manager
      .createQueryBuilder(TenantEntity, "t")
      .select(['t.id::text AS "id"', 't.name AS "name"', 't.owner_count AS "ownerCount"'])
      .where("t.id = :tenantId", { tenantId: input.tenantId })
      .getRawOne<Record<string, unknown>>();
    if (t === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    ctx.countBodyQuery();
    const mc = await ctx.manager
      .createQueryBuilder(TenantMemberEntity, "tm")
      .select('pg_catalog.count(*)::text AS "cnt"')
      .where("tm.tenant_id = :tenantId", { tenantId: input.tenantId })
      .getRawOne<Record<string, unknown>>();

    ctx.countBodyQuery();
    const logs = await ctx.manager
      .createQueryBuilder(SystemAccessLogEntity, "l")
      .select([
        'l.id::text AS "id"',
        'l.actor AS "actor"',
        'l.reason AS "reason"',
        'app.canonical_instant(l.entered_at) AS "enteredAt"',
      ])
      .where("l.tenant_id = :tenantId", { tenantId: input.tenantId })
      .orderBy("l.entered_at", "DESC")
      .addOrderBy("l.id", "DESC")
      .limit(10)
      .getRawMany<Record<string, unknown>>();

    return {
      status: "ok",
      value: {
        auditId,
        tenantId: String(t["id"]),
        tenantName: String(t["name"]),
        ownerCount: Number(t["ownerCount"]),
        memberCount: Number.parseInt(String(mc?.["cnt"] ?? "0"), 10),
        recentAuditEntries: logs.map(
          (l): SystemAccessLogEntry => ({
            id: String(l["id"]),
            actor: String(l["actor"]),
            reason: String(l["reason"]),
            enteredAt: toInstant(l["enteredAt"], "enteredAt"),
          }),
        ),
      },
    };
  });
}

export async function ormR5ClaimOutbox(
  workerDs: DataSource,
  input: { readonly actor: string; readonly limit: number; readonly leaseSeconds: number },
  opts?: OracleCallOptions,
): Promise<ReadResult<readonly ClaimedOutboxMessage[]> & WithMetrics> {
  return await withOrmRead(workerDs, { accessMode: "READ WRITE" }, async (ctx) => {
    await ctx.envelopeQuery("SELECT * FROM app.enter_worker($1::text)", [input.actor]);
    await opts?.testHooks?.afterEntry?.({ getBackendPid: ctx.getBackendPid });
    const rawResult = await ctx.bodyQuery<unknown>(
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
    // TypeORM returns [rows[], affectedCount] for UPDATE ... RETURNING on Postgres!
    const rows = (Array.isArray(rawResult[0]) ? rawResult[0] : rawResult) as readonly {
      readonly tenant_id: string;
      readonly id: string;
      readonly topic: string;
      readonly payload_json: string;
      readonly status: ClaimedOutboxMessage["status"];
      readonly attempts: string;
      readonly available_at: string;
      readonly created_at: string;
    }[];

    return {
      status: "ok",
      value: rows.map((r) => ({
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
