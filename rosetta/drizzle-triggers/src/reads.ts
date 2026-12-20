/**
 * Core invariant: Best-case Drizzle 0.45.4 `R1–R5` read queries using the
 * Relational Query Builder (`db.query.*.findFirst/findMany` with `LATERAL` +
 * `json_agg` nested `with` graphs) wherever parity holds, with `::text` casts
 * in `extras` to avoid `JSON.parse` truncation of `bigint > 2^53 - 1`,
 * canonical `PgInstant` via `app.canonical_instant(...)`, and manual role
 * masking for `visibleTo`-gated proposal margin columns.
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
import { and, asc, desc, eq, isNull, lte, sql } from "drizzle-orm";
import type pg from "pg";
import { withDrizzleRead } from "./envelope.js";
import { ledgerAccounts, outboxMessages, webhookEvents } from "./schema.js";

function toInstant(raw: unknown, label: string): PgInstant {
  return assertCanonicalPgInstant(String(raw ?? ""), label);
}

function toBigInt(raw: unknown, label: string): bigint {
  return typeof raw === "bigint" ? raw : parsePgBigInt(String(raw ?? "0"), label);
}

function compareUtf8Bytes(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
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
    const p = await ctx.db.query.proposals.findFirst({
      where: (t, { and: rqbAnd, eq: rqbEq }) =>
        rqbAnd(rqbEq(t.tenantId, input.tenantId), rqbEq(t.id, input.proposalId)),
      columns: {
        id: true,
        tenantId: true,
        customerCode: true,
        title: true,
        notes: true,
        status: true,
        version: true,
        totalMinor: true,
        creditedMinor: true,
      },
      extras: (cols, { sql: rqbSql }) => ({
        createdAt: rqbSql<string>`app.canonical_instant(${cols.createdAt})`.as("created_at_iso"),
        updatedAt: rqbSql<string>`app.canonical_instant(${cols.updatedAt})`.as("updated_at_iso"),
      }),
      with: {
        lines: {
          columns: {
            id: true,
            position: true,
            description: true,
          },
          // Nested RQB rows travel through PostgreSQL `json_build_array` + JS `JSON.parse`,
          // which silently truncates unquoted int8 > 2^53 - 1 unless cast to `::text`.
          // Restricted `visibleTo` margin columns emit literal `NULL::text` when masked.
          extras: (cols, { sql: rqbSql }) => ({
            qtyFixed4: rqbSql<string>`${cols.qtyFixed4}::text`.as("qty_fixed4_text"),
            unitPriceMinor: rqbSql<string>`${cols.unitPriceMinor}::text`.as(
              "unit_price_minor_text",
            ),
            lineTotalMinor: rqbSql<string>`${cols.lineTotalMinor}::text`.as(
              "line_total_minor_text",
            ),
            internalCostMinor: canSeeMargin
              ? rqbSql<string | null>`${cols.internalCostMinor}::text`.as(
                  "internal_cost_minor_text",
                )
              : rqbSql<string | null>`NULL::text`.as("internal_cost_minor_text"),
            marginNotes: canSeeMargin
              ? rqbSql<string | null>`${cols.marginNotes}`.as("margin_notes_text")
              : rqbSql<string | null>`NULL::text`.as("margin_notes_text"),
            createdAt: rqbSql<string>`app.canonical_instant(${cols.createdAt})`.as(
              "line_created_at_iso",
            ),
          }),
          orderBy: (cols, { asc: rqbAsc }) => [rqbAsc(cols.position), rqbAsc(cols.id)],
        },
        credits: {
          columns: {
            id: true,
            reason: true,
            supersedesId: true,
          },
          extras: (cols, { sql: rqbSql }) => ({
            amountMinor: rqbSql<string>`${cols.amountMinor}::text`.as("amount_minor_text"),
            createdAt: rqbSql<string>`app.canonical_instant(${cols.createdAt})`.as(
              "credit_created_at_iso",
            ),
          }),
          orderBy: (cols, { asc: rqbAsc }) => [rqbAsc(cols.createdAt), rqbAsc(cols.id)],
          with: {
            batchItem: {
              columns: {
                exportBatchId: true,
              },
              with: {
                batch: {
                  columns: {
                    id: true,
                    batchCode: true,
                  },
                  extras: (cols, { sql: rqbSql }) => ({
                    sealedAt: rqbSql<
                      string | null
                    >`CASE WHEN ${cols.sealedAt} IS NULL THEN NULL ELSE app.canonical_instant(${cols.sealedAt}) END`.as(
                      "sealed_at_iso",
                    ),
                  }),
                },
              },
            },
          },
        },
      },
    });

    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    const supersededIds = new Set(
      p.credits.map((c) => c.supersedesId).filter((s): s is string => s !== null),
    );
    let activeSum = 0n;
    const credits: CreditAdjustmentView[] = p.credits.map((c) => {
      const amt = toBigInt(c.amountMinor, "amountMinor");
      if (!supersededIds.has(c.id)) activeSum += amt;
      // Drizzle types reverse `one()` as non-null when source FK cols are NOT NULL,
      // even though the LEFT JOIN LATERAL yields `null` when no batch item exists.
      const batchItem = c.batchItem as typeof c.batchItem | null;
      const batch = batchItem === null ? null : (batchItem.batch as typeof batchItem.batch | null);
      return {
        id: c.id,
        amountMinor: amt,
        reason: c.reason,
        supersedesId: c.supersedesId,
        createdAt: toInstant(c.createdAt, "createdAt"),
        exportBatch:
          batch !== null
            ? {
                batchId: batch.id,
                batchCode: batch.batchCode,
                sealedAt: batch.sealedAt === null ? null : toInstant(batch.sealedAt, "sealedAt"),
              }
            : null,
      };
    });

    const lines: ProposalLineView[] = p.lines.map((l) => ({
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
    const p = await ctx.db.query.proposals.findFirst({
      where: (t, { and: rqbAnd, eq: rqbEq }) =>
        rqbAnd(rqbEq(t.tenantId, e.tenant_id), rqbEq(t.id, e.proposal_id)),
      columns: {
        id: true,
        customerCode: true,
        title: true,
        notes: true,
        status: true,
        totalMinor: true,
        creditedMinor: true,
      },
      extras: (cols, { sql: rqbSql }) => ({
        updatedAt: rqbSql<string>`app.canonical_instant(${cols.updatedAt})`.as("updated_at_iso"),
      }),
      with: {
        lines: {
          columns: {
            id: true,
            position: true,
            description: true,
          },
          extras: (cols, { sql: rqbSql }) => ({
            qtyFixed4: rqbSql<string>`${cols.qtyFixed4}::text`.as("qty_fixed4_text"),
            unitPriceMinor: rqbSql<string>`${cols.unitPriceMinor}::text`.as(
              "unit_price_minor_text",
            ),
            lineTotalMinor: rqbSql<string>`${cols.lineTotalMinor}::text`.as(
              "line_total_minor_text",
            ),
          }),
          orderBy: (cols, { asc: rqbAsc }) => [rqbAsc(cols.position), rqbAsc(cols.id)],
        },
      },
    });

    if (p === undefined) return { status: "failed", reason: { kind: "NotFound" } };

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
        lines: p.lines.map((l) => ({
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
    // Both `users.email` and `tenant_invitations.email` enforce `lower(btrim(email))`
    // via CHECK constraints, making the equality relation equivalent to `lower(...)`.
    // Drizzle RQB cannot order `memberships` by joined `tenants.name COLLATE "C"` in SQL,
    // so the unbounded workspace list is sorted in JS with UTF-8 byte order below.
    const user = await ctx.db.query.users.findFirst({
      where: (t, { eq: rqbEq }) => rqbEq(t.id, input.userId),
      columns: {
        id: true,
        email: true,
        name: true,
      },
      with: {
        memberships: {
          columns: {
            tenantId: true,
            role: true,
          },
          extras: (cols, { sql: rqbSql }) => ({
            joinedAt: rqbSql<string>`app.canonical_instant(${cols.createdAt})`.as("joined_at_iso"),
          }),
          with: {
            tenant: {
              columns: {
                name: true,
              },
            },
          },
        },
        invitations: {
          where: (t, { and: rqbAnd, eq: rqbEq, sql: rqbSql }) =>
            rqbAnd(rqbEq(t.status, "pending"), rqbSql`${t.expiresAt} > pg_catalog.now()`),
          orderBy: (t, { asc: rqbAsc }) => [rqbAsc(t.expiresAt), rqbAsc(t.id)],
          columns: {
            id: true,
            tenantId: true,
            role: true,
          },
          extras: (cols, { sql: rqbSql }) => ({
            expiresAt: rqbSql<string>`app.canonical_instant(${cols.expiresAt})`.as(
              "expires_at_iso",
            ),
          }),
          with: {
            tenant: {
              columns: {
                name: true,
              },
            },
          },
        },
      },
    });
    if (user === undefined) return { status: "failed", reason: { kind: "NotFound" } };

    const workspaces: UserWorkspaceItem[] = user.memberships
      .map(
        (w): UserWorkspaceItem => ({
          tenantId: w.tenantId,
          tenantName: w.tenant.name,
          role: w.role as TenantRole,
          joinedAt: toInstant(w.joinedAt, "joinedAt"),
        }),
      )
      .sort(
        (a, b) =>
          compareUtf8Bytes(a.tenantName, b.tenantName) || compareUtf8Bytes(a.tenantId, b.tenantId),
      );

    return {
      status: "ok",
      value: {
        user: { id: user.id, email: user.email, name: user.name },
        workspaces,
        pendingInvitations: user.invitations.map(
          (i): PendingInvitationItem => ({
            invitationId: i.id,
            tenantId: i.tenantId,
            tenantName: i.tenant.name,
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

    ctx.countBodyQuery();
    const txRows = await ctx.db.query.ledgerTransactions.findMany({
      where: (t, { and: rqbAnd, eq: rqbEq, sql: rqbSql }) => {
        const txConds = [rqbEq(t.tenantId, input.tenantId)];
        if (input.searchQuery !== undefined && input.searchQuery.trim() !== "") {
          txConds.push(
            rqbSql`${t.id} = ANY(ARRAY(SELECT id FROM app.search_ledger_transaction_ids(${input.searchQuery.trim()}::text, 500::int)))`,
          );
        }
        if (input.accountId !== undefined || input.currency !== undefined) {
          const subConds = [
            rqbSql`le.tenant_id = ${t.tenantId}`,
            rqbSql`le.transaction_id = ${t.id}`,
          ];
          if (input.accountId !== undefined) {
            subConds.push(rqbSql`le.account_id = ${input.accountId}::uuid`);
          }
          if (input.currency !== undefined) {
            subConds.push(rqbSql`le.currency = ${input.currency}::text`);
          }
          txConds.push(
            rqbSql`EXISTS (SELECT 1 FROM public.ledger_entries le WHERE ${rqbSql.join(subConds, rqbSql` AND `)})`,
          );
        }
        if (input.cursor !== undefined) {
          txConds.push(
            rqbSql`(${t.createdAt}, ${t.id}) < (${input.cursor.createdAt}::timestamptz, ${input.cursor.id}::uuid)`,
          );
        }
        return rqbAnd(...txConds);
      },
      columns: {
        id: true,
        description: true,
        externalRef: true,
        entryCount: true,
        reversesTxId: true,
      },
      extras: (cols, { sql: rqbSql }) => ({
        createdAt: rqbSql<string>`app.canonical_instant(${cols.createdAt})`.as("tx_created_at_iso"),
      }),
      orderBy: (t, { desc: rqbDesc }) => [rqbDesc(t.createdAt), rqbDesc(t.id)],
      limit: input.limit + 1,
      with: {
        entries: {
          columns: {
            id: true,
            accountId: true,
            currency: true,
          },
          // Cast int8 to `::text` inside nested `json_build_array` to avoid JSON.parse loss > 2^53 - 1.
          extras: (cols, { sql: rqbSql }) => ({
            amountMinor: rqbSql<string>`${cols.amountMinor}::text`.as("amount_minor_text"),
          }),
          orderBy: (t, { asc: rqbAsc }) => [rqbAsc(t.id)],
          with: {
            account: {
              columns: {
                code: true,
                name: true,
              },
              extras: (cols, { sql: rqbSql }) => ({
                archivedAt: rqbSql<
                  string | null
                >`CASE WHEN ${cols.archivedAt} IS NULL THEN NULL ELSE app.canonical_instant(${cols.archivedAt}) END`.as(
                  "account_archived_at_iso",
                ),
              }),
            },
          },
        },
      },
    });

    const hasMore = txRows.length > input.limit;
    const pageRows = hasMore ? txRows.slice(0, input.limit) : txRows;

    const transactions: LedgerTransactionView[] = pageRows.map((t) => ({
      id: t.id,
      description: t.description,
      externalRef: t.externalRef,
      entryCount: Number(t.entryCount),
      reversesTxId: t.reversesTxId,
      createdAt: toInstant(t.createdAt, "tx.createdAt"),
      entries: t.entries.map(
        (e): LedgerEntryView => ({
          id: e.id,
          accountId: e.accountId,
          accountCode: e.account.code,
          accountName: e.account.name,
          accountArchivedAt:
            e.account.archivedAt === null ? null : toInstant(e.account.archivedAt, "archivedAt"),
          amountMinor: toBigInt(e.amountMinor, "amountMinor"),
          currency: e.currency,
        }),
      ),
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
  return await withDrizzleRead(
    workerPool,
    {
      accessMode: "READ ONLY",
      systemAudit: { tenantId: input.tenantId, actor: input.actor, reason: input.reason },
    },
    async (ctx) => {
      const auditId = ctx.systemAuditId;
      if (auditId === undefined) return { status: "failed", reason: { kind: "NotFound" } };

      ctx.countBodyQuery();
      const t = await ctx.db.query.tenants.findFirst({
        where: (tbl, { eq: rqbEq }) => rqbEq(tbl.id, input.tenantId),
        columns: {
          id: true,
          name: true,
          ownerCount: true,
        },
        extras: (cols, { sql: rqbSql }) => ({
          memberCount: rqbSql<string>`(
            SELECT pg_catalog.count(*)::text
              FROM public.tenant_members tm
             WHERE tm.tenant_id = ${cols.id}
          )`.as("member_count"),
        }),
        with: {
          systemAccessLogs: {
            columns: {
              id: true,
              actor: true,
              reason: true,
            },
            extras: (cols, { sql: rqbSql }) => ({
              enteredAt: rqbSql<string>`app.canonical_instant(${cols.enteredAt})`.as(
                "entered_at_iso",
              ),
            }),
            orderBy: (tbl, { desc: rqbDesc }) => [rqbDesc(tbl.enteredAt), rqbDesc(tbl.id)],
            limit: 10,
          },
        },
      });
      if (t === undefined) return { status: "failed", reason: { kind: "NotFound" } };

      return {
        status: "ok",
        value: {
          auditId,
          tenantId: t.id,
          tenantName: t.name,
          ownerCount: Number(t.ownerCount),
          memberCount: Number.parseInt(t.memberCount, 10),
          recentAuditEntries: t.systemAccessLogs.map(
            (l): SystemAccessLogEntry => ({
              id: l.id,
              actor: l.actor,
              reason: l.reason,
              enteredAt: toInstant(l.enteredAt, "enteredAt"),
            }),
          ),
        },
      };
    },
  );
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
