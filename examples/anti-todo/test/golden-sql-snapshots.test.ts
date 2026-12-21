/**
 * Core invariant: Deterministic golden compiled-SQL snapshot suite covering
 * Anti-Todo `R1–R5` (`lateral` and `batched` plans, checking semantic aliases,
 * `/* pgcanon:op=... *\/` attribution, `LATERAL` + `json_agg`, `row_number()`
 * branch limits, `unnest` joins, `visibleTo` `CASE` masks, and
 * `app.canonical_instant` wrapping) AND `W0–W6` compiled lock / effect / CTE
 * SQL (`FOR NO KEY UPDATE`, `FOR SHARE`, `pg_advisory_xact_lock_shared`,
 * `ORDER BY` lock determinism, `unnest` bulk inserts, `RETURNING OLD/NEW`,
 * zero-`RETURNING` sinks, and `MERGE ... AND src.id IS NULL`).
 */

import {
  asShareToken,
  asSystem,
  asTenant,
  asUser,
  asWorker,
  compileCteStatement,
  compileEffect,
  compileLockStatement,
  createEffectBuilders,
  deriveLockStrength,
  expr,
  isPgCanonInvariantError,
  planLockOrder,
} from "@pgcanon/kernel";
import { describe, expect, it } from "vitest";
import {
  antiTodoGraph,
  ledgerAccountsProjection,
  ledgerTransactionsProjection,
  proposalDetailProjection,
  recentWebhooksProjection,
  sharedProposalProjection,
  tenantSystemOverviewProjection,
  userWorkspacesProjection,
} from "../src/index.js";

const TENANT_ID = "01960000-0000-7000-8000-000000000010";
const USER_ID = "01960000-0000-7000-8000-000000000001";
const TARGET_USER_ID = "01960000-0000-7000-8000-000000000002";
const PROPOSAL_ID = "01960000-0000-7000-8000-000000000020";
const INVITE_ID = "01960000-0000-7000-8000-000000000030";
const ACC_B = "01960000-0000-7000-8000-000000000042";
const ACC_A = "01960000-0000-7000-8000-000000000041";
const TX_ID = "01960000-0000-7000-8000-000000000050";
const BATCH_ID = "01960000-0000-7000-8000-000000000060";
const LINE_ID = "01960000-0000-7000-8000-000000000070";

function expectInvariantCode(fn: () => unknown, code: string): void {
  try {
    fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
}

describe("Anti-Todo Golden Compiled-SQL Snapshots (R1–R5 & W0–W6)", () => {
  it("R1 proposalDetailProjection — lateral & batched SQL with visibleTo CASE masks, canonical_instant, and chained LEFT JOINs", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const lat = proposalDetailProjection.compile(
      scope,
      { proposalId: PROPOSAL_ID },
      { strategy: "lateral" },
    );
    expect(lat.strategy).toBe("lateral");
    if (lat.strategy === "lateral") {
      expect(lat.query.sql).toContain("/* pgcanon:op=r1.get_proposal_detail */");
      expect(lat.query.sql).toContain('app.canonical_instant(p.created_at) AS "createdAt"');
      expect(lat.query.sql).toContain('app.canonical_instant(p.updated_at) AS "updatedAt"');
      expect(lat.query.sql).toContain("LEFT JOIN LATERAL (");
      expect(lat.query.sql).toContain("coalesce(pg_catalog.json_agg(");
      expect(lat.query.sql).toContain(") lines_branch ON true");
      expect(lat.query.sql).toContain(") credit_adjustments_branch ON true");
      expect(lat.query.sql).toContain(
        "CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[]) THEN pl.internal_cost_minor::text ELSE NULL END",
      );
      expect(lat.query.sql).toContain(
        "CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[]) THEN pl.margin_notes ELSE NULL END",
      );
      expect(lat.query.sql).toContain("app.canonical_instant(pl.created_at)");
      expect(lat.query.sql).toContain("app.canonical_instant(eb.sealed_at)");
      expect(lat.query.sql).toContain("LEFT JOIN public.export_batch_items ebi ON");
      expect(lat.query.sql).toContain("LEFT JOIN public.export_batches eb ON");
      expect(lat.query.sql).toContain("WHERE ((p.tenant_id = $1::uuid) AND (p.id = $2::uuid))");
      expect(lat.query.sql).toContain("LIMIT $");
      expect(lat.query.params[0]).toBe(TENANT_ID);
      expect(lat.query.params[1]).toBe(PROPOSAL_ID);
    }

    const batched = proposalDetailProjection.compile(
      scope,
      { proposalId: PROPOSAL_ID },
      { strategy: "batched" },
    );
    expect(batched.strategy).toBe("batched");
    if (batched.strategy === "batched") {
      expect(batched.rootQuery.sql).toContain(
        "/* pgcanon:op=r1.get_proposal_detail.batched.root */",
      );
      expect(batched.rootQuery.sql).toContain('p.tenant_id::text AS "__pgcanon_pk_0"');
      expect(batched.rootQuery.sql).toContain('p.id::text AS "__pgcanon_pk_1"');
      expect(batched.branches.map((b) => b.fieldKey)).toEqual(["lines", "creditAdjustments"]);

      const linesQ = batched.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: PROPOSAL_ID },
      ]);
      expect(linesQ?.sql).toContain("/* pgcanon:op=r1.get_proposal_detail.batched.lines */");
      expect(linesQ?.sql).toContain("pl.proposal_id = ANY($2::uuid[])");
      expect(linesQ?.sql).toContain(
        "CASE WHEN (SELECT app.actor_role()) = ANY(ARRAY['owner', 'member']::text[]) THEN pl.internal_cost_minor::text ELSE NULL END",
      );
      expect(linesQ?.sql).toContain("ORDER BY pl.position ASC, pl.id ASC");

      const creditsQ = batched.branches[1]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: PROPOSAL_ID },
      ]);
      expect(creditsQ?.sql).toContain("LEFT JOIN public.export_batch_items ebi ON");
      expect(creditsQ?.sql).toContain("LEFT JOIN public.export_batches eb ON");
      expect(creditsQ?.sql).toContain("app.canonical_instant(eb.sealed_at)");
    }
  });

  it("R2 sharedProposalProjection — share-token scoped SQL with zero visibleTo internal columns", () => {
    const shareScope = asShareToken("opaque-share-tok");
    const lat = sharedProposalProjection.compile(shareScope, {}, { strategy: "lateral" });
    expect(lat.strategy).toBe("lateral");
    if (lat.strategy === "lateral") {
      expect(lat.query.sql).toContain("/* pgcanon:op=r2.get_shared_proposal */");
      expect(lat.query.sql).toContain("(p.id = ((SELECT app.share_resource_id())))");
      expect(lat.query.sql).toContain("(pl.proposal_id = ((SELECT app.share_resource_id())))");
      expect(lat.query.sql).not.toContain("internal_cost_minor");
      expect(lat.query.sql).not.toContain("margin_notes");
      expect(lat.query.sql).not.toContain("app.actor_role()");
      expect(lat.query.sql).toContain("app.canonical_instant(p.updated_at)");
    }

    const batched = sharedProposalProjection.compile(shareScope, {}, { strategy: "batched" });
    expect(batched.strategy).toBe("batched");
    if (batched.strategy === "batched") {
      const linesQ = batched.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: PROPOSAL_ID },
      ]);
      expect(linesQ?.sql).toContain("(pl.proposal_id = ((SELECT app.share_resource_id())))");
      expect(linesQ?.sql).not.toContain("internal_cost_minor");
      expect(linesQ?.sql).not.toContain("margin_notes");
    }
  });

  it("R3 userWorkspacesProjection — cross-tenant asUser bridge SQL with verified INNER JOINs and COLLATE C on text", () => {
    const scope = asUser(USER_ID);
    const lat = userWorkspacesProjection.compile(scope, {}, { strategy: "lateral" });
    expect(lat.strategy).toBe("lateral");
    if (lat.strategy === "lateral") {
      expect(lat.query.sql).toBe(
        [
          "/* pgcanon:op=r3.list_user_workspaces */",
          "SELECT",
          "  (pg_catalog.json_build_object('id', u.id::text, 'email', u.email, 'name', u.name))::text AS \"user\",",
          '  workspaces_branch.workspaces_json::text AS "workspaces",',
          '  pending_invitations_branch.pending_invitations_json::text AS "pendingInvitations"',
          "FROM public.users u",
          "LEFT JOIN LATERAL (",
          "  SELECT coalesce(pg_catalog.json_agg(pg_catalog.json_build_object('tenantId', tm.tenant_id::text, 'tenantName', t_ws.name, 'role', tm.role, 'joinedAt', app.canonical_instant(tm.created_at)) ORDER BY t_ws.name COLLATE \"C\" ASC, tm.tenant_id ASC), '[]'::json) AS workspaces_json",
          "  FROM public.tenant_members tm",
          "    INNER JOIN public.tenants t_ws ON t_ws.id = tm.tenant_id AND ((SELECT app.scope_kind()) = 'user')",
          "  WHERE tm.user_id = u.id AND (tm.user_id = $3::uuid)",
          ") workspaces_branch ON true",
          "LEFT JOIN LATERAL (",
          "  SELECT coalesce(pg_catalog.json_agg(pg_catalog.json_build_object('invitationId', ti.id::text, 'tenantId', ti.tenant_id::text, 'tenantName', t_inv.name, 'role', ti.role, 'expiresAt', app.canonical_instant(ti.expires_at)) ORDER BY ti.expires_at ASC, ti.id ASC), '[]'::json) AS pending_invitations_json",
          "  FROM public.tenant_invitations ti",
          "    INNER JOIN public.tenants t_inv ON t_inv.id = ti.tenant_id AND ((SELECT app.scope_kind()) = 'user')",
          "  WHERE ti.email = u.email AND ((SELECT app.scope_kind()) = 'user') AND ((ti.status = $4::text) AND (ti.expires_at > pg_catalog.now()))",
          ") pending_invitations_branch ON true",
          "WHERE (u.id = $1::uuid)",
          "LIMIT $2::int",
        ].join("\n"),
      );
      expect(lat.query.params).toEqual([USER_ID, 1, USER_ID, "pending"]);
    }

    const batched = userWorkspacesProjection.compile(scope, {}, { strategy: "batched" });
    expect(batched.strategy).toBe("batched");
    if (batched.strategy === "batched") {
      expect(batched.rootQuery.sql).toContain(
        "/* pgcanon:op=r3.list_user_workspaces.batched.root */",
      );
      const wsQ = batched.branches[0]?.buildChildQuery([{ __pgcanon_pk_0: USER_ID }]);
      expect(wsQ?.sql).toContain("INNER JOIN public.tenants t_ws ON");
      expect(wsQ?.sql).toContain("tm.user_id = ANY($2::uuid[])");
      expect(wsQ?.sql).toContain('t_ws.name COLLATE "C" ASC');
    }
  });

  it("R4 ledgerAccountsProjection & ledgerTransactionsProjection — soft-archive, search_owner, microsecond keyset, and root CTE", () => {
    const scope = asTenant(TENANT_ID, USER_ID);
    const accPlan = ledgerAccountsProjection.compile(scope, { currency: "USD" });
    expect(accPlan.strategy).toBe("lateral");
    if (accPlan.strategy === "lateral") {
      expect(accPlan.query.sql).toBe(
        [
          "/* pgcanon:op=r4.accounts */",
          "SELECT",
          '  a.id::text AS "id",',
          '  a.code AS "code",',
          '  a.name AS "name",',
          '  a.type AS "type",',
          '  a.currency AS "currency",',
          '  app.canonical_instant(a.archived_at) AS "archivedAt"',
          "FROM public.ledger_accounts a",
          "WHERE ((a.tenant_id = $1::uuid) AND (a.archived_at IS NULL) AND (a.currency = $2::text))",
          'ORDER BY a.code COLLATE "C" ASC, a.id ASC',
          "LIMIT $3::int",
        ].join("\n"),
      );
      expect(accPlan.query.params).toEqual([TENANT_ID, "USD", 1000]);
    }

    const txLat = ledgerTransactionsProjection.compile(
      scope,
      {
        searchQuery: "settlement",
        limit: 10,
        cursor: { createdAt: "2026-06-01T12:00:00.500002Z", id: TX_ID },
      },
      { strategy: "lateral" },
    );
    expect(txLat.strategy).toBe("lateral");
    if (txLat.strategy === "lateral") {
      expect(txLat.query.sql).toContain("/* pgcanon:op=r4.transactions */");
      expect(txLat.query.sql).toContain("WITH root_ledger_transactions AS (");
      expect(txLat.query.sql).toContain(
        "(lt.id = ANY(ARRAY(SELECT id FROM app.search_ledger_transaction_ids($2::text, 500))))",
      );
      expect(txLat.query.sql).toContain("((lt.created_at, lt.id) < ($3::timestamptz, $4::uuid))");
      expect(txLat.query.sql).toContain("INNER JOIN public.ledger_accounts acc ON");
      // Historical archived accounts preserved on `one` join by default:
      expect(txLat.query.sql).not.toContain("acc.archived_at IS NULL");
      expect(txLat.query.sql).toContain("app.canonical_instant(lt.created_at)");
      expect(txLat.query.sql).toContain("app.canonical_instant(acc.archived_at)");
    }

    const txBatched = ledgerTransactionsProjection.compile(
      scope,
      { limit: 10 },
      { strategy: "batched" },
    );
    expect(txBatched.strategy).toBe("batched");
    if (txBatched.strategy === "batched") {
      const entriesQ = txBatched.branches[0]?.buildChildQuery([
        { __pgcanon_pk_0: TENANT_ID, __pgcanon_pk_1: TX_ID },
      ]);
      expect(entriesQ?.sql).toContain("e.transaction_id = ANY($2::uuid[])");
      expect(entriesQ?.sql).toContain("INNER JOIN public.ledger_accounts acc ON");
      expect(entriesQ?.sql).not.toContain("acc.archived_at IS NULL");
    }
  });

  it("R5 recentWebhooksProjection & tenantSystemOverviewProjection — worker scope & row_number() branch limits", () => {
    const whPlan = recentWebhooksProjection.compile(asWorker("worker:sync"), {
      provider: "stripe",
      limit: 25,
    });
    expect(whPlan.strategy).toBe("lateral");
    if (whPlan.strategy === "lateral") {
      expect(whPlan.query.sql).toBe(
        [
          "/* pgcanon:op=r5.list_recent_webhooks */",
          "SELECT",
          '  w.id::text AS "id",',
          '  w.provider AS "provider",',
          '  w.event_id AS "eventId",',
          '  w.payload_json::text AS "payload",',
          '  app.canonical_instant(w.received_at) AS "receivedAt"',
          "FROM public.webhook_events w",
          "WHERE (((SELECT app.scope_kind()) = 'worker') AND (w.provider = $1::text))",
          "ORDER BY w.received_at DESC, w.id DESC",
          "LIMIT $2::int",
        ].join("\n"),
      );
      expect(whPlan.query.params).toEqual(["stripe", 25]);
    }

    const sysScope = asSystem("worker:audit", TENANT_ID, "snapshot-audit");
    const ovLat = tenantSystemOverviewProjection.compile(sysScope, {}, { strategy: "lateral" });
    expect(ovLat.strategy).toBe("lateral");
    if (ovLat.strategy === "lateral") {
      expect(ovLat.query.sql).toContain("/* pgcanon:op=r5.read_tenant_system_overview */");
      expect(ovLat.query.sql).toContain(
        "row_number() OVER ( ORDER BY sal.entered_at DESC, sal.id DESC) AS __ord",
      );
      expect(ovLat.query.sql).toContain("LIMIT $");
      expect(ovLat.query.sql).toContain("app.canonical_instant(sal.entered_at)");
    }

    const ovBatched = tenantSystemOverviewProjection.compile(sysScope, {}, { strategy: "batched" });
    expect(ovBatched.strategy).toBe("batched");
    if (ovBatched.strategy === "batched") {
      const logsQ = ovBatched.branches[0]?.buildChildQuery([{ __pgcanon_pk_0: TENANT_ID }]);
      expect(logsQ?.sql).toContain(
        "pg_catalog.row_number() OVER (PARTITION BY sal.tenant_id ORDER BY sal.entered_at DESC, sal.id DESC) AS __pgcanon_rn",
      );
      expect(logsQ?.sql).toContain("WHERE __pgcanon_ranked.__pgcanon_rn <= $2::int");
      expect(logsQ?.params).toEqual([TENANT_ID, 10]);
    }
  });

  it("W0–W6 compiled lock / effect / CTE SQL — deterministic locks, advisory shared/exclusive, unnest bulk writes, RETURNING OLD/NEW, sink bans, and MERGE", () => {
    const tenantScope = asTenant(TENANT_ID, USER_ID);
    const tenantRt = { tenantId: TENANT_ID, userId: USER_ID };
    const inviteScope = asUser(USER_ID).withInvitation("tok-invite");
    const inviteRt = { tenantId: TENANT_ID, userId: USER_ID, inviteId: INVITE_ID };

    // W0: deriveLockStrength & tenants PK lock defaults
    expect(deriveLockStrength(antiTodoGraph.tables.tenants, "update", ["name"])).toBe(
      "FOR NO KEY UPDATE",
    );
    expect(deriveLockStrength(antiTodoGraph.tables.tenants, "update", ["id"])).toBe("FOR UPDATE");

    // W1: tenants anchor lock before tenant_members + RETURNING OLD/NEW CTE
    expectInvariantCode(
      () =>
        planLockOrder(
          antiTodoGraph,
          [
            { kind: "scopeLock", table: "tenant_members", where: { user_id: TARGET_USER_ID } },
            { kind: "scopeLock", table: "tenants", where: { id: TENANT_ID } },
          ],
          { strictDeclaredOrder: true },
        ),
      "PGCANON_ANCHOR_LOCK_ORDER",
    );
    const w1Lock = compileLockStatement(
      antiTodoGraph,
      {
        kind: "scopeLock",
        table: "tenants",
        where: { id: TENANT_ID },
        strength: "FOR NO KEY UPDATE",
      },
      tenantScope,
      tenantRt,
      "w1.change_member_role",
    );
    expect(w1Lock.sql).toBe(
      [
        "/* pgcanon:op=w1.change_member_role.lock.tenants */",
        "SELECT 1::text AS locked",
        "FROM public.tenants",
        "WHERE id = $1::uuid",
        "ORDER BY tenants.id ASC",
        "  FOR NO KEY UPDATE",
      ].join("\n"),
    );
    const w1Cte = compileCteStatement(
      antiTodoGraph,
      "w1.change_member_role",
      [
        {
          name: "target_member",
          readsTables: ["tenant_members"],
          locksTable: "tenant_members",
          sql: "SELECT tenant_id, user_id, role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR NO KEY UPDATE",
          params: [
            { value: TENANT_ID, pgType: "uuid" },
            { value: TARGET_USER_ID, pgType: "uuid" },
          ],
        },
        {
          name: "updated_member",
          writesTable: "tenant_members",
          readsTables: [],
          hasReturning: true,
          sql: "UPDATE public.tenant_members tm SET role = $1::text FROM target_member t WHERE tm.tenant_id = t.tenant_id AND tm.user_id = t.user_id RETURNING OLD.role AS previous_role, NEW.role AS new_role",
          params: [{ value: "viewer", pgType: "text" }],
        },
      ],
      "SELECT previous_role, new_role FROM updated_member",
    );
    expect(w1Cte.sql).toContain("/* pgcanon:op=w1.change_member_role */");
    expect(w1Cte.sql).toContain("RETURNING OLD.role AS previous_role, NEW.role AS new_role");

    // W2: invite scopeLock + zero-RETURNING outbox sink
    const w2Lock = compileLockStatement(
      antiTodoGraph,
      {
        kind: "scopeLock",
        table: "tenant_invitations",
        where: { id: INVITE_ID },
        strength: "FOR NO KEY UPDATE",
      },
      inviteScope,
      inviteRt,
      "w2.accept_invitation",
    );
    expect(w2Lock.sql).toContain(
      "ORDER BY tenant_invitations.tenant_id ASC, tenant_invitations.id ASC",
    );
    expect(w2Lock.sql).toContain("FOR NO KEY UPDATE");
    expectInvariantCode(
      () =>
        compileCteStatement(
          antiTodoGraph,
          "w2.bad_sink_ret",
          [
            {
              name: "emit_outbox",
              writesTable: "outbox_messages",
              readsTables: [],
              sql: "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) VALUES ($1::uuid, 't', '{}'::jsonb) RETURNING id",
              params: [{ value: TENANT_ID, pgType: "uuid" }],
            },
          ],
          "SELECT 1",
        ),
      "PGCANON_SINK_RETURNING",
    );

    // W3: lockPeers FOR SHARE (distinct sorted IDs!) + insert + unnest insertMany
    const w3Lock = compileLockStatement(
      antiTodoGraph,
      {
        kind: "lockPeers",
        table: "ledger_accounts",
        keys: [{ id: ACC_B }, { id: ACC_A }, { id: ACC_B }],
        strength: "FOR SHARE",
        selectColumns: ["id", "currency", "archived_at"],
      },
      tenantScope,
      tenantRt,
      "w3.post_ledger_transaction",
    );
    expect(w3Lock.sql).toBe(
      [
        "/* pgcanon:op=w3.post_ledger_transaction.lock_peers.ledger_accounts */",
        'SELECT t.id::text AS "id", t.currency AS "currency", app.canonical_instant(t.archived_at) AS "archived_at"',
        "FROM public.ledger_accounts t",
        "WHERE t.tenant_id = $1::uuid AND t.id = ANY($2::uuid[])",
        "ORDER BY t.tenant_id ASC, t.id ASC",
        "  FOR SHARE",
      ].join("\n"),
    );
    expect(w3Lock.params).toEqual([TENANT_ID, [ACC_A, ACC_B]]);
    const w3Entries = compileEffect(
      antiTodoGraph,
      {
        kind: "insertMany",
        table: "ledger_entries",
        columns: ["transaction_id", "account_id", "amount_minor", "currency"],
        rows: [
          { transaction_id: TX_ID, account_id: ACC_A, amount_minor: 100n, currency: "USD" },
          { transaction_id: TX_ID, account_id: ACC_B, amount_minor: -100n, currency: "USD" },
        ],
      },
      tenantScope,
      tenantRt,
      "w3.post_ledger_transaction",
    );
    expect(w3Entries[0]?.sql).toBe(
      [
        "/* pgcanon:op=w3.post_ledger_transaction.insert_many.ledger_entries */",
        "INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)",
        "SELECT $1::uuid, u.transaction_id, u.account_id, u.amount_minor, u.currency",
        "FROM unnest($2::uuid[], $3::uuid[], $4::bigint[], $5::text[]) AS u(transaction_id, account_id, amount_minor, currency)",
      ].join("\n"),
    );

    // W4: shared advisory lock + proposal anchor lock + counter column write ban
    const w4Adv = compileLockStatement(
      antiTodoGraph,
      { kind: "advisoryLock", key: `pgcanon:export_seal:${TENANT_ID}`, shared: true },
      tenantScope,
      tenantRt,
      "w4.issue_credit_adjustment",
    );
    expect(w4Adv.sql).toBe(
      [
        "/* pgcanon:op=w4.issue_credit_adjustment.advisory_lock */",
        "SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended($1::text, 0))",
      ].join("\n"),
    );
    expectInvariantCode(
      () =>
        compileEffect(
          antiTodoGraph,
          {
            kind: "update",
            table: "proposals",
            set: { credited_minor: 999n },
            where: { id: PROPOSAL_ID },
          },
          tenantScope,
          tenantRt,
          "w4.bad_counter",
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );

    // W5: exclusive advisory lock + unnest export_batch_items + zero-RETURNING sink CTE
    const w5Adv = compileLockStatement(
      antiTodoGraph,
      { kind: "advisoryLock", key: `pgcanon:export_seal:${TENANT_ID}` },
      tenantScope,
      tenantRt,
      "w5.seal_export_batch",
    );
    expect(w5Adv.sql).toContain(
      "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))",
    );
    const w5Cte = compileCteStatement(
      antiTodoGraph,
      "w5.seal_and_emit_outbox",
      [
        {
          name: "sealed",
          writesTable: "export_batches",
          readsTables: [],
          hasReturning: true,
          sql: "UPDATE public.export_batches SET sealed_at = pg_catalog.now() WHERE tenant_id = $1::uuid AND id = $2::uuid RETURNING id, batch_code, app.canonical_instant(NEW.sealed_at) AS sealed_at",
          params: [
            { value: TENANT_ID, pgType: "uuid" },
            { value: BATCH_ID, pgType: "uuid" },
          ],
        },
        {
          name: "emit_outbox",
          writesTable: "outbox_messages",
          readsTables: [],
          hasReturning: false,
          sql: "INSERT INTO public.outbox_messages (tenant_id, topic, payload_json) SELECT $1::uuid, 'export.batch.sealed'::text, pg_catalog.jsonb_build_object('batchId', s.id::text) FROM sealed s",
          params: [{ value: TENANT_ID, pgType: "uuid" }],
        },
      ],
      "SELECT sealed_at FROM sealed",
    );
    expect(w5Cte.sql).toContain("/* pgcanon:op=w5.seal_and_emit_outbox */");
    expect(w5Cte.sql).toContain("INSERT INTO public.outbox_messages");
    expect(w5Cte.sql).toContain("app.canonical_instant(NEW.sealed_at)");

    // W6: OCC update (with runtime undefined-omit) + reconcileChildren three-step & MERGE
    const w6Upd = compileEffect(
      antiTodoGraph,
      {
        kind: "update",
        table: "proposals",
        set: { title: "Revised", notes: undefined },
        setExprs: { updated_at: expr.now() },
        where: { id: PROPOSAL_ID },
        expectedVersion: { column: "version", value: 2 },
        returning: ["version", "updated_at"],
      },
      tenantScope,
      tenantRt,
      "w6.edit_draft_proposal",
    );
    expect(w6Upd[0]?.sql).toBe(
      [
        "/* pgcanon:op=w6.edit_draft_proposal.update.proposals */",
        "UPDATE public.proposals",
        "   SET title = $1::text,",
        "       updated_at = pg_catalog.now()",
        " WHERE tenant_id = $2::uuid",
        "   AND id = $3::uuid",
        "   AND version = $4::integer",
        'RETURNING version::text AS "version", app.canonical_instant(updated_at) AS "updated_at"',
      ].join("\n"),
    );

    const w6ThreeStep = compileEffect(
      antiTodoGraph,
      {
        kind: "reconcileChildren",
        table: "proposal_lines",
        parentKey: { proposal_id: PROPOSAL_ID },
        idColumn: "id",
        columns: ["position", "description"],
        rows: [
          { id: LINE_ID, values: { position: 1, description: "Keep" } },
          { id: null, values: { position: 2, description: "Add" } },
        ],
        mode: "three-step",
        deferConstraint: "proposal_lines_position_unique",
      },
      tenantScope,
      tenantRt,
      "w6.edit_draft_proposal",
    );
    expect(w6ThreeStep.map((q) => q.label)).toEqual([
      "w6.edit_draft_proposal.defer.proposal_lines_position_unique",
      "w6.edit_draft_proposal.reconcile_3step.delete.proposal_lines",
      "w6.edit_draft_proposal.reconcile_3step.update.proposal_lines",
      "w6.edit_draft_proposal.reconcile_3step.insert.proposal_lines",
      "w6.edit_draft_proposal.immediate.proposal_lines_position_unique",
    ]);
    expect(w6ThreeStep[0]?.sql).toBe(
      "SET CONSTRAINTS public.proposal_lines_position_unique DEFERRED",
    );
    expect(w6ThreeStep[4]?.sql).toBe(
      "SET CONSTRAINTS public.proposal_lines_position_unique IMMEDIATE",
    );

    const w6Merge = compileEffect(
      antiTodoGraph,
      {
        kind: "reconcileChildren",
        table: "proposal_lines",
        parentKey: { proposal_id: PROPOSAL_ID },
        idColumn: "id",
        columns: ["position", "description"],
        rows: [
          { id: LINE_ID, values: { position: 1, description: "Keep" } },
          { id: null, values: { position: 2, description: "Add" } },
        ],
        mode: "merge",
        deferConstraint: "proposal_lines_position_unique",
      },
      tenantScope,
      tenantRt,
      "w6.edit_draft_proposal",
    );
    expect(w6Merge[1]?.sql).toBe(
      [
        "/* pgcanon:op=w6.edit_draft_proposal.reconcile_merge.proposal_lines */",
        "WITH incoming (id, position, description) AS (",
        "  SELECT * FROM unnest($3::uuid[], $4::integer[], $5::text[])",
        ")",
        "MERGE INTO public.proposal_lines AS target",
        "USING incoming AS src",
        "   ON target.tenant_id = $1::uuid AND target.proposal_id = $2::uuid AND src.id IS NOT NULL AND target.id = src.id",
        "WHEN MATCHED THEN UPDATE SET position = src.position, description = src.description",
        "WHEN NOT MATCHED BY TARGET AND src.id IS NULL THEN INSERT (tenant_id, proposal_id, position, description) VALUES ($1::uuid, $2::uuid, src.position, src.description)",
        "WHEN NOT MATCHED BY SOURCE AND target.tenant_id = $1::uuid AND target.proposal_id = $2::uuid THEN DELETE",
        "RETURNING merge_action(), target.id::text AS id",
      ].join("\n"),
    );
  });

  it("TInvariants + createEffectBuilders(antiTodoGraph) statically and dynamically bans counter and appendOnly writes", () => {
    const fx = createEffectBuilders(antiTodoGraph);

    // Valid writable operations compile cleanly:
    const validTenantUpd = fx.update("tenants", { name: "Renamed" }, { id: TENANT_ID });
    expect(validTenantUpd.table).toBe("tenants");
    const validProposalUpd = fx.update("proposals", { title: "Revised" }, { id: PROPOSAL_ID });
    expect(validProposalUpd.table).toBe("proposals");
    const validLedgerIns = fx.insert("ledger_entries", {
      transaction_id: TX_ID,
      account_id: ACC_A,
      amount_minor: 100n,
      currency: "USD",
    });
    expect(validLedgerIns.table).toBe("ledger_entries");

    // Static + runtime rejection of inferred counterOnAnchor columns on antiTodoGraph:
    expectInvariantCode(
      () =>
        fx.update(
          "tenants",
          // @ts-expect-error tenants.owner_count is owned by counterOnAnchor invariant tenants_last_owner
          { owner_count: 2 },
          { id: TENANT_ID },
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );
    expectInvariantCode(
      () =>
        fx.update(
          "proposals",
          // @ts-expect-error proposals.credited_minor is owned by counterOnAnchor invariant proposals_credit_cap
          { credited_minor: 1n },
          { id: PROPOSAL_ID },
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );
    expectInvariantCode(
      () =>
        fx.update(
          "proposals",
          { title: "x" },
          { id: PROPOSAL_ID },
          {
            setExprs: {
              // @ts-expect-error proposals.credited_minor is also banned in setExprs
              credited_minor: expr.now(),
            },
          },
        ),
      "PGCANON_COUNTER_COLUMN_WRITE",
    );

    // Static + runtime rejection of appendOnly ledger_entries update/delete:
    expectInvariantCode(
      () =>
        // @ts-expect-error ledger_entries is appendOnly and has no update write surface
        fx.update("ledger_entries", { amount_minor: 0n }, { id: ACC_A }),
      "PGCANON_APPEND_ONLY_MUTATION",
    );
    expectInvariantCode(
      () =>
        // @ts-expect-error ledger_entries is appendOnly and has no delete write surface
        fx.delete("ledger_entries", { id: ACC_A }),
      "PGCANON_APPEND_ONLY_MUTATION",
    );
  });
});
