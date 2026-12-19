/**
 * Core invariant: Live PostgreSQL 18.7 verification of all 5 Iteration 2
 * declarative `Projection` scenarios (`R1–R5`) proving exact parity with
 * Iteration 0 raw-PG oracles across `lateral`, `batched`, and `runAll`,
 * canonical `bigint > 2^53 - 1` & microsecond `PgInstant` fidelity, `.toWire()`
 * / `.fromWire()`, nested tenant isolation, `visibleTo` SQL role masking,
 * soft-archive rules, same-ms keyset pagination, and skewed-volume `EXPLAIN`
 * plans under `app_web` (`force_custom_plan`, `force_generic_plan`, and
 * `search_owner` GIN).
 */

import {
  asShareToken,
  asTenant,
  codecs,
  defineProjection,
  type PgDriver,
  run,
} from "@pgcanon/kernel";
import { afterEach, describe, expect, it } from "vitest";
import {
  antiTodoGraph,
  createRawPgOracle,
  ledgerTransactionsProjection,
  proposalDetailProjection,
  proposalDetailToWire,
  runR1Projection,
  runR2Projection,
  runR3Projection,
  runR4Projection,
  runR5TenantOverviewProjection,
  runR5WebhooksProjection,
  seedScenario,
  sharedProposalProjection,
} from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

function collectPlanNodes(
  node: Record<string, unknown>,
  out: Record<string, unknown>[] = [],
): Record<string, unknown>[] {
  out.push(node);
  const children = node["Plans"];
  if (Array.isArray(children)) {
    for (const child of children) {
      if (typeof child === "object" && child !== null) {
        collectPlanNodes(child as Record<string, unknown>, out);
      }
    }
  }
  return out;
}

async function explainUnderAppWeb(
  webDriver: PgDriver,
  tenantId: string,
  userId: string,
  planCacheMode: "force_custom_plan" | "force_generic_plan",
  sql: string,
  params: readonly unknown[],
): Promise<readonly Record<string, unknown>[]> {
  const conn = await webDriver.connect();
  try {
    await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY");
    await conn.query("SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])", [
      tenantId,
      userId,
    ]);
    await conn.query(`SET LOCAL plan_cache_mode = '${planCacheMode}'`);
    const res = await conn.query<{ readonly "QUERY PLAN": string }>(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${sql}`,
      params,
    );
    await conn.query("ROLLBACK");
    const parsed = JSON.parse(res.rows[0]?.["QUERY PLAN"] ?? "[]") as readonly {
      readonly Plan: Record<string, unknown>;
    }[];
    const rootPlan = parsed[0]?.Plan;
    return rootPlan !== undefined ? collectPlanNodes(rootPlan) : [];
  } finally {
    conn.release();
  }
}

describe("Iteration 2 — Live PG 18.7 R1–R5 Projection Parity, Adversarial Probes & EXPLAIN", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("matches R1 (lateral & batched + .toWire() + visibleTo + Standard Schema + >2^53 bigint) and R2 (share token) against Iteration 0 oracles", async () => {
    const db = await openTestDatabase("iter2_r1_r2");
    ctx = db;
    const oracle = createRawPgOracle({ web: db.web, worker: db.worker });

    const seed = await seedScenario(db.admin, {
      users: {
        owner: { email: "owner@acme.test", name: "Owner" },
        viewer: { email: "viewer@acme.test", name: "Viewer" },
        outsider: { email: "out@beta.test", name: "Outsider" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "owner",
          members: [
            { userKey: "owner", role: "owner" },
            { userKey: "viewer", role: "viewer" },
          ],
        },
        beta: {
          name: "Beta",
          createdByKey: "outsider",
          members: [{ userKey: "outsider", role: "owner" }],
        },
      },
      proposals: {
        p1: {
          tenantKey: "acme",
          createdByKey: "owner",
          customerCode: "CUST-BIG",
          title: "Mega Enterprise Deal",
          notes: "Check lossless bigint",
          status: "sent",
          shareToken: "share-r2-secret-token",
          lines: [
            {
              position: 1,
              description: "Platform License",
              qtyFixed4: 10_000n,
              unitPriceMinor: 9_007_199_254_740_993n, // > 2^53 - 1!
              internalCostMinor: 1_000_000_000_000_001n,
              marginNotes: "Confidential 88% margin",
            },
            {
              position: 2,
              description: "Onboarding",
              qtyFixed4: 20_000n,
              unitPriceMinor: 50_000n,
              internalCostMinor: 25_000n,
              marginNotes: "Internal cost note",
            },
          ],
        },
      },
      creditAdjustments: {
        c1: {
          tenantKey: "acme",
          proposalKey: "p1",
          amountMinor: 10_000n,
          reason: "Initial credit",
          createdByKey: "owner",
        },
        c2: {
          tenantKey: "acme",
          proposalKey: "p1",
          amountMinor: 25_000n,
          reason: "Revised credit",
          supersedesKey: "c1",
          createdByKey: "owner",
        },
      },
    });

    const acmeId = seed.tenants.acme.id;
    const ownerId = seed.users.owner.id;
    const viewerId = seed.users.viewer.id;
    const outsiderId = seed.users.outsider.id;
    const proposalId = seed.proposals.p1.id;

    // Seal c2 into an export batch so R1 exercises export_batch_items -> export_batches join!
    const sealRes = await oracle.sealExportBatch({
      tenantId: acmeId,
      userId: ownerId,
      batchCode: "BATCH-R1-01",
    });
    expect(sealRes.status).toBe("applied");

    // 1. R1 Oracle vs Projection (`lateral` & `batched`) for owner
    const [oracleLat, projLat, projBatched] = await Promise.all([
      oracle.getProposalDetail({
        tenantId: acmeId,
        userId: ownerId,
        proposalId,
        strategy: "lateral",
      }),
      runR1Projection(db.web, {
        tenantId: acmeId,
        userId: ownerId,
        proposalId,
        strategy: "lateral",
      }),
      runR1Projection(db.web, {
        tenantId: acmeId,
        userId: ownerId,
        proposalId,
        strategy: "batched",
      }),
    ]);

    expect(oracleLat.status).toBe("ok");
    expect(projLat.status).toBe("ok");
    expect(projBatched.status).toBe("ok");
    expect(projLat.metrics.bodyRoundTrips).toBe(1);
    expect(projBatched.metrics.bodyRoundTrips).toBe(3);

    if (oracleLat.status === "ok" && projLat.status === "ok" && projBatched.status === "ok") {
      expect(projLat.value).toEqual(oracleLat.value);
      expect(projBatched.value).toEqual(oracleLat.value);
      expect(projLat.value.lines[0]?.unitPriceMinor).toBe(9_007_199_254_740_993n);
      expect(projLat.value.lines[0]?.internalCostMinor).toBe(1_000_000_000_000_001n);
      expect(projLat.value.lines[0]?.marginNotes).toBe("Confidential 88% margin");
      expect(projLat.value.creditAdjustments[1]?.exportBatch?.batchCode).toBe("BATCH-R1-01");

      // Auto-derived .toWire() / .fromWire() matches hand-written proposalDetailToWire identically!
      const autoWire = proposalDetailProjection.toWire(projLat.value);
      expect(autoWire).toEqual(proposalDetailToWire(oracleLat.value));
      expect(proposalDetailProjection.fromWire(autoWire)).toEqual(projLat.value);
    }

    // 2. R1 Viewer role: SQL role mask returns NULL for internalCostMinor & marginNotes in BOTH lateral & batched!
    const [viewerLat, viewerBatched] = await Promise.all([
      runR1Projection(db.web, {
        tenantId: acmeId,
        userId: viewerId,
        proposalId,
        strategy: "lateral",
      }),
      runR1Projection(db.web, {
        tenantId: acmeId,
        userId: viewerId,
        proposalId,
        strategy: "batched",
      }),
    ]);
    expect(viewerLat.status).toBe("ok");
    expect(viewerBatched.status).toBe("ok");
    if (viewerLat.status === "ok" && viewerBatched.status === "ok") {
      for (const line of [...viewerLat.value.lines, ...viewerBatched.value.lines]) {
        expect(line.internalCostMinor).toBeNull();
        expect(line.marginNotes).toBeNull();
      }
    }

    // 3. Pre-BEGIN Standard Schema validation rejects malformed UUID with 0 DB round trips!
    const invalidRes = await run(db.web, proposalDetailProjection, asTenant(acmeId, ownerId), {
      proposalId: "not-a-valid-uuid",
    });
    expect(invalidRes.status).toBe("failed");
    expect(invalidRes.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 0 });
    if (invalidRes.status === "failed") {
      expect(invalidRes.reason.kind).toBe("InvalidInput");
    }

    // 4. Cross-tenant outsider receives opaque NotFound + valid minLsn accepted
    const foreignRes = await run(
      db.web,
      proposalDetailProjection,
      asTenant(acmeId, outsiderId),
      { proposalId },
      { minLsn: "0/16B3748" },
    );
    expect(foreignRes.status).toBe("failed");
    if (foreignRes.status === "failed") {
      expect(foreignRes.reason.kind).toBe("NotFound");
    }

    // 5. R2 Shared proposal parity + bad token opaque NotFound
    const [oracleR2, projR2, badR2] = await Promise.all([
      oracle.getSharedProposal({ token: "share-r2-secret-token" }),
      runR2Projection(db.web, { token: "share-r2-secret-token" }),
      run(db.web, sharedProposalProjection, asShareToken("wrong-token"), {}),
    ]);
    expect(oracleR2.status).toBe("ok");
    expect(projR2.status).toBe("ok");
    if (oracleR2.status === "ok" && projR2.status === "ok") {
      expect(projR2.value).toEqual(oracleR2.value);
      expect("internalCostMinor" in (projR2.value.lines[0] ?? {})).toBe(false);
    }
    expect(badR2.status).toBe("failed");
    if (badR2.status === "failed") {
      expect(badR2.reason.kind).toBe("NotFound");
    }
  });

  it("matches R3 (cross-tenant asUser) and R5 (worker webhooks & audited READ WRITE tenant overview) against Iteration 0 oracles", async () => {
    const db = await openTestDatabase("iter2_r3_r5");
    ctx = db;
    const oracle = createRawPgOracle({ web: db.web, worker: db.worker });

    const seed = await seedScenario(db.admin, {
      users: {
        alice: { email: "alice@example.test", name: "Alice" },
        bob: { email: "bob@example.test", name: "Bob" },
      },
      tenants: {
        zebra: {
          name: "Zebra Co",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
        alpha: {
          name: "Alpha Co",
          createdByKey: "bob",
          members: [
            { userKey: "alice", role: "member" },
            { userKey: "bob", role: "owner" },
          ],
        },
        gamma: {
          name: "Gamma Co",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      invitations: {
        inv_pending: {
          tenantKey: "gamma",
          email: "alice@example.test",
          role: "viewer",
          token: "tok-pending",
          createdByKey: "bob",
          expiresInSeconds: 86_400,
        },
        inv_expired: {
          tenantKey: "gamma",
          email: "alice@example.test",
          role: "member",
          token: "tok-expired",
          createdByKey: "bob",
          expiresInSeconds: -3_600,
        },
      },
      webhooks: [
        { provider: "stripe", eventId: "evt_1", payload: { amount: 100 } },
        { provider: "github", eventId: "evt_2", payload: { ref: "main" } },
      ],
    });

    const aliceId = seed.users.alice.id;
    const alphaId = seed.tenants.alpha.id;

    // R3 parity in 1 body query!
    const [oracleR3, projR3] = await Promise.all([
      oracle.listUserWorkspaces({ userId: aliceId }),
      runR3Projection(db.web, { userId: aliceId }),
    ]);
    expect(oracleR3.status).toBe("ok");
    expect(projR3.status).toBe("ok");
    expect(projR3.metrics.bodyRoundTrips).toBe(1);
    if (oracleR3.status === "ok" && projR3.status === "ok") {
      expect(projR3.value).toEqual(oracleR3.value);
      expect(projR3.value.workspaces.map((w) => w.tenantName)).toEqual(["Alpha Co", "Zebra Co"]);
      expect(projR3.value.pendingInvitations).toHaveLength(1);
    }

    // R5 Webhooks parity
    const [oracleWh, projWh] = await Promise.all([
      oracle.listRecentWebhooks({ actor: "worker:sync", provider: "stripe", limit: 10 }),
      runR5WebhooksProjection(db.worker, { actor: "worker:sync", provider: "stripe", limit: 10 }),
    ]);
    expect(oracleWh.status).toBe("ok");
    expect(projWh.status).toBe("ok");
    if (oracleWh.status === "ok" && projWh.status === "ok") {
      expect(projWh.value).toEqual(oracleWh.value);
    }

    // R5 Audited tenant overview (READ COMMITTED READ WRITE on primary)
    const projOverview = await runR5TenantOverviewProjection(db.worker, {
      tenantId: alphaId,
      actor: "worker:audit",
      reason: "iter2-projection-audit",
    });
    expect(projOverview.status).toBe("ok");
    expect(projOverview.metrics.bodyRoundTrips).toBe(1);
    if (projOverview.status === "ok") {
      expect(projOverview.value.tenantId).toBe(alphaId);
      expect(projOverview.value.tenantName).toBe("Alpha Co");
      expect(projOverview.value.ownerCount).toBe(1);
      expect(projOverview.value.memberCount).toBe(2);
      expect(projOverview.value.auditId).toBeTruthy();
      expect(
        projOverview.value.recentAuditEntries.some(
          (e) => e.id === projOverview.value.auditId && e.reason === "iter2-projection-audit",
        ),
      ).toBe(true);
    }
  });

  it("matches R4 via runAll (soft-archive, historical archived accounts, search_owner, & same-ms microsecond keyset ties)", async () => {
    const db = await openTestDatabase("iter2_r4_runall");
    ctx = db;
    const oracle = createRawPgOracle({ web: db.web, worker: db.worker });

    const seed = await seedScenario(db.admin, {
      users: {
        alice: { email: "alice@ledger.test", name: "Alice" },
      },
      tenants: {
        acme: {
          name: "Acme Ledger",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      ledgerAccounts: {
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        rev: { tenantKey: "acme", code: "4000", name: "Revenue", type: "revenue", currency: "USD" },
        legacy: {
          tenantKey: "acme",
          code: "4100",
          name: "Legacy Rev",
          type: "revenue",
          currency: "USD",
        },
      },
    });

    const acmeId = seed.tenants.acme.id;
    const aliceId = seed.users.alice.id;
    const cashId = seed.ledgerAccounts.cash.id;
    const revId = seed.ledgerAccounts.rev.id;
    const legacyId = seed.ledgerAccounts.legacy.id;

    // Post 5 transactions, including 3 with same-millisecond microsecond ties AND 1 referencing `legacy` before archiving it!
    const txs: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      const creditAcc = i === 0 ? legacyId : revId;
      const posted = await oracle.postLedgerTransaction({
        scope: { kind: "tenant", tenantId: acmeId, userId: aliceId },
        description: i === 2 ? "Quarterly invoice settlement alpha" : `Journal entry #${i}`,
        legs: [
          { accountId: cashId, amountMinor: BigInt((i + 1) * 100), currency: "USD" },
          { accountId: creditAcc, amountMinor: -BigInt((i + 1) * 100), currency: "USD" },
        ],
      });
      expect(posted.status).toBe("applied");
      if (posted.status === "applied") txs.push(posted.value.transactionId);
    }

    // Force microsecond-level ties on the middle 3 transactions (same millisecond: .500001Z, .500002Z, .500002Z!)
    await db.admin.query(
      "ALTER TABLE public.ledger_transactions DISABLE TRIGGER ledger_transactions_forbid_mutation",
    );
    await db.admin.query(
      "UPDATE public.ledger_transactions SET created_at = '2026-06-01T12:00:00.500001Z' WHERE id = $1::uuid",
      [txs[1]],
    );
    await db.admin.query(
      "UPDATE public.ledger_transactions SET created_at = '2026-06-01T12:00:00.500002Z' WHERE id = ANY($1::uuid[])",
      [[txs[2], txs[3]]],
    );
    await db.admin.query(
      "ALTER TABLE public.ledger_transactions ENABLE TRIGGER ledger_transactions_forbid_mutation",
    );

    // Archive `legacy` account after tx[0] was posted against it!
    await db.admin.query(
      "UPDATE public.ledger_accounts SET archived_at = '2026-06-02T00:00:00Z' WHERE tenant_id = $1::uuid AND id = $2::uuid",
      [acmeId, legacyId],
    );

    // 1. Default view hides `legacy` from accounts list, preserves `legacy` on tx[0] historical entries, and matches oracle!
    const [oracleR4, projR4] = await Promise.all([
      oracle.exploreLedger({ tenantId: acmeId, userId: aliceId, limit: 10 }),
      runR4Projection(db.web, { tenantId: acmeId, userId: aliceId, limit: 10 }),
    ]);
    expect(oracleR4.status).toBe("ok");
    expect(projR4.status).toBe("ok");
    if (oracleR4.status === "ok" && projR4.status === "ok") {
      expect(projR4.value).toEqual(oracleR4.value);
      expect(projR4.value.accounts.map((a) => a.code)).toEqual(["1000", "4000"]);
      const legacyTx = projR4.value.transactions.find((t) => t.id === txs[0]);
      const legacyEntry = legacyTx?.entries.find((e) => e.accountId === legacyId);
      expect(legacyEntry?.accountCode).toBe("4100");
      expect(legacyEntry?.accountArchivedAt).toBe("2026-06-02T00:00:00.000000Z");
    }

    // 2. includeArchivedAccounts: true reveals `legacy`
    const withArchived = await runR4Projection(db.web, {
      tenantId: acmeId,
      userId: aliceId,
      includeArchivedAccounts: true,
      limit: 10,
    });
    expect(withArchived.status).toBe("ok");
    if (withArchived.status === "ok") {
      expect(withArchived.value.accounts.map((a) => a.code)).toEqual(["1000", "4000", "4100"]);
    }

    // 3. search_owner GIN FTS query matches oracle exactly
    const [oracleSearch, projSearch] = await Promise.all([
      oracle.exploreLedger({
        tenantId: acmeId,
        userId: aliceId,
        searchQuery: "settlement",
        limit: 10,
      }),
      runR4Projection(db.web, {
        tenantId: acmeId,
        userId: aliceId,
        searchQuery: "settlement",
        limit: 10,
      }),
    ]);
    expect(oracleSearch.status).toBe("ok");
    expect(projSearch.status).toBe("ok");
    if (oracleSearch.status === "ok" && projSearch.status === "ok") {
      expect(projSearch.value).toEqual(oracleSearch.value);
      expect(projSearch.value.transactions).toHaveLength(1);
    }

    // 4. Lossless page-size-2 keyset pagination across same-millisecond microsecond ties!
    const collectedIds: string[] = [];
    let cursor: { readonly createdAt: string; readonly id: string } | undefined;
    for (let page = 0; page < 5; page += 1) {
      const res = await runR4Projection(db.web, {
        tenantId: acmeId,
        userId: aliceId,
        limit: 2,
        ...(cursor !== undefined ? { cursor } : {}),
      });
      expect(res.status).toBe("ok");
      if (res.status !== "ok") break;
      for (const tx of res.value.transactions) {
        collectedIds.push(tx.id);
      }
      if (res.value.nextCursor === null) break;
      cursor = res.value.nextCursor;
    }
    expect(collectedIds).toHaveLength(5);
    expect(new Set(collectedIds).size).toBe(5);
  });

  it("verifies compiled R4 Projection EXPLAIN plans under app_web (force_custom_plan, force_generic_plan, & search_owner GIN)", async () => {
    const db = await openTestDatabase("iter2_r4_explain");
    ctx = db;

    const seed = await seedScenario(db.admin, {
      users: {
        small_u: { email: "small@t.test", name: "Small" },
        whale_u: { email: "whale@t.test", name: "Whale" },
      },
      tenants: {
        small: {
          name: "Small Tenant",
          createdByKey: "small_u",
          members: [{ userKey: "small_u", role: "owner" }],
        },
        whale: {
          name: "Whale Tenant",
          createdByKey: "whale_u",
          members: [{ userKey: "whale_u", role: "owner" }],
        },
      },
    });

    const smallId = seed.tenants.small.id;
    const whaleId = seed.tenants.whale.id;
    const smallUserId = seed.users.small_u.id;
    const whaleUserId = seed.users.whale_u.id;

    // Seed skewed dataset: 6,000 rows in whale tenant, 20 rows in small tenant
    await db.admin.query(
      "ALTER TABLE public.ledger_transactions DISABLE TRIGGER ledger_transactions_entry_count_seal",
    );
    await db.admin.query(
      `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id, created_at)
       SELECT $1::uuid,
              CASE WHEN g = 42 THEN 'Special reconciliation needle xyztoken' ELSE 'Routine whale ledger posting #' || g || ' ' || repeat('x', 80) END,
              2,
              $2::uuid,
              '2026-01-01T00:00:00Z'::timestamptz + (g * interval '1 second')
         FROM generate_series(1, 6000) AS g`,
      [whaleId, whaleUserId],
    );
    await db.admin.query(
      `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id, created_at)
       SELECT $1::uuid,
              CASE WHEN g = 10 THEN 'Small tenant quarterly needle xyztoken' ELSE 'Small tenant posting #' || g END,
              2,
              $2::uuid,
              '2026-01-01T00:00:00Z'::timestamptz + (g * interval '1 second')
         FROM generate_series(1, 20) AS g`,
      [smallId, smallUserId],
    );
    await db.admin.query(
      "ALTER TABLE public.ledger_transactions ENABLE TRIGGER ledger_transactions_entry_count_seal",
    );
    await db.admin.query("VACUUM ANALYZE public.ledger_transactions");

    // 1. Compiled R4 feed plan under app_web in BOTH force_custom_plan and force_generic_plan
    const feedPlan = ledgerTransactionsProjection.compile(asTenant(smallId, smallUserId), {
      limit: 10,
    });
    expect(feedPlan.strategy).toBe("lateral");
    if (feedPlan.strategy === "lateral") {
      for (const mode of ["force_custom_plan", "force_generic_plan"] as const) {
        const nodes = await explainUnderAppWeb(
          db.web,
          smallId,
          smallUserId,
          mode,
          feedPlan.query.sql,
          feedPlan.query.params,
        );
        const txScans = nodes.filter((n) => n["Relation Name"] === "ledger_transactions");
        expect(txScans.length).toBeGreaterThanOrEqual(1);
        expect(
          txScans.every(
            (n) =>
              n["Node Type"] === "Index Scan" ||
              n["Node Type"] === "Index Only Scan" ||
              n["Node Type"] === "Bitmap Heap Scan",
          ),
          `Expected index scan under ${mode}, got: ${JSON.stringify(txScans)}`,
        ).toBe(true);
      }
    }

    // 2. Compiled R4 search_owner GIN plan under app_web
    const searchPlan = ledgerTransactionsProjection.compile(asTenant(whaleId, whaleUserId), {
      searchQuery: "xyztoken",
      limit: 10,
    });
    expect(searchPlan.strategy).toBe("lateral");
    if (searchPlan.strategy === "lateral") {
      expect(searchPlan.query.sql).toContain("app.search_ledger_transaction_ids");
      const nodes = await explainUnderAppWeb(
        db.web,
        whaleId,
        whaleUserId,
        "force_custom_plan",
        searchPlan.query.sql,
        searchPlan.query.params,
      );
      const txScans = nodes.filter((n) => n["Relation Name"] === "ledger_transactions");
      expect(txScans.length).toBeGreaterThanOrEqual(1);
      expect(
        txScans.some((n) => n["Node Type"] !== "Seq Scan"),
        `Expected index-backed outer lookup after search_owner, got: ${JSON.stringify(txScans)}`,
      ).toBe(true);
    }
  });

  it("D6 + M7 + U10: live PG 18 parity between lateral and batched with per-branch limit & root joins", async () => {
    const db = await openTestDatabase("iter2_d6_branch_limit");
    ctx = db;

    const seed = await seedScenario(db.admin, {
      users: { owner: { email: "d6@acme.test", name: "Owner" } },
      tenants: {
        acme: {
          name: "Acme D6",
          createdByKey: "owner",
          members: [{ userKey: "owner", role: "owner" }],
        },
      },
    });
    const acmeId = seed.tenants.acme.id;
    const ownerId = seed.users.owner.id;

    // Seed 2 proposals, each with 4 ordered lines (exceeding branch limit: 2)
    const p1 = (
      await db.admin.query<{ readonly id: string }>(
        `INSERT INTO public.proposals (tenant_id, customer_code, title, total_minor, created_by)
         VALUES ($1::uuid, 'C-1', 'Alpha', 1000, $2::uuid) RETURNING id::text AS id`,
        [acmeId, ownerId],
      )
    ).rows[0]?.id;
    const p2 = (
      await db.admin.query<{ readonly id: string }>(
        `INSERT INTO public.proposals (tenant_id, customer_code, title, total_minor, created_by)
         VALUES ($1::uuid, 'C-2', 'Beta', 2000, $2::uuid) RETURNING id::text AS id`,
        [acmeId, ownerId],
      )
    ).rows[0]?.id;
    expect(p1).toBeDefined();
    expect(p2).toBeDefined();

    for (const pid of [p1, p2]) {
      for (let pos = 1; pos <= 4; pos += 1) {
        await db.admin.query(
          `INSERT INTO public.proposal_lines (tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor)
           VALUES ($1::uuid, $2::uuid, $3::int, $4::text, 10000, 250, 250)`,
          [acmeId, pid, pos, `Line ${pos}`],
        );
      }
    }

    const limitedProj = defineProjection(antiTodoGraph, {
      name: "test.d6_limited_branch",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      orderBy: ({ cols, expr }) => [expr.asc(cols.customer_code), expr.asc(cols.id)],
      select: ({ cols, expr, many }) => ({
        id: cols.id,
        customerCode: cols.customer_code,
        topLines: many("lines", {
          table: antiTodoGraph.tables.proposal_lines,
          alias: "pl",
          orderBy: ({ cols: lc }) => [expr.asc(lc.position), expr.asc(lc.id)],
          limit: 2,
          select: ({ cols: lc }) => ({
            id: lc.id,
            position: lc.position,
            description: lc.description,
          }),
        }),
      }),
    });

    const scope = asTenant(acmeId, ownerId);
    const [latRes, batchRes] = await Promise.all([
      run(db.web, limitedProj, scope, {}, { strategy: "lateral" }),
      run(db.web, limitedProj, scope, {}, { strategy: "batched" }),
    ]);

    expect(latRes.status).toBe("ok");
    expect(batchRes.status).toBe("ok");
    if (latRes.status === "ok" && batchRes.status === "ok") {
      expect(batchRes.value).toEqual(latRes.value);
      expect(latRes.value).toHaveLength(2);
      for (const row of batchRes.value) {
        expect(row.topLines.map((l) => l.position)).toEqual([1, 2]);
      }
    }

    // M7: root CTE wraps ORDER BY ... LIMIT even when root has a one-join
    const joinedRootProj = defineProjection(antiTodoGraph, {
      name: "test.m7_joined_root_cte",
      from: "ledger_transactions",
      alias: "lt",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 2,
      joins: {
        reverses: {
          relation: "reversesTx",
          table: antiTodoGraph.tables.ledger_transactions,
          alias: "rt",
        },
      },
      orderBy: ({ cols, expr }) => [expr.desc(cols.created_at), expr.desc(cols.id)],
      select: ({ cols, joined, many }) => ({
        id: cols.id,
        reversesDesc: joined.reverses.description,
        entries: many("entries", {
          table: antiTodoGraph.tables.ledger_entries,
          alias: "le",
          limit: 1,
          select: ({ cols: ec }) => ({ id: ec.id }),
        }),
      }),
    });
    const m7Plan = joinedRootProj.compile(scope, {}, { strategy: "lateral" });
    expect(m7Plan.strategy).toBe("lateral");
    if (m7Plan.strategy === "lateral") {
      expect(m7Plan.query.sql).toContain("WITH root_ledger_transactions AS (");
      expect(m7Plan.query.sql).toMatch(
        /WITH root_ledger_transactions AS \([\s\S]*LEFT JOIN public\.ledger_transactions rt ON[\s\S]*LIMIT \$3::int[\s\S]*\)[\s\S]*LEFT JOIN LATERAL/,
      );
    }

    // Execute M7 query live on PG 18 (verifies both CTE & outer join execute cleanly)
    const m7Res = await run(db.web, joinedRootProj, scope, {}, { strategy: "lateral" });
    expect(m7Res.status).toBe("ok");

    // Verify D6 with no explicit branch orderBy (falls back to PK order identically in lateral & batched)
    const pkProj = defineProjection(antiTodoGraph, {
      name: "test.d6_pk_fallback",
      from: "proposals",
      alias: "p",
      cardinality: "many",
      scopes: ["tenant"],
      limit: 10,
      orderBy: ({ cols, expr }) => [expr.asc(cols.customer_code)],
      select: ({ cols, many }) => ({
        id: cols.id,
        someLines: many("lines", {
          table: antiTodoGraph.tables.proposal_lines,
          alias: "pl",
          limit: 2,
          select: ({ cols: lc }) => ({ id: lc.id }),
        }),
      }),
    });
    const [pkLat, pkBatch] = await Promise.all([
      run(db.web, pkProj, scope, {}, { strategy: "lateral" }),
      run(db.web, pkProj, scope, {}, { strategy: "batched" }),
    ]);
    expect(pkLat.status).toBe("ok");
    expect(pkBatch.status).toBe("ok");
    if (pkLat.status === "ok" && pkBatch.status === "ok") {
      expect(pkBatch.value).toEqual(pkLat.value);
      expect(pkBatch.value.every((r) => r.someLines.length === 2)).toBe(true);
    }

    // U9: .toWire()/.fromWire() on a projection whose select references params
    const u9Proj = defineProjection(antiTodoGraph, {
      name: "test.u9_wire_params",
      from: "proposals",
      alias: "p",
      cardinality: "one",
      scopes: ["tenant"],
      select: ({ cols, params, expr }) => ({
        id: cols.id,
        totalMinor: cols.total_minor,
        isTarget: expr.eq(cols.id, (params as unknown as { readonly targetId: string }).targetId),
      }),
    });
    const sampleOut = {
      id: p1 ?? "",
      totalMinor: 9_007_199_254_740_993n,
      isTarget: true,
    };
    const wire = u9Proj.toWire(sampleOut);
    expect(wire.totalMinor).toBe("9007199254740993");
    expect(u9Proj.fromWire(wire)).toEqual(sampleOut);

    // Silence unused codec warning check
    expect(codecs.uuid.pgType).toBe("uuid");
  });
});
