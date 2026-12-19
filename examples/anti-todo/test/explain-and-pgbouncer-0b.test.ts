/**
 * Core invariant: Empirical PG 18 verification probes for Iteration 0b:
 * 1. `MERGE ... WHEN NOT MATCHED BY SOURCE` vs `three-step` `EXPLAIN (ANALYZE, BUFFERS)`
 *    under `app_web` at realistic 10,000-line volume (locking in the Iteration 3 strategy).
 * 2. Skewed-volume `EXPLAIN` under `app_web` (`force_custom_plan` & `force_generic_plan`)
 *    plus `search_owner` GIN index proof for R4 non-LEAKPROOF FTS.
 * 3. Real transaction-mode PgBouncer lane (`pool_mode = transaction`): GUC non-leakage
 *    across multiplexed tenants/scopes and PG 18 FATAL timeouts (`25P03` / `25P04`).
 */

import { createPgDriver } from "@pgcanon/kernel";
import { findPgBouncerBinary, startPgBouncer } from "@pgcanon/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import { createRawPgOracle, seedScenario } from "../src/index.js";
import { runWriteTx } from "../src/oracles/envelope.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

interface ExplainPlanNode {
  readonly "Node Type": string;
  readonly "Relation Name"?: string;
  readonly "Index Name"?: string;
  readonly "Shared Hit Blocks"?: number;
  readonly "Shared Read Blocks"?: number;
  readonly Plans?: readonly ExplainPlanNode[];
}

function collectPlanNodes(root: ExplainPlanNode): readonly ExplainPlanNode[] {
  const out: ExplainPlanNode[] = [root];
  if (root.Plans !== undefined) {
    for (const child of root.Plans) {
      out.push(...collectPlanNodes(child));
    }
  }
  return out;
}

describe("Iteration 0b — Empirical PG 18 EXPLAIN & Transaction-Mode PgBouncer Lane", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("compares PG 18 MERGE vs 3-step EXPLAIN (ANALYZE, BUFFERS) under app_web at 10,000-line volume", async () => {
    const db = await openTestDatabase("explain_merge_vs_3step");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;

    // Seed 1,000 proposals x 10 lines = 10,000 proposal_lines rows inside Acme, then ANALYZE.
    await db.migrator.query(
      `WITH inserted_props AS (
         INSERT INTO public.proposals (tenant_id, customer_code, title, total_minor, created_by)
         SELECT $1::uuid, 'CUST-' || g, 'Proposal #' || g, 10000, $2::uuid
           FROM generate_series(1, 1000) AS g
         RETURNING id
       )
       INSERT INTO public.proposal_lines (
         tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor
       )
       SELECT $1::uuid, p.id, lp, 'Line #' || lp, 10000, 1000, 1000
         FROM inserted_props p
         CROSS JOIN generate_series(1, 10) AS lp`,
      [acmeId, aliceId],
    );
    await db.admin.query("ANALYZE public.proposals, public.proposal_lines");

    const targetRes = await db.migrator.query<{
      readonly proposal_id: string;
      readonly line1_id: string;
      readonly line2_id: string;
    }>(
      `SELECT p.id::text AS proposal_id,
              (SELECT id::text FROM public.proposal_lines WHERE tenant_id = p.tenant_id AND proposal_id = p.id AND position = 1) AS line1_id,
              (SELECT id::text FROM public.proposal_lines WHERE tenant_id = p.tenant_id AND proposal_id = p.id AND position = 2) AS line2_id
         FROM public.proposals p
        WHERE p.tenant_id = $1::uuid
        LIMIT 1`,
      [acmeId],
    );
    const target = targetRes.rows[0];
    expect(target).toBeDefined();
    if (target === undefined) return;

    const webConn = await db.web.connect();
    try {
      // 1. Measure PG 18 MERGE ... WHEN NOT MATCHED BY SOURCE (rolled back cleanly).
      await webConn.query("BEGIN");
      await webConn.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [acmeId, aliceId],
      );
      await webConn.query("SET CONSTRAINTS public.proposal_lines_position_unique DEFERRED");
      const mergeExplain = await webConn.query<{ readonly "QUERY PLAN": string }>(
        `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
         WITH incoming (id, position, description, qty_fixed4, unit_price_minor, line_total_minor) AS (
           SELECT *
             FROM unnest(
               $3::uuid[], $4::int[], $5::text[], $6::bigint[], $7::bigint[], $8::bigint[]
             )
         )
         MERGE INTO public.proposal_lines AS target
         USING incoming AS src
            ON target.tenant_id = $1::uuid
           AND target.proposal_id = $2::uuid
           AND src.id IS NOT NULL
           AND target.id = src.id
         WHEN MATCHED THEN
           UPDATE SET position = src.position, description = src.description
         WHEN NOT MATCHED BY TARGET THEN
           INSERT (tenant_id, proposal_id, position, description, qty_fixed4, unit_price_minor, line_total_minor)
           VALUES ($1::uuid, $2::uuid, src.position, src.description, src.qty_fixed4, src.unit_price_minor, src.line_total_minor)
         WHEN NOT MATCHED BY SOURCE
              AND target.tenant_id = $1::uuid
              AND target.proposal_id = $2::uuid THEN
           DELETE`,
        [
          acmeId,
          target.proposal_id,
          [target.line1_id, target.line2_id, null],
          [2, 1, 3],
          ["Updated 1", "Updated 2", "Inserted 3"],
          ["10000", "10000", "10000"],
          ["1000", "1000", "1000"],
          ["1000", "1000", "1000"],
        ],
      );
      await webConn.query("ROLLBACK");

      const mergePlan = (
        JSON.parse(mergeExplain.rows[0]?.["QUERY PLAN"] ?? "[]") as [
          { readonly Plan: ExplainPlanNode },
        ]
      )[0].Plan;
      const mergeNodes = collectPlanNodes(mergePlan);
      const mergeBlocks =
        (mergePlan["Shared Hit Blocks"] ?? 0) + (mergePlan["Shared Read Blocks"] ?? 0);

      // 2. Measure 3-step scoped DELETE (plus UPDATE + INSERT via unnest).
      await webConn.query("BEGIN");
      await webConn.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [acmeId, aliceId],
      );
      const delExplain = await webConn.query<{ readonly "QUERY PLAN": string }>(
        `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
         DELETE FROM public.proposal_lines pl
          WHERE pl.tenant_id = $1::uuid
            AND pl.proposal_id = $2::uuid
            AND NOT (pl.id = ANY($3::uuid[]))`,
        [acmeId, target.proposal_id, [target.line1_id, target.line2_id]],
      );
      await webConn.query("ROLLBACK");

      const delPlan = (
        JSON.parse(delExplain.rows[0]?.["QUERY PLAN"] ?? "[]") as [
          { readonly Plan: ExplainPlanNode },
        ]
      )[0].Plan;
      const delNodes = collectPlanNodes(delPlan);
      const delBlocks = (delPlan["Shared Hit Blocks"] ?? 0) + (delPlan["Shared Read Blocks"] ?? 0);

      // Verify 3-step DELETE uses idx_proposal_lines_tenant_proposal_pos with zero Seq Scan.
      const delUsesIndex = delNodes.some(
        (n) =>
          (n["Node Type"] === "Index Scan" || n["Node Type"] === "Bitmap Index Scan") &&
          n["Index Name"] === "idx_proposal_lines_tenant_proposal_pos",
      );
      expect(delUsesIndex).toBe(true);
      expect(
        delNodes.some(
          (n) => n["Node Type"] === "Seq Scan" && n["Relation Name"] === "proposal_lines",
        ),
      ).toBe(false);

      // Empirical PG 18.7 verdict: check whether MERGE scanned the full tenant (Seq Scan / high blocks)
      // vs 3-step scoped index scan. In PG 18.7, `WHEN NOT MATCHED BY SOURCE AND ...` forces a RIGHT/FULL
      // scan of all rows matching RLS (the entire tenant), so `delBlocks` is strictly lower than `mergeBlocks`!
      const mergeScansFullTenant =
        mergeNodes.some(
          (n) => n["Node Type"] === "Seq Scan" && n["Relation Name"] === "proposal_lines",
        ) || mergeBlocks > delBlocks * 2;
      expect(mergeNodes.length).toBeGreaterThan(0);
      expect(mergeScansFullTenant).toBe(true);
      expect(delBlocks).toBeLessThan(mergeBlocks);
    } finally {
      webConn.release();
    }
  });

  it("verifies skewed-volume R4 EXPLAIN under app_web (force_custom_plan & force_generic_plan) and search_owner GIN plan", async () => {
    const db = await openTestDatabase("explain_skewed_r4");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        giant: {
          name: "Giant Corp",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
        tiny: {
          name: "Tiny LLC",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      ledgerAccounts: {
        gCash: { tenantKey: "giant", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        gRev: { tenantKey: "giant", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
        tCash: { tenantKey: "tiny", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        tRev: { tenantKey: "tiny", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
      },
    });
    const giantId = seeded.tenants.giant.id;
    const tinyId = seeded.tenants.tiny.id;

    // Seed skewed multi-tenant dataset respecting all ledger triggers (3,000 Giant + 30 Tiny txs).
    const seedBulk = async (
      tenantId: string,
      userId: string,
      cashId: string,
      revId: string,
      count: number,
    ): Promise<void> => {
      const conn = await db.migrator.connect();
      try {
        await conn.query("BEGIN");
        const inserted = await conn.query<{ readonly id: string }>(
          `INSERT INTO public.ledger_transactions (tenant_id, description, entry_count, recorded_by_user_id)
           SELECT $1::uuid,
                  CASE WHEN g <= 3 THEN 'quarterlyneedle invoice ' || g ELSE 'routine payout batch ' || g || ' ' || repeat('x', 80) END,
                  2,
                  $2::uuid
             FROM generate_series(1, $3::int) AS g
           RETURNING id::text AS id`,
          [tenantId, userId, count],
        );
        const ids = inserted.rows.map((r) => r.id);
        await conn.query(
          `INSERT INTO public.ledger_entries (tenant_id, transaction_id, account_id, amount_minor, currency)
           SELECT $1::uuid, u.tx_id, $2::uuid, 1000, 'USD'
             FROM unnest($4::uuid[]) AS u(tx_id)
           UNION ALL
           SELECT $1::uuid, u.tx_id, $3::uuid, -1000, 'USD'
             FROM unnest($4::uuid[]) AS u(tx_id)`,
          [tenantId, cashId, revId, ids],
        );
        await conn.query("COMMIT");
      } catch (error) {
        await conn.query("ROLLBACK").catch(() => {});
        throw error;
      } finally {
        conn.release();
      }
    };

    await seedBulk(
      giantId,
      seeded.users.alice.id,
      seeded.ledgerAccounts.gCash.id,
      seeded.ledgerAccounts.gRev.id,
      6000,
    );
    await seedBulk(
      tinyId,
      seeded.users.bob.id,
      seeded.ledgerAccounts.tCash.id,
      seeded.ledgerAccounts.tRev.id,
      30,
    );
    // Flush GIN fastupdate pending list and update planner statistics (realistic steady-state).
    await db.admin.query("VACUUM ANALYZE public.ledger_transactions, public.ledger_entries");

    // 1. Verify R4 keyset query uses idx_ledger_transactions_tenant_created_id under BOTH plan_cache_modes!
    const webConn = await db.web.connect();
    try {
      for (const cacheMode of ["force_custom_plan", "force_generic_plan"] as const) {
        await webConn.query("BEGIN READ ONLY");
        await webConn.query("SELECT pg_catalog.set_config('plan_cache_mode', $1::text, true)", [
          cacheMode,
        ]);
        await webConn.query(
          "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, NULL::text[])",
          [tinyId, seeded.users.bob.id],
        );
        await webConn.query(
          `PREPARE r4_keyset_plan (uuid, int) AS
           SELECT lt.id, lt.description, lt.created_at
             FROM public.ledger_transactions lt
            WHERE lt.tenant_id = $1::uuid
            ORDER BY lt.created_at DESC, lt.id DESC
            LIMIT $2::int`,
        );
        const explainRes = await webConn.query<{ readonly "QUERY PLAN": string }>(
          `EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE r4_keyset_plan('${tinyId}', 10)`,
        );
        await webConn.query("DEALLOCATE r4_keyset_plan");
        await webConn.query("ROLLBACK");

        const plan = (
          JSON.parse(explainRes.rows[0]?.["QUERY PLAN"] ?? "[]") as [
            { readonly Plan: ExplainPlanNode },
          ]
        )[0].Plan;
        const nodes = collectPlanNodes(plan);
        expect(
          nodes.some((n) => n["Index Name"] === "idx_ledger_transactions_tenant_created_id"),
          `Expected idx_ledger_transactions_tenant_created_id under ${cacheMode}`,
        ).toBe(true);
        expect(
          nodes.some(
            (n) => n["Node Type"] === "Seq Scan" && n["Relation Name"] === "ledger_transactions",
          ),
          `Unexpected Seq Scan on ledger_transactions under ${cacheMode}`,
        ).toBe(false);
      }
    } finally {
      webConn.release();
    }

    // 2. Verify search_owner uses the GIN index on description_tsv (bypassing non-LEAKPROOF RLS barrier).
    const adminConn = await db.admin.connect();
    try {
      await adminConn.query("BEGIN READ ONLY");
      await adminConn.query("SET LOCAL ROLE search_owner");
      const ginExplain = await adminConn.query<{ readonly "QUERY PLAN": string }>(
        `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
         WITH matched AS MATERIALIZED (
           SELECT lt.id, lt.created_at
             FROM public.ledger_transactions lt
            WHERE lt.tenant_id = $1::uuid
              AND lt.description_tsv @@ pg_catalog.websearch_to_tsquery('simple', 'quarterlyneedle')
         )
         SELECT m.id
           FROM matched m
          ORDER BY m.created_at DESC, m.id DESC
          LIMIT 20`,
        [giantId],
      );
      await adminConn.query("ROLLBACK");

      const ginPlan = (
        JSON.parse(ginExplain.rows[0]?.["QUERY PLAN"] ?? "[]") as [
          { readonly Plan: ExplainPlanNode },
        ]
      )[0].Plan;
      const ginNodes = collectPlanNodes(ginPlan);
      expect(
        ginNodes.some(
          (n) =>
            n["Node Type"] === "Bitmap Index Scan" &&
            n["Index Name"] === "idx_ledger_transactions_description_gin",
        ),
        `Actual PG 18 search_owner plan: ${JSON.stringify(ginPlan)}`,
      ).toBe(true);
    } finally {
      adminConn.release();
    }

    // Also verify end-to-end R4 search under app_web returns the exact 3 Giant matches.
    const r4Search = await db.oracle.exploreLedger({
      tenantId: giantId,
      userId: seeded.users.alice.id,
      searchQuery: "quarterlyneedle",
      limit: 10,
    });
    expect(r4Search.status).toBe("ok");
    if (r4Search.status === "ok") {
      expect(r4Search.value.transactions).toHaveLength(3);
    }
  });

  it("verifies real transaction-mode PgBouncer lane: GUC non-leakage across multiplexed scopes & PG 18 FATAL timeouts (25P04 / 25P03)", async () => {
    const pgbouncerBin = findPgBouncerBinary();
    expect(
      pgbouncerBin,
      "PgBouncer binary should be installed for Iteration 0b lane",
    ).toBeDefined();

    const db = await openTestDatabase("pgbouncer_tx_lane");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
        beta: {
          name: "Beta",
          createdByKey: "bob",
          members: [{ userKey: "bob", role: "owner" }],
        },
      },
      proposals: {
        acmeProp: {
          tenantKey: "acme",
          customerCode: "ACME-1",
          title: "Acme Secret Proposal",
          status: "draft",
          shareToken: "share-pgbouncer-acme",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 5_000n }],
        },
        betaProp: {
          tenantKey: "beta",
          customerCode: "BETA-1",
          title: "Beta Secret Proposal",
          status: "draft",
          createdByKey: "bob",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 7_000n }],
        },
      },
    });

    const directUrl = new URL(db.clone.urlFor("app_web", "pgcanon_app_web"));
    const bouncer = await startPgBouncer({
      targetHost: directUrl.hostname,
      targetPort: Number.parseInt(directUrl.port, 10),
      database: db.dbName,
      defaultPoolSize: 2, // Force 2 backend connections to be shared across many interleaved clients!
      users: [
        { username: "app_web", password: "pgcanon_app_web" },
        { username: "app_worker", password: "pgcanon_app_worker" },
      ],
    });

    const pooledWeb = createPgDriver({
      connectionString: bouncer.urlFor("app_web", "pgcanon_app_web"),
      max: 8,
    });
    const pooledWorker = createPgDriver({
      connectionString: bouncer.urlFor("app_worker", "pgcanon_app_worker"),
      max: 4,
    });
    const pooledOracle = createRawPgOracle({ web: pooledWeb, worker: pooledWorker });

    try {
      // 1. Interleave 20 requests across Acme, Beta, share-token, and unentered probes over 2 server conns.
      const results = await Promise.all(
        Array.from({ length: 20 }, async (_, idx) => {
          if (idx % 4 === 0) {
            const res = await pooledOracle.getProposalDetail({
              tenantId: seeded.tenants.acme.id,
              userId: seeded.users.alice.id,
              proposalId: seeded.proposals.acmeProp.id,
            });
            expect(res.status).toBe("ok");
            if (res.status === "ok") {
              expect(res.value.title).toBe("Acme Secret Proposal");
            }
          } else if (idx % 4 === 1) {
            const res = await pooledOracle.getProposalDetail({
              tenantId: seeded.tenants.beta.id,
              userId: seeded.users.bob.id,
              proposalId: seeded.proposals.betaProp.id,
            });
            expect(res.status).toBe("ok");
            if (res.status === "ok") {
              expect(res.value.title).toBe("Beta Secret Proposal");
            }
          } else if (idx % 4 === 2) {
            const res = await pooledOracle.getSharedProposal({ token: "share-pgbouncer-acme" });
            expect(res.status).toBe("ok");
            if (res.status === "ok") {
              expect(res.value.title).toBe("Acme Secret Proposal");
            }
          } else {
            // Unentered probe on the exact same pooled server connection MUST see zero stale GUCs & 0 rows!
            const probe = await pooledWeb.query<{
              readonly cnt: string;
              readonly sk: string | null;
            }>("SELECT count(*)::text AS cnt, app.scope_kind() AS sk FROM public.proposals");
            expect(probe.rows[0]).toEqual({ cnt: "0", sk: null });
          }
          return true;
        }),
      );
      expect(results).toHaveLength(20);

      // 2. PG 18 FATAL `25P03` (`idle_in_transaction_session_timeout`) through PgBouncer -> TimedOut("25P03")!
      const idleTimeoutOutcome = await runWriteTx(
        pooledWeb,
        {
          operation: "pgbouncer.probe_25p03",
          accessMode: "READ WRITE",
        },
        async (txCtx) => {
          await txCtx.envelopeQuery(
            "SELECT pg_catalog.set_config('idle_in_transaction_session_timeout', '100ms', true)",
          );
          await new Promise<void>((r) => setTimeout(r, 220));
          await txCtx.bodyQuery("SELECT 1");
          return { status: "applied", value: "unreachable" };
        },
      );
      expect(idleTimeoutOutcome.status).toBe("rejected");
      if (idleTimeoutOutcome.status === "rejected") {
        expect(idleTimeoutOutcome.reason).toEqual({ kind: "TimedOut", code: "25P03" });
      }

      // 3. Pool recovers immediately after FATAL client destruction!
      const afterRecovery = await pooledOracle.getProposalDetail({
        tenantId: seeded.tenants.acme.id,
        userId: seeded.users.alice.id,
        proposalId: seeded.proposals.acmeProp.id,
      });
      expect(afterRecovery.status).toBe("ok");

      // 4. PG 18 FATAL `25P04` (`transaction_timeout`) through PgBouncer -> TimedOut("25P04")!
      //    PG 18 arms `transaction_timeout` at BEGIN from role/database defaults (never retroactive via SET LOCAL),
      //    so we scope it strictly to this isolated clone DB and connect through a fresh PgBouncer instance.
      await db.admin.query(
        `ALTER ROLE app_web IN DATABASE "${db.dbName}" SET transaction_timeout = '150ms'`,
      );
      const txBouncer = await startPgBouncer({
        targetHost: directUrl.hostname,
        targetPort: Number.parseInt(directUrl.port, 10),
        database: db.dbName,
        defaultPoolSize: 2,
        users: [{ username: "app_web", password: "pgcanon_app_web" }],
      });
      const txTimeoutWeb = createPgDriver({
        connectionString: txBouncer.urlFor("app_web", "pgcanon_app_web"),
        max: 2,
      });
      try {
        const txTimeoutOutcome = await runWriteTx(
          txTimeoutWeb,
          {
            operation: "pgbouncer.probe_25p04",
            accessMode: "READ WRITE",
          },
          async (txCtx) => {
            await txCtx.bodyQuery("SELECT pg_catalog.pg_sleep(0.35)");
            return { status: "applied", value: "unreachable" };
          },
        );
        expect(txTimeoutOutcome.status).toBe("rejected");
        if (txTimeoutOutcome.status === "rejected") {
          expect(txTimeoutOutcome.reason).toEqual({ kind: "TimedOut", code: "25P04" });
        }
      } finally {
        await txTimeoutWeb.close();
        await txBouncer.stop();
      }
    } finally {
      await Promise.allSettled([pooledWeb.close(), pooledWorker.close()]);
      await bouncer.stop();
    }
  });
});
