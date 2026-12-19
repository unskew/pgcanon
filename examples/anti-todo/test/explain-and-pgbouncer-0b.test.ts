/**
 * Core invariant: Empirical PG 18 verification probes for Iteration 0b:
 * 1. `MERGE ... WHEN NOT MATCHED BY SOURCE` vs `three-step` `EXPLAIN (ANALYZE, BUFFERS)`
 *    under `app_web` at realistic 10,000-line volume (locking in the Iteration 3 strategy).
 * 2. Skewed-volume `EXPLAIN` under `app_web` (`force_custom_plan` & `force_generic_plan`)
 *    plus `search_owner` GIN index proof for R4 non-LEAKPROOF FTS.
 * 3. Real transaction-mode PgBouncer lane (`pool_mode = transaction`): GUC non-leakage
 *    across multiplexed tenants/scopes and PG 18 FATAL timeouts (`25P03` / `25P04`).
 */

import {
  apply,
  asSystem,
  asTenant,
  codecs,
  createPgDriver,
  defineProjection,
  lockedTransition,
  outputShape,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
  run,
} from "@pgcanon/kernel";
import { findPgBouncerBinary, startPgBouncer } from "@pgcanon/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import {
  antiTodoGraph,
  createInvitationTransition,
  createRawPgOracle,
  proposalDetailProjection,
  seedScenario,
  tenantSystemOverviewProjection,
} from "../src/index.js";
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

  it("runs @pgcanon/kernel run() and apply() directly through transaction-mode PgBouncer", async () => {
    const pgbouncerBin = findPgBouncerBinary();
    expect(pgbouncerBin).toBeDefined();

    const db = await openTestDatabase("pgbouncer_kernel_lane");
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
          title: "Acme Kernel Proposal",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 5_000n }],
        },
        betaProp: {
          tenantKey: "beta",
          customerCode: "BETA-1",
          title: "Beta Kernel Proposal",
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
      defaultPoolSize: 2,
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

    const acmeId = seeded.tenants.acme.id;
    const betaId = seeded.tenants.beta.id;
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;

    try {
      // 1. Multiplexed kernel run() + apply() across asTenant with web_scope_proven() & zero GUC leakage.
      const outcomes = await Promise.all(
        Array.from({ length: 20 }, async (_, idx) => {
          if (idx % 4 === 0) {
            const res = await run(pooledWeb, proposalDetailProjection, asTenant(acmeId, aliceId), {
              proposalId: seeded.proposals.acmeProp.id,
            });
            expect(res.status).toBe("ok");
            if (res.status === "ok") expect(res.value.title).toBe("Acme Kernel Proposal");
          } else if (idx % 4 === 1) {
            const res = await run(pooledWeb, proposalDetailProjection, asTenant(betaId, bobId), {
              proposalId: seeded.proposals.betaProp.id,
            });
            expect(res.status).toBe("ok");
            if (res.status === "ok") expect(res.value.title).toBe("Beta Kernel Proposal");
          } else if (idx % 4 === 2) {
            const isAcme = idx % 8 === 2;
            const res = await apply(
              pooledWeb,
              createInvitationTransition,
              isAcme ? asTenant(acmeId, aliceId) : asTenant(betaId, bobId),
              {
                email: `pgb-${idx}@example.com`,
                role: "member",
                token: `tok-pgb-kernel-${idx}`,
                expiresAt: "2027-01-01T00:00:00.000000Z",
              },
            );
            expect(res.status).toBe("applied");
            if (res.status === "applied") {
              expect(res.value.tenantId).toBe(isAcme ? acmeId : betaId);
            }
          } else {
            const probe = await pooledWeb.query<{
              readonly cnt: string;
              readonly sk: string | null;
              readonly proven: string;
            }>(
              "SELECT count(*)::text AS cnt, app.scope_kind() AS sk, app.web_scope_proven() AS proven FROM public.proposals",
            );
            expect(probe.rows[0]).toEqual({ cnt: "0", sk: null, proven: "f" });
          }
          return true;
        }),
      );
      expect(outcomes).toHaveLength(20);

      // 2. asSystem 2-step issue_system_audit + attach_system_audit across DIFFERENT PgBouncer server backends!
      let issuePid: number | undefined;
      let attachPid: number | undefined;
      let pinnerConn: PgLeasedConnection | undefined;

      const pidSpyWorker: PgDriver = {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          return await pooledWorker.query<TRow>(sql, params);
        },
        async connect(): Promise<PgLeasedConnection> {
          const inner = await pooledWorker.connect();
          const wrapped: PgLeasedConnection = {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.includes("app.issue_system_audit(")) {
                const injected = sql.replace(
                  "SELECT audit_id::text AS audit_id, proof",
                  "SELECT audit_id::text AS audit_id, proof, pg_catalog.pg_backend_pid() AS __pgc_pid",
                );
                const res = await inner.query<TRow & { readonly __pgc_pid?: number }>(
                  injected,
                  params,
                );
                issuePid = res.rows[0]?.__pgc_pid;
                // Pin the just-returned backend (MRU in PgBouncer's transaction pool) in a separate tx
                // so the very next BEGIN READ ONLY + attach_system_audit lands on the second backend.
                pinnerConn = await pooledWorker.connect();
                await pinnerConn.query("BEGIN");
                await pinnerConn.query("SELECT pg_catalog.pg_backend_pid()");
                return res;
              }
              if (sql.includes("app.attach_system_audit(")) {
                const injected = sql.replace(
                  "a.audit_id::text AS audit_id",
                  "a.audit_id::text AS audit_id, pg_catalog.pg_backend_pid() AS __pgc_pid",
                );
                const res = await inner.query<TRow & { readonly __pgc_pid?: number }>(
                  injected,
                  params,
                );
                attachPid = res.rows[0]?.__pgc_pid;
                return res;
              }
              return await inner.query<TRow>(sql, params);
            },
            release(destroy?: boolean): void {
              inner.release(destroy);
            },
          };
          return wrapped;
        },
        async close(): Promise<void> {
          // Owned by outer finally block.
        },
      };

      try {
        const sysRes = await run(
          pidSpyWorker,
          tenantSystemOverviewProjection,
          asSystem("pgbouncer-audit-lane").forTenant(acmeId, "cross-backend attach proof"),
          {},
        );
        expect(sysRes.status).toBe("ok");
        expect(issuePid).toBeDefined();
        expect(attachPid).toBeDefined();
        expect(attachPid).not.toBe(issuePid);
        if (sysRes.status === "ok") {
          expect(sysRes.entry?.auditId).toBeTruthy();
        }
      } finally {
        if (pinnerConn !== undefined) {
          await pinnerConn.query("ROLLBACK").catch(() => {});
          pinnerConn.release();
          pinnerConn = undefined;
        }
      }

      // Rolled-back asSystem read (NotFound -> ROLLBACK) MUST preserve its committed system_access_log row!
      const missingProposalSystemProj = defineProjection(antiTodoGraph, {
        name: "pgbouncer.system_missing_proposal",
        from: "proposals",
        alias: "p",
        cardinality: "one",
        scopes: ["system"],
        where: ({ cols, expr }) =>
          expr.eq(cols.id, expr.param("00000000-0000-7000-8000-000000000099", codecs.uuid)),
        select: ({ cols }) => ({ id: cols.id }),
      });
      const rollbackRead = await run(
        pooledWorker,
        missingProposalSystemProj,
        asSystem("pgbouncer-rollback-probe").forTenant(acmeId, "survives rollback"),
        {},
      );
      expect(rollbackRead.status).toBe("failed");
      if (rollbackRead.status === "failed") {
        expect(rollbackRead.reason.kind).toBe("NotFound");
      }
      const auditCheck = await db.admin.query<{ readonly reason: string }>(
        `SELECT reason FROM public.system_access_log
          WHERE tenant_id = $1::uuid AND actor = 'pgbouncer-rollback-probe'`,
        [acmeId],
      );
      expect(auditCheck.rows).toEqual([{ reason: "survives rollback" }]);

      // 3. Kernel executor classification for PG 18 FATAL 25P03 (idle_in_transaction_session_timeout) on PgBouncer.
      const idleTimeoutTransition = lockedTransition<
        Record<string, never>,
        Record<string, never>,
        { readonly ok: typeof codecs.boolean }
      >(antiTodoGraph, {
        name: "pgbouncer.kernel_probe_25p03",
        scopes: ["tenant"],
        touchesTables: ["tenants"],
        output: outputShape({ ok: codecs.boolean }),
        locks: ({ runtime }) => [
          { kind: "scopeLock", table: "tenants", where: { id: runtime.tenantId ?? acmeId } },
        ],
        loadState: async ({ read }) => {
          await new Promise<void>((r) => setTimeout(r, 240));
          await read.query("SELECT 1");
          return {};
        },
        decide: () => ({ kind: "apply", effects: [], buildValue: () => ({ ok: true }) }),
      });

      await db.admin.query(
        `ALTER ROLE app_web IN DATABASE "${db.dbName}" SET idle_in_transaction_session_timeout = '100ms'`,
      );
      const idleBouncer = await startPgBouncer({
        targetHost: directUrl.hostname,
        targetPort: Number.parseInt(directUrl.port, 10),
        database: db.dbName,
        defaultPoolSize: 2,
        users: [{ username: "app_web", password: "pgcanon_app_web" }],
      });
      const idleWeb = createPgDriver({
        connectionString: idleBouncer.urlFor("app_web", "pgcanon_app_web"),
        max: 2,
      });
      try {
        const res25p03 = await apply(idleWeb, idleTimeoutTransition, asTenant(acmeId, aliceId), {});
        expect(res25p03.status).toBe("rejected");
        if (res25p03.status === "rejected") {
          expect(res25p03.reason).toEqual({ kind: "TimedOut", code: "25P03" });
        }
        // Pool recovers cleanly after FATAL 25P03 connection destruction.
        const recover = await run(idleWeb, proposalDetailProjection, asTenant(acmeId, aliceId), {
          proposalId: seeded.proposals.acmeProp.id,
        });
        expect(recover.status).toBe("ok");
      } finally {
        await idleWeb.close();
        await idleBouncer.stop();
        await db.admin.query(
          `ALTER ROLE app_web IN DATABASE "${db.dbName}" RESET idle_in_transaction_session_timeout`,
        );
      }

      // 4. Kernel executor classification for PG 18 FATAL 25P04 (transaction_timeout) on PgBouncer via run() and apply().
      const tenantReadProjection = defineProjection(antiTodoGraph, {
        name: "pgbouncer.kernel_probe_25p04_read",
        from: "tenants",
        alias: "t",
        cardinality: "one",
        scopes: ["tenant"],
        select: ({ cols }) => ({ id: cols.id }),
      });
      const slowSleepTransition = lockedTransition<
        Record<string, never>,
        Record<string, never>,
        { readonly ok: typeof codecs.boolean }
      >(antiTodoGraph, {
        name: "pgbouncer.kernel_probe_25p04_write",
        scopes: ["tenant"],
        touchesTables: ["tenants"],
        output: outputShape({ ok: codecs.boolean }),
        locks: ({ runtime }) => [
          { kind: "scopeLock", table: "tenants", where: { id: runtime.tenantId ?? acmeId } },
        ],
        loadState: async ({ read }) => {
          await read.query("SELECT pg_catalog.pg_sleep(0.35)");
          return {};
        },
        decide: () => ({ kind: "apply", effects: [], buildValue: () => ({ ok: true }) }),
      });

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
      const txWeb = createPgDriver({
        connectionString: txBouncer.urlFor("app_web", "pgcanon_app_web"),
        max: 2,
      });
      // Inject pg_sleep inside run()'s active READ ONLY transaction (expr.sql rightly blocks pg_sleep!).
      const slowTxWeb: PgDriver = {
        async query<TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> {
          return await txWeb.query<TRow>(sql, params);
        },
        async connect(): Promise<PgLeasedConnection> {
          const inner = await txWeb.connect();
          return {
            async query<TRow = Record<string, unknown>>(
              sql: string,
              params?: readonly unknown[],
            ): Promise<PgQueryResult<TRow>> {
              if (sql.includes("FROM public.tenants t")) {
                await inner.query("SELECT pg_catalog.pg_sleep(0.35)");
              }
              return await inner.query<TRow>(sql, params);
            },
            release(destroy?: boolean): void {
              inner.release(destroy);
            },
          };
        },
        async close(): Promise<void> {
          await txWeb.close();
        },
      };
      try {
        const read25p04 = await run(slowTxWeb, tenantReadProjection, asTenant(acmeId, aliceId), {});
        expect(read25p04.status).toBe("failed");
        if (read25p04.status === "failed") {
          expect(read25p04.reason).toEqual({ kind: "TimedOut", code: "25P04" });
        }

        const write25p04 = await apply(txWeb, slowSleepTransition, asTenant(acmeId, aliceId), {});
        expect(write25p04.status).toBe("rejected");
        if (write25p04.status === "rejected") {
          expect(write25p04.reason).toEqual({ kind: "TimedOut", code: "25P04" });
        }
      } finally {
        await txWeb.close();
        await txBouncer.stop();
      }
    } finally {
      await Promise.allSettled([pooledWeb.close(), pooledWorker.close()]);
      await bouncer.stop();
    }
  });
});
