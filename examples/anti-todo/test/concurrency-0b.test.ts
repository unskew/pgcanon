/**
 * Core invariant: Deterministic 2-connection concurrency schedules on direct
 * PG 18 connections (retries OFF, zero `40P01`) for Iteration 0b:
 * - W3 `FOR SHARE` non-blocking via `pg_locks` + reverse-order account pairs + archival blocking
 * - W3 concurrent idempotency replay & conflict
 * - W4 vs W6 concurrent credit cap vs draft total reduction (+ negative control)
 * - W5 concurrent different-batch seals
 * - W6 concurrent draft edits (`StaleVersion`)
 * - `default_transaction_isolation = 'repeatable read'` override proof
 */

import { createPgDriver, isPgDatabaseError } from "@pgcanon/kernel";
import { createBarrier } from "@pgcanon/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import { createRawPgOracle, seedScenario } from "../src/index.js";
import { assertLedgerShareLocks, runBlockedPair } from "./concurrency-schedules.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

describe("Iteration 0b — Deterministic 2-Connection Concurrency & Negative Controls (Retries OFF)", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("W3 FOR SHARE non-blocking proof (pg_locks) + reverse-order pairs + archival serialization + concurrent idempotency", async () => {
    const db = await openTestDatabase("w3_concurrency");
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
      ledgerAccounts: {
        cash: { tenantKey: "acme", code: "1000", name: "Cash", type: "asset", currency: "USD" },
        rev: { tenantKey: "acme", code: "4000", name: "Rev", type: "revenue", currency: "USD" },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const cashId = seeded.ledgerAccounts.cash.id;
    const revId = seeded.ledgerAccounts.rev.id;

    await assertLedgerShareLocks(db, acmeId, aliceId, cashId, revId, (input, afterAnchorLock) =>
      db.oracle.postLedgerTransaction(input, { testHooks: { afterAnchorLock } }),
    );

    // The second request blocks on the advisory lock and replays the committed receipt.
    const idemReq = {
      scope: { kind: "tenant" as const, tenantId: acmeId, userId: aliceId },
      description: "Idempotent concurrent post",
      idempotencyKey: "race-idem-1",
      legs: [
        { accountId: cashId, amountMinor: 500n, currency: "USD" },
        { accountId: revId, amountMinor: -500n, currency: "USD" },
      ],
    };

    const [ir1, ir2] = await runBlockedPair(
      db.admin,
      (afterAnchorLock) =>
        db.oracle.postLedgerTransaction(idemReq, {
          testHooks: {
            afterAnchorLock,
          },
        }),
      (afterEntry) =>
        db.oracle.postLedgerTransaction(idemReq, {
          testHooks: {
            afterEntry,
          },
        }),
    );
    expect(ir1.status).toBe("applied");
    expect(ir2.status).toBe("replayed");
    if (ir1.status === "applied" && ir2.status === "replayed") {
      expect(ir2.value.transactionId).toBe(ir1.value.transactionId);
    }
  });

  it("W4 vs W6 concurrent race (credit vs total reduction) + negative control: serialized on proposals anchor, zero 40P01", async () => {
    const db = await openTestDatabase("w4_vs_w6_race");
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
      proposals: {
        prop: {
          tenantKey: "acme",
          customerCode: "CUST-RACE",
          title: "Live Draft",
          status: "draft",
          createdByKey: "alice",
          lines: [
            { position: 1, description: "Main", qtyFixed4: 10_000n, unitPriceMinor: 10_000n },
          ],
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;
    const prop = seeded.proposals.prop;
    const lineId = prop.lineIds[0];
    expect(lineId).toBeDefined();
    if (lineId === undefined) return;

    const [r4, r6] = await runBlockedPair(
      db.admin,
      (afterAnchorLock) =>
        db.oracle.issueCreditAdjustment(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: prop.id,
            amountMinor: 7_000n,
            reason: "Concurrent credit",
          },
          {
            testHooks: {
              afterAnchorLock,
            },
          },
        ),
      (afterEntry) =>
        db.oracle.editDraftProposal(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: prop.id,
            expectedVersion: 1,
            lines: [
              {
                id: lineId,
                position: 1,
                description: "Reduced",
                qtyFixed4: 10_000n,
                unitPriceMinor: 5_000n,
              },
            ],
          },
          {
            testHooks: {
              afterEntry,
            },
          },
        ),
    );
    expect(r4.status).toBe("applied");
    expect(r6.status).toBe("rejected");
    if (r6.status === "rejected") {
      expect(r6.reason).toMatchObject({ kind: "GuardFailed", guard: "belowCreditedAmount" });
    }

    // Negative control: unanchored writers passing naive read checks concurrently still hit DB CHECK proposals_credited_le_total!
    const barrier = createBarrier(2, { timeoutMs: 5_000 });
    const runNaiveCredit = async (): Promise<"committed" | "cap_23514"> => {
      const conn = await db.migrator.connect();
      try {
        await conn.query("BEGIN");
        const cur = await conn.query<{ readonly rem: string }>(
          "SELECT (total_minor - credited_minor)::text AS rem FROM public.proposals WHERE tenant_id = $1::uuid AND id = $2::uuid",
          [acmeId, prop.id],
        );
        // Both threads concurrently observe 3,000 remaining!
        expect(cur.rows[0]?.rem).toBe("3000");
        await barrier.arrive();
        await conn.query(
          `INSERT INTO public.credit_adjustments (tenant_id, proposal_id, amount_minor, reason, created_by)
           VALUES ($1::uuid, $2::uuid, 2500, 'Naive race', $3::uuid)`,
          [acmeId, prop.id, aliceId],
        );
        await conn.query("COMMIT");
        return "committed";
      } catch (err) {
        await conn.query("ROLLBACK").catch(() => {});
        if (
          isPgDatabaseError(err) &&
          err.code === "23514" &&
          err.constraint === "proposals_credited_le_total"
        ) {
          return "cap_23514";
        }
        throw err;
      } finally {
        conn.release();
      }
    };

    const writers = [runNaiveCredit(), runNaiveCredit()];
    try {
      const negOutcomes = await Promise.all(writers);
      expect(negOutcomes.sort()).toEqual(["cap_23514", "committed"]);
    } finally {
      barrier.abort();
      await Promise.allSettled(writers);
    }
  });

  it("W5 concurrent seals of two different batches & W6 concurrent draft edits (StaleVersion): zero 40P01", async () => {
    const db = await openTestDatabase("w5_w6_concurrency");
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
      proposals: {
        prop: {
          tenantKey: "acme",
          customerCode: "CUST-1",
          title: "Original",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 5_000n }],
        },
      },
      creditAdjustments: {
        c1: {
          tenantKey: "acme",
          proposalKey: "prop",
          amountMinor: 1_000n,
          reason: "Ready to export",
          createdByKey: "alice",
        },
      },
    });
    const acmeId = seeded.tenants.acme.id;
    const aliceId = seeded.users.alice.id;

    // 1. W5: Concurrent seals of BATCH-A and BATCH-B serialize on tenant advisory lock.
    const [srA, srB] = await runBlockedPair(
      db.admin,
      (afterAnchorLock) =>
        db.oracle.sealExportBatch(
          { tenantId: acmeId, userId: aliceId, batchCode: "BATCH-A" },
          {
            testHooks: {
              afterAnchorLock,
            },
          },
        ),
      (afterEntry) =>
        db.oracle.sealExportBatch(
          { tenantId: acmeId, userId: aliceId, batchCode: "BATCH-B" },
          {
            testHooks: {
              afterEntry,
            },
          },
        ),
    );
    expect(srA.status).toBe("applied");
    expect(srB.status).toBe("rejected");
    if (srB.status === "rejected") {
      expect(srB.reason).toMatchObject({ kind: "GuardFailed", guard: "nothingToSeal" });
    }

    // 2. W6: Two concurrent draft edits at expectedVersion=1 -> winner v2, loser StaleVersion!
    const [er1, er2] = await runBlockedPair(
      db.admin,
      (afterAnchorLock) =>
        db.oracle.editDraftProposal(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: seeded.proposals.prop.id,
            expectedVersion: 1,
            title: "Winner Title",
          },
          {
            testHooks: {
              afterAnchorLock,
            },
          },
        ),
      (afterEntry) =>
        db.oracle.editDraftProposal(
          {
            tenantId: acmeId,
            userId: aliceId,
            proposalId: seeded.proposals.prop.id,
            expectedVersion: 1,
            title: "Loser Title",
          },
          {
            testHooks: {
              afterEntry,
            },
          },
        ),
    );
    expect(er1.status).toBe("applied");
    expect(er2.status).toBe("rejected");
    if (er2.status === "rejected") {
      expect(er2.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
    }
  });

  it("overrides default_transaction_isolation = 'repeatable read' via explicit BEGIN ISOLATION LEVEL READ COMMITTED", async () => {
    const db = await openTestDatabase("isolation_override");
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
      proposals: {
        prop: {
          tenantKey: "acme",
          customerCode: "CUST-ISO",
          title: "Isolation Test",
          status: "draft",
          createdByKey: "alice",
          lines: [{ position: 1, description: "Item", qtyFixed4: 10_000n, unitPriceMinor: 5_000n }],
        },
      },
    });

    // Force database default_transaction_isolation to 'repeatable read'!
    await db.admin.query(
      `ALTER DATABASE "${db.dbName}" SET default_transaction_isolation = 'repeatable read'`,
    );

    // Open fresh pools inheriting the database's REPEATABLE READ default.
    const freshWeb = createPgDriver({
      connectionString: db.clone.urlFor("app_web", "pgcanon_app_web"),
      max: 4,
    });
    const freshWorker = createPgDriver({
      connectionString: db.clone.urlFor("app_worker", "pgcanon_app_worker"),
      max: 2,
    });
    try {
      // Confirm session default truly IS repeatable read:
      const isoDefault = await freshWeb.query<{ readonly iso: string }>(
        "SELECT current_setting('default_transaction_isolation') AS iso",
      );
      expect(isoDefault.rows[0]?.iso).toBe("repeatable read");

      const freshOracle = createRawPgOracle({ web: freshWeb, worker: freshWorker });
      // Two concurrent edits still serialize cleanly via explicit BEGIN ISOLATION LEVEL READ COMMITTED
      // (returning StaleVersion instead of 40001 serialization error)!
      const [r1, r2] = await Promise.all([
        freshOracle.editDraftProposal({
          tenantId: seeded.tenants.acme.id,
          userId: seeded.users.alice.id,
          proposalId: seeded.proposals.prop.id,
          expectedVersion: 1,
          title: "Edit A",
        }),
        freshOracle.editDraftProposal({
          tenantId: seeded.tenants.acme.id,
          userId: seeded.users.alice.id,
          proposalId: seeded.proposals.prop.id,
          expectedVersion: 1,
          title: "Edit B",
        }),
      ]);
      const statuses = [r1.status, r2.status].sort();
      expect(statuses).toEqual(["applied", "rejected"]);
      const loser = r1.status === "rejected" ? r1 : r2;
      if (loser.status === "rejected") {
        expect(loser.reason).toEqual({ kind: "StaleVersion", expected: 1, current: 2 });
      }
    } finally {
      await Promise.allSettled([freshWeb.close(), freshWorker.close()]);
    }
  });
});
