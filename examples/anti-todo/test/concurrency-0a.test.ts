/**
 * Core invariant: Proves every Iteration 0a concurrency claim on direct PG 18
 * connections synchronized via `pg_blocking_pids()` and `pg_locks` with retries
 * OFF (asserting zero `40P01` client errors), paired with deterministic negative
 * controls proving unanchored variants fail.
 */

import { isPgDatabaseError } from "@pgcanon/kernel";
import {
  createBarrier,
  getBackendPid,
  inspectActiveLocks,
  waitUntilBlockedBy,
} from "@pgcanon/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import { seedScenario } from "../src/index.js";
import type { TestDbContext } from "./helpers.js";
import { openTestDatabase } from "./helpers.js";

function createDeferred(): { readonly promise: Promise<void>; readonly resolve: () => void } {
  let resolveFn: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    resolveFn = resolve;
  });
  return {
    promise,
    resolve: () => resolveFn?.(),
  };
}

describe("Iteration 0a — Deterministic 2-Connection Concurrency & Negative Controls (Retries OFF)", () => {
  let ctx: TestDbContext | undefined;

  afterEach(async () => {
    if (ctx !== undefined) {
      await ctx.cleanup();
      ctx = undefined;
    }
  });

  it("W1 3-owner stale-role race (anchored): pre-locking tenants blocks Bob on pg_blocking_pids() and rejects stale role with Forbidden (zero 40P01)", async () => {
    ctx = await openTestDatabase("w1_3owner_anchored");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "owner" },
            { userKey: "carol", role: "owner" },
          ],
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const carolId = seeded.users.carol.id;
    const acmeId = seeded.tenants.acme.id;

    // Direct dedicated connections so we know exact backend PIDs for pg_blocking_pids().
    const connA = await ctx.web.connect();
    const connB = await ctx.web.connect();
    try {
      const pidA = await getBackendPid(connA);
      const pidB = await getBackendPid(connB);

      // Tx 1 (Alice demotes Bob): enters tenant, acquires tenants FOR NO KEY UPDATE anchor lock.
      await connA.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await connA.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [acmeId, aliceId],
      );
      await connA.query("SELECT 1 FROM public.tenants WHERE id = $1::uuid FOR NO KEY UPDATE", [
        acmeId,
      ]);

      // Tx 2 (Bob demotes Carol): passes enter_tenant_user while Bob is STILL an owner!
      await connB.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
      await connB.query(
        "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
        [acmeId, bobId],
      );

      // Tx 2 attempts Statement 1 anchor pre-lock -> deterministically blocks on pidA.
      const tx2AnchorPromise = connB.query(
        "SELECT 1 FROM public.tenants WHERE id = $1::uuid FOR NO KEY UPDATE",
        [acmeId],
      );
      const blockers = await waitUntilBlockedBy({
        observer: ctx.admin,
        blockedPid: pidB,
        expectedBlockerPid: pidA,
        racingPromise: tx2AnchorPromise,
      });
      expect(blockers).toContain(pidA);

      // Tx 1 finishes Statement 2 (demotes Bob -> viewer) and commits.
      const tx1Res = await connA.query<{ readonly outcome: string }>(
        `WITH tenant_anchor AS (SELECT id, owner_count FROM public.tenants WHERE id = $1::uuid),
              actor_row AS (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid),
              target_member AS (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $3::uuid FOR NO KEY UPDATE),
              guard_eval AS (
                SELECT CASE
                  WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
                  WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
                  WHEN (SELECT role FROM target_member) = 'owner' AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
                  ELSE 'applied'
                END AS outcome
              ),
              updated AS (
                UPDATE public.tenant_members tm SET role = 'viewer'
                  FROM guard_eval g
                 WHERE g.outcome = 'applied' AND tm.tenant_id = $1::uuid AND tm.user_id = $3::uuid
                RETURNING OLD.role, NEW.role
              )
         SELECT g.outcome FROM guard_eval g LEFT JOIN updated u ON true`,
        [acmeId, aliceId, bobId],
      );
      expect(tx1Res.rows[0]?.outcome).toBe("applied");
      await connA.query("COMMIT");

      // Tx 2 unblocks cleanly and runs Statement 2 on a FRESH READ COMMITTED snapshot.
      await tx2AnchorPromise;
      const tx2Res = await connB.query<{ readonly outcome: string }>(
        `WITH tenant_anchor AS (SELECT id, owner_count FROM public.tenants WHERE id = $1::uuid),
              actor_row AS (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid),
              target_member AS (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $3::uuid FOR NO KEY UPDATE),
              guard_eval AS (
                SELECT CASE
                  WHEN (SELECT role FROM actor_row) IS DISTINCT FROM 'owner' THEN 'forbidden'
                  WHEN NOT EXISTS (SELECT 1 FROM target_member) THEN 'not_found'
                  WHEN (SELECT role FROM target_member) = 'owner' AND (SELECT owner_count FROM tenant_anchor) - 1 < 1 THEN 'last_owner'
                  ELSE 'applied'
                END AS outcome
              ),
              updated AS (
                UPDATE public.tenant_members tm SET role = 'viewer'
                  FROM guard_eval g
                 WHERE g.outcome = 'applied' AND tm.tenant_id = $1::uuid AND tm.user_id = $3::uuid
                RETURNING OLD.role, NEW.role
              )
         SELECT g.outcome FROM guard_eval g LEFT JOIN updated u ON true`,
        [acmeId, bobId, carolId],
      );
      expect(tx2Res.rows[0]?.outcome).toBe("forbidden");
      await connB.query("ROLLBACK");
    } finally {
      connA.release();
      connB.release();
    }

    // Verify Carol is still owner, Bob is viewer, and owner_count = 2.
    const state = await ctx.migrator.query<{
      readonly bob_role: string;
      readonly carol_role: string;
      readonly owner_count: string;
    }>(
      `SELECT
         (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid) AS bob_role,
         (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $3::uuid) AS carol_role,
         (SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid) AS owner_count`,
      [acmeId, bobId, carolId],
    );
    expect(state.rows[0]).toEqual({
      bob_role: "viewer",
      carol_role: "owner",
      owner_count: "2",
    });
  });

  it("W1 3-owner NEGATIVE CONTROL (unanchored): without tenants pre-lock, concurrently demoted Bob illegally demotes Carol", async () => {
    ctx = await openTestDatabase("w1_3owner_negctrl");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "owner" },
            { userKey: "carol", role: "owner" },
          ],
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const carolId = seeded.users.carol.id;
    const acmeId = seeded.tenants.acme.id;

    // Both transactions read actor role BEFORE either commits, skipping the tenants anchor pre-lock.
    const afterActorCheck = createBarrier(2);
    const db = ctx;
    const runUnanchored = async (actorId: string, targetId: string): Promise<void> => {
      const conn = await db.web.connect();
      try {
        await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
        await conn.query(
          "SELECT * FROM app.enter_tenant_user($1::uuid, $2::uuid, ARRAY['owner']::text[])",
          [acmeId, actorId],
        );
        const actor = await conn.query<{ readonly role: string }>(
          "SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
          [acmeId, actorId],
        );
        expect(actor.rows[0]?.role).toBe("owner");
        await afterActorCheck.arrive();

        // Disjoint target rows (Bob vs Carol): zero row-lock conflict! Both succeed!
        await conn.query(
          "UPDATE public.tenant_members SET role = 'viewer' WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
          [acmeId, targetId],
        );
        await conn.query("COMMIT");
      } finally {
        conn.release();
      }
    };

    await Promise.all([runUnanchored(aliceId, bobId), runUnanchored(bobId, carolId)]);

    // Negative control proves the bug: BOTH Bob and Carol got demoted (owner_count fell to 1!).
    const state = await ctx.migrator.query<{
      readonly bob_role: string;
      readonly carol_role: string;
      readonly owner_count: string;
    }>(
      `SELECT
         (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid) AS bob_role,
         (SELECT role FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $3::uuid) AS carol_role,
         (SELECT owner_count::text FROM public.tenants WHERE id = $1::uuid) AS owner_count`,
      [acmeId, bobId, carolId],
    );
    expect(state.rows[0]).toEqual({
      bob_role: "viewer",
      carol_role: "viewer",
      owner_count: "1",
    });
  });

  it("W1 2-owner self-demotion race (anchored + DB negative control): exactly 1 succeeds, 1 rejects lastOwner, zero 40P01", async () => {
    ctx = await openTestDatabase("w1_2owner_race");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "owner" },
          ],
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const acmeId = seeded.tenants.acme.id;

    // Run real W1 oracle concurrently on 2 pooled connections with exact PID lock verification.
    const db = ctx;
    let tx1Pid = 0;
    let tx2Pid = 0;
    const tx1Locked = createDeferred();
    const tx2Entered = createDeferred();
    const releaseTx1 = createDeferred();

    const tx1Promise = db.oracle.changeMemberRole(
      { tenantId: acmeId, actorUserId: aliceId, targetUserId: aliceId, newRole: "member" },
      {
        testHooks: {
          afterAnchorLock: async (hookCtx) => {
            tx1Pid = await hookCtx.getBackendPid();
            tx1Locked.resolve();
            await releaseTx1.promise;
          },
        },
      },
    );

    const tx2Promise = (async () => {
      await tx1Locked.promise;
      return await db.oracle.changeMemberRole(
        { tenantId: acmeId, actorUserId: bobId, targetUserId: bobId, newRole: "member" },
        {
          testHooks: {
            afterEntry: async (hookCtx) => {
              tx2Pid = await hookCtx.getBackendPid();
              tx2Entered.resolve();
            },
          },
        },
      );
    })();

    try {
      await tx2Entered.promise;
      expect(tx1Pid).toBeGreaterThan(0);
      expect(tx2Pid).toBeGreaterThan(0);
      expect(tx2Pid).not.toBe(tx1Pid);

      const blockers = await waitUntilBlockedBy({
        observer: db.admin,
        blockedPid: tx2Pid,
        expectedBlockerPid: tx1Pid,
        racingPromise: tx2Promise,
      });
      expect(blockers).toContain(tx1Pid);
    } finally {
      releaseTx1.resolve();
    }

    const [r1, r2] = await Promise.all([tx1Promise, tx2Promise]);

    expect(r1.status).toBe("applied");
    expect(r2.status).toBe("rejected");
    if (r2.status === "rejected") {
      expect(r2.reason).toEqual({ kind: "GuardFailed", guard: "lastOwner" });
    }

    // Negative control: even if two naive writers skip W1 and both pass `SELECT count(*) > 1`
    // concurrently, DB-authoritative invariant_owner counter + tenants_last_owner rejects the 2nd!
    await ctx.oracle.changeMemberRole({
      tenantId: acmeId,
      actorUserId: bobId,
      targetUserId: aliceId,
      newRole: "owner",
    });

    const naiveBarrier = createBarrier(2);
    const runNaiveCountCheck = async (
      targetId: string,
    ): Promise<"committed" | "last_owner_23514"> => {
      const conn = await db.migrator.connect();
      try {
        await conn.query("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE");
        const cnt = await conn.query<{ readonly c: string }>(
          "SELECT count(*)::text AS c FROM public.tenant_members WHERE tenant_id = $1::uuid AND role = 'owner'",
          [acmeId],
        );
        // Both threads observe count = 2 under READ COMMITTED!
        expect(cnt.rows[0]?.c).toBe("2");
        await naiveBarrier.arrive();
        await conn.query(
          "UPDATE public.tenant_members SET role = 'member' WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
          [acmeId, targetId],
        );
        await conn.query("COMMIT");
        return "committed";
      } catch (err) {
        await conn.query("ROLLBACK").catch(() => {});
        if (
          isPgDatabaseError(err) &&
          err.code === "23514" &&
          err.constraint === "tenants_last_owner"
        ) {
          return "last_owner_23514";
        }
        throw err;
      } finally {
        conn.release();
      }
    };

    const naiveOutcomes = await Promise.all([
      runNaiveCountCheck(aliceId),
      runNaiveCountCheck(bobId),
    ]);
    expect(naiveOutcomes.sort()).toEqual(["committed", "last_owner_23514"]);
  });

  it("W2 concurrent invitation accepts: second accept blocks on invitation lock and rejects alreadyAccepted (zero 40P01)", async () => {
    ctx = await openTestDatabase("w2_concurrent_accept");
    const seeded = await seedScenario(ctx.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      invitations: {
        carolInv: {
          tenantKey: "acme",
          email: "carol@example.com",
          role: "member",
          token: "tok-carol-race",
          createdByKey: "alice",
          expiresInSeconds: 3600,
        },
      },
    });
    const carolId = seeded.users.carol.id;
    const acmeId = seeded.tenants.acme.id;

    const db = ctx;
    let tx1Pid = 0;
    let tx2Pid = 0;
    const tx1Locked = createDeferred();
    const tx2Entered = createDeferred();
    const releaseTx1 = createDeferred();

    const tx1Promise = db.oracle.acceptInvitation(
      { userId: carolId, token: "tok-carol-race" },
      {
        testHooks: {
          afterAnchorLock: async (hookCtx) => {
            tx1Pid = await hookCtx.getBackendPid();
            tx1Locked.resolve();
            await releaseTx1.promise;
          },
        },
      },
    );

    const tx2Promise = (async () => {
      await tx1Locked.promise;
      return await db.oracle.acceptInvitation(
        { userId: carolId, token: "tok-carol-race" },
        {
          testHooks: {
            afterEntry: async (hookCtx) => {
              tx2Pid = await hookCtx.getBackendPid();
              tx2Entered.resolve();
            },
          },
        },
      );
    })();

    try {
      await tx2Entered.promise;
      expect(tx1Pid).toBeGreaterThan(0);
      expect(tx2Pid).toBeGreaterThan(0);
      const blockers = await waitUntilBlockedBy({
        observer: db.admin,
        blockedPid: tx2Pid,
        expectedBlockerPid: tx1Pid,
        racingPromise: tx2Promise,
      });
      expect(blockers).toContain(tx1Pid);
    } finally {
      releaseTx1.resolve();
    }

    const [r1, r2] = await Promise.all([tx1Promise, tx2Promise]);

    expect(r1.status).toBe("applied");
    expect(r2.status).toBe("rejected");
    if (r2.status === "rejected") {
      expect(r2.reason).toEqual({ kind: "GuardFailed", guard: "alreadyAccepted" });
    }

    const counts = await ctx.migrator.query<{
      readonly members: string;
      readonly outbox: string;
    }>(
      `SELECT
         (SELECT count(*)::text FROM public.tenant_members WHERE tenant_id = $1::uuid AND user_id = $2::uuid) AS members,
         (SELECT count(*)::text FROM public.outbox_messages WHERE tenant_id = $1::uuid) AS outbox`,
      [acmeId, carolId],
    );
    expect(counts.rows[0]).toEqual({ members: "1", outbox: "1" });
  });

  it("R5 concurrent outbox claiming: SKIP LOCKED lets Worker 2 claim row #2 without blocking on Worker 1's active lock", async () => {
    ctx = await openTestDatabase("r5_outbox_skip_locked");
    await seedScenario(ctx.migrator, {
      users: { alice: { email: "alice@example.com", name: "Alice" } },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [{ userKey: "alice", role: "owner" }],
        },
      },
      outbox: [
        { tenantKey: "acme", topic: "evt.1", payload: { seq: 1 } },
        { tenantKey: "acme", topic: "evt.2", payload: { seq: 2 } },
      ],
    });

    let worker1Pid = 0;
    const worker1Claimed = createDeferred();
    const releaseWorker1 = createDeferred();

    const w1Promise = ctx.oracle.claimOutboxBatch(
      { actor: "worker:1", limit: 1, leaseSeconds: 60 },
      {
        testHooks: {
          beforeCommit: async (hookCtx) => {
            worker1Pid = await hookCtx.getBackendPid();
            worker1Claimed.resolve();
            await releaseWorker1.promise;
          },
        },
      },
    );

    let w2Result: Awaited<ReturnType<typeof ctx.oracle.claimOutboxBatch>>;
    try {
      await worker1Claimed.promise;
      expect(worker1Pid).toBeGreaterThan(0);

      // Verify Worker 1 currently holds an active RowExclusiveLock on outbox_messages via pg_locks.
      const locks = await inspectActiveLocks(ctx.admin, [worker1Pid]);
      expect(
        locks.some(
          (l) => l.relation === "outbox_messages" && l.mode === "RowExclusiveLock" && l.granted,
        ),
      ).toBe(true);

      // While Worker 1 STILL holds the uncommitted lock on row #1, Worker 2 claims row #2 immediately!
      w2Result = await ctx.oracle.claimOutboxBatch({
        actor: "worker:2",
        limit: 1,
        leaseSeconds: 60,
      });
      expect(w2Result.status).toBe("ok");
    } finally {
      releaseWorker1.resolve();
    }

    const w1Result = await w1Promise;
    expect(w1Result.status).toBe("ok");

    if (w1Result.status === "ok" && w2Result.status === "ok") {
      expect(w1Result.value).toHaveLength(1);
      expect(w2Result.value).toHaveLength(1);
      const m1 = w1Result.value[0];
      const m2 = w2Result.value[0];
      expect(m1).toBeDefined();
      expect(m2).toBeDefined();
      if (m1 !== undefined && m2 !== undefined) {
        expect(m1.id).not.toBe(m2.id);
        expect([m1.topic, m2.topic].sort()).toEqual(["evt.1", "evt.2"]);
      }
    }
  });

  it("50-worker smoke burst (W1 + W2, retries OFF): zero 40P01 deadlocks and exact single-winner invariants", async () => {
    const db = await openTestDatabase("smoke_burst_50");
    ctx = db;
    const seeded = await seedScenario(db.migrator, {
      users: {
        alice: { email: "alice@example.com", name: "Alice" },
        bob: { email: "bob@example.com", name: "Bob" },
        carol: { email: "carol@example.com", name: "Carol" },
      },
      tenants: {
        acme: {
          name: "Acme",
          createdByKey: "alice",
          members: [
            { userKey: "alice", role: "owner" },
            { userKey: "bob", role: "owner" },
          ],
        },
      },
      invitations: {
        burstInv: {
          tenantKey: "acme",
          email: "carol@example.com",
          role: "member",
          token: "tok-burst-50",
          createdByKey: "alice",
          expiresInSeconds: 3600,
        },
      },
    });
    const aliceId = seeded.users.alice.id;
    const bobId = seeded.users.bob.id;
    const carolId = seeded.users.carol.id;
    const acmeId = seeded.tenants.acme.id;

    // 50 concurrent W1 demotion attempts alternating Alice->Bob and Bob->Alice.
    const w1Burst = await Promise.all(
      Array.from({ length: 50 }, (_, idx) =>
        db.oracle.changeMemberRole({
          tenantId: acmeId,
          actorUserId: idx % 2 === 0 ? aliceId : bobId,
          targetUserId: idx % 2 === 0 ? bobId : aliceId,
          newRole: "member",
        }),
      ),
    );
    expect(w1Burst.filter((r) => r.status === "applied")).toHaveLength(1);
    for (const r of w1Burst) {
      if (r.status === "rejected") {
        expect(r.reason.kind).not.toBe("Contended");
      }
    }

    const ownerCountRes = await db.migrator.query<{ readonly owner_count: string }>(
      "SELECT owner_count::text AS owner_count FROM public.tenants WHERE id = $1::uuid",
      [acmeId],
    );
    expect(ownerCountRes.rows[0]?.owner_count).toBe("1");

    // 50 concurrent W2 invitation accept attempts on the exact same token.
    const w2Burst = await Promise.all(
      Array.from({ length: 50 }, () =>
        db.oracle.acceptInvitation({
          userId: carolId,
          token: "tok-burst-50",
        }),
      ),
    );
    expect(w2Burst.filter((r) => r.status === "applied")).toHaveLength(1);
    expect(
      w2Burst.filter(
        (r) =>
          r.status === "rejected" &&
          r.reason.kind === "GuardFailed" &&
          r.reason.guard === "alreadyAccepted",
      ),
    ).toHaveLength(49);
  });
});
