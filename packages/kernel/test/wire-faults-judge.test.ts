/**
 * Core invariant: The wire-fault judge can fail. Each case runs one real trial on the
 * direct route with a lane that lies about its outcome, and the judge must name the lie:
 * a COMMIT PostgreSQL applied reported as lost, a COMMIT it never received reported as
 * applied, an unknown outcome claimed when no COMMIT was sent, and a server timeout
 * reported as something else. Without these, a judge whose query matched no rows would
 * leave every sweep in `wire-faults-*.test.ts` green.
 */

import type pg from "pg";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import type { WireFault, WireMessage } from "../src/testing/index.js";
import { misfire, serverTimeoutViolation } from "./wire-faults/campaign.js";
import {
  createWireEnv,
  findCommitFrame,
  type Lane,
  probePooledConnections,
  type Reported,
  recordLane,
  runTrial,
  TENANT,
  type WireEnv,
  waitForBackendExit,
} from "./wire-faults/harness.js";
import {
  ALL_LANES,
  judgeCoalescingClaimItems,
  judgeMarkerCount,
  judgeQueueClaimItems,
  judgeSystemAccessLog,
  plainFinalLane,
  systemLane,
} from "./wire-faults/lanes.js";
import { WIRE_FAULT_ROUTE_SHARDS } from "./wire-faults/suite.js";

/** `plainFinalLane`, reporting `rewrite(truth)` instead of the truth. */
function liar(name: string, rewrite: (truth: Reported) => Reported): Lane {
  return {
    ...plainFinalLane,
    name: `liar-${name}`,
    async run(ctx) {
      return rewrite(await plainFinalLane.run(ctx));
    },
  };
}

describe("the wire-fault judge", () => {
  let env: WireEnv;

  beforeAll(async () => {
    const cfg = inject("pgTestConfig");
    env = await createWireEnv({
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      route: "direct",
      cloneName: `pgc_wire_judge_${process.pid}`,
    });
  }, 120_000);

  afterAll(async () => {
    await env?.close();
  }, 120_000);

  it("names a lane that misreports what PostgreSQL committed", async () => {
    const { result, messages } = await recordLane(env, plainFinalLane);
    expect(result.violations).toEqual([]);
    const commit = findCommitFrame(messages, 0);
    if (commit === undefined) throw new Error("the fault-free run sent no COMMIT");
    const cut = (when: "before" | "after"): readonly WireFault[] => [
      { connection: 0, direction: "frontend", index: commit.index, action: { kind: "cut", when } },
    ];

    // COMMIT reached the server, which committed; the true report is commit_unknown.
    const lost = await runTrial(
      env,
      liar("lost", (r) =>
        r.kind === "commit_unknown" ? { kind: "rejected", reason: "ConnectionLost" } : r,
      ),
      cut("after"),
      "cut-after COMMIT reported as lost",
    );
    expect(lost.violations).toEqual([
      "reported rejected(ConnectionLost) but the marker committed",
      "reported rejected(ConnectionLost) after COMMIT was transmitted without a definite server rejection; expected commit_unknown",
    ]);

    // COMMIT never left the proxy, so nothing committed.
    const applied = await runTrial(
      env,
      liar("applied", (r) =>
        r.kind === "commit_unknown" ? { kind: "applied", replayed: false, value: undefined } : r,
      ),
      cut("before"),
      "cut-before COMMIT reported as applied",
    );
    expect(applied.violations).toEqual(["reported applied but 0 marker rows committed"]);

    // No client sent COMMIT, so the outcome is not unknown.
    const unsent = await runTrial(
      env,
      { ...plainFinalLane, name: "liar-unsent", run: async () => ({ kind: "commit_unknown" }) },
      [],
      "no COMMIT sent, reported as unknown",
    );
    expect(unsent.violations).toEqual(["reported commit_unknown although no client sent COMMIT"]);
  });

  it("names a lane that reports a server timeout as something else", async () => {
    const timed: Lane = {
      ...plainFinalLane,
      pool: { serverOptions: "-c idle_in_transaction_session_timeout=150" },
    };
    const { messages } = await recordLane(env, timed);
    const insert = messages.find(
      (m) => m.connection === 0 && m.direction === "frontend" && /^INSERT\b/.test(m.detail ?? ""),
    );
    if (insert === undefined) throw new Error("the fault-free run sent no INSERT");
    // Hold the INSERT until the idle-in-transaction timeout has ended the session.
    const hold: readonly WireFault[] = [
      {
        connection: 0,
        direction: "frontend",
        index: insert.index,
        action: {
          kind: "intercept",
          run: async ({ backendPid, upstreamClosed }) => {
            if (backendPid === undefined) throw new Error("no backend pid to wait for");
            await waitForBackendExit(env.admin, backendPid, {
              pollIntervalMs: 50,
              wakeOn: upstreamClosed,
            });
          },
        },
      },
    ];
    const truth = await runTrial(env, timed, hold, "idle timeout before the INSERT");
    expect(truth.violations).toEqual([]);
    expect(truth.reported).toEqual({ kind: "rejected", reason: "TimedOut", code: "25P03" });
    expect(
      serverTimeoutViolation(timed, truth.reported, truth.messages ?? [], 0, "25P03"),
    ).toBeUndefined();

    const lie = await runTrial(
      env,
      {
        ...liar("timeout", (r) =>
          r.kind === "rejected" && r.reason === "TimedOut"
            ? { kind: "rejected", reason: "ConnectionLost" }
            : r,
        ),
        pool: timed.pool ?? {},
      },
      hold,
      "idle timeout reported as a lost connection",
    );
    // Nothing committed, so only the timeout rule can tell.
    expect(lie.violations).toEqual([]);
    expect(serverTimeoutViolation(timed, lie.reported, lie.messages ?? [], 0, "25P03")).toBe(
      "PostgreSQL ended c0's session with 25P03, but the operation reported rejected(ConnectionLost)",
    );
    // A standalone queue call must throw the server's error instead.
    expect(
      serverTimeoutViolation(
        { ...timed, serverTimeoutReport: "threw" },
        truth.reported,
        truth.messages ?? [],
        0,
        "25P03",
      ),
    ).toBe(
      "PostgreSQL ended c0's session with 25P03, but the operation reported rejected(TimedOut:25P03)",
    );

    // PG-T4: missing timeout error or wrong SQLSTATE (25P03 vs 25P04) must fail.
    expect(
      serverTimeoutViolation(timed, { kind: "rejected", reason: "ConnectionLost" }, [], 0, "25P04"),
    ).toContain(
      "expected PostgreSQL to end c0's session with 25P04, but no server timeout error was observed",
    );
    expect(
      serverTimeoutViolation(timed, truth.reported, truth.messages ?? [], 0, "25P04"),
    ).toContain("expected PostgreSQL to end c0's session with 25P04, but saw 25P03");
    const txTimeoutMsgs: readonly WireMessage[] = [
      { connection: 0, direction: "backend", index: 0, type: "E", length: 12, detail: "25P04" },
    ];
    expect(
      serverTimeoutViolation(
        timed,
        { kind: "rejected", reason: "TimedOut", code: "25P04" },
        txTimeoutMsgs,
        0,
        "25P03",
      ),
    ).toContain("expected PostgreSQL to end c0's session with 25P03, but saw 25P04");
    expect(
      serverTimeoutViolation(
        timed,
        { kind: "rejected", reason: "TimedOut", code: "25P04" },
        txTimeoutMsgs,
        0,
        "25P04",
      ),
    ).toBeUndefined();
  });

  it("requires expected faults to appear in fired, not merely in messages (PG-T2)", () => {
    const target: WireMessage = {
      connection: 0,
      direction: "frontend",
      index: 1,
      type: "Q",
      length: 14,
      detail: "SELECT 1",
    };
    const splitFault: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 1,
      action: { kind: "split", at: 3 },
    };
    expect(
      misfire(
        { label: "split every frame", faults: [splitFault], targets: [target] },
        { fired: [], messages: [target] },
      ),
    ).toBe("split every frame: fault 1 never fired");
    expect(
      misfire(
        { label: "split every frame", faults: [splitFault], targets: [target] },
        { fired: [splitFault], messages: [target] },
      ),
    ).toBeUndefined();

    // Same-coordinate wrong split.at, wrong cut.when, and missing duplicate multiplicity must fail.
    const wrongSplitAt: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 1,
      action: { kind: "split", at: 7 },
    };
    expect(
      misfire(
        { label: "split wrong at", faults: [splitFault], targets: [target] },
        { fired: [wrongSplitAt], messages: [target] },
      ),
    ).toBe("split wrong at: fault 1 never fired");

    const cutBefore: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 1,
      action: { kind: "cut", when: "before" },
    };
    const cutAfter: WireFault = {
      connection: 0,
      direction: "frontend",
      index: 1,
      action: { kind: "cut", when: "after" },
    };
    expect(
      misfire(
        { label: "cut wrong when", faults: [cutBefore], targets: [target] },
        { fired: [cutAfter], messages: [target] },
      ),
    ).toBe("cut wrong when: fault 1 never fired");

    expect(
      misfire(
        { label: "duplicate fault", faults: [splitFault, splitFault], targets: [target, target] },
        { fired: [splitFault], messages: [target] },
      ),
    ).toBe("duplicate fault: fault 2 never fired");
    expect(
      misfire(
        { label: "duplicate fault", faults: [splitFault, splitFault], targets: [target, target] },
        { fired: [splitFault, splitFault], messages: [target] },
      ),
    ).toBeUndefined();
  });

  it("partitions direct and bouncer-server shards with 78/78 unique (route, lane) coverage", () => {
    const allLaneNames = new Set(ALL_LANES.map((l) => l.name));
    expect(allLaneNames.size).toBe(ALL_LANES.length);
    const allPairs = new Set<string>();

    for (const route of ["direct", "bouncer-server", "bouncer-client"] as const) {
      const shards = WIRE_FAULT_ROUTE_SHARDS[route];
      if (route === "direct" || route === "bouncer-server") {
        expect(shards).toHaveLength(2);
      } else {
        expect(shards).toHaveLength(1);
      }
      const seenForRoute = new Set<string>();
      const seenShardIds = new Set<string>();
      for (const shard of shards) {
        expect(seenShardIds.has(shard.id)).toBe(false);
        seenShardIds.add(shard.id);
        for (const lane of shard.lanes) {
          expect(seenForRoute.has(lane.name), `${route} duplicate lane ${lane.name}`).toBe(false);
          seenForRoute.add(lane.name);
          allPairs.add(`${route}:${lane.name}`);
        }
      }
      expect(seenForRoute).toEqual(allLaneNames);
      expect(seenForRoute.size).toBe(26);
    }
    expect(allPairs.size).toBe(78);
  });

  it("wakes waitForBackendExit early on wakeOn without busy-spinning after wakeup", async () => {
    let calls = 0;
    let resolveWake!: () => void;
    const wakeOn = new Promise<void>((resolve) => {
      resolveWake = resolve;
    });
    const fakeAdmin = {
      async query<TRow = Record<string, unknown>>() {
        calls += 1;
        // Return "1" on first two checks (initial + immediate wake recheck), then "0".
        return { rows: [{ n: calls >= 3 ? "0" : "1" } as TRow], rowCount: 1 };
      },
      async connect() {
        throw new Error("unused");
      },
      async close() {},
    };
    const start = Date.now();
    const waitPromise = waitForBackendExit(fakeAdmin, 4242, {
      pollIntervalMs: 60,
      wakeOn,
    });
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(calls).toBe(1);
    resolveWake();
    await waitPromise;
    const elapsed = Date.now() - start;
    // Call 2 fired immediately on wakeOn (~10ms); call 3 waited ~60ms instead of busy-spinning.
    expect(calls).toBe(3);
    expect(elapsed).toBeGreaterThanOrEqual(50);
  });

  it("awaits late async intercept rejections before resetting the proxy in runTrial (PG-T3)", async () => {
    const lateLane: Lane = {
      ...plainFinalLane,
      name: "late-intercept",
      async run(ctx) {
        await ctx
          .driver("web")
          .query("SELECT 1")
          .catch(() => {});
        return { kind: "rejected", reason: "ConnectionLost" };
      },
      async judge() {
        return [];
      },
    };
    const lateIntercept: WireFault[] = [
      {
        connection: 0,
        direction: "frontend",
        index: 0,
        action: {
          kind: "intercept",
          run: async () => {
            await new Promise((resolve) => setTimeout(resolve, 40));
            throw new Error("late runTrial intercept error");
          },
        },
      },
    ];
    const trial = await runTrial(env, lateLane, lateIntercept, "late intercept rejection");
    expect(trial.violations).toContainEqual(
      expect.stringContaining("late runTrial intercept error"),
    );
  });

  it("forbids rejected:* after COMMIT was transmitted without definite server rejection (PG-T5)", async () => {
    expect(
      judgeMarkerCount({ kind: "rejected", reason: "ConnectionLost" }, 0, false, {
        commitSent: true,
        definiteServerRejection: false,
      }),
    ).toEqual([
      "reported rejected(ConnectionLost) after COMMIT was transmitted without a definite server rejection; expected commit_unknown",
    ]);
    expect(
      judgeMarkerCount({ kind: "rejected", reason: "TimedOut", code: "25P03" }, 0, false, {
        commitSent: true,
        definiteServerRejection: true,
      }),
    ).toEqual([]);

    const { messages } = await recordLane(env, plainFinalLane);
    const commit = findCommitFrame(messages, 0);
    if (commit === undefined) throw new Error("the fault-free run sent no COMMIT");
    const stalled = await runTrial(
      env,
      {
        ...liar("stall-lost", (r) =>
          r.kind === "commit_unknown" ? { kind: "rejected", reason: "ConnectionLost" } : r,
        ),
        pool: { queryTimeoutMs: 200 },
      },
      [
        {
          connection: 0,
          direction: "frontend",
          index: commit.index,
          action: { kind: "stall", when: "before" },
        },
      ],
      "stall-before COMMIT reported as lost",
    );
    expect(stalled.violations).toEqual([
      "reported rejected(ConnectionLost) after COMMIT was transmitted without a definite server rejection; expected commit_unknown",
    ]);
  });

  it("verifies per-trial system_access_log custody rows and nonce uniqueness (PG-T6)", async () => {
    const first = await runTrial(env, systemLane, [], "system-custody-1");
    const second = await runTrial(env, systemLane, [], "system-custody-2");
    expect(first.violations).toEqual([]);
    expect(second.violations).toEqual([]);
    expect(first.reported).toMatchObject({ kind: "applied" });
    expect(second.reported).toMatchObject({ kind: "applied" });

    const expected = { tenantId: TENANT, actor: "wire-auditor", reason: "wire fault campaign t1" };
    const cleanStats = {
      sentCount: 1,
      preTicketCutOnly: false,
      firstAuditUninterrupted: true,
      reissuedAfterReply: false,
    };
    const goodRow = { tenant_id: TENANT, actor: "wire-auditor", reason: expected.reason };
    expect(
      judgeSystemAccessLog(
        [goodRow],
        expected,
        { kind: "applied", replayed: false, value: null },
        cleanStats,
      ),
    ).toEqual([]);
    expect(
      judgeSystemAccessLog(
        [],
        expected,
        { kind: "applied", replayed: false, value: null },
        cleanStats,
      ),
    ).toEqual([expect.stringContaining("0 rows")]);
    expect(
      judgeSystemAccessLog(
        [goodRow, goodRow],
        expected,
        { kind: "applied", replayed: false, value: null },
        cleanStats,
      ),
    ).toEqual([expect.stringContaining("more than 1"), expect.stringContaining("found 2")]);
    expect(
      judgeSystemAccessLog(
        [goodRow],
        expected,
        { kind: "rejected", reason: "ConnectionLost" },
        { ...cleanStats, preTicketCutOnly: true },
      ),
    ).toEqual([expect.stringContaining("expected 0 system_access_log rows")]);
    expect(
      judgeSystemAccessLog(
        [{ ...goodRow, actor: "wrong-actor" }],
        expected,
        { kind: "applied", replayed: false, value: null },
        cleanStats,
      ),
    ).toEqual([expect.stringContaining("custody mismatch")]);
  });

  it("enforces reclaim advancement and claim cardinality/identity/revision (PG-T7, PG-T8)", () => {
    const jobBefore = {
      status: "processing",
      attempts: 1,
      lease_epoch: "00000000-0000-4000-8000-000000000001",
      delivered: false,
      version: "1/a/b",
    };
    const staleClaim = {
      row: { id: "job-1" },
      claim: {
        key: { id: "job-1" },
        leaseEpoch: jobBefore.lease_epoch,
        attempts: 1,
      },
    };
    expect(
      judgeQueueClaimItems([staleClaim], "job-1", jobBefore, jobBefore, {
        requireAdvancedFromBefore: true,
      }),
    ).toEqual([
      expect.stringContaining("did not advance lease_epoch"),
      expect.stringContaining("did not increment attempts by 1"),
    ]);
    expect(judgeQueueClaimItems([staleClaim, staleClaim], "job-1", jobBefore, jobBefore)).toEqual([
      "claim returned 2 items (expected 1)",
    ]);
    expect(judgeQueueClaimItems([staleClaim], "job-2", jobBefore, jobBefore)).toEqual([
      expect.stringContaining("expected job-2"),
    ]);

    const tileBefore = {
      status: "processing",
      dirty_rev: "3",
      attempted_rev: "3",
      lease_epoch: "1",
      attempts: 1,
      version: "1/a/b",
    };
    const staleTileClaim = {
      row: { id: "tile-1" },
      claim: {
        key: { id: "tile-1" },
        leaseEpoch: "1",
        attempts: 1,
        rev: 3n,
      },
    };
    expect(
      judgeCoalescingClaimItems([staleTileClaim], "tile-1", "3", tileBefore, tileBefore, {
        requireAdvancedFromBefore: true,
      }),
    ).toEqual([
      expect.stringContaining("did not strictly advance lease_epoch"),
      expect.stringContaining("did not increment attempts by 1"),
    ]);
    expect(
      judgeCoalescingClaimItems(
        [staleTileClaim, staleTileClaim],
        "tile-1",
        "3",
        tileBefore,
        tileBefore,
      ),
    ).toEqual(["claim returned 2 items (expected 1)"]);
    expect(
      judgeCoalescingClaimItems([staleTileClaim], "tile-1", "4", tileBefore, tileBefore),
    ).toEqual([expect.stringContaining("expected rev=4")]);
  });

  it("reports unexpected probe query errors and counts only healthy round-trips (PG-T9)", async () => {
    const makeClient = (query: () => Promise<unknown>) => ({ query }) as unknown as pg.PoolClient;
    const broken = makeClient(() =>
      Promise.reject(Object.assign(new Error("boom"), { code: "42P01" })),
    );
    const unexpectedReset = makeClient(() =>
      Promise.reject(Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })),
    );
    const closedReset = makeClient(() =>
      Promise.reject(Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })),
    );
    const healthy = makeClient(() => Promise.resolve({ rows: [{ "?column?": 1 }] }));

    const views = new WeakMap<
      pg.PoolClient,
      { lastReady: string | undefined; port: number | undefined }
    >([
      [broken, { lastReady: "I", port: 1001 }],
      [unexpectedReset, { lastReady: "I", port: 1002 }],
      [closedReset, { lastReady: "I", port: 1003 }],
      [healthy, { lastReady: "I", port: 1004 }],
    ]);
    const pool = {
      _idle: [
        { client: broken },
        { client: unexpectedReset },
        { client: closedReset },
        { client: healthy },
      ],
    } as unknown as pg.Pool;

    const result = await probePooledConnections([pool], { views }, new Set([1003]));
    expect(result.probed).toBe(1);
    expect(result.problems).toEqual([
      "a connection the pool holds idle failed a probe query (42P01: boom)",
      "a connection the pool holds idle failed a probe query (ECONNRESET: read ECONNRESET)",
    ]);
  });
});
