/**
 * Core invariant: The wire-fault judge can fail. Each case runs one real trial on the
 * direct route with a lane that lies about its outcome, and the judge must name the lie:
 * a COMMIT PostgreSQL applied reported as lost, a COMMIT it never received reported as
 * applied, an unknown outcome claimed when no COMMIT was sent, and a server timeout
 * reported as something else. Without these, a judge whose query matched no rows would
 * leave every sweep in `wire-faults-*.test.ts` green.
 */

import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import type { WireFault } from "../src/testing/index.js";
import { serverTimeoutViolation } from "./wire-faults/campaign.js";
import {
  createWireEnv,
  findCommitFrame,
  type Lane,
  type Reported,
  recordLane,
  runTrial,
  type WireEnv,
  waitForBackendExit,
} from "./wire-faults/harness.js";
import { plainFinalLane } from "./wire-faults/lanes.js";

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
    expect(lost.violations).toEqual(["reported rejected(ConnectionLost) but the marker committed"]);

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
          run: async ({ backendPid }) => {
            if (backendPid === undefined) throw new Error("no backend pid to wait for");
            await waitForBackendExit(env.admin, backendPid);
          },
        },
      },
    ];
    const truth = await runTrial(env, timed, hold, "idle timeout before the INSERT");
    expect(truth.violations).toEqual([]);
    expect(truth.reported).toEqual({ kind: "rejected", reason: "TimedOut", code: "25P03" });
    expect(serverTimeoutViolation(timed, truth.reported, truth.messages ?? [], 0)).toBeUndefined();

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
    expect(serverTimeoutViolation(timed, lie.reported, lie.messages ?? [], 0)).toBe(
      "PostgreSQL ended c0's session with 25P03, but the operation reported rejected(ConnectionLost)",
    );
    // A standalone queue call must throw the server's error instead.
    expect(
      serverTimeoutViolation(
        { ...timed, serverTimeoutReport: "threw" },
        truth.reported,
        truth.messages ?? [],
        0,
      ),
    ).toBe(
      "PostgreSQL ended c0's session with 25P03, but the operation reported rejected(TimedOut:25P03)",
    );
  });
});
