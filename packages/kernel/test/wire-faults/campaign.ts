/**
 * Core invariant: Enumerates fault plans for a lane from a recorded fault-free run
 * — a cut before and after every frame of the first connection in both directions,
 * the same on the retry connection after a cut on either side of `COMMIT`, a
 * server-side kill and server timeouts before every in-transaction client frame,
 * a black hole around every `Sync`/`Query`, and whole-run frame splitting — and
 * runs each plan as one trial. Plans are derived from message counts only, so a
 * failing plan's coordinates reproduce it.
 */

import type { WireFault, WireMessage } from "../../src/testing/index.js";
import {
  findCommitFrame,
  formatFailure,
  type Lane,
  recordLane,
  runTrial,
  singleCutPlans,
  type TrialResult,
  terminateBackend,
  type WireEnv,
  waitForBackendExit,
} from "./harness.js";

export interface SweepOptions {
  /** Also cut with RST, not only FIN. */
  readonly resetMode?: boolean;
  /** Cut every frame of the retry connection after a cut on either side of COMMIT. */
  readonly retryPhase?: boolean;
  /** Terminate the backend before every client frame (needs real backend PIDs). */
  readonly kills?: boolean;
  /** Let idle_in_transaction_session_timeout / transaction_timeout end the session at every in-transaction boundary (direct route only). */
  readonly serverTimeouts?: boolean;
  /** Black-hole the connection after every Sync/Query with a client query_timeout. */
  readonly stalls?: "none" | "commit" | "all";
  /** Split every frame into two writes in one trial. */
  readonly splits?: boolean;
  /** Stop after this many failures (default 20). */
  readonly maxFailures?: number;
  readonly onTrial?: (result: TrialResult) => void;
}

export interface SweepReport {
  readonly lane: string;
  readonly trials: number;
  readonly failures: readonly TrialResult[];
  readonly outcomes: Readonly<Record<string, number>>;
  readonly boundaries: { readonly frontend: number; readonly backend: number };
  /** Plans whose fault never matched a frame (the run diverged from the recording). */
  readonly unfired: readonly string[];
  /** How many retry prefixes produced a second connection whose frames were then cut. */
  readonly retryConnections: number;
}

function outcomeKey(r: TrialResult): string {
  const rep = r.reported;
  if (rep.kind === "rejected") return `rejected:${rep.reason}`;
  if (rep.kind === "threw") return rep.commitUnknown ? "threw:CommitUnknown" : "threw:other";
  if (rep.kind === "applied" && rep.replayed) return "applied:replayed";
  return rep.kind;
}

/** In-transaction client boundaries: the server is idle inside a transaction when this frame arrives. */
function idleInTransactionFrames(
  messages: readonly WireMessage[],
  connection: number,
): WireMessage[] {
  const out: WireMessage[] = [];
  let lastStatus: string | undefined;
  let pending = 0;
  let previousFrontendWasBatchStart = true;
  for (const m of messages) {
    if (m.connection !== connection) continue;
    if (m.direction === "backend") {
      if (m.type === "Z") {
        lastStatus = m.detail;
        if (pending > 0) pending -= 1;
      }
      continue;
    }
    if (
      pending === 0 &&
      previousFrontendWasBatchStart &&
      (lastStatus === "T" || lastStatus === "E")
    ) {
      out.push(m);
    }
    previousFrontendWasBatchStart = m.type === "S" || m.type === "Q";
    if (m.type === "S" || m.type === "Q") pending += 1;
  }
  return out;
}

export async function sweepLane(
  env: WireEnv,
  lane: Lane,
  options: SweepOptions = {},
): Promise<SweepReport> {
  const failures: TrialResult[] = [];
  const outcomes: Record<string, number> = {};
  const maxFailures = options.maxFailures ?? 20;
  const unfired: string[] = [];
  let retryConnections = 0;
  let trials = 0;
  const run = async (faults: readonly WireFault[], label: string, laneOverride?: Lane) => {
    if (failures.length >= maxFailures) return undefined;
    const result = await runTrial(env, laneOverride ?? lane, faults, label);
    trials += 1;
    if (result.firedFaults < faults.length && !label.includes("fires before")) {
      // A plan whose fault never matched a frame did not test what its label claims.
      unfired.push(label);
    }
    const key = outcomeKey(result);
    outcomes[key] = (outcomes[key] ?? 0) + 1;
    options.onTrial?.(result);
    if (result.violations.length > 0) failures.push(result);
    return result;
  };

  const recorded = await recordLane(env, lane);
  trials += 1;
  if (recorded.result.violations.length > 0) failures.push(recorded.result);
  const messages = recorded.messages;
  const conn0 = messages.filter((m) => m.connection === 0);
  const boundaries = {
    frontend: conn0.filter((m) => m.direction === "frontend").length,
    backend: conn0.filter((m) => m.direction === "backend").length,
  };

  // 1. Every frame of the first connection, cut before and after, in both directions.
  for (const mode of options.resetMode === true
    ? (["close", "reset"] as const)
    : (["close"] as const)) {
    for (const plan of singleCutPlans(messages, 0, { mode })) {
      await run(plan.faults, plan.label);
    }
  }

  // 2. The retry connection, after a first cut inside the transaction (before COMMIT is
  //    sent: always retried), right before COMMIT, and right after COMMIT.
  const commit = findCommitFrame(messages, 0);
  const firstInTx = idleInTransactionFrames(messages, 0)[0];
  const prefixes: Array<{ readonly name: string; readonly fault: WireFault }> = [];
  if (firstInTx !== undefined && firstInTx !== commit) {
    prefixes.push({
      name: `cut-before first in-transaction frame #${firstInTx.index}`,
      fault: {
        connection: 0,
        direction: "frontend",
        index: firstInTx.index,
        action: { kind: "cut", when: "before" },
      },
    });
  }
  if (commit !== undefined) {
    for (const when of ["before", "after"] as const) {
      prefixes.push({
        name: `cut-${when} COMMIT`,
        fault: {
          connection: 0,
          direction: "frontend",
          index: commit.index,
          action: { kind: "cut", when },
        },
      });
    }
  }
  if (options.retryPhase !== false) {
    for (const prefix of prefixes) {
      const rec = await runTrial(env, lane, [prefix.fault], `record retry after ${prefix.name}`, {
        keepMessages: true,
      });
      trials += 1;
      if (rec.violations.length > 0) failures.push(rec);
      const retryMessages = rec.messages ?? [];
      retryConnections += retryMessages.some((m) => m.connection === 1) ? 1 : 0;
      for (const plan of singleCutPlans(retryMessages, 1, { prefix: [prefix.fault] })) {
        await run(plan.faults, `after ${prefix.name}: ${plan.label}`);
      }
    }
  }

  // 3. Server-side kill before every client frame of the first connection.
  if (options.kills === true) {
    for (const m of conn0.filter((x) => x.direction === "frontend" && x.type !== "startup")) {
      await run(
        [
          {
            connection: 0,
            direction: "frontend",
            index: m.index,
            action: {
              kind: "intercept",
              run: async ({ backendPid }) => terminateBackend(env.admin, backendPid),
            },
          },
        ],
        `kill backend before c0 frontend#${m.index} ${m.type}${m.detail !== undefined ? `(${m.detail})` : ""}`,
      );
    }
  }

  // 4. Server timeouts that end the session while it sits inside a transaction, on the
  //    first connection and on the retry connection after each retry prefix.
  if (options.serverTimeouts === true && env.route === "direct") {
    const settings = [
      ["idle_in_transaction_session_timeout", "-c idle_in_transaction_session_timeout=150"],
      ["transaction_timeout", "-c transaction_timeout=600"],
    ] as const;
    const waitForTimeout: WireFault["action"] = {
      kind: "intercept",
      run: async ({ backendPid }) => {
        if (backendPid !== undefined) await waitForBackendExit(env.admin, backendPid);
      },
    };
    for (const [name, serverOptions] of settings) {
      const timedLane: Lane = { ...lane, pool: { ...lane.pool, serverOptions } };
      for (const prefix of [undefined, ...prefixes]) {
        const connection = prefix === undefined ? 0 : 1;
        const prefixFaults = prefix === undefined ? [] : [prefix.fault];
        const rec = await runTrial(env, timedLane, prefixFaults, `record ${name}`, {
          keepMessages: true,
        });
        trials += 1;
        for (const m of idleInTransactionFrames(rec.messages ?? [], connection)) {
          await run(
            [
              ...prefixFaults,
              { connection, direction: "frontend", index: m.index, action: waitForTimeout },
            ],
            `${prefix === undefined ? "" : `after ${prefix.name}: `}${name} fires before c${connection} frontend#${m.index} ${m.type}${m.detail !== undefined ? `(${m.detail})` : ""}`,
            timedLane,
          );
        }
      }
    }
  }

  // 5. Black hole after (and before) Sync/Query frames; the client gives up via query_timeout.
  const stalls =
    options.stalls === "commit" && lane.stallEverySync === true
      ? "all"
      : (options.stalls ?? "none");
  if (stalls !== "none") {
    const stallLane: Lane = { ...lane, pool: { ...lane.pool, queryTimeoutMs: 800 } };
    const targets = conn0.filter(
      (m) =>
        m.direction === "frontend" &&
        (m.type === "S" || m.type === "Q") &&
        (stalls === "all" || m === commit || m.detail?.toUpperCase() === "COMMIT"),
    );
    for (const m of targets) {
      for (const when of ["before", "after"] as const) {
        await run(
          [
            {
              connection: 0,
              direction: "frontend",
              index: m.index,
              action: { kind: "stall", when },
            },
          ],
          `stall-${when} c0 frontend#${m.index} ${m.type}${m.detail !== undefined ? `(${m.detail})` : ""}`,
          stallLane,
        );
      }
    }
  }

  // 6. Every frame split into two writes: the outcome must equal the fault-free run.
  if (options.splits === true) {
    const splitFaults: WireFault[] = conn0
      .filter((m) => m.length > 1)
      .map((m) => ({
        connection: 0,
        direction: m.direction,
        index: m.index,
        action: { kind: "split" as const, at: m.index % 2 === 0 ? 1 : Math.max(1, m.length - 1) },
      }));
    const split = await run(splitFaults, "split every frame");
    if (split !== undefined && outcomeKey(split) !== outcomeKey(recorded.result)) {
      failures.push({
        ...split,
        violations: [
          ...split.violations,
          `splitting frames changed the outcome from ${outcomeKey(recorded.result)} to ${outcomeKey(split)}`,
        ],
      });
    }
  }

  return { lane: lane.name, trials, failures, outcomes, boundaries, unfired, retryConnections };
}

export function formatReport(report: SweepReport): string {
  return [
    `${report.lane}: ${report.trials} trials, boundaries c0 frontend=${report.boundaries.frontend} backend=${report.boundaries.backend}, retry connections cut=${report.retryConnections}, outcomes ${JSON.stringify(report.outcomes)}`,
    ...(report.unfired.length > 0
      ? [`  unfired plans (${report.unfired.length}): ${report.unfired.slice(0, 10).join(" | ")}`]
      : []),
    ...report.failures.map(formatFailure),
  ].join("\n");
}
