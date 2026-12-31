/**
 * Core invariant: Enumerates fault plans for a lane from a recorded fault-free run
 * — a cut at every message boundary of every connection in both directions, the
 * same on the retry connection after a cut on either side of `COMMIT`, a server-side
 * kill before every client frame, server timeouts at every in-transaction boundary, a
 * black hole around every `Sync`/`Query`, and whole-run frame splitting — and runs each
 * plan as one trial. Plans are derived from message counts only, so a failing plan's
 * coordinates reproduce it; every plan also carries the recorded frame it targets, and
 * a fault that fires on any other frame (the run diverged) counts as not having run.
 */

import type { WireFault, WireMessage } from "../../src/testing/index.js";
import {
  describeFrameShort,
  describeReported,
  findCommitFrame,
  formatFailure,
  type Lane,
  type Reported,
  recordLane,
  runTrial,
  singleCutPlans,
  type TrialResult,
  terminateBackend,
  transactionConnections,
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
  /** Plans whose fault never matched a frame, or matched a different frame than recorded. */
  readonly unfired: readonly string[];
  /** How many retry prefixes produced a second connection whose frames were then cut. */
  readonly retryConnections: number;
  /** Coverage the lane promised but the sweep did not reach (outcomes, retry connections). */
  readonly coverageGaps: readonly string[];
}

/** One fault plan: the faults, the recorded frame each one targets, and how to run it. */
interface Plan {
  readonly label: string;
  readonly faults: readonly WireFault[];
  /** Recorded frame each fault targets (same order as `faults`). */
  readonly targets: readonly WireMessage[];
  /**
   * When every fault fired, a server timeout ended this connection's session inside the
   * transaction with this exact SQLSTATE, and the operation must report it (`serverTimeoutViolation`).
   */
  readonly expectServerTimeoutOn?: {
    readonly connection: number;
    readonly code: "25P03" | "25P04";
  };
  readonly lane?: Lane;
}

export function outcomeKey(r: TrialResult): string {
  const rep = r.reported;
  if (rep.kind === "rejected") return `rejected:${rep.reason}`;
  if (rep.kind === "threw") return rep.commitUnknown ? "threw:CommitUnknown" : "threw:other";
  if (rep.kind === "applied" && rep.replayed) return "applied:replayed";
  return rep.kind;
}

/**
 * The operation's report must name the exact expected server timeout SQLSTATE (`25P03` for
 * `idle_in_transaction_session_timeout`, `25P04` for `transaction_timeout`) that ended
 * `connection`'s session: `rejected: TimedOut` with that SQLSTATE, or (for a lane whose
 * `serverTimeoutReport` is `"threw"`) that error thrown as it is, or (`"wrapped"`) as the
 * cause of the operation's own error. Returns a violation whenever that exact SQLSTATE was
 * not observed or was misreported.
 */
export function serverTimeoutViolation(
  lane: Lane,
  reported: Reported,
  messages: readonly WireMessage[],
  connection: number,
  expectedCode: "25P03" | "25P04",
): string | undefined {
  const seenCode = messages.find(
    (m) =>
      m.connection === connection &&
      m.direction === "backend" &&
      m.type === "E" &&
      (m.detail === "25P03" || m.detail === "25P04"),
  )?.detail;
  if (seenCode === undefined) {
    return `expected PostgreSQL to end c${connection}'s session with ${expectedCode}, but no server timeout error was observed (operation reported ${describeReported(reported)})`;
  }
  if (seenCode !== expectedCode) {
    return `expected PostgreSQL to end c${connection}'s session with ${expectedCode}, but saw ${seenCode} (operation reported ${describeReported(reported)})`;
  }
  const report = lane.serverTimeoutReport ?? "rejected";
  const ok =
    report === "rejected"
      ? reported.kind === "rejected" &&
        reported.reason === "TimedOut" &&
        reported.code === expectedCode
      : reported.kind === "threw" &&
        !reported.commitUnknown &&
        (report === "threw" ? reported.code : reported.causeCode) === expectedCode;
  return ok
    ? undefined
    : `PostgreSQL ended c${connection}'s session with ${expectedCode}, but the operation reported ${describeReported(reported)}`;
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

/**
 * Which connection each recorded frame belongs to, by role: the startup message's `user`
 * and `application_name` (the operation's pool, a side pool, a second worker's role). A
 * frame with no detail (Bind, Sync, DataRow…) matches by type alone, so the role is what
 * shows that a plan cut the same connection it was recorded on.
 */
const roleOfFrame = new WeakMap<WireMessage, string>();
const PRE_STARTUP: ReadonlySet<string> = new Set(["ssl-request", "ssl-response", "gssenc-request"]);

function rememberRoles(messages: readonly WireMessage[]): void {
  const roles = new Map<number, string>();
  for (const m of messages) {
    if (m.direction === "frontend" && m.type === "startup") {
      roles.set(m.connection, m.detail ?? "");
    }
  }
  for (const m of messages) {
    const role = roles.get(m.connection);
    if (role !== undefined) roleOfFrame.set(m, role);
  }
}

/** A server timeout ended the connection: PostgreSQL sent 25P03 or 25P04 on it. */
function endedByServerTimeout(seen: readonly WireMessage[], connection: number): boolean {
  return seen.some(
    (m) =>
      m.connection === connection &&
      m.direction === "backend" &&
      m.type === "E" &&
      (m.detail === "25P03" || m.detail === "25P04"),
  );
}

export interface MisfirePlan {
  readonly label: string;
  readonly faults: readonly WireFault[];
  readonly targets: readonly WireMessage[];
}

/** Normalize per-transaction random savepoint nonces (`pgcanon_sp_<8hex>_<depth>`) so replay frame matching stays exact on operation and nesting depth. */
function normalizeFrameDetail(detail: string | undefined): string | undefined {
  if (detail === undefined) return undefined;
  return detail.replace(/\bpgcanon_sp_[0-9a-f]{8}_(\d+)\b/g, "pgcanon_sp_<nonce>_$1");
}

/**
 * Where each fault of `plan` landed in `result`: `undefined` when every expected fault
 * actually fired in `result.fired` and hit its recorded frame on a connection of the same
 * role, otherwise why the plan did not test what its label says.
 */
export function misfire(
  plan: MisfirePlan,
  result: Pick<TrialResult, "fired" | "messages">,
): string | undefined {
  const seen = result.messages ?? [];
  const firedCounts = new Map<WireFault, number>();
  for (const fault of result.fired ?? []) {
    firedCounts.set(fault, (firedCounts.get(fault) ?? 0) + 1);
  }
  const messageByKey = new Map<string, WireMessage>();
  const startupRoleByConn = new Map<number, string>();
  for (const m of seen) {
    const key = `${m.connection}:${m.direction}:${m.index}`;
    if (!messageByKey.has(key)) messageByKey.set(key, m);
    if (
      m.direction === "frontend" &&
      m.type === "startup" &&
      !startupRoleByConn.has(m.connection)
    ) {
      startupRoleByConn.set(m.connection, m.detail ?? "");
    }
  }
  for (const [i, fault] of plan.faults.entries()) {
    const remaining = firedCounts.get(fault) ?? 0;
    if (remaining <= 0) return `${plan.label}: fault ${i + 1} never fired`;
    firedCounts.set(fault, remaining - 1);
    const target = plan.targets[i];
    const connection = fault.connection ?? 0;
    const hit = messageByKey.get(`${connection}:${fault.direction}:${fault.index}`);
    if (hit === undefined) return `${plan.label}: fault ${i + 1} never fired`;
    if (
      target !== undefined &&
      (hit.type !== target.type ||
        normalizeFrameDetail(hit.detail) !== normalizeFrameDetail(target.detail))
    ) {
      return `${plan.label}: fault ${i + 1} hit ${describeFrameShort(hit)} instead of ${describeFrameShort(target)}`;
    }
    // A cut at or before the SSL negotiation ends the connection before it names a role.
    const wantRole =
      target === undefined || PRE_STARTUP.has(target.type) ? undefined : roleOfFrame.get(target);
    if (wantRole !== undefined) {
      const role = startupRoleByConn.get(connection);
      if ((role ?? "") !== wantRole) {
        return `${plan.label}: fault ${i + 1} hit c${connection} opened as "${role ?? "?"}", recorded as "${wantRole}"`;
      }
    }
  }
  return undefined;
}

/** Runs of a plan whose fault a server timeout pre-empted, before it counts as unfired. */
const MAX_TIMEOUT_PLAN_ATTEMPTS = 3;

/** The first connection after connection 0 that opened a transaction: the retry. */
function firstRetryConnection(txConnections: ReadonlySet<number>): number | undefined {
  return [...txConnections].filter((c) => c !== 0).sort((a, b) => a - b)[0];
}

const killAction = (env: WireEnv): WireFault["action"] => ({
  kind: "intercept",
  run: (context) => terminateBackend(env.admin, context),
});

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

  const run = async (plan: Plan, attempt = 1): Promise<TrialResult | undefined> => {
    if (failures.length >= maxFailures) return undefined;
    const trial = await runTrial(env, plan.lane ?? lane, plan.faults, plan.label);
    const problem = misfire(plan, trial);
    const timeoutProblem =
      plan.expectServerTimeoutOn !== undefined && problem === undefined
        ? serverTimeoutViolation(
            plan.lane ?? lane,
            trial.reported,
            trial.messages ?? [],
            plan.expectServerTimeoutOn.connection,
            plan.expectServerTimeoutOn.code,
          )
        : undefined;
    const result =
      timeoutProblem === undefined
        ? trial
        : { ...trial, violations: [...trial.violations, timeoutProblem] };
    trials += 1;
    const key = outcomeKey(result);
    outcomes[key] = (outcomes[key] ?? 0) + 1;
    options.onTrial?.(result);
    if (result.violations.length > 0) failures.push(result);
    if (problem === undefined) return result;
    // A server timeout counts idle time on a busy machine too, so it can end the session a
    // frame or two before the planned fault. That run was judged above, but it did not
    // test what the plan says: run the plan again, and list it as unfired if it never fires.
    const timedOutEarly = plan.faults.some((f) =>
      endedByServerTimeout(result.messages ?? [], f.connection ?? 0),
    );
    if (timedOutEarly && attempt < MAX_TIMEOUT_PLAN_ATTEMPTS) return run(plan, attempt + 1);
    // Without what happened instead, a plan that misfires only now and then cannot be explained.
    const frames = (result.messages ?? []).map(
      (m) => `${m.connection}${m.direction === "frontend" ? ">" : "<"}${m.type}(${m.detail ?? ""})`,
    );
    unfired.push(
      `${problem}${attempt > 1 ? ` (${attempt} runs)` : ""}, reported ${key}, last frames: ${frames.slice(-12).join(" ")}`,
    );
    return result;
  };
  /** A recording run under a prefix: judged like any trial, and its frames returned. */
  const record = async (plan: Plan): Promise<readonly WireMessage[]> => {
    const result = await run(plan);
    const seen = result?.messages ?? [];
    rememberRoles(seen);
    return seen;
  };

  const recorded = await recordLane(env, lane);
  rememberRoles(recorded.messages);
  trials += 1;
  if (recorded.result.violations.length > 0) failures.push(recorded.result);
  const messages = recorded.messages;
  const conn0 = messages.filter((m) => m.connection === 0);
  const boundaries = {
    frontend: conn0.filter((m) => m.direction === "frontend").length,
    backend: conn0.filter((m) => m.direction === "backend").length,
  };
  const connections = [...new Set(messages.map((m) => m.connection))];

  // 1. Every message boundary of every connection of the fault-free run (the operation's
  //    own, a side pool, a second worker), in both directions.
  for (const connection of connections) {
    for (const mode of options.resetMode === true
      ? (["close", "reset"] as const)
      : (["close"] as const)) {
      for (const plan of singleCutPlans(messages, connection, { mode })) {
        await run(plan);
      }
    }
  }

  // 2. The retry connection, after a first cut inside the transaction (before COMMIT is
  //    sent: always retried), right before COMMIT, and right after COMMIT.
  const commit = findCommitFrame(messages, 0);
  const firstInTx = idleInTransactionFrames(messages, 0)[0];
  const prefixes: Array<{ readonly name: string; readonly plan: Plan }> = [];
  const prefixPlan = (name: string, target: WireMessage, when: "before" | "after"): Plan => ({
    label: `record retry after ${name}`,
    faults: [
      {
        connection: 0,
        direction: "frontend",
        index: target.index,
        action: { kind: "cut", when },
      },
    ],
    targets: [target],
  });
  if (firstInTx !== undefined && firstInTx !== commit) {
    const name = `cut-before first in-transaction frame #${firstInTx.index}`;
    prefixes.push({ name, plan: prefixPlan(name, firstInTx, "before") });
  }
  if (commit !== undefined) {
    for (const when of ["before", "after"] as const) {
      const name = `cut-${when} COMMIT`;
      prefixes.push({ name, plan: prefixPlan(name, commit, when) });
    }
  }
  if (options.retryPhase !== false) {
    for (const prefix of prefixes) {
      const retryMessages = await record(prefix.plan);
      // The retry is the next connection that opens a transaction (a side pool's
      // connection may come first).
      const retry = firstRetryConnection(transactionConnections(retryMessages));
      if (retry === undefined) continue;
      retryConnections += 1;
      for (const plan of singleCutPlans(retryMessages, retry)) {
        await run({
          ...plan,
          label: `after ${prefix.name}: ${plan.label}`,
          faults: [...prefix.plan.faults, ...plan.faults],
          targets: [...prefix.plan.targets, ...plan.targets],
        });
      }
    }
  }

  // 3. Server-side kill before every client frame of every connection (found by its
  //    client port before BackendKeyData).
  if (options.kills === true) {
    // Before the startup message (and an SSL/GSS request) there is no backend to kill.
    const beforeBackend = new Set(["startup", "ssl-request", "gssenc-request", "cancel-request"]);
    for (const m of messages.filter(
      (x) => x.direction === "frontend" && !beforeBackend.has(x.type),
    )) {
      await run({
        label: `kill backend before c${m.connection} frontend#${m.index} ${describeFrameShort(m)}`,
        faults: [
          {
            connection: m.connection,
            direction: "frontend",
            index: m.index,
            action: killAction(env),
          },
        ],
        targets: [m],
      });
    }
  }

  // 4. Server timeouts that end the session while it sits inside a transaction, on the
  //    first connection and on the retry connection after each retry prefix.
  if (options.serverTimeouts === true && env.route === "direct") {
    const settings = [
      [
        "idle_in_transaction_session_timeout",
        "-c idle_in_transaction_session_timeout=150",
        "25P03",
      ],
      ["transaction_timeout", "-c transaction_timeout=600", "25P04"],
    ] as const;
    const waitForTimeout: WireFault["action"] = {
      kind: "intercept",
      run: async ({ backendPid, upstreamClosed }) => {
        if (backendPid === undefined) throw new Error("no backend pid to wait for");
        await waitForBackendExit(env.admin, backendPid, {
          pollIntervalMs: 50,
          wakeOn: upstreamClosed,
        });
      },
    };
    for (const [name, serverOptions, expectedCode] of settings) {
      const timedLane: Lane = { ...lane, pool: { ...lane.pool, serverOptions } };
      for (const prefix of [undefined, ...prefixes]) {
        const prefixFaults = prefix === undefined ? [] : prefix.plan.faults;
        const prefixTargets = prefix === undefined ? [] : prefix.plan.targets;
        const rec = await record({
          label: `record ${name}${prefix === undefined ? "" : ` after ${prefix.name}`}`,
          faults: prefixFaults,
          targets: prefixTargets,
          lane: timedLane,
        });
        const connection =
          prefix === undefined ? 0 : firstRetryConnection(transactionConnections(rec));
        if (connection === undefined) continue;
        for (const m of idleInTransactionFrames(rec, connection)) {
          await run({
            label: `${prefix === undefined ? "" : `after ${prefix.name}: `}${name} fires before c${connection} frontend#${m.index} ${describeFrameShort(m)}`,
            faults: [
              ...prefixFaults,
              { connection, direction: "frontend", index: m.index, action: waitForTimeout },
            ],
            targets: [...prefixTargets, m],
            lane: timedLane,
            // On the first attempt the timeout is the operation's own failure. A held final
            // ROLLBACK comes after the operation already failed for another reason; a held
            // ROLLBACK TO SAVEPOINT does not (the body goes on after it).
            ...(prefix === undefined && !/^\s*ROLLBACK\s*;?\s*$/i.test(m.detail ?? "")
              ? { expectServerTimeoutOn: { connection, code: expectedCode } }
              : {}),
          });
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
        await run({
          label: `stall-${when} c0 frontend#${m.index} ${describeFrameShort(m)}`,
          faults: [
            {
              connection: 0,
              direction: "frontend",
              index: m.index,
              action: { kind: "stall", when },
            },
          ],
          targets: [m],
          lane: stallLane,
        });
      }
    }
  }

  // 6. Every frame split into two writes: the outcome must equal the fault-free run.
  if (options.splits === true) {
    const splitTargets = messages.filter((m) => m.length > 1);
    const split = await run({
      label: "split every frame",
      faults: splitTargets.map((m) => ({
        connection: m.connection,
        direction: m.direction,
        index: m.index,
        action: { kind: "split" as const, at: m.index % 2 === 0 ? 1 : m.length - 1 },
      })),
      targets: splitTargets,
    });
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

  const coverageGaps: string[] = [];
  for (const expected of lane.expectOutcomes ?? []) {
    if ((outcomes[expected] ?? 0) === 0) {
      coverageGaps.push(`no trial produced ${expected} (outcomes ${JSON.stringify(outcomes)})`);
    }
  }
  const minRetry = lane.minRetryConnections ?? 1;
  if (options.retryPhase !== false && retryConnections < minRetry) {
    coverageGaps.push(
      `only ${retryConnections} retry prefix(es) opened a retry connection, expected ${minRetry}`,
    );
  }

  return {
    lane: lane.name,
    trials,
    failures,
    outcomes,
    boundaries,
    unfired,
    retryConnections,
    coverageGaps,
  };
}

export function formatReport(report: SweepReport): string {
  return [
    `${report.lane}: ${report.trials} trials, boundaries c0 frontend=${report.boundaries.frontend} backend=${report.boundaries.backend}, retry connections cut=${report.retryConnections}, outcomes ${JSON.stringify(report.outcomes)}`,
    ...(report.unfired.length > 0
      ? [`  unfired plans (${report.unfired.length}): ${report.unfired.slice(0, 10).join(" | ")}`]
      : []),
    ...report.coverageGaps.map((g) => `  COVERAGE GAP: ${g}`),
    ...report.failures.map(formatFailure),
  ].join("\n");
}
