/**
 * Core invariant: Each lane is one workflow of `@pgcanon/tx` plus the rules
 * PostgreSQL's committed state must satisfy for every outcome the library can
 * report. `withScope` lanes write one unique marker row; queue lanes judge the
 * job row's lease state. A rejection, a reported connection loss, or any thrown
 * error other than `CommitUnknown` means nothing committed; `commit_unknown`
 * allows either, and a keyed retry must then converge on exactly one commit.
 */

import { createHash } from "node:crypto";
import {
  executeSqlMigrationStep,
  isCommitOutcomeUnknownSqlState,
  isKnownPgSqlStateClass,
} from "@pgcanon/core/internal";
import {
  asSystem,
  asTenant,
  asWorker,
  claimQueueBatch,
  codecs,
  completeQueueItem,
  defineQueue,
  nullableField,
  outputShape,
  type PgDriver,
  withScope,
} from "@pgcanon/tx";
import {
  countMarkers,
  countReceipts,
  describeReported,
  type Lane,
  OWNER,
  type Reported,
  ROLE_PASSWORDS,
  reportedFromError,
  reportedFromScopeResult,
  TENANT,
  type TrialContext,
  type TrialEvidence,
  transactionConnections,
} from "./harness.js";

const tenantScope = asTenant(TENANT, OWNER);
const workerScope = asWorker("wire-worker");
const SYSTEM_ACTOR = "wire-auditor";
const systemReasonFor = (id: string): string => `wire fault campaign ${id}`;
const systemScopeFor = (reason: string) => asSystem(SYSTEM_ACTOR, TENANT, reason);

export interface SystemAccessLogRow {
  readonly tenant_id: string;
  readonly actor: string;
  readonly reason: string;
}

export interface SystemAuditWireStats {
  readonly sentCount: number;
  readonly preTicketCutOnly: boolean;
  readonly firstAuditUninterrupted: boolean;
  readonly reissuedAfterReply: boolean;
}

async function readSystemAccessLog(
  env: TrialContext["env"],
  reason: string,
): Promise<readonly SystemAccessLogRow[]> {
  const res = await env.admin.query<SystemAccessLogRow>(
    "SELECT tenant_id::text AS tenant_id, actor, reason FROM public.system_access_log WHERE reason = $1::text",
    [reason],
  );
  return res.rows;
}

function analyzeSystemAuditWire(evidence: TrialEvidence): SystemAuditWireStats {
  const auditFrames = evidence.messages.filter(
    (m) => m.direction === "frontend" && m.type === "P" && m.detail?.includes("audit_id") === true,
  );
  const sentCount = auditFrames.length;
  const firedCutBeforeOn = new Set(
    evidence.fired
      .filter(
        (f) => (f.action.kind === "cut" || f.action.kind === "stall") && f.action.when === "before",
      )
      .map((f) => `${f.connection ?? 0}:${f.direction}:${f.index}`),
  );
  const preTicketCutOnly =
    sentCount === 1 &&
    auditFrames[0] !== undefined &&
    firedCutBeforeOn.has(
      `${auditFrames[0].connection}:${auditFrames[0].direction}:${auditFrames[0].index}`,
    );

  // Track connections where `issue_system_audit` received both CommandComplete and ReadyForQuery
  // with no fault firing on that connection up to that point (meaning the client received its ticket).
  const completedCleanConns = new Set<number>();
  const faultedConns = new Set<number>();
  const activeAuditConns = new Set<number>();
  const auditSawComplete = new Set<number>();
  let reissuedAfterReply = false;
  let firstAuditUninterrupted = false;

  const isFaulted = (connection: number, direction: string, index: number): boolean =>
    evidence.fired.some(
      (f) => (f.connection ?? 0) === connection && f.direction === direction && f.index === index,
    );

  for (const m of evidence.messages) {
    if (isFaulted(m.connection, m.direction, m.index)) {
      faultedConns.add(m.connection);
    }
    if (m.direction === "frontend" && m.type === "P" && m.detail?.includes("audit_id") === true) {
      if (completedCleanConns.size > 0) reissuedAfterReply = true;
      activeAuditConns.add(m.connection);
      continue;
    }
    if (m.direction !== "backend" || !activeAuditConns.has(m.connection)) continue;
    if (m.type === "C" && /^SELECT\s+1$/i.test(m.detail ?? "")) {
      auditSawComplete.add(m.connection);
    } else if (m.type === "Z" && auditSawComplete.has(m.connection)) {
      activeAuditConns.delete(m.connection);
      auditSawComplete.delete(m.connection);
      if (!faultedConns.has(m.connection)) {
        if (m.connection === auditFrames[0]?.connection) firstAuditUninterrupted = true;
        completedCleanConns.add(m.connection);
      }
    }
  }
  return { sentCount, preTicketCutOnly, firstAuditUninterrupted, reissuedAfterReply };
}

export function judgeSystemAccessLog(
  rows: readonly SystemAccessLogRow[],
  expected: { readonly tenantId: string; readonly actor: string; readonly reason: string },
  reported: Reported,
  wireStats: SystemAuditWireStats,
): string[] {
  const v: string[] = [];
  for (const row of rows) {
    if (
      row.tenant_id !== expected.tenantId ||
      row.actor !== expected.actor ||
      row.reason !== expected.reason
    ) {
      v.push(
        `system_access_log row custody mismatch: got (${row.tenant_id}, ${row.actor}, ${JSON.stringify(row.reason)}), expected (${expected.tenantId}, ${expected.actor}, ${JSON.stringify(expected.reason)})`,
      );
    }
  }
  if (wireStats.reissuedAfterReply) {
    v.push(
      `system audit ticket was reissued after server already replied for reason ${JSON.stringify(expected.reason)}`,
    );
  }
  if (rows.length > wireStats.sentCount) {
    v.push(
      `system_access_log has ${rows.length} row(s) for reason ${JSON.stringify(expected.reason)}, more than ${wireStats.sentCount} issue_system_audit call(s)`,
    );
  }
  if (reported.kind === "applied") {
    if (rows.length === 0) {
      v.push(
        `system operation reported applied but system_access_log has 0 rows for reason ${JSON.stringify(expected.reason)}`,
      );
    } else if (
      (wireStats.sentCount <= 1 || wireStats.firstAuditUninterrupted) &&
      rows.length !== 1
    ) {
      v.push(
        `expected 1 system_access_log row for reason ${JSON.stringify(expected.reason)}, found ${rows.length}`,
      );
    }
  } else if (reported.kind === "rejected" || reported.kind === "threw") {
    if ((wireStats.sentCount === 0 || wireStats.preTicketCutOnly) && rows.length !== 0) {
      v.push(
        `expected 0 system_access_log rows on pre-ticket failure for reason ${JSON.stringify(expected.reason)}, found ${rows.length}`,
      );
    } else if (wireStats.firstAuditUninterrupted && rows.length !== 1) {
      v.push(
        `expected 1 system_access_log row after ticket was issued for reason ${JSON.stringify(expected.reason)}, found ${rows.length}`,
      );
    }
  }
  return v;
}

const markerOutput = outputShape({ marker: codecs.text });

function insertMarker(
  tx: { query(sql: string, params?: readonly unknown[]): Promise<unknown> },
  marker: string,
): Promise<unknown> {
  return tx.query(
    "INSERT INTO public.wire_markers (tenant_id, marker) VALUES ($1::uuid, $2::text)",
    [TENANT, marker],
  );
}

/** The operation opened a transaction on more than one connection (it retried after a fault). */
function retried(evidence: TrialEvidence): boolean {
  return transactionConnections(evidence.messages).size > 1;
}

/**
 * Whether every connection that transmitted `COMMIT` on the wire received a definite
 * server-side rejection (`ROLLBACK` tag, `25P03`/`25P04`, or a non-unknown PostgreSQL SQLSTATE).
 */
export function hasDefiniteCommitRejection(
  messages: readonly TrialEvidence["messages"][number][],
): boolean {
  const commitConnections = new Set<number>();
  const unresolvedCommitConnections = new Set<number>();
  let sawDefiniteRejection = false;
  for (const m of messages) {
    if (
      m.direction === "frontend" &&
      m.type === "Q" &&
      m.detail
        ?.replace(/\/\*[\s\S]*?\*\//g, "")
        .trim()
        .toUpperCase() === "COMMIT"
    ) {
      commitConnections.add(m.connection);
      unresolvedCommitConnections.add(m.connection);
      continue;
    }
    if (m.direction !== "backend") continue;
    if (m.type === "E" && (m.detail === "25P03" || m.detail === "25P04")) {
      unresolvedCommitConnections.delete(m.connection);
      sawDefiniteRejection = true;
      continue;
    }
    if (!commitConnections.has(m.connection)) continue;
    if (m.type === "C" && m.detail?.toUpperCase() === "ROLLBACK") {
      unresolvedCommitConnections.delete(m.connection);
      sawDefiniteRejection = true;
      continue;
    }
    if (
      m.type === "E" &&
      m.detail !== undefined &&
      !isCommitOutcomeUnknownSqlState(m.detail) &&
      isKnownPgSqlStateClass(m.detail)
    ) {
      unresolvedCommitConnections.delete(m.connection);
      sawDefiniteRejection = true;
    }
  }
  return sawDefiniteRejection && unresolvedCommitConnections.size === 0;
}

/** Generic rule for a single marker write (`keyed`: the request carries an idempotency key). */
export function judgeMarkerCount(
  reported: Reported,
  count: number,
  keyed = false,
  options: { readonly commitSent?: boolean; readonly definiteServerRejection?: boolean } = {},
): string[] {
  const v: string[] = [];
  const said = describeReported(reported);
  if (count > 1) v.push(`marker committed ${count} times (reported ${said})`);
  switch (reported.kind) {
    case "applied":
      if (count !== 1) v.push(`reported ${said} but ${count} marker rows committed`);
      // Only a keyed request has a receipt to replay.
      if (reported.replayed && !keyed) v.push(`an unkeyed operation reported ${said}`);
      break;
    case "previewed":
    case "rejected":
      if (count !== 0) v.push(`reported ${said} but the marker committed`);
      if (
        reported.kind === "rejected" &&
        !keyed &&
        options.commitSent === true &&
        options.definiteServerRejection !== true
      ) {
        v.push(
          `reported ${said} after COMMIT was transmitted without a definite server rejection; expected commit_unknown`,
        );
      }
      break;
    case "threw":
      if (!reported.commitUnknown && count !== 0) {
        v.push(`threw a non-CommitUnknown error but the marker committed: ${said}`);
      }
      break;
    case "commit_unknown":
    case "hung":
      break;
  }
  return v;
}

function markerLane(
  name: string,
  role: "web" | "worker",
  run: (driver: PgDriver, marker: string) => Promise<Reported>,
  options: {
    readonly neverCommits?: boolean;
    readonly extraJudge?: (
      ctx: TrialContext,
      reported: Reported,
      evidence: TrialEvidence,
    ) => Promise<string[]>;
    readonly expectOutcomes?: readonly string[];
    readonly minRetryConnections?: number;
  } = {},
): Lane {
  return {
    name,
    ...(options.expectOutcomes !== undefined ? { expectOutcomes: options.expectOutcomes } : {}),
    ...(options.minRetryConnections !== undefined
      ? { minRetryConnections: options.minRetryConnections }
      : {}),
    async run(ctx) {
      return run(ctx.driver(role), ctx.id);
    },
    async judge(ctx, reported, evidence) {
      const count = await countMarkers(ctx.env, ctx.id);
      const v = judgeMarkerCount(reported, count, false, {
        commitSent: (evidence.commitsSent ?? 0) > 0,
        definiteServerRejection: hasDefiniteCommitRejection(evidence.messages),
      });
      if (options.neverCommits === true && count !== 0) {
        v.push(`a ${name} operation must never commit, but the marker committed`);
      }
      if (reported.kind === "threw" && reported.commitUnknown) {
        v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
      }
      if (options.extraJudge !== undefined) {
        v.push(...(await options.extraJudge(ctx, reported, evidence)));
      }
      return v;
    },
  };
}

const scopeRun =
  (
    scopeKind: "tenant" | "system",
    options: Record<string, unknown>,
    body: (tx: Parameters<Parameters<typeof withScope>[3]>[0], marker: string) => Promise<unknown>,
  ) =>
  async (driver: PgDriver, marker: string): Promise<Reported> => {
    try {
      const res = await withScope(
        driver,
        scopeKind === "tenant" ? tenantScope : systemScopeFor(systemReasonFor(marker)),
        { operation: "wire.op", ...options } as never,
        (tx) => body(tx as never, marker),
      );
      return reportedFromScopeResult(res as never);
    } catch (error) {
      return reportedFromError(error);
    }
  };

export const plainLane: Lane = {
  ...markerLane(
    "plain",
    "web",
    scopeRun("tenant", {}, (tx, marker) => insertMarker(tx, marker)),
  ),
  stallEverySync: true,
  expectOutcomes: ["applied", "commit_unknown"],
};

/**
 * Unkeyed with one retry: the retry connection is the final attempt, so a connection lost
 * there surfaces as `rejected: ConnectionLost`, which must mean nothing committed.
 */
export const plainFinalLane: Lane = {
  ...markerLane(
    "plain-final",
    "web",
    scopeRun("tenant", { maxRetries: 1 }, (tx, marker) => insertMarker(tx, marker)),
  ),
  expectOutcomes: ["applied", "commit_unknown", "rejected:ConnectionLost"],
};

/**
 * The body written the way an ORM runs it: an advisory lock through `tx.acquireLocks`, the
 * marker through `tx.pgClient`, and every query error rethrown inside the ORM's own error
 * (an untagged wrapper whose `cause` is the driver's error, as Drizzle does). A lost
 * connection behind the wrapper must still be retried, or reported `ConnectionLost`.
 */
export const ormWrappedLane: Lane = {
  ...markerLane(
    "orm-wrapped",
    "web",
    scopeRun("tenant", { maxRetries: 1 }, async (tx, marker) => {
      const wrap = (error: unknown): never => {
        throw new Error("Failed query", { cause: error });
      };
      await tx.acquireLocks([{ kind: "advisory", key: `wire:${marker}` }], null).catch(wrap);
      await tx.pgClient
        .query("INSERT INTO public.wire_markers (tenant_id, marker) VALUES ($1::uuid, $2::text)", [
          TENANT,
          marker,
        ])
        .catch(wrap);
    }),
  ),
  expectOutcomes: ["applied", "commit_unknown", "rejected:ConnectionLost"],
};

const SIDE_APP = "wire-side";

/**
 * The body writes the marker, then queries through a second (side) pool. A fault on the
 * side connection is the body's own error, not the transaction's: the transaction rolls
 * back, the error surfaces, and the body never runs again. Only when the transaction's
 * own connection was hit may the body legitimately run more than once.
 */
export const sideConnectionLane: Lane = {
  name: "side-connection",
  expectOutcomes: ["applied", "threw:other"],
  async run(ctx) {
    // A role of its own, so its connections are recognisable on every route: PgBouncer
    // opens separate server links per user.
    const side = ctx.driver("worker", { applicationName: SIDE_APP });
    ctx.scratch["bodyRuns"] = 0;
    ctx.scratch["sideFailures"] = 0;
    return scopeRun("tenant", {}, async (tx, marker) => {
      ctx.scratch["bodyRuns"] = Number(ctx.scratch["bodyRuns"]) + 1;
      await insertMarker(tx, marker);
      try {
        await side.query("SELECT 1 AS side");
      } catch (error) {
        ctx.scratch["sideFailures"] = Number(ctx.scratch["sideFailures"]) + 1;
        throw error;
      }
    })(ctx.driver("web"), ctx.id);
  },
  async judge(ctx, reported, evidence) {
    const count = await countMarkers(ctx.env, ctx.id);
    const v = judgeMarkerCount(reported, count, false, {
      commitSent: (evidence.commitsSent ?? 0) > 0,
      definiteServerRejection: hasDefiniteCommitRejection(evidence.messages),
    });
    if (reported.kind === "threw" && reported.commitUnknown) {
      v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
    }
    // Side connections log in as the side pool's role (behind PgBouncer too: it keeps
    // separate server links per user).
    const side = new Set<number>();
    for (const m of evidence.messages) {
      if (
        m.direction === "frontend" &&
        m.type === "startup" &&
        (m.detail ?? "").split(" ").includes(`user=${ROLE_PASSWORDS.worker[0]}`)
      ) {
        side.add(m.connection);
      }
    }
    const onlySideHit =
      evidence.fired.length > 0 && evidence.fired.every((f) => side.has(f.connection ?? 0));
    if (evidence.fired.length === 0 || onlySideHit) {
      const runs = Number(ctx.scratch["bodyRuns"]);
      if (runs !== 1) {
        v.push(`no fault hit the transaction's connection, yet the body ran ${runs} times`);
      }
      if (Number(ctx.scratch["sideFailures"]) > 0 && reported.kind !== "threw") {
        v.push(
          `the side query failed inside the body, yet withScope reported ${describeReported(reported)}`,
        );
      }
    }
    return v;
  },
};

export const systemLane: Lane = {
  ...markerLane(
    "system",
    "worker",
    scopeRun("system", {}, (tx, marker) => insertMarker(tx, marker)),
    {
      async extraJudge(ctx, reported, evidence) {
        const reason = systemReasonFor(ctx.id);
        const rows = await readSystemAccessLog(ctx.env, reason);
        return judgeSystemAccessLog(
          rows,
          { tenantId: TENANT, actor: SYSTEM_ACTOR, reason },
          reported,
          analyzeSystemAuditWire(evidence),
        );
      },
    },
  ),
  expectOutcomes: ["applied", "commit_unknown"],
};

export const serializableLane = markerLane(
  "serializable",
  "web",
  scopeRun("tenant", { isolation: "SERIALIZABLE" }, async (tx, marker) => {
    await tx.query("SELECT count(*) FROM public.wire_markers WHERE marker = $1", [marker]);
    await insertMarker(tx, marker);
  }),
  { expectOutcomes: ["applied", "commit_unknown"] },
);

export const savepointLane: Lane = {
  ...markerLane(
    "savepoint",
    "web",
    scopeRun("tenant", {}, async (tx, marker) => {
      await tx.savepoint(() => insertMarker(tx, marker));
      await tx
        .savepoint(async () => {
          await insertMarker(tx, `${marker}:undone`);
          throw new Error("undo this savepoint");
        })
        .catch((error: unknown) => {
          if (!(error instanceof Error) || error.message !== "undo this savepoint") throw error;
        });
    }),
    {
      expectOutcomes: ["applied", "commit_unknown"],
      async extraJudge(ctx, reported) {
        const v: string[] = [];
        // The body catches the undone savepoint's error itself; it can never be why the
        // operation failed (a lost connection or timeout must be reported as one).
        if (reported.kind === "threw" && reported.message === "undo this savepoint") {
          v.push("withScope reported the savepoint error the body had already caught");
        }
        const undone = await countMarkers(ctx.env, `${ctx.id}:undone`);
        if (undone !== 0) v.push(`a rolled-back savepoint's write committed (${undone} rows)`);
        return v;
      },
    },
  ),
  // A client read timeout on ROLLBACK TO SAVEPOINT must not surface as the body's error.
  stallEverySync: true,
};

export const previewLane = markerLane(
  "preview",
  "web",
  scopeRun("tenant", { preview: true }, (tx, marker) => insertMarker(tx, marker)),
  {
    neverCommits: true,
    expectOutcomes: ["previewed", "rejected:ConnectionLost"],
    // A preview never retries: it has nothing to commit.
    minRetryConnections: 0,
  },
);

export const rejectLane = markerLane(
  "reject",
  "web",
  scopeRun("tenant", { guards: ["NOPE"] }, async (tx, marker) => {
    await insertMarker(tx, marker);
    return (tx as unknown as { reject(guard: string): never }).reject("NOPE");
  }),
  { neverCommits: true, expectOutcomes: ["rejected:GuardFailed"] },
);

function keyedRun(scopeKind: "tenant" | "system", maxRetries?: number) {
  return async (driver: PgDriver, key: string, reasonOverride?: string): Promise<Reported> => {
    try {
      const res = await withScope(
        driver,
        scopeKind === "tenant"
          ? tenantScope
          : systemScopeFor(reasonOverride ?? systemReasonFor(key)),
        {
          operation: "wire.keyed",
          idempotency: () => ({ key, canonicalInput: { key } }),
          output: markerOutput,
          ...(maxRetries !== undefined ? { maxRetries } : {}),
        },
        async (tx) => {
          await insertMarker(tx, key);
          return { marker: key };
        },
      );
      return reportedFromScopeResult(res as never);
    } catch (error) {
      return reportedFromError(error);
    }
  };
}

function keyedLane(
  name: string,
  scopeKind: "tenant" | "system",
  role: "web" | "worker",
  maxRetries?: number,
): Lane {
  const run = keyedRun(scopeKind, maxRetries);
  const retryOnHealthyConnection = keyedRun(scopeKind);
  return {
    name,
    stallEverySync: maxRetries === undefined && scopeKind === "tenant",
    expectOutcomes:
      maxRetries === undefined
        ? ["applied", "applied:replayed"]
        : ["applied:replayed", "commit_unknown", "rejected:ConnectionLost"],
    // Each prefix (in-transaction, before COMMIT, after COMMIT) is retried on a new connection.
    minRetryConnections: 3,
    async run(ctx) {
      return run(ctx.driver(role), ctx.id);
    },
    async judge(ctx, reported, evidence) {
      const v: string[] = [];
      const said = describeReported(reported);
      const count = await countMarkers(ctx.env, ctx.id);
      const receipts = await countReceipts(ctx.env, ctx.id);
      v.push(...judgeMarkerCount(reported, count, true));
      if (reported.kind === "applied") {
        const value = reported.value as { readonly marker?: unknown } | undefined;
        if (value?.marker !== ctx.id) {
          v.push(`reported ${said} with the wrong value ${JSON.stringify(value)}`);
        }
      }
      if (receipts !== count) {
        v.push(
          `receipt and body disagree: ${receipts} receipt(s), ${count} marker row(s) (reported ${said})`,
        );
      }
      if (reported.kind === "threw" && reported.commitUnknown) {
        v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
      }
      if (scopeKind === "system") {
        const reason = systemReasonFor(ctx.id);
        const rows = await readSystemAccessLog(ctx.env, reason);
        v.push(
          ...judgeSystemAccessLog(
            rows,
            { tenantId: TENANT, actor: SYSTEM_ACTOR, reason },
            reported,
            analyzeSystemAuditWire(evidence),
          ),
        );
      }
      // `applied` with `replayed: true` is legitimate here: withScope resolved its own
      // unknown COMMIT by retrying the key and finding the committed receipt.
      // Whatever happened, a retry with the same key on a healthy connection must converge
      // on exactly one committed execution and replay it faithfully.
      const retryReason = `${systemReasonFor(ctx.id)}:retry`;
      const retry = await retryOnHealthyConnection(ctx.env.direct(role), ctx.id, retryReason);
      const after = await countMarkers(ctx.env, ctx.id);
      if (retry.kind !== "applied") {
        v.push(`retry with the same key reported ${describeReported(retry)} (expected applied)`);
      } else {
        if (retry.replayed !== (count === 1)) {
          v.push(
            `retry with the same key reported replayed=${String(retry.replayed)} but ${count} marker row(s) were committed before it`,
          );
        }
        const value = retry.value as { readonly marker?: unknown } | undefined;
        if (value?.marker !== ctx.id)
          v.push(`retry returned the wrong value ${JSON.stringify(value)}`);
      }
      if (after !== 1)
        v.push(`after a same-key retry ${after} marker rows exist (expected exactly 1)`);
      if (scopeKind === "system") {
        const retryRows = await readSystemAccessLog(ctx.env, retryReason);
        v.push(
          ...judgeSystemAccessLog(
            retryRows,
            { tenantId: TENANT, actor: SYSTEM_ACTOR, reason: retryReason },
            retry,
            {
              sentCount: 1,
              preTicketCutOnly: false,
              firstAuditUninterrupted: true,
              reissuedAfterReply: false,
            },
          ),
        );
      }
      return v;
    },
  };
}

export const keyedLaneTenant = keyedLane("keyed", "tenant", "web");
export const keyedLaneSystem = keyedLane("keyed-system", "system", "worker");
/** One retry only: the retry connection is the final attempt, so its failures surface. */
export const keyedLaneFinal = keyedLane("keyed-final", "tenant", "web", 1);

// ---------------------------------------------------------------------------
// Queue lanes
// ---------------------------------------------------------------------------

export const jobsQueue = defineQueue({
  table: "wire_jobs",
  primaryKey: ["id"],
  columns: {
    id: codecs.uuid,
    status: codecs.text,
    attempts: codecs.integer,
    lease_epoch: nullableField(codecs.uuid),
    available_at: codecs.timestamptz,
    delivered_at: nullableField(codecs.timestamptz),
    updated_at: codecs.timestamptz,
  },
});

export const tilesQueue = defineQueue({
  table: "wire_tiles",
  primaryKey: ["id"],
  mode: "coalescing",
  revColumn: "dirty_rev",
  columns: {
    id: codecs.uuid,
    dirty_rev: codecs.bigint,
    attempted_rev: nullableField(codecs.bigint),
    lease_epoch: codecs.bigint,
    status: codecs.text,
    attempts: codecs.integer,
    available_at: codecs.timestamptz,
    updated_at: codecs.timestamptz,
  },
});

interface JobRow {
  readonly status: string;
  readonly attempts: number;
  readonly lease_epoch: string | null;
  readonly delivered: boolean;
  /** Row version (`xmin`) plus timestamps: any committed write to the row changes it. */
  readonly version: string;
}

function uuidFor(id: string): string {
  // Deterministic UUID-shaped id derived from the trial id.
  const raw = createHash("sha256").update(id).digest("hex");
  return `${raw.slice(0, 8)}-${raw.slice(8, 12)}-4${raw.slice(13, 16)}-8${raw.slice(17, 20)}-${raw.slice(20, 32)}`;
}

async function readJob(ctx: TrialContext, jobId: string): Promise<JobRow> {
  const res = await ctx.env.admin.query<{
    readonly status: string;
    readonly attempts: string;
    readonly lease_epoch: string | null;
    readonly delivered: string;
    readonly version: string;
  }>(
    "SELECT status, attempts::text AS attempts, lease_epoch::text AS lease_epoch, (delivered_at IS NOT NULL)::text AS delivered, concat_ws('/', xmin::text, available_at::text, updated_at::text) AS version FROM public.wire_jobs WHERE id = $1::uuid",
    [jobId],
  );
  const row = res.rows[0];
  if (row === undefined) throw new Error(`job ${jobId} missing`);
  return {
    status: row.status,
    attempts: Number.parseInt(row.attempts, 10),
    lease_epoch: row.lease_epoch,
    delivered: row.delivered === "true",
    version: row.version,
  };
}

const sameJob = (a: JobRow, b: JobRow): boolean =>
  a.status === b.status &&
  a.attempts === b.attempts &&
  a.lease_epoch === b.lease_epoch &&
  a.delivered === b.delivered &&
  a.version === b.version;

const showJob = (j: JobRow): string =>
  `${j.status}/attempts=${j.attempts}/lease=${j.lease_epoch ?? "null"}${j.delivered ? "/delivered" : ""} [${j.version}]`;

type Claim = unknown;

async function seedJob(ctx: TrialContext): Promise<string> {
  const jobId = uuidFor(ctx.id);
  await ctx.env.admin.query("DELETE FROM public.wire_jobs");
  await ctx.env.admin.query("INSERT INTO public.wire_jobs (id) VALUES ($1::uuid)", [jobId]);
  ctx.scratch["jobId"] = jobId;
  return jobId;
}

async function cleanClaim(ctx: TrialContext): Promise<Claim> {
  const res = await claimQueueBatch(ctx.env.directWorker, jobsQueue, {
    scope: workerScope,
    limit: 1,
    leaseSeconds: 600,
  });
  const item = res.items[0];
  if (item === undefined) throw new Error("clean claim found no job");
  return item.claim as Claim;
}

async function expireLeases(ctx: TrialContext): Promise<void> {
  await ctx.env.admin.query(
    "UPDATE public.wire_jobs SET available_at = pg_catalog.now() - interval '1 second' WHERE status = 'processing'",
  );
}

function claimFence(claim: unknown): { readonly leaseEpoch: string; readonly attempts: number } {
  const c = claim as { readonly leaseEpoch?: unknown; readonly attempts?: unknown };
  return { leaseEpoch: String(c.leaseEpoch), attempts: Number(c.attempts) };
}

/** Recovery every queue lane ends with: expire any lease, claim cleanly, deliver once. */
async function recoverAndDeliver(ctx: TrialContext, jobId: string): Promise<string[]> {
  const v: string[] = [];
  const before = await readJob(ctx, jobId);
  if (before.delivered) return v;
  await expireLeases(ctx);
  const res = await claimQueueBatch(ctx.env.directWorker, jobsQueue, {
    scope: workerScope,
    limit: 1,
    leaseSeconds: 600,
  });
  const item = res.items[0];
  if (item === undefined) {
    v.push(`recovery could not reclaim the job (${showJob(before)})`);
    return v;
  }
  const done = await completeQueueItem(ctx.env.directWorker, jobsQueue, {
    scope: workerScope,
    claim: item.claim,
    outcome: "delivered",
  } as never);
  if (!(done as { readonly updated: boolean }).updated)
    v.push("recovery completion was not applied");
  const after = await readJob(ctx, jobId);
  if (!after.delivered || after.status !== "delivered") {
    v.push(`recovery did not deliver the job (${showJob(after)})`);
  }
  return v;
}

export interface ClaimItemLike {
  readonly row?: Readonly<Record<string, unknown>>;
  readonly claim: unknown;
}

function claimKeyId(claim: unknown): unknown {
  const key = (claim as { readonly key?: Readonly<Record<string, unknown>> } | null)?.key;
  return key?.["id"];
}

function claimRev(claim: unknown): unknown {
  return (claim as { readonly rev?: unknown } | null)?.rev;
}

export function judgeQueueClaimItems(
  items: readonly ClaimItemLike[],
  expectedId: string,
  job: JobRow,
  before: JobRow,
  options: { readonly requireAdvancedFromBefore?: boolean; readonly retried?: boolean } = {},
): string[] {
  const v: string[] = [];
  const label = options.requireAdvancedFromBefore === true ? "reclaim" : "claim";
  const untouched = sameJob(job, before);
  if (items.length === 0) {
    if (!untouched) {
      v.push(`${label} returned no items but the job changed (${showJob(job)})`);
    } else if (options.retried !== true) {
      v.push(
        options.requireAdvancedFromBefore === true
          ? `reclaim of an expired lease returned no items without any retry (${showJob(job)})`
          : "claim of a claimable job returned no items without any retry",
      );
    }
    return v;
  }
  if (items.length !== 1) {
    v.push(`${label} returned ${items.length} items (expected 1)`);
    return v;
  }
  const first = items[0];
  if (first === undefined) {
    v.push(`${label} returned an undefined item entry`);
    return v;
  }
  const keyId = claimKeyId(first.claim);
  if (keyId !== expectedId || (first.row !== undefined && first.row["id"] !== expectedId)) {
    v.push(
      `${label} returned job id ${String(keyId)} (row=${String(first.row?.["id"])}), expected ${expectedId}`,
    );
  }
  const fence = claimFence(first.claim);
  if (
    job.status !== "processing" ||
    job.lease_epoch !== fence.leaseEpoch ||
    job.attempts !== fence.attempts
  ) {
    v.push(
      `${label} returned lease ${fence.leaseEpoch}/attempts=${fence.attempts} but PostgreSQL holds ${showJob(job)}`,
    );
  }
  if (options.requireAdvancedFromBefore === true) {
    if (job.lease_epoch === null || job.lease_epoch === before.lease_epoch) {
      v.push(
        `reclaim did not advance lease_epoch (${before.lease_epoch ?? "null"} -> ${job.lease_epoch ?? "null"})`,
      );
    }
    if (job.attempts !== before.attempts + 1) {
      v.push(`reclaim did not increment attempts by 1 (${before.attempts} -> ${job.attempts})`);
    }
  }
  return v;
}

/** `claimQueueBatch` under faults. */
export const queueClaimLane: Lane = {
  name: "queue-claim",
  serverTimeoutReport: "threw",
  stallEverySync: true,
  expectOutcomes: ["applied", "threw:CommitUnknown"],
  async prepare(ctx) {
    const jobId = await seedJob(ctx);
    ctx.scratch["before"] = await readJob(ctx, jobId);
  },
  async run(ctx) {
    try {
      const res = await claimQueueBatch(ctx.driver("worker"), jobsQueue, {
        scope: workerScope,
        limit: 1,
        leaseSeconds: 600,
      });
      ctx.scratch["items"] = res.items;
      return { kind: "applied", replayed: false, value: res.items.length };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported, evidence) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const before = ctx.scratch["before"] as JobRow;
    const job = await readJob(ctx, jobId);
    const untouched = sameJob(job, before);
    const said = describeReported(reported);
    if (reported.kind === "applied") {
      const items = (ctx.scratch["items"] ?? []) as readonly ClaimItemLike[];
      const itemViolations = judgeQueueClaimItems(items, jobId, job, before, {
        retried: retried(evidence),
      });
      v.push(...itemViolations);
      const first = items.length === 1 ? items[0] : undefined;
      if (first !== undefined && itemViolations.length === 0) {
        const done = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
          scope: workerScope,
          claim: first.claim,
          outcome: "delivered",
        } as never)) as { readonly updated: boolean };
        if (!done.updated) {
          v.push("completion using the returned claim fence was not applied");
        }
        const completed = await readJob(ctx, jobId);
        if (!completed.delivered || completed.status !== "delivered") {
          v.push(`returned claim did not deliver the job (${showJob(completed)})`);
        }
      }
    } else if (reported.kind === "threw" && reported.commitUnknown) {
      if (!untouched && !(job.status === "processing" && job.attempts === 1)) {
        v.push(`after CommitUnknown the job is in an impossible state ${showJob(job)}`);
      }
    } else if (!untouched) {
      v.push(`claim reported ${said} but the job was claimed (${showJob(job)})`);
    }
    v.push(...(await recoverAndDeliver(ctx, jobId)));
    return v;
  },
};

/** Standalone `completeQueueItem` with a valid lease under faults. */
export const queueCompleteLane: Lane = {
  name: "queue-complete",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied", "threw:CommitUnknown"],
  stallEverySync: true,
  async prepare(ctx) {
    await seedJob(ctx);
    ctx.scratch["claim"] = await cleanClaim(ctx);
    ctx.scratch["before"] = await readJob(ctx, String(ctx.scratch["jobId"]));
  },
  async run(ctx) {
    try {
      const res = await completeQueueItem(ctx.driver("worker"), jobsQueue, {
        scope: workerScope,
        claim: ctx.scratch["claim"],
        outcome: "delivered",
      } as never);
      return {
        kind: "applied",
        replayed: false,
        value: (res as { readonly updated: boolean }).updated,
      };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const before = ctx.scratch["before"] as JobRow;
    const job = await readJob(ctx, jobId);
    const said = describeReported(reported);
    const delivered = job.status === "delivered" && job.delivered;
    if (reported.kind === "applied") {
      if (reported.value === true && !delivered) {
        v.push(`completion reported updated: true but PostgreSQL holds ${showJob(job)}`);
      }
      if (reported.value === false) {
        v.push(
          `completion with a valid lease reported updated: false (PostgreSQL holds ${showJob(job)})`,
        );
      }
    } else if (reported.kind === "threw" && reported.commitUnknown) {
      if (!delivered && !sameJob(job, before)) {
        v.push(`after CommitUnknown the job is in an impossible state ${showJob(job)}`);
      }
    } else if (!sameJob(job, before)) {
      v.push(`completion reported ${said} but the job changed to ${showJob(job)}`);
    }
    // The worker still holds its lease: finishing it again must converge on one delivery.
    if (!delivered) {
      const again = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
        scope: workerScope,
        claim: ctx.scratch["claim"],
        outcome: "delivered",
      } as never)) as { readonly updated: boolean };
      if (!again.updated) v.push("re-completion with the still-valid lease was not applied");
    } else {
      const again = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
        scope: workerScope,
        claim: ctx.scratch["claim"],
        outcome: "delivered",
      } as never)) as { readonly updated: boolean };
      if (again.updated) v.push("a delivered job was completed a second time with the same lease");
    }
    const final = await readJob(ctx, jobId);
    if (!final.delivered) v.push(`job not delivered at the end (${showJob(final)})`);
    return v;
  },
};

/** Worker A's lease expired and worker B reclaimed the job; A's completion is faulted. */
export const queueStaleCompleteLane: Lane = {
  name: "queue-stale-complete",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied"],
  async prepare(ctx) {
    await seedJob(ctx);
    ctx.scratch["claimA"] = await cleanClaim(ctx);
    await expireLeases(ctx);
    ctx.scratch["claimB"] = await cleanClaim(ctx);
    ctx.scratch["before"] = await readJob(ctx, String(ctx.scratch["jobId"]));
  },
  async run(ctx) {
    try {
      const res = await completeQueueItem(ctx.driver("worker"), jobsQueue, {
        scope: workerScope,
        claim: ctx.scratch["claimA"],
        outcome: "delivered",
      } as never);
      return {
        kind: "applied",
        replayed: false,
        value: (res as { readonly updated: boolean }).updated,
      };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const before = ctx.scratch["before"] as JobRow;
    const job = await readJob(ctx, jobId);
    if (!sameJob(job, before)) {
      v.push(`a stale lease changed the job: ${showJob(before)} -> ${showJob(job)}`);
    }
    if (reported.kind === "applied" && reported.value !== false) {
      v.push(
        `stale completion reported ${describeReported(reported)} updated=${String(reported.value)}`,
      );
    }
    const done = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
      scope: workerScope,
      claim: ctx.scratch["claimB"],
      outcome: "delivered",
    } as never)) as { readonly updated: boolean };
    if (!done.updated)
      v.push("the current lease holder could not complete after the stale attempt");
    return v;
  },
};

/** Worker B's reclaim of an expired lease is faulted; A then tries to finish. */
export const queueReclaimLane: Lane = {
  name: "queue-reclaim",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied", "threw:CommitUnknown"],
  async prepare(ctx) {
    await seedJob(ctx);
    ctx.scratch["claimA"] = await cleanClaim(ctx);
    await expireLeases(ctx);
    ctx.scratch["before"] = await readJob(ctx, String(ctx.scratch["jobId"]));
  },
  async run(ctx) {
    try {
      const res = await claimQueueBatch(ctx.driver("worker"), jobsQueue, {
        scope: workerScope,
        limit: 1,
        leaseSeconds: 600,
      });
      ctx.scratch["items"] = res.items;
      return { kind: "applied", replayed: false, value: res.items.length };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported, evidence) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const before = ctx.scratch["before"] as JobRow;
    const job = await readJob(ctx, jobId);
    const said = describeReported(reported);
    let claimedItems: readonly ClaimItemLike[] = [];
    let reclaimItemValid = false;
    if (reported.kind === "applied") {
      claimedItems = (ctx.scratch["items"] ?? []) as readonly ClaimItemLike[];
      const itemViolations = judgeQueueClaimItems(claimedItems, jobId, job, before, {
        requireAdvancedFromBefore: true,
        retried: retried(evidence),
      });
      v.push(...itemViolations);
      reclaimItemValid = claimedItems.length === 1 && itemViolations.length === 0;
    } else if (reported.kind === "threw" && reported.commitUnknown) {
      // Either the reclaim did not commit, or it committed exactly one new lease.
      if (
        !sameJob(job, before) &&
        !(
          job.status === "processing" &&
          job.attempts === before.attempts + 1 &&
          job.lease_epoch !== before.lease_epoch
        )
      ) {
        v.push(
          `after CommitUnknown the job is in an impossible state ${showJob(before)} -> ${showJob(job)}`,
        );
      }
    } else if (!sameJob(job, before)) {
      v.push(`reclaim reported ${said} but the job was reclaimed (${showJob(job)})`);
    }
    const reclaimed = !sameJob(job, before);
    // Worker A finishes late: it must only succeed if nobody took the lease over.
    const late = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
      scope: workerScope,
      claim: ctx.scratch["claimA"],
      outcome: "delivered",
    } as never)) as { readonly updated: boolean };
    const afterLate = await readJob(ctx, jobId);
    if ((reclaimed || (reported.kind === "applied" && claimedItems.length === 1)) && late.updated) {
      v.push(
        `worker A finished with a superseded lease (${showJob(job)} -> ${showJob(afterLate)})`,
      );
    }
    if (reclaimed && !sameJob(afterLate, job)) {
      v.push(`a superseded lease changed the job: ${showJob(job)} -> ${showJob(afterLate)}`);
    }
    const reclaimedItem = reclaimItemValid ? claimedItems[0] : undefined;
    if (reclaimedItem !== undefined && !afterLate.delivered) {
      const done = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
        scope: workerScope,
        claim: reclaimedItem.claim,
        outcome: "delivered",
      } as never)) as { readonly updated: boolean };
      if (!done.updated) {
        v.push("completion using the reclaimed claim fence was not applied");
      }
      const completed = await readJob(ctx, jobId);
      if (!completed.delivered || completed.status !== "delivered") {
        v.push(`reclaimed claim did not deliver the job (${showJob(completed)})`);
      }
    }
    v.push(...(await recoverAndDeliver(ctx, jobId)));
    return v;
  },
};

/** `completeQueueItem(tx, ...)` inside `withScope` together with a marker write. */
function inTxLane(name: string, stale: boolean): Lane {
  return {
    name,
    expectOutcomes: stale ? ["rejected:LeaseLost"] : ["applied", "commit_unknown"],
    async prepare(ctx) {
      await seedJob(ctx);
      ctx.scratch["claim"] = await cleanClaim(ctx);
      if (stale) {
        await expireLeases(ctx);
        ctx.scratch["claimB"] = await cleanClaim(ctx);
      }
      ctx.scratch["before"] = await readJob(ctx, String(ctx.scratch["jobId"]));
    },
    async run(ctx) {
      try {
        const res = await withScope(
          ctx.driver("worker"),
          workerScope,
          { operation: "wire.apply_and_complete" },
          async (tx) => {
            await insertMarker(tx, ctx.id);
            await completeQueueItem(tx, jobsQueue, {
              claim: ctx.scratch["claim"],
              outcome: "delivered",
            } as never);
          },
        );
        return reportedFromScopeResult(res as never);
      } catch (error) {
        return reportedFromError(error);
      }
    },
    async judge(ctx, reported, evidence) {
      const v: string[] = [];
      const jobId = String(ctx.scratch["jobId"]);
      const before = ctx.scratch["before"] as JobRow;
      const job = await readJob(ctx, jobId);
      const markers = await countMarkers(ctx.env, ctx.id);
      const delivered = job.status === "delivered" && job.delivered;
      if (reported.kind === "threw" && reported.commitUnknown) {
        v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
      }
      v.push(
        ...judgeMarkerCount(reported, markers, false, {
          commitSent: (evidence.commitsSent ?? 0) > 0,
          definiteServerRejection: hasDefiniteCommitRejection(evidence.messages),
        }),
      );
      if (markers === 1 && !delivered)
        v.push(`marker committed without the completion (${showJob(job)})`);
      if (markers === 0 && !sameJob(job, before)) {
        v.push(`completion committed without the marker (${showJob(before)} -> ${showJob(job)})`);
      }
      if (stale) {
        if (markers !== 0 || !sameJob(job, before)) {
          v.push(
            `a superseded lease committed work (${showJob(before)} -> ${showJob(job)}, markers=${markers})`,
          );
        }
        if (reported.kind === "applied") v.push("stale in-transaction completion reported applied");
        const done = (await completeQueueItem(ctx.env.directWorker, jobsQueue, {
          scope: workerScope,
          claim: ctx.scratch["claimB"],
          outcome: "delivered",
        } as never)) as { readonly updated: boolean };
        if (!done.updated)
          v.push("the current lease holder could not complete after the stale attempt");
      } else if (reported.kind === "rejected" && reported.reason === "LeaseLost") {
        v.push("a valid lease was reported lost");
      }
      return v;
    },
  };
}

export const queueInTxLane = inTxLane("queue-intx", false);
export const queueInTxStaleLane = inTxLane("queue-intx-stale", true);

// ---------------------------------------------------------------------------
// Coalescing queue
// ---------------------------------------------------------------------------

interface TileRow {
  readonly status: string;
  readonly dirty_rev: string;
  readonly attempted_rev: string | null;
  readonly lease_epoch: string;
  readonly attempts: number;
  /** Row version (`xmin`) plus timestamps: any committed write to the row changes it. */
  readonly version: string;
}

async function readTile(ctx: TrialContext, id: string): Promise<TileRow> {
  const res = await ctx.env.admin.query<{
    readonly status: string;
    readonly dirty_rev: string;
    readonly attempted_rev: string | null;
    readonly lease_epoch: string;
    readonly attempts: string;
    readonly version: string;
  }>(
    "SELECT status, dirty_rev::text AS dirty_rev, attempted_rev::text AS attempted_rev, lease_epoch::text AS lease_epoch, attempts::text AS attempts, concat_ws('/', xmin::text, available_at::text, updated_at::text) AS version FROM public.wire_tiles WHERE id = $1::uuid",
    [id],
  );
  const row = res.rows[0];
  if (row === undefined) throw new Error(`tile ${id} missing`);
  return { ...row, attempts: Number.parseInt(row.attempts, 10) };
}

const sameTile = (a: TileRow, b: TileRow): boolean =>
  a.status === b.status &&
  a.dirty_rev === b.dirty_rev &&
  a.attempted_rev === b.attempted_rev &&
  a.lease_epoch === b.lease_epoch &&
  a.attempts === b.attempts &&
  a.version === b.version;

const showTile = (t: TileRow): string =>
  `${t.status}/rev=${t.dirty_rev}/attempted=${t.attempted_rev ?? "null"}/epoch=${t.lease_epoch}/attempts=${t.attempts} [${t.version}]`;

/**
 * Coalescing completion under faults: the tile is claimed at rev 1; when `bumped`, a
 * producer re-dirties it to rev 2 before completion, so the CAS must leave it pending.
 */
function coalescingLane(name: string, bumped: boolean): Lane {
  return {
    name,
    serverTimeoutReport: "threw",
    expectOutcomes: ["applied", "threw:CommitUnknown"],
    async prepare(ctx) {
      const id = uuidFor(ctx.id);
      ctx.scratch["tileId"] = id;
      await ctx.env.admin.query("DELETE FROM public.wire_tiles");
      await ctx.env.admin.query("INSERT INTO public.wire_tiles (id) VALUES ($1::uuid)", [id]);
      const res = await claimQueueBatch(
        ctx.env.directWorker,
        tilesQueue as never,
        {
          scope: workerScope,
          limit: 1,
          leaseSeconds: 600,
        } as never,
      );
      const item = (res as { readonly items: ReadonlyArray<{ readonly claim: unknown }> }).items[0];
      if (item === undefined) throw new Error("clean tile claim found nothing");
      ctx.scratch["claim"] = item.claim;
      if (bumped) {
        await ctx.env.admin.query(
          "UPDATE public.wire_tiles SET dirty_rev = dirty_rev + 1 WHERE id = $1::uuid",
          [id],
        );
      }
      ctx.scratch["before"] = await readTile(ctx, id);
    },
    async run(ctx) {
      try {
        const res = await completeQueueItem(
          ctx.driver("worker"),
          tilesQueue as never,
          {
            scope: workerScope,
            claim: ctx.scratch["claim"],
          } as never,
        );
        return { kind: "applied", replayed: false, value: res as unknown };
      } catch (error) {
        return reportedFromError(error);
      }
    },
    async judge(ctx, reported) {
      const v: string[] = [];
      const id = String(ctx.scratch["tileId"]);
      const before = ctx.scratch["before"] as TileRow;
      const tile = await readTile(ctx, id);
      const said = describeReported(reported);
      const changed = !sameTile(tile, before);
      if (bumped && tile.status === "done") {
        v.push(
          `a re-dirtied tile was marked done by a completion for an older revision (${showTile(tile)})`,
        );
      }
      if (!bumped && changed && tile.status !== "done") {
        v.push(`completion left the tile in an unexpected state ${showTile(tile)}`);
      }
      if (reported.kind === "applied") {
        // The lease is valid for 600 s and a revision bump does not fence it, so the only
        // correct answer is updated: true, with the row PostgreSQL now holds.
        v.push(...coalescingResultViolations(reported.value, tile, bumped, "completion"));
        if (!changed) v.push(`completion reported updated but nothing changed (${showTile(tile)})`);
      } else if (!(reported.kind === "threw" && reported.commitUnknown) && changed) {
        v.push(
          `completion reported ${said} but the tile changed (${showTile(before)} -> ${showTile(tile)})`,
        );
      }
      // The worker still holds its lease: finishing it again must converge.
      if (!changed) {
        const again = await completeQueueItem(
          ctx.env.directWorker,
          tilesQueue as never,
          { scope: workerScope, claim: ctx.scratch["claim"] } as never,
        );
        const after = await readTile(ctx, id);
        v.push(...coalescingResultViolations(again, after, bumped, "re-completion"));
      }
      return v;
    },
  };
}

/**
 * A coalescing completion with a valid lease must say it updated the tile, whether it was
 * requeued (only when re-dirtied), and the status and revision PostgreSQL holds.
 */
function coalescingResultViolations(
  value: unknown,
  tile: TileRow,
  bumped: boolean,
  what: string,
): string[] {
  const res = value as {
    readonly updated?: boolean;
    readonly requeued?: boolean;
    readonly statusAfter?: unknown;
    readonly revAfter?: unknown;
  };
  if (res.updated !== true) {
    return [
      `${what} with a valid lease reported updated: ${String(res.updated)} (${showTile(tile)})`,
    ];
  }
  const v: string[] = [];
  if (res.requeued !== bumped) {
    v.push(
      `${what} reported requeued: ${String(res.requeued)} for ${bumped ? "a re-dirtied" : "an unchanged"} tile`,
    );
  }
  if (res.statusAfter !== tile.status || String(res.revAfter) !== tile.dirty_rev) {
    v.push(
      `${what} reported ${String(res.statusAfter)}/rev=${String(res.revAfter)} but PostgreSQL holds ${showTile(tile)}`,
    );
  }
  if (tile.status !== (bumped ? "pending" : "done")) {
    v.push(`${what} left the tile ${showTile(tile)}`);
  }
  return v;
}

export const coalescingLaneClean = coalescingLane("coalescing", false);
export const coalescingLaneBumped = coalescingLane("coalescing-bumped", true);

async function seedTile(ctx: TrialContext): Promise<string> {
  const id = uuidFor(ctx.id);
  ctx.scratch["tileId"] = id;
  await ctx.env.admin.query("DELETE FROM public.wire_tiles");
  await ctx.env.admin.query("INSERT INTO public.wire_tiles (id) VALUES ($1::uuid)", [id]);
  return id;
}

async function cleanTileClaim(ctx: TrialContext): Promise<Claim> {
  const res = await claimQueueBatch(ctx.env.directWorker, tilesQueue, {
    scope: workerScope,
    limit: 1,
    leaseSeconds: 600,
  });
  const item = res.items[0];
  if (item === undefined) throw new Error("clean tile claim found nothing");
  return item.claim as Claim;
}

async function expireTileLeases(ctx: TrialContext): Promise<void> {
  await ctx.env.admin.query(
    "UPDATE public.wire_tiles SET available_at = pg_catalog.now() - interval '1 second' WHERE status = 'processing'",
  );
}

async function completeTile(driver: PgDriver, claim: Claim): Promise<boolean> {
  const res = await completeQueueItem(driver, tilesQueue, {
    scope: workerScope,
    claim,
  } as never);
  return (res as { readonly updated: boolean }).updated;
}

/** Recovery every tile lane ends with: expire any lease, claim cleanly, finish once. */
async function recoverTile(ctx: TrialContext, id: string): Promise<string[]> {
  const v: string[] = [];
  const before = await readTile(ctx, id);
  if (before.status === "done") return v;
  await expireTileLeases(ctx);
  const res = await claimQueueBatch(ctx.env.directWorker, tilesQueue, {
    scope: workerScope,
    limit: 1,
    leaseSeconds: 600,
  });
  const item = res.items[0];
  if (item === undefined) {
    v.push(`recovery could not reclaim the tile (${showTile(before)})`);
    return v;
  }
  if (!(await completeTile(ctx.env.directWorker, item.claim as Claim))) {
    v.push("recovery completion of the tile was not applied");
  }
  const after = await readTile(ctx, id);
  if (after.status !== "done") v.push(`recovery did not finish the tile (${showTile(after)})`);
  return v;
}

function claimedTileMatches(tile: TileRow, claim: unknown): boolean {
  const fence = claimFence(claim);
  return (
    tile.status === "processing" &&
    tile.lease_epoch === fence.leaseEpoch &&
    tile.attempts === fence.attempts
  );
}

export function judgeCoalescingClaimItems(
  items: readonly ClaimItemLike[],
  expectedId: string,
  expectedRev: string,
  tile: TileRow,
  before: TileRow,
  options: { readonly requireAdvancedFromBefore?: boolean; readonly retried?: boolean } = {},
): string[] {
  const v: string[] = [];
  const label = options.requireAdvancedFromBefore === true ? "reclaim" : "claim";
  const untouched = sameTile(tile, before);
  if (items.length === 0) {
    if (!untouched) {
      v.push(`${label} returned no items but the tile changed (${showTile(tile)})`);
    } else if (options.retried !== true) {
      v.push(
        options.requireAdvancedFromBefore === true
          ? `reclaim of an expired tile lease returned no items without any retry (${showTile(tile)})`
          : `claim of a pending tile returned no items without any retry (${showTile(tile)})`,
      );
    }
    return v;
  }
  if (items.length !== 1) {
    v.push(`${label} returned ${items.length} items (expected 1)`);
    return v;
  }
  const first = items[0];
  if (first === undefined) {
    v.push(`${label} returned an undefined item entry`);
    return v;
  }
  const keyId = claimKeyId(first.claim);
  if (keyId !== expectedId || (first.row !== undefined && first.row["id"] !== expectedId)) {
    v.push(
      `${label} returned tile id ${String(keyId)} (row=${String(first.row?.["id"])}), expected ${expectedId}`,
    );
  }
  const rev = claimRev(first.claim);
  if (rev === undefined || String(rev) !== expectedRev || tile.dirty_rev !== expectedRev) {
    v.push(
      `${label} returned rev=${String(rev)} (tile dirty_rev=${tile.dirty_rev}), expected rev=${expectedRev}`,
    );
  }
  if (!claimedTileMatches(tile, first.claim)) {
    v.push(
      `${label} returned lease ${claimFence(first.claim).leaseEpoch}/attempts=${claimFence(first.claim).attempts} but PostgreSQL holds ${showTile(tile)}`,
    );
  }
  if (options.requireAdvancedFromBefore === true) {
    if (BigInt(tile.lease_epoch) <= BigInt(before.lease_epoch)) {
      v.push(
        `reclaim did not strictly advance lease_epoch (${before.lease_epoch} -> ${tile.lease_epoch})`,
      );
    }
    if (tile.attempts !== before.attempts + 1) {
      v.push(`reclaim did not increment attempts by 1 (${before.attempts} -> ${tile.attempts})`);
    }
  }
  return v;
}

/** A coalescing claim under faults (one worker). */
export const coalescingClaimLane: Lane = {
  name: "coalescing-claim",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied", "threw:CommitUnknown"],
  async prepare(ctx) {
    await seedTile(ctx);
    ctx.scratch["before"] = await readTile(ctx, String(ctx.scratch["tileId"]));
  },
  async run(ctx) {
    try {
      const res = await claimQueueBatch(ctx.driver("worker"), tilesQueue, {
        scope: workerScope,
        limit: 1,
        leaseSeconds: 600,
      });
      ctx.scratch["items"] = res.items;
      return { kind: "applied", replayed: false, value: res.items.length };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported, evidence) {
    const v: string[] = [];
    const id = String(ctx.scratch["tileId"]);
    const before = ctx.scratch["before"] as TileRow;
    const tile = await readTile(ctx, id);
    const untouched = sameTile(tile, before);
    if (reported.kind === "applied") {
      const items = (ctx.scratch["items"] ?? []) as readonly ClaimItemLike[];
      const itemViolations = judgeCoalescingClaimItems(items, id, before.dirty_rev, tile, before, {
        retried: retried(evidence),
      });
      v.push(...itemViolations);
      const first = items.length === 1 ? items[0] : undefined;
      if (first !== undefined && itemViolations.length === 0) {
        if (!(await completeTile(ctx.env.directWorker, first.claim))) {
          v.push("completion using the returned tile claim fence was not applied");
        }
        const completed = await readTile(ctx, id);
        if (completed.status !== "done") {
          v.push(`returned tile claim did not finish the tile (${showTile(completed)})`);
        }
      }
    } else if (reported.kind === "threw" && reported.commitUnknown) {
      if (!untouched && !(tile.status === "processing" && tile.attempts === before.attempts + 1)) {
        v.push(`after CommitUnknown the tile is in an impossible state ${showTile(tile)}`);
      }
    } else if (!untouched) {
      v.push(
        `claim reported ${describeReported(reported)} but the tile was claimed (${showTile(tile)})`,
      );
    }
    v.push(...(await recoverTile(ctx, id)));
    return v;
  },
};

/**
 * Two workers on one tile: A's lease expired and B reclaimed it; A's late completion is
 * faulted and must change nothing, and B must still finish.
 */
export const coalescingStaleCompleteLane: Lane = {
  name: "coalescing-stale-complete",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied"],
  async prepare(ctx) {
    const id = await seedTile(ctx);
    ctx.scratch["claimA"] = await cleanTileClaim(ctx);
    await expireTileLeases(ctx);
    ctx.scratch["claimB"] = await cleanTileClaim(ctx);
    ctx.scratch["before"] = await readTile(ctx, id);
  },
  async run(ctx) {
    try {
      const updated = await completeTile(ctx.driver("worker"), ctx.scratch["claimA"]);
      return { kind: "applied", replayed: false, value: updated };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported) {
    const v: string[] = [];
    const id = String(ctx.scratch["tileId"]);
    const before = ctx.scratch["before"] as TileRow;
    const tile = await readTile(ctx, id);
    if (!sameTile(tile, before)) {
      v.push(`a stale lease changed the tile: ${showTile(before)} -> ${showTile(tile)}`);
    }
    if (reported.kind === "applied" && reported.value !== false) {
      v.push(`stale completion reported updated=${String(reported.value)}`);
    }
    if (!(await completeTile(ctx.env.directWorker, ctx.scratch["claimB"]))) {
      v.push("the current lease holder could not finish the tile after the stale attempt");
    }
    const after = await readTile(ctx, id);
    if (after.status !== "done") v.push(`tile not done at the end (${showTile(after)})`);
    return v;
  },
};

/** Two workers on one tile: B's reclaim of A's expired lease is faulted; A then finishes late. */
export const coalescingReclaimLane: Lane = {
  name: "coalescing-reclaim",
  serverTimeoutReport: "threw",
  expectOutcomes: ["applied", "threw:CommitUnknown"],
  async prepare(ctx) {
    const id = await seedTile(ctx);
    ctx.scratch["claimA"] = await cleanTileClaim(ctx);
    await expireTileLeases(ctx);
    ctx.scratch["before"] = await readTile(ctx, id);
  },
  async run(ctx) {
    try {
      const res = await claimQueueBatch(ctx.driver("worker"), tilesQueue, {
        scope: workerScope,
        limit: 1,
        leaseSeconds: 600,
      });
      ctx.scratch["items"] = res.items;
      return { kind: "applied", replayed: false, value: res.items.length };
    } catch (error) {
      return reportedFromError(error);
    }
  },
  async judge(ctx, reported, evidence) {
    const v: string[] = [];
    const id = String(ctx.scratch["tileId"]);
    const before = ctx.scratch["before"] as TileRow;
    const tile = await readTile(ctx, id);
    let claimedItems: readonly ClaimItemLike[] = [];
    let reclaimItemValid = false;
    if (reported.kind === "applied") {
      claimedItems = (ctx.scratch["items"] ?? []) as readonly ClaimItemLike[];
      const itemViolations = judgeCoalescingClaimItems(
        claimedItems,
        id,
        before.dirty_rev,
        tile,
        before,
        {
          requireAdvancedFromBefore: true,
          retried: retried(evidence),
        },
      );
      v.push(...itemViolations);
      reclaimItemValid = claimedItems.length === 1 && itemViolations.length === 0;
    } else if (reported.kind === "threw" && reported.commitUnknown) {
      // Either the reclaim did not commit, or it committed exactly one new lease.
      if (
        !sameTile(tile, before) &&
        !(
          tile.status === "processing" &&
          tile.attempts === before.attempts + 1 &&
          tile.lease_epoch !== before.lease_epoch
        )
      ) {
        v.push(
          `after CommitUnknown the tile is in an impossible state ${showTile(before)} -> ${showTile(tile)}`,
        );
      }
    } else if (!sameTile(tile, before)) {
      v.push(
        `reclaim reported ${describeReported(reported)} but the tile was reclaimed (${showTile(tile)})`,
      );
    }
    const reclaimed = !sameTile(tile, before);
    // Worker A finishes late: only allowed if nobody took the lease over.
    const late = await completeTile(ctx.env.directWorker, ctx.scratch["claimA"]);
    const afterLate = await readTile(ctx, id);
    if ((reclaimed || (reported.kind === "applied" && claimedItems.length === 1)) && late) {
      v.push(
        `worker A finished with a superseded lease (${showTile(tile)} -> ${showTile(afterLate)})`,
      );
    }
    if (reclaimed && !sameTile(afterLate, tile)) {
      v.push(`a superseded lease changed the tile: ${showTile(tile)} -> ${showTile(afterLate)}`);
    }
    const reclaimedTile = reclaimItemValid ? claimedItems[0] : undefined;
    if (reclaimedTile !== undefined && afterLate.status !== "done") {
      if (!(await completeTile(ctx.env.directWorker, reclaimedTile.claim))) {
        v.push("completion using the reclaimed tile claim fence was not applied");
      }
      const completed = await readTile(ctx, id);
      if (completed.status !== "done") {
        v.push(`reclaimed tile claim did not finish the tile (${showTile(completed)})`);
      }
    }
    v.push(...(await recoverTile(ctx, id)));
    return v;
  },
};

/**
 * A migration script run by the executor that `pgcanon diff` and the template harness use.
 * It reports success, a failure, an unknown outcome (`PgCanonCommitUnknownError`), or
 * `PGCANON_MIGRATION_PARTIALLY_APPLIED` "after N prior statement(s) already committed".
 * PostgreSQL's rows must agree: success means every row; unknown, one of the row sets the
 * script can leave (`reachable`, smallest first); a partial application, exactly the rows
 * of its first N statements (`partial`); any other failure, none.
 */
function migrationLane(
  name: string,
  script: (literal: string) => string,
  reachable: readonly (readonly number[])[],
  partial: Readonly<Record<number, readonly number[]>>,
  expectOutcomes: readonly string[],
): Lane {
  const setKey = (rows: readonly number[]): string => rows.join(",");
  return {
    name,
    expectOutcomes,
    minRetryConnections: 0,
    stallEverySync: true,
    serverTimeoutReport: "wrapped",
    commitsImplicitly: true,
    destroysConnections: true,
    async run(ctx) {
      try {
        await executeSqlMigrationStep(ctx.driver("worker"), {
          name: `${name}.sql`,
          sql: script(`'${ctx.id.replaceAll("'", "''")}'`),
        });
        return { kind: "applied", replayed: false, value: undefined };
      } catch (error) {
        return reportedFromError(error);
      }
    },
    async judge(ctx, reported) {
      const res = await ctx.env.admin.query<{ readonly n: number }>(
        "SELECT n FROM public.wire_migration_rows WHERE marker = $1::text ORDER BY n",
        [ctx.id],
      );
      const rows = setKey(res.rows.map((r) => r.n));
      const said = describeReported(reported);
      const all = setKey(reachable[reachable.length - 1] ?? []);
      if (reported.kind === "applied") {
        return rows === all ? [] : [`reported ${said} but rows {${rows}} committed`];
      }
      if (reported.kind === "threw" && reported.commitUnknown) {
        return reachable.some((r) => setKey(r) === rows)
          ? []
          : [`reported ${said} but rows {${rows}} are not a set this script can leave`];
      }
      if (reported.kind === "threw" && reported.code === "PGCANON_MIGRATION_PARTIALLY_APPLIED") {
        const n = Number(
          /after (\d+) prior statement\(s\) already committed/.exec(reported.message)?.[1],
        );
        const expected = partial[n];
        if (expected === undefined) return [`reported ${said}, which this script cannot leave`];
        return rows === setKey(expected)
          ? []
          : [`reported ${n} statement(s) committed but rows {${rows}} committed`];
      }
      if (reported.kind === "hung") return [];
      return rows === "" ? [] : [`reported ${said} but rows {${rows}} committed`];
    },
  };
}

const migrationRow = (literal: string, n: number): string =>
  `INSERT INTO public.wire_migration_rows (marker, n) VALUES (${literal}, ${n});`;

/** One request, one implicit transaction: both rows or neither. */
export const migrationScriptLane = migrationLane(
  "migration-script",
  (m) => `${migrationRow(m, 1)}\n${migrationRow(m, 2)}`,
  [[], [1, 2]],
  {},
  ["applied", "threw:CommitUnknown"],
);

/** One request holding an explicit block, then a statement in its own implicit transaction. */
export const migrationBlockScriptLane = migrationLane(
  "migration-block-script",
  (m) => `BEGIN;\n${migrationRow(m, 1)}\nCOMMIT;\n${migrationRow(m, 2)}`,
  [[], [1], [1, 2]],
  { 1: [1] },
  ["applied", "threw:CommitUnknown"],
);

/** Statement by statement: one autocommit row, then a block of two. */
export const migrationSplitLane = migrationLane(
  "migration-split",
  (m) =>
    `-- pgcanon: non-transactional\n${migrationRow(m, 1)}\nBEGIN;\n${migrationRow(m, 2)}\n${migrationRow(m, 3)}\nCOMMIT;`,
  [[], [1], [1, 2, 3]],
  { 1: [1], 3: [1, 2, 3] },
  ["applied", "threw:CommitUnknown", "threw:other"],
);

export const ALL_LANES: readonly Lane[] = [
  plainLane,
  plainFinalLane,
  ormWrappedLane,
  sideConnectionLane,
  savepointLane,
  previewLane,
  serializableLane,
  rejectLane,
  systemLane,
  keyedLaneTenant,
  keyedLaneSystem,
  keyedLaneFinal,
  queueClaimLane,
  queueCompleteLane,
  queueStaleCompleteLane,
  queueReclaimLane,
  queueInTxLane,
  queueInTxStaleLane,
  coalescingLaneClean,
  coalescingLaneBumped,
  coalescingClaimLane,
  coalescingStaleCompleteLane,
  coalescingReclaimLane,
  migrationScriptLane,
  migrationBlockScriptLane,
  migrationSplitLane,
];
