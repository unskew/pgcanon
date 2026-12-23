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
  reportedFromError,
  reportedFromScopeResult,
  TENANT,
  type TrialContext,
} from "./harness.js";

const tenantScope = asTenant(TENANT, OWNER);
const workerScope = asWorker("wire-worker");
const systemScope = asSystem("wire-auditor", TENANT, "wire fault campaign");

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

/** Generic rule for a single unkeyed marker write. */
function judgeMarkerCount(reported: Reported, count: number): string[] {
  const v: string[] = [];
  const said = describeReported(reported);
  if (count > 1) v.push(`marker committed ${count} times (reported ${said})`);
  switch (reported.kind) {
    case "applied":
      if (count !== 1) v.push(`reported ${said} but ${count} marker rows committed`);
      break;
    case "previewed":
    case "rejected":
      if (count !== 0) v.push(`reported ${said} but the marker committed`);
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
    readonly extraJudge?: (ctx: TrialContext) => Promise<string[]>;
  } = {},
): Lane {
  return {
    name,
    async run(ctx) {
      return run(ctx.driver(role), ctx.id);
    },
    async judge(ctx, reported) {
      const count = await countMarkers(ctx.env, ctx.id);
      const v = judgeMarkerCount(reported, count);
      if (options.neverCommits === true && count !== 0) {
        v.push(`a ${name} operation must never commit, but the marker committed`);
      }
      if (reported.kind === "threw" && reported.commitUnknown) {
        v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
      }
      if (options.extraJudge !== undefined) v.push(...(await options.extraJudge(ctx)));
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
        scopeKind === "tenant" ? tenantScope : systemScope,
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
};

export const systemLane = markerLane(
  "system",
  "worker",
  scopeRun("system", {}, (tx, marker) => insertMarker(tx, marker)),
);

export const serializableLane = markerLane(
  "serializable",
  "web",
  scopeRun("tenant", { isolation: "SERIALIZABLE" }, async (tx, marker) => {
    await tx.query("SELECT count(*) FROM public.wire_markers WHERE marker = $1", [marker]);
    await insertMarker(tx, marker);
  }),
);

export const savepointLane = markerLane(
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
    async extraJudge(ctx) {
      const undone = await countMarkers(ctx.env, `${ctx.id}:undone`);
      return undone === 0 ? [] : [`a rolled-back savepoint's write committed (${undone} rows)`];
    },
  },
);

export const previewLane = markerLane(
  "preview",
  "web",
  scopeRun("tenant", { preview: true }, (tx, marker) => insertMarker(tx, marker)),
  { neverCommits: true },
);

export const rejectLane = markerLane(
  "reject",
  "web",
  scopeRun("tenant", { guards: ["NOPE"] }, async (tx, marker) => {
    await insertMarker(tx, marker);
    return (tx as unknown as { reject(guard: string): never }).reject("NOPE");
  }),
  { neverCommits: true },
);

function keyedRun(scopeKind: "tenant" | "system", maxRetries?: number) {
  return async (driver: PgDriver, key: string): Promise<Reported> => {
    try {
      const res = await withScope(
        driver,
        scopeKind === "tenant" ? tenantScope : systemScope,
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
    async run(ctx) {
      return run(ctx.driver(role), ctx.id);
    },
    async judge(ctx, reported) {
      const v: string[] = [];
      const said = describeReported(reported);
      const count = await countMarkers(ctx.env, ctx.id);
      const receipts = await countReceipts(ctx.env, ctx.id);
      v.push(...judgeMarkerCount(reported, count));
      if (receipts !== count) {
        v.push(
          `receipt and body disagree: ${receipts} receipt(s), ${count} marker row(s) (reported ${said})`,
        );
      }
      if (reported.kind === "threw" && reported.commitUnknown) {
        v.push("withScope threw CommitUnknown instead of returning status commit_unknown");
      }
      // `applied` with `replayed: true` is legitimate here: withScope resolved its own
      // unknown COMMIT by retrying the key and finding the committed receipt.
      // Whatever happened, a retry with the same key on a healthy connection must converge
      // on exactly one committed execution and replay it faithfully.
      const retry = await retryOnHealthyConnection(ctx.env.direct(role), ctx.id);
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
} as never);

interface JobRow {
  readonly status: string;
  readonly attempts: number;
  readonly lease_epoch: string | null;
  readonly delivered: boolean;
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
  }>(
    "SELECT status, attempts::text AS attempts, lease_epoch::text AS lease_epoch, (delivered_at IS NOT NULL)::text AS delivered FROM public.wire_jobs WHERE id = $1::uuid",
    [jobId],
  );
  const row = res.rows[0];
  if (row === undefined) throw new Error(`job ${jobId} missing`);
  return {
    status: row.status,
    attempts: Number.parseInt(row.attempts, 10),
    lease_epoch: row.lease_epoch,
    delivered: row.delivered === "true",
  };
}

const sameJob = (a: JobRow, b: JobRow): boolean =>
  a.status === b.status &&
  a.attempts === b.attempts &&
  a.lease_epoch === b.lease_epoch &&
  a.delivered === b.delivered;

const showJob = (j: JobRow): string =>
  `${j.status}/attempts=${j.attempts}/lease=${j.lease_epoch ?? "null"}${j.delivered ? "/delivered" : ""}`;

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

/** `claimQueueBatch` under faults. */
export const queueClaimLane: Lane = {
  name: "queue-claim",
  stallEverySync: true,
  async prepare(ctx) {
    await seedJob(ctx);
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
  async judge(ctx, reported) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const job = await readJob(ctx, jobId);
    const untouched = job.status === "pending" && job.attempts === 0 && job.lease_epoch === null;
    const said = describeReported(reported);
    if (reported.kind === "applied") {
      const items = (ctx.scratch["items"] ?? []) as ReadonlyArray<{ readonly claim: unknown }>;
      const first = items[0];
      if (first === undefined) {
        if (!untouched) v.push(`claim returned no items but the job changed (${showJob(job)})`);
      } else {
        const fence = claimFence(first.claim);
        if (
          job.status !== "processing" ||
          job.lease_epoch !== fence.leaseEpoch ||
          job.attempts !== fence.attempts
        ) {
          v.push(
            `claim returned lease ${fence.leaseEpoch}/attempts=${fence.attempts} but PostgreSQL holds ${showJob(job)}`,
          );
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
  async judge(ctx, reported) {
    const v: string[] = [];
    const jobId = String(ctx.scratch["jobId"]);
    const before = ctx.scratch["before"] as JobRow;
    const job = await readJob(ctx, jobId);
    const said = describeReported(reported);
    if (reported.kind === "applied") {
      const items = (ctx.scratch["items"] ?? []) as ReadonlyArray<{ readonly claim: unknown }>;
      const first = items[0];
      if (first === undefined) {
        v.push(`reclaim of an expired lease returned no items (job ${showJob(job)})`);
      } else {
        const fence = claimFence(first.claim);
        if (job.lease_epoch !== fence.leaseEpoch || job.attempts !== fence.attempts) {
          v.push(`reclaim returned lease ${fence.leaseEpoch} but PostgreSQL holds ${showJob(job)}`);
        }
      }
    } else if (!(reported.kind === "threw" && reported.commitUnknown) && !sameJob(job, before)) {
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
    if (reclaimed && late.updated) {
      v.push(
        `worker A finished with a superseded lease (${showJob(job)} -> ${showJob(afterLate)})`,
      );
    }
    if (reclaimed && !sameJob(afterLate, job)) {
      v.push(`a superseded lease changed the job: ${showJob(job)} -> ${showJob(afterLate)}`);
    }
    v.push(...(await recoverAndDeliver(ctx, jobId)));
    return v;
  },
};

/** `completeQueueItem(tx, ...)` inside `withScope` together with a marker write. */
function inTxLane(name: string, stale: boolean): Lane {
  return {
    name,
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
    async judge(ctx, reported) {
      const v: string[] = [];
      const jobId = String(ctx.scratch["jobId"]);
      const before = ctx.scratch["before"] as JobRow;
      const job = await readJob(ctx, jobId);
      const markers = await countMarkers(ctx.env, ctx.id);
      const delivered = job.status === "delivered" && job.delivered;
      v.push(...judgeMarkerCount(reported, markers));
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
}

async function readTile(ctx: TrialContext, id: string): Promise<TileRow> {
  const res = await ctx.env.admin.query<{
    readonly status: string;
    readonly dirty_rev: string;
    readonly attempted_rev: string | null;
    readonly lease_epoch: string;
    readonly attempts: string;
  }>(
    "SELECT status, dirty_rev::text AS dirty_rev, attempted_rev::text AS attempted_rev, lease_epoch::text AS lease_epoch, attempts::text AS attempts FROM public.wire_tiles WHERE id = $1::uuid",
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
  a.attempts === b.attempts;

const showTile = (t: TileRow): string =>
  `${t.status}/rev=${t.dirty_rev}/attempted=${t.attempted_rev ?? "null"}/epoch=${t.lease_epoch}/attempts=${t.attempts}`;

/**
 * Coalescing completion under faults: the tile is claimed at rev 1; when `bumped`, a
 * producer re-dirties it to rev 2 before completion, so the CAS must leave it pending.
 */
function coalescingLane(name: string, bumped: boolean): Lane {
  return {
    name,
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
        const res = reported.value as { readonly updated?: boolean };
        if (res.updated === true && !changed)
          v.push(`completion reported updated but nothing changed (${showTile(tile)})`);
        if (res.updated === false && changed)
          v.push(
            `completion reported not updated but the tile changed (${showTile(before)} -> ${showTile(tile)})`,
          );
      } else if (!(reported.kind === "threw" && reported.commitUnknown) && changed) {
        v.push(
          `completion reported ${said} but the tile changed (${showTile(before)} -> ${showTile(tile)})`,
        );
      }
      return v;
    },
  };
}

export const coalescingLaneClean = coalescingLane("coalescing", false);
export const coalescingLaneBumped = coalescingLane("coalescing-bumped", true);

export const ALL_LANES: readonly Lane[] = [
  plainLane,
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
];
