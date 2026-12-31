/**
 * Core invariant: Verifies `queryRaw`, `asPgClient`, and `withScope` end-to-end
 * on cloned PostgreSQL 18 databases plus deterministic fault-injection drivers —
 * covering RLS scope entry, `requiredRoles` intersection, pre-committed system
 * audit survival, keyed idempotency replay/conflict, `preview` rollback,
 * `CommitUnknown` preservation, unawaited/escaped query guards, transaction/role
 * control blocking (with savepoint recovery), `rowMode: "array"` + `fields`,
 * and zero runtime imports from compiler/AST modules.
 */

import { asPgClient } from "@pgcanon/core";
import { assertPgTypeName } from "@pgcanon/core/internal";
import { fromPgPool, type ScopedTxContext, withScope } from "@pgcanon/tx";
import { classifyDispatchedCommitError } from "@pgcanon/tx/internal";
import pg from "pg";
import { afterEach, describe, expect, inject, it } from "vitest";
import {
  asGuest,
  asSystem,
  asTenant,
  asUser,
  codecs,
  createPgDriver,
  isPgCanonInvariantError,
  outputShape,
  type PgConnection,
  type PgDriver,
  type PgLeasedConnection,
  type ReadTraceEvent,
} from "../src/index.js";
import { type ClonedDatabaseHandle, cloneTemplateDatabase } from "../src/testing/index.js";
import { expectAsyncInvariantCode } from "./expect-invariant.js";

const TENANT_A = "01950000-0000-7000-8000-000000000a01";
const TENANT_B = "01950000-0000-7000-8000-000000000b01";
const USER_OWNER = "01950000-0000-7000-8000-000000000a11";
const USER_VIEWER = "01950000-0000-7000-8000-000000000a12";
const USER_B = "01950000-0000-7000-8000-000000000b11";
const PROP_A = "01950000-0000-7000-8000-000000000a21";
const PROP_B = "01950000-0000-7000-8000-000000000b21";
const BATCH_A = "01950000-0000-7000-8000-000000000a31";
const BIG_VALUE = 9007199254740993n; // 2^53 + 1
const CANONICAL_INSTANT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;

let cloneSeq = 0;

interface LiveHarness {
  readonly clone: ClonedDatabaseHandle;
  readonly web: PgDriver;
  readonly worker: PgDriver;
  readonly migrator: PgDriver;
  cleanup(): Promise<void>;
}

async function openHarness(label: string): Promise<LiveHarness> {
  const cfg = inject("pgTestConfig");
  cloneSeq += 1;
  const clone = await cloneTemplateDatabase(
    {
      adminUrl: cfg.adminUrl,
      templateName: cfg.templateName,
      connectRoles: ["migrator", "app_web", "app_worker"],
    },
    `pgc_ws_${label}_${process.pid}_${cloneSeq}`,
  );
  const web = createPgDriver({
    connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
    max: 4,
    applicationName: "ws_test_web",
  });
  const worker = createPgDriver({
    connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
    max: 4,
    applicationName: "ws_test_worker",
  });
  const migrator = createPgDriver({
    connectionString: clone.urlFor("migrator", "pgcanon_migrator"),
    max: 4,
    applicationName: "ws_test_migrator",
  });

  const seedConn = await migrator.connect();
  try {
    await seedConn.query("BEGIN");
    await seedConn.query("SET CONSTRAINTS public.tenants_last_owner DEFERRED");
    await seedConn.query(
      `INSERT INTO public.users (id, email, name) VALUES
         ($1::uuid, 'owner-a@example.com', 'Owner A'),
         ($2::uuid, 'viewer-a@example.com', 'Viewer A'),
         ($3::uuid, 'owner-b@example.com', 'Owner B')`,
      [USER_OWNER, USER_VIEWER, USER_B],
    );
    await seedConn.query(
      `INSERT INTO public.tenants (id, name, created_by) VALUES
         ($1::uuid, 'Tenant A', $2::uuid),
         ($3::uuid, 'Tenant B', $4::uuid)`,
      [TENANT_A, USER_OWNER, TENANT_B, USER_B],
    );
    await seedConn.query(
      `INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES
         ($1::uuid, $2::uuid, 'owner'),
         ($1::uuid, $3::uuid, 'viewer'),
         ($4::uuid, $5::uuid, 'owner')`,
      [TENANT_A, USER_OWNER, USER_VIEWER, TENANT_B, USER_B],
    );
    await seedConn.query(
      `INSERT INTO public.proposals (tenant_id, id, customer_code, title, status, version, total_minor, created_by) VALUES
         ($1::uuid, $2::uuid, 'CUST-A', 'Alpha Proposal', 'draft', 1, $3::bigint, $4::uuid),
         ($5::uuid, $6::uuid, 'CUST-B', 'Beta Proposal', 'draft', 1, 500, $7::uuid)`,
      [TENANT_A, PROP_A, BIG_VALUE.toString(), USER_OWNER, TENANT_B, PROP_B, USER_B],
    );
    await seedConn.query(
      `INSERT INTO public.export_batches (tenant_id, id, batch_code, created_by) VALUES
         ($1::uuid, $2::uuid, 'BATCH-EXISTING', $3::uuid)`,
      [TENANT_A, BATCH_A, USER_OWNER],
    );
    await seedConn.query("COMMIT");
  } catch (error) {
    await seedConn.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    seedConn.release();
  }

  return {
    clone,
    web,
    worker,
    migrator,
    async cleanup(): Promise<void> {
      await Promise.allSettled([web.close(), worker.close(), migrator.close()]);
      await clone.drop();
    },
  };
}

function makePgErr(code: string, message: string, extra?: Record<string, string>): Error {
  const err = new Error(message) as Error & Record<string, unknown>;
  err["code"] = code;
  if (extra !== undefined) {
    for (const [k, v] of Object.entries(extra)) {
      err[k] = v;
    }
  }
  return err;
}

function makeMockDriver(
  connectFn: (attemptIndex: number) => Promise<PgLeasedConnection>,
): PgDriver {
  let idx = 0;
  return {
    async connect(): Promise<PgLeasedConnection> {
      const current = idx;
      idx += 1;
      return await connectFn(current);
    },
    async query() {
      return { rows: [], rowCount: 0, command: "SELECT" };
    },
    async close() {},
  };
}

/** The replies a scope-entry mock gives to `BEGIN` and to the tenant entry; `undefined` otherwise. */
function scopeEntryReply(sql: string):
  | {
      readonly rows: Record<string, unknown>[];
      readonly rowCount: number | null;
      readonly command: string;
    }
  | undefined {
  if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
  if (sql.includes("app.enter_tenant_user")) {
    return {
      rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
      rowCount: 1,
      command: "SELECT",
    };
  }
  return undefined;
}

function makeScopeMockConn(
  overrides: {
    readonly onQuery?: (
      sql: string,
      params?: readonly unknown[],
    ) => Promise<{
      readonly rows: readonly Record<string, unknown>[];
      readonly rowCount: number | null;
      readonly command?: string;
    }>;
    readonly onRelease?: (destroy: boolean) => void;
  } = {},
): PgLeasedConnection {
  return {
    async query(sql: string, params?: readonly unknown[]) {
      if (overrides.onQuery !== undefined) {
        return (await overrides.onQuery(sql, params)) as never;
      }
      if (sql.includes("app.enter_tenant_user")) {
        return {
          rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
          rowCount: 1,
          command: "SELECT",
        } as never;
      }
      if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" } as never;
      if (sql === "COMMIT") return { rows: [], rowCount: null, command: "COMMIT" } as never;
      if (sql === "ROLLBACK") return { rows: [], rowCount: null, command: "ROLLBACK" } as never;
      return { rows: [], rowCount: 0, command: "SELECT" } as never;
    },
    release(destroy = false) {
      overrides.onRelease?.(destroy);
    },
  };
}

describe("Slice B — queryRaw, asPgClient, and withScope", () => {
  let harness: LiveHarness | undefined;

  afterEach(async () => {
    if (harness !== undefined) {
      await harness.cleanup();
      harness = undefined;
    }
  });

  it("keeps the application's own named statements and pool options working on a shared pool", async () => {
    harness = await openHarness("shared_pool");
    const pool = new pg.Pool({
      connectionString: harness.clone.urlFor("app_web", "pgcanon_app_web"),
      max: 1,
      options: "-c TimeZone=Asia/Tokyo",
    });
    pool.on("error", () => {});
    try {
      const driver = fromPgPool(pool);
      const named = async (): Promise<{ readonly pid: number; readonly tz: string }> => {
        const res = await pool.query<{ readonly pid: number; readonly tz: string }>({
          name: "app_named",
          text: "SELECT pg_backend_pid() AS pid, current_setting('TimeZone') AS tz",
        });
        const row = res.rows[0];
        if (row === undefined) throw new Error("no row");
        return row;
      };
      const before = await named();
      expect(before.tz).toBe("Asia/Tokyo");
      const scoped = await withScope(
        driver,
        asTenant(TENANT_A, USER_OWNER),
        { operation: "ws.shared_pool" },
        async (tx) => (await tx.query("SELECT 1 AS one")).rowCount,
      );
      expect(scoped.status).toBe("applied");
      // Same connection, reset by `DISCARD ALL`: the statement is prepared again.
      expect(await named()).toEqual(before);
      expect(await named()).toEqual(before);
    } finally {
      await pool.end();
    }
  });

  it("enforces tenant RLS, canonical nowUtc, role intersection, onConstraint precedence, and tx.reject", async () => {
    harness = await openHarness("tenant_rls");

    // Pre-BEGIN empty role intersection (0 round trips).
    const emptyRole = await withScope(
      harness.web,
      asTenant(TENANT_A, USER_OWNER).requireRole("viewer"),
      { operation: "ws.role_empty", requiredRoles: ["owner"] },
      async () => "unreachable",
    );
    expect(emptyRole).toEqual({
      status: "rejected",
      reason: { kind: "Forbidden" },
      metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
    });

    // READ ONLY tenant scope sees only Tenant A rows and canonical nowUtc.
    const readRes = await withScope(
      harness.web,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.read_tenant",
        accessMode: "READ ONLY",
        applicationName: true,
        requiredRoles: ["owner", "member"],
      },
      async (tx) => {
        expect(tx.actorRole).toBe("owner");
        expect(tx.nowUtc).toMatch(CANONICAL_INSTANT_RE);
        const all = await tx.query<{ readonly id: string; readonly title: string }>(
          "SELECT id::text AS id, title FROM public.proposals ORDER BY id",
        );
        const appName = await tx.query<{ readonly name: string }>(
          "SELECT current_setting('application_name') AS name",
        );
        return { rows: all.rows, appName: appName.rows[0]?.name };
      },
    );
    expect(readRes.status).toBe("applied");
    if (readRes.status === "applied") {
      expect(readRes.replayed).toBe(false);
      expect(readRes.value.rows).toEqual([{ id: PROP_A, title: "Alpha Proposal" }]);
      expect(readRes.value.appName).toBe("pgcanon:ws.read_tenant");
    }

    // DB-verified role rejection for viewer when owner is required.
    const viewerDenied = await withScope(
      harness.web,
      asTenant(TENANT_A, USER_VIEWER),
      { operation: "ws.owner_only", requiredRoles: ["owner"] },
      async () => "should-not-run",
    );
    expect(viewerDenied.status).toBe("rejected");
    if (viewerDenied.status === "rejected" && viewerDenied.reason.kind === "Forbidden") {
      expect(viewerDenied.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected Forbidden");
    }

    // Qualified constraint mapping (`schema.table.constraint` overrides `table.constraint` & bare name).
    const constraintRes = await withScope<never, string, "bare" | "tbl" | "fq">(
      harness.web,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.constraint_map",
        onConstraint: {
          proposals_title_nonempty: "bare",
          "proposals.proposals_title_nonempty": "tbl",
          "public.proposals.proposals_title_nonempty": "fq",
        },
      },
      async (tx) => {
        await tx.query("UPDATE public.proposals SET title = '   ' WHERE id = $1::uuid", [PROP_A]);
        throw new Error("unreachable");
      },
    );
    expect(constraintRes.status).toBe("rejected");
    if (
      constraintRes.status === "rejected" &&
      constraintRes.reason.kind === "ConstraintViolation"
    ) {
      expect(constraintRes.reason).toMatchObject({
        kind: "ConstraintViolation",
        code: "fq",
        constraint: "proposals_title_nonempty",
      });
      expect(constraintRes.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected ConstraintViolation");
    }

    // tx.reject rolls back writes cleanly and never inserts a receipt.
    const rejectRes = await withScope(
      harness.web,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.guard_reject",
        idempotency: () => ({ key: "k-reject", canonicalInput: { id: PROP_A } }),
        output: outputShape({ title: codecs.text }),
      },
      async (tx) => {
        await tx.query(
          "UPDATE public.proposals SET title = 'Should Roll Back' WHERE id = $1::uuid",
          [PROP_A],
        );
        return tx.reject("DOMAIN_BLOCKED", "policy refusal");
      },
    );
    expect(rejectRes.status).toBe("rejected");
    if (rejectRes.status === "rejected") {
      expect(rejectRes.reason).toEqual({
        kind: "GuardFailed",
        guard: "DOMAIN_BLOCKED",
        detail: "policy refusal",
      });
    }
    const afterReject = await harness.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [PROP_A],
    );
    expect(afterReject.rows[0]?.title).toBe("Alpha Proposal");
    const receiptsAfterReject = await harness.migrator.query<{ readonly c: string }>(
      "SELECT count(*)::text AS c FROM public.command_receipts",
    );
    expect(receiptsAfterReject.rows[0]?.c).toBe("0");
  });

  it("issues pre-committed system_access_log audits in READ ONLY that survive preview and tx.reject", async () => {
    harness = await openHarness("system_audit");
    const traces: ReadTraceEvent[] = [];

    const previewRes = await withScope(
      harness.worker,
      asSystem("billing-bot", TENANT_A, "nightly inspection"),
      {
        operation: "ws.sys_preview",
        accessMode: "READ ONLY",
        preview: true,
        onTrace: (e) => traces.push(e),
      },
      async (tx) => {
        expect(tx.auditId).toBeTruthy();
        const res = await tx.query<{ readonly id: string }>(
          "SELECT id::text AS id FROM public.proposals",
        );
        return { auditId: tx.auditId, ids: res.rows.map((r) => r.id) };
      },
    );
    expect(previewRes.status).toBe("previewed");
    if (previewRes.status === "previewed") {
      expect(previewRes.value.ids).toEqual([PROP_A]);
      const auditRow = await harness.migrator.query<{ readonly reason: string }>(
        "SELECT reason FROM public.system_access_log WHERE id = $1::uuid",
        [previewRes.value.auditId],
      );
      expect(auditRow.rows[0]?.reason).toBe("nightly inspection");
    }

    // Proof parameter MUST be redacted in trace events.
    const attachTrace = traces.find((t) => t.label.endsWith(".attach_system_audit"));
    expect(attachTrace).toBeDefined();
    expect(attachTrace?.redactedParams[3]).toBe("[REDACTED]");

    let rejectedAuditId: string | undefined;
    const rejectRes = await withScope(
      harness.worker,
      asSystem("billing-bot", TENANT_B, "rejected inspection"),
      {
        operation: "ws.sys_reject",
        accessMode: "READ ONLY",
      },
      async (tx) => {
        rejectedAuditId = tx.auditId;
        tx.reject("INSPECTION_ABORTED");
      },
    );
    expect(rejectRes.status).toBe("rejected");
    const auditRow2 = await harness.migrator.query<{ readonly reason: string }>(
      "SELECT reason FROM public.system_access_log WHERE id = $1::uuid",
      [rejectedAuditId],
    );
    expect(auditRow2.rows[0]?.reason).toBe("rejected inspection");
  });

  it("handles keyed idempotency apply, lossless replay, conflict, and pre-BEGIN validation", async () => {
    const h = await openHarness("idempotency");
    harness = h;
    const shape = outputShape({
      proposalId: codecs.uuid,
      totalMinor: codecs.bigint,
      at: codecs.timestamptz,
    });

    await expectAsyncInvariantCode(
      () =>
        // @ts-expect-error idempotency without output is rejected at compile time and runtime
        withScope(
          h.web,
          asTenant(TENANT_A, USER_OWNER),
          {
            operation: "ws.idem_no_output",
            idempotency: () => ({ key: "k1", canonicalInput: { a: 1 } }),
          },
          async () => ({ ok: true }),
        ),
      "PGCANON_IDEMPOTENCY_REQUIRES_OUTPUT",
    );
    await expectAsyncInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(TENANT_A, USER_OWNER),
          // @ts-expect-error READ ONLY + idempotency is rejected at compile time and runtime
          {
            operation: "ws.idem_readonly",
            accessMode: "READ ONLY",
            idempotency: () => ({ key: "k1", canonicalInput: { a: 1 } }),
            output: shape,
          },
          async () => ({
            proposalId: PROP_A,
            totalMinor: BIG_VALUE,
            at: "2026-01-01T00:00:00.000000Z",
          }),
        ),
      "PGCANON_IDEMPOTENCY_READ_ONLY",
    );
    await expectAsyncInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(TENANT_A, USER_OWNER),
          {
            operation: "ws.bad_receipts",
            receipts: { table: "bad; DROP TABLE users" },
          },
          async () => 1,
        ),
      "PGCANON_INVALID_RECEIPT_STORE",
    );

    let bodyRuns = 0;
    const run = (title: string) =>
      withScope(
        h.web,
        asTenant(TENANT_A, USER_OWNER),
        {
          operation: "ws.rename_idem",
          idempotency: () => ({
            key: "rename-001",
            canonicalInput: { proposalId: PROP_A, title },
          }),
          output: shape,
          receipts: {
            table: "public.command_receipts",
            uniqueConstraint: "command_receipts_idempotency_unique",
          },
        },
        async (tx) => {
          bodyRuns += 1;
          await tx.query("UPDATE public.proposals SET title = $1::text WHERE id = $2::uuid", [
            title,
            PROP_A,
          ]);
          return { proposalId: PROP_A, totalMinor: BIG_VALUE, at: tx.nowUtc };
        },
      );

    const first = await run("First Title");
    expect(first.status).toBe("applied");
    if (first.status !== "applied") return;
    expect(first.replayed).toBe(false);
    expect(first.value.totalMinor).toBe(BIG_VALUE);
    expect(bodyRuns).toBe(1);

    const replay = await run("First Title");
    expect(replay.status).toBe("applied");
    if (replay.status !== "applied") return;
    expect(replay.replayed).toBe(true);
    expect(replay.value).toEqual(first.value);
    expect(bodyRuns).toBe(1);

    const conflict = await run("Different Title");
    expect(conflict.status).toBe("rejected");
    if (conflict.status === "rejected") {
      expect(conflict.reason).toEqual({ kind: "IdempotencyConflict", key: "rename-001" });
    }
    expect(bodyRuns).toBe(1);
  });

  it("classifies a lost connection, a lock timeout and a statement timeout that the body rethrows inside its own error, as an ORM does", async () => {
    // Drizzle rethrows a failed query as an untagged error whose `cause` is the driver's
    // error, so withScope must find the driver's error through the cause chain.
    const wrapped = async (failure: () => Error, maxRetries: number) => {
      let connects = 0;
      const driver = makeMockDriver(async () => {
        connects += 1;
        const conn = makeScopeMockConn({
          onQuery: async (sql) => {
            const entry = scopeEntryReply(sql);
            if (entry !== undefined) return entry;
            if (sql === "ROLLBACK") return { rows: [], rowCount: null, command: "ROLLBACK" };
            if (sql === "SELECT 1") throw failure();
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
        });
        // tx.pgClient sends through queryRaw, with the statement as a config object or text.
        return {
          ...conn,
          queryRaw: (config: string | { readonly text: string }, params?: readonly unknown[]) =>
            conn.query(typeof config === "string" ? config : config.text, params),
        } as never;
      });
      const res = await withScope(
        driver,
        asTenant(TENANT_A, USER_OWNER),
        { operation: "ws.orm_wrapped", maxRetries },
        async (tx) => {
          await tx.pgClient.query("SELECT 1").catch((error: unknown) => {
            throw new Error("Failed query", { cause: error });
          });
        },
      );
      return { res, connects };
    };

    const lost = await wrapped(() => new Error("Connection terminated unexpectedly"), 1);
    expect(lost.res).toMatchObject({ status: "rejected", reason: { kind: "ConnectionLost" } });
    expect(lost.connects).toBe(2);
    const contended = await wrapped(
      () => makePgErr("55P03", 'could not obtain lock on row in relation "proposals"'),
      1,
    );
    expect(contended.res).toMatchObject({ status: "rejected", reason: { kind: "Contended" } });
    expect(contended.connects).toBe(2);
    const timedOut = await wrapped(
      () => makePgErr("57014", "canceling statement due to statement timeout"),
      1,
    );
    expect(timedOut.res).toMatchObject({ status: "rejected", reason: { kind: "TimedOut" } });
    expect(timedOut.connects).toBe(1);
  });

  it("preserves CommitUnknown across dropped-after-COMMIT and reconnect failures, plus ConnectionLost and retry", async () => {
    // 1. Dropped after COMMIT on attempt 0, reconnect fails on attempt 1 -> CommitUnknown.
    let destroyed = 0;
    const unknownDriver = makeMockDriver(async (attempt) => {
      if (attempt >= 1) {
        throw new Error("ECONNREFUSED: db still restarting");
      }
      return makeScopeMockConn({
        onRelease: (d) => {
          if (d) destroyed += 1;
        },
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "COMMIT") {
            throw new Error("Connection terminated unexpectedly");
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      });
    });

    const unknownRes = await withScope(
      unknownDriver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.commit_drop", maxRetries: 1 },
      async () => "ok",
    );
    expect(unknownRes.status).toBe("commit_unknown");
    expect(destroyed).toBe(1);

    // 2. Dropped after COMMIT with keyed idempotency -> retry fails on reconnect -> still CommitUnknown.
    const unknownIdemDriver = makeMockDriver(async (attempt) => {
      if (attempt >= 1) {
        throw new Error("connect failed during failover");
      }
      return makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql.includes("receipt.lookup")) return { rows: [], rowCount: 0, command: "SELECT" };
          if (sql.includes("receipt.insert")) {
            return { rows: [{ id: PROP_A }], rowCount: 1, command: "INSERT" };
          }
          if (sql === "COMMIT") throw new Error("Connection terminated unexpectedly");
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      });
    });
    const unknownIdemRes = await withScope(
      unknownIdemDriver,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.commit_drop_idem",
        maxRetries: 1,
        idempotency: () => ({ key: "k-drop", canonicalInput: { x: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async () => ({ ok: true }),
    );
    expect(unknownIdemRes.status).toBe("commit_unknown");

    // 3. Dropped BEFORE COMMIT -> ConnectionLost.
    const preCommitDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "SELECT 1") throw new Error("Connection terminated unexpectedly");
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    const lostRes = await withScope(
      preCommitDriver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.pre_commit_drop", maxRetries: 1 },
      async (tx) => tx.query("SELECT 1"),
    );
    expect(lostRes.status).toBe("rejected");
    if (lostRes.status === "rejected" && lostRes.reason.kind === "ConnectionLost") {
      expect(lostRes.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected ConnectionLost");
    }

    // 4. 55P03 contention retries up to maxRetries and preserves exact SQLSTATE on exhaustion.
    let attempts = 0;
    const contendedDriver = makeMockDriver(async () => {
      attempts += 1;
      return makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "ROLLBACK") return { rows: [], rowCount: null, command: "ROLLBACK" };
          throw makePgErr("55P03", "canceling statement due to lock timeout");
        },
      });
    });
    const contendedRes = await withScope(
      contendedDriver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.retry_55p03", maxRetries: 2 },
      async (tx) => tx.query("SELECT 1 FOR UPDATE"),
    );
    expect(attempts).toBe(3);
    expect(contendedRes.status).toBe("rejected");
    if (contendedRes.status === "rejected" && contendedRes.reason.kind === "Contended") {
      expect(contendedRes.reason.code).toBe("55P03");
      expect(contendedRes.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected Contended");
    }
  });

  it("blocks unawaited async queries and escaped tx handles", async () => {
    const h = await openHarness("lifecycle_guards");
    harness = h;

    // Unawaited async query -> PGCANON_UNAWAITED_EFFECT + rollback.
    await expectAsyncInvariantCode(
      () =>
        withScope(
          h.web,
          asTenant(TENANT_A, USER_OWNER),
          { operation: "ws.unawaited" },
          async (tx) => {
            await tx.query("UPDATE public.proposals SET title = 'Unawaited' WHERE id = $1::uuid", [
              PROP_A,
            ]);
            // Intentionally do not await!
            void tx.query("SELECT pg_sleep(0.05)");
            return "early";
          },
        ),
      "PGCANON_UNAWAITED_EFFECT",
    );
    const titleAfter = await h.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [PROP_A],
    );
    expect(titleAfter.rows[0]?.title).toBe("Alpha Proposal");

    // Escaped tx.query and tx.pgClient.query after exit -> PGCANON_ESCAPED_TRANSACTION.
    let leakedTx: ScopedTxContext | undefined;
    const okRes = await withScope(
      h.web,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.escape", accessMode: "READ ONLY" },
      async (tx) => {
        leakedTx = tx;
        return 42;
      },
    );
    expect(okRes.status).toBe("applied");
    if (leakedTx === undefined) {
      throw new Error("Expected leakedTx to be assigned");
    }
    const escaped = leakedTx;
    await expectAsyncInvariantCode(() => escaped.query("SELECT 1"), "PGCANON_ESCAPED_TRANSACTION");
    await expectAsyncInvariantCode(
      () => escaped.pgClient.query({ text: "SELECT 1", rowMode: "array" }),
      "PGCANON_ESCAPED_TRANSACTION",
    );
  });

  it("blocks manual tx/role control statements while allowing SAVEPOINT / ROLLBACK TO / RELEASE", async () => {
    const h = await openHarness("tx_control");
    harness = h;

    const forbidden = [
      "COMMIT",
      "/* lead */ commit;",
      "-- line comment\nBEGIN",
      "START TRANSACTION",
      "END TRANSACTION",
      "ROLLBACK",
      "ROLLBACK WORK",
      "ABORT",
      "ABORT WORK",
      "ABORT TRANSACTION",
      "PREPARE TRANSACTION 'tx1'",
      "SET ROLE postgres",
      "SET \"role\" = 'migrator'",
      "SET LOCAL ROLE app_worker",
      "SET LOCAL \"role\" = 'app_worker'",
      "SET SESSION ROLE app_worker",
      "SET SESSION \"role\" = 'app_worker'",
      "RESET ROLE",
      'RESET "role"',
      "RESET ALL",
      "SET SESSION AUTHORIZATION DEFAULT",
      "SET \"session_authorization\" = 'postgres'",
      "SET LOCAL SESSION AUTHORIZATION DEFAULT",
      "RESET SESSION AUTHORIZATION",
      'RESET "session_authorization"',
      "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
      "SET LOCAL TRANSACTION READ ONLY",
      "SET SESSION TRANSACTION READ WRITE",
      "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
      "SELECT 1; COMMIT",
    ];

    for (const badSql of forbidden) {
      await expectAsyncInvariantCode(
        () =>
          withScope(
            h.web,
            asTenant(TENANT_A, USER_OWNER),
            { operation: "ws.block_tx_ctl" },
            async (tx) => tx.query(badSql),
          ),
        "PGCANON_TX_CONTROL_FORBIDDEN",
      );
    }

    // String literals, CASE ... END, and SAVEPOINT / ROLLBACK TO / RELEASE work live on PG 18.
    const spRes = await withScope(
      h.web,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.savepoint_ok" },
      async (tx) => {
        const lit = await tx.query<{ readonly s: string; readonly n: string }>(
          "SELECT 'BEGIN; COMMIT; ROLLBACK' AS s, CASE WHEN true THEN 7 ELSE 0 END::text AS n",
        );
        await tx.query("SAVEPOINT sp1");
        let caughtDup = false;
        try {
          await tx.query(
            "INSERT INTO public.export_batches (tenant_id, id, batch_code, created_by) VALUES ($1::uuid, pg_catalog.uuidv7(), 'BATCH-EXISTING', $2::uuid)",
            [TENANT_A, USER_OWNER],
          );
        } catch {
          caughtDup = true;
          await tx.query("ROLLBACK TO SAVEPOINT sp1");
        }
        await tx.query("RELEASE SAVEPOINT sp1");
        await tx.query(
          "UPDATE public.proposals SET title = 'Recovered Title' WHERE id = $1::uuid",
          [PROP_A],
        );
        return { caughtDup, lit: lit.rows[0] };
      },
    );
    expect(spRes.status).toBe("applied");
    if (spRes.status === "applied") {
      expect(spRes.value.caughtDup).toBe(true);
      expect(spRes.value.lit).toEqual({ s: "BEGIN; COMMIT; ROLLBACK", n: "7" });
    }
    const afterSp = await harness.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [PROP_A],
    );
    expect(afterSp.rows[0]?.title).toBe("Recovered Title");
  });

  it("supports queryRaw rowMode array + types + fields via asPgClient and fails closed without queryRaw", async () => {
    harness = await openHarness("pg_client_raw");

    const rawRes = await withScope(
      harness.web,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.raw_array", accessMode: "READ ONLY" },
      async (tx) => {
        let releaseErr: unknown;
        try {
          tx.pgClient.release();
        } catch (err) {
          releaseErr = err;
        }
        expect(isPgCanonInvariantError(releaseErr)).toBe(true);
        if (isPgCanonInvariantError(releaseErr)) {
          expect(releaseErr.code).toBe("PGCANON_CLIENT_LIFECYCLE_OWNED");
        }
        await expectAsyncInvariantCode(
          () => tx.pgClient.connect(),
          "PGCANON_CLIENT_LIFECYCLE_OWNED",
        );
        const res = await tx.pgClient.query<unknown[]>(
          {
            text: "SELECT id::text AS id, title, version, total_minor FROM public.proposals WHERE id = $1::uuid",
            rowMode: "array",
            types: {
              getTypeParser: (oid, format) => pg.types.getTypeParser(oid, format),
            },
          },
          [PROP_A],
        );
        return {
          command: res.command,
          row: res.rows[0],
          fieldCount: res.fields?.length ?? 0,
        };
      },
    );
    expect(rawRes.status).toBe("applied");
    if (rawRes.status === "applied") {
      expect(rawRes.value.command).toBe("SELECT");
      expect(rawRes.value.fieldCount).toBe(4);
      expect(Array.isArray(rawRes.value.row)).toBe(true);
      expect(rawRes.value.row?.[0]).toBe(PROP_A);
      expect(rawRes.value.row?.[1]).toBe("Alpha Proposal");
      expect(rawRes.value.row?.[2]).toBe(1);
      expect(rawRes.value.row?.[3]).toBe(BIG_VALUE.toString());
    }

    // Fail closed asynchronously when queryRaw is absent and rowMode: "array" or types is requested.
    const minimalConn: PgConnection = {
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
    };
    const adapted = asPgClient(minimalConn);
    await expectAsyncInvariantCode(
      () => adapted.query({ text: "SELECT 1", rowMode: "array" }),
      "PGCANON_RAW_QUERY_UNSUPPORTED",
    );
    await expectAsyncInvariantCode(
      () =>
        adapted.query({
          text: "SELECT 1",
          types: { getTypeParser: (oid, format) => pg.types.getTypeParser(oid, format) },
        }),
      "PGCANON_RAW_QUERY_UNSUPPORTED",
    );
  });

  it("keeps savepoint control private even during a reentrant trace callback", async () => {
    const sent: string[] = [];
    const driver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          sent.push(sql);
          return scopeEntryReply(sql) ?? { rows: [], rowCount: null, command: sql };
        },
      }),
    );
    let reenter: (() => Promise<unknown>) | undefined;
    let refused: Promise<unknown> | undefined;
    const result = withScope(
      driver,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.reentrant_savepoint",
        onTrace(event) {
          if (event.sql.startsWith("SAVEPOINT pgcanon_sp_")) refused = reenter?.();
        },
      },
      async (tx) => {
        await tx.query("SAVEPOINT sp1");
        await tx.query("RELEASE SAVEPOINT sp1");
        reenter = () => tx.query("COMMIT");
        await tx.savepoint(async () => {
          await expect(refused).rejects.toMatchObject({ code: "PGCANON_CONCURRENT_SAVEPOINT" });
        });
      },
    );
    await expect(result).rejects.toMatchObject({ code: "PGCANON_CONCURRENT_SAVEPOINT" });
    expect(sent).toContain("RELEASE SAVEPOINT sp1");
    expect(sent).not.toContain("COMMIT");
  });

  it("retains an unanswered statement even when a queued query succeeds and the callback catches both results", async () => {
    const sent: string[] = [];
    const released: boolean[] = [];
    const timeout = new Error("Query read timeout");
    const driver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          sent.push(sql);
          if (sql === "SELECT slow_write()") throw timeout;
          return scopeEntryReply(sql) ?? { rows: [], rowCount: null, command: sql };
        },
        onRelease: (destroy) => released.push(destroy),
      }),
    );
    const result = withScope(
      driver,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.missing_answer",
        maxRetries: 0,
      },
      async (tx) => {
        await tx
          .savepoint(async () => {
            const results = await Promise.allSettled([
              tx.query("SELECT slow_write()"),
              tx.query("SELECT 1"),
            ]);
            expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled"]);
          })
          .catch(() => {});
        await expect(tx.query("SELECT 2")).rejects.toBe(timeout);
      },
    );
    await expect(result).rejects.toBe(timeout);
    expect(sent).toContain("SELECT 1");
    expect(sent).not.toContain("SELECT 2");
    expect(sent.some((sql) => /^(COMMIT|RELEASE|ROLLBACK)/.test(sql))).toBe(false);
    expect(released).toEqual([true]);
  });

  it("never masks PGCANON_UNAWAITED_EFFECT behind its cause, prioritizes PGCxx, and skips ROLLBACK when destroying", async () => {
    // 1. Unawaited query + body throwing retryable 40001 -> PGCANON_UNAWAITED_EFFECT (never retried).
    let attempts = 0;
    const unawaited40001Driver = makeMockDriver(async () => {
      attempts += 1;
      return makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "SELECT pg_sleep(1)") {
            await new Promise((r) => setTimeout(r, 15));
            return { rows: [], rowCount: 0, command: "SELECT" };
          }
          if (sql === "ROLLBACK") return { rows: [], rowCount: null, command: "ROLLBACK" };
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      });
    });
    await expectAsyncInvariantCode(
      () =>
        withScope(
          unawaited40001Driver,
          asTenant(TENANT_A, USER_OWNER),
          { operation: "ws.unawaited_40001", maxRetries: 2 },
          async (tx) => {
            void tx.query("SELECT pg_sleep(1)");
            throw makePgErr("40001", "serialization failure");
          },
        ),
      "PGCANON_UNAWAITED_EFFECT",
    );
    expect(attempts).toBe(1);

    // 2. Unawaited query + body throwing mapped 23514 -> PGCANON_UNAWAITED_EFFECT (not ConstraintViolation).
    await expectAsyncInvariantCode(
      () =>
        withScope(
          unawaited40001Driver,
          asTenant(TENANT_A, USER_OWNER),
          {
            operation: "ws.unawaited_23514",
            onConstraint: { my_check: "CHECK_FAILED" },
          },
          async (tx) => {
            void tx.query("SELECT pg_sleep(1)");
            throw makePgErr("23514", "check violation", { constraint: "my_check" });
          },
        ),
      "PGCANON_UNAWAITED_EFFECT",
    );

    // 3. Unawaited query rejecting with PGCxx breach -> surfaces PGCxx, skips ROLLBACK, destroys conn.
    let sawRollback = false;
    let wasDestroyed = false;
    const breachDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onRelease: (destroy) => {
          wasDestroyed = destroy;
        },
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "ROLLBACK") {
            sawRollback = true;
            return { rows: [], rowCount: null, command: "ROLLBACK" };
          }
          if (sql === "SELECT breach_check()") {
            await new Promise((r) => setTimeout(r, 10));
            throw makePgErr("PGC99", "scope breach detected");
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    await expectAsyncInvariantCode(
      () =>
        withScope(
          breachDriver,
          asTenant(TENANT_A, USER_OWNER),
          { operation: "ws.unawaited_breach" },
          async (tx) => {
            void tx.query("SELECT breach_check()");
            throw makePgErr("40001", "serialization failure");
          },
        ),
      "PGC99",
    );
    expect(sawRollback).toBe(false);
    expect(wasDestroyed).toBe(true);
  });

  it("emits exactly one onTrace event per counted round trip, with receipt parameters redacted", async () => {
    harness = await openHarness("trace_parity");
    const { web, worker } = harness;
    const secretKey = "receipt-key-must-not-leak";
    const run = async (opts: {
      readonly key?: string;
      readonly input?: number;
      readonly preview?: boolean;
      readonly system?: boolean;
      readonly inside?: () => Promise<unknown>;
    }) => {
      const traces: ReadTraceEvent[] = [];
      const { key } = opts;
      const res = await withScope(
        opts.system === true ? worker : web,
        opts.system === true
          ? asSystem("trace-bot", TENANT_A, "trace parity")
          : asTenant(TENANT_A, USER_OWNER),
        {
          operation: "ws.traced",
          output: outputShape({ id: codecs.uuid }),
          idempotency:
            key !== undefined ? () => ({ key, canonicalInput: { n: opts.input ?? 1 } }) : undefined,
          preview: opts.preview ?? false,
          independentTransaction: true,
          onTrace: (e) => traces.push(e),
        },
        async (tx) => {
          await tx.savepoint(() => tx.query("SELECT 1"));
          await opts.inside?.();
          return { id: PROP_A };
        },
      );
      const count = (phase: string) => traces.filter((t) => t.phase === phase).length;
      expect({ envelopeRoundTrips: count("envelope"), bodyRoundTrips: count("body") }).toEqual(
        res.metrics,
      );
      const receipts = traces.filter((t) => t.sql.includes("op=receipt."));
      for (const t of receipts) {
        const placeholders = new Set(t.sql.match(/\$\d+/g)).size;
        expect(t.redactedParams).toEqual(Array(placeholders).fill("[REDACTED]"));
      }
      expect(JSON.stringify(traces)).not.toContain(secretKey);
      return [res.status, ...receipts.map((t) => t.label.replace("ws.traced.", ""))];
    };

    expect(await run({})).toEqual(["applied"]);
    let contended: readonly string[] | undefined;
    expect(
      await run({
        key: secretKey,
        inside: async () => {
          // The outer transaction still holds this key's advisory lock.
          contended = await run({ key: secretKey, preview: true });
        },
      }),
    ).toEqual(["applied", "receipt_lock", "receipt_lookup", "receipt_insert"]);
    expect(contended).toEqual(["rejected", "receipt_try_lock"]);
    expect(await run({ key: secretKey })).toEqual(["applied", "receipt_lock", "receipt_lookup"]);
    expect(await run({ key: secretKey, input: 2 })).toEqual([
      "rejected",
      "receipt_lock",
      "receipt_lookup",
    ]);
    expect(await run({ key: `${secretKey}-new`, preview: true })).toEqual([
      "previewed",
      "receipt_try_lock",
      "receipt_lookup",
    ]);
    expect(await run({ key: secretKey, system: true })).toEqual([
      "applied",
      "receipt_lock",
      "receipt_lookup",
      "receipt_insert",
    ]);
  });

  it("redacts all body onTrace parameters across query, queryRaw, and pipeline", async () => {
    const traces: ReadTraceEvent[] = [];
    const mockDriver = makeMockDriver(async () => {
      const conn: PgLeasedConnection = {
        async query(sql) {
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }] as never,
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql === "COMMIT") return { rows: [], rowCount: null, command: "COMMIT" };
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
        async queryRaw() {
          return { rows: [], rowCount: 0, command: "SELECT", fields: [] };
        },
        async pipeline(queries) {
          return queries.map(() => ({ rows: [], rowCount: 0, command: "SELECT" }));
        },
        release() {},
      };
      return conn;
    });

    await withScope(
      mockDriver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.redact_body", onTrace: (e) => traces.push(e) },
      async (tx) => {
        await tx.query("SELECT $1::text, $2::text", ["top-secret-1", "top-secret-2"]);
        await tx.pgClient.query({ text: "SELECT $1::text", values: ["raw-secret"] });
        await tx.conn.pipeline?.([{ sql: "SELECT $1::text", params: ["pipe-secret"] }]);
      },
    );

    const bodyTraces = traces.filter((t) => t.phase === "body");
    expect(bodyTraces).toHaveLength(3);
    expect(bodyTraces[0]?.redactedParams).toEqual(["[REDACTED]", "[REDACTED]"]);
    expect(bodyTraces[1]?.redactedParams).toEqual(["[REDACTED]"]);
    expect(bodyTraces[2]?.redactedParams).toEqual(["[REDACTED]"]);
  });

  it("treats a server error raised at FATAL or PANIC in answer to COMMIT as an unknown outcome", async () => {
    const serverError = (code: string, severity: string) =>
      Object.assign(new Error(`${severity} ${code}`), { code, severity, length: 100 });
    // A failed WAL flush PANICs after the commit record may already be on disk.
    expect(classifyDispatchedCommitError(serverError("58030", "PANIC"))).toBe("commit_unknown");
    expect(classifyDispatchedCommitError(serverError("XX000", "FATAL"))).toBe("commit_unknown");
    // Controls: the session timeouts and ERROR-level answers stay definite.
    expect(classifyDispatchedCommitError(serverError("25P03", "FATAL"))).toBe("aborted_fatal");
    expect(classifyDispatchedCommitError(serverError("25P04", "FATAL"))).toBe("aborted_fatal");
    expect(classifyDispatchedCommitError(serverError("23505", "ERROR"))).toBe("aborted_clean");
    expect(classifyDispatchedCommitError(serverError("40001", "ERROR"))).toBe("aborted_clean");
    // pg passes on the severity text as the server's lc_messages translated it (German:
    // PANIK, FEHLER). An unrecognised severity is unknown, except for the SQLSTATEs that
    // PostgreSQL raises at COMMIT only as an ERROR before writing the commit record.
    expect(classifyDispatchedCommitError(serverError("58030", "PANIK"))).toBe("commit_unknown");
    expect(classifyDispatchedCommitError(serverError("XX000", "FEHLER"))).toBe("commit_unknown");
    expect(classifyDispatchedCommitError(serverError("40001", "FEHLER"))).toBe("aborted_clean");
    expect(classifyDispatchedCommitError(serverError("23503", "FEHLER"))).toBe("aborted_clean");
    expect(classifyDispatchedCommitError(serverError("P0001", "FEHLER"))).toBe("aborted_clean");
    // A wrapper that copies the SQLSTATE but not the severity must not hide the PANIC.
    const wrappedPanic = Object.assign(
      new Error("db error", { cause: serverError("58030", "PANIC") }),
      { code: "58030" },
    );
    expect(classifyDispatchedCommitError(wrappedPanic)).toBe("commit_unknown");

    let rolledBack = false;
    let destroyed: boolean | undefined;
    const driver = makeMockDriver(async () =>
      makeScopeMockConn({
        onRelease: (d) => {
          destroyed = d;
        },
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "COMMIT") throw serverError("58030", "PANIC");
          if (sql === "ROLLBACK") {
            rolledBack = true;
            return { rows: [], rowCount: null, command: "ROLLBACK" };
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    const res = await withScope(
      driver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.commit_panic", maxRetries: 1 },
      async () => "ok",
    );
    expect(res.status).toBe("commit_unknown");
    expect(rolledBack).toBe(false);
    expect(destroyed).toBe(true);
  });

  it.each([
    ["FATAL", "XX000"],
    ["PANIC", "58030"],
  ])(
    "reports a ROLLBACK TO SAVEPOINT that ends the session at %s %s, not the error the body caught",
    async (severity, code) => {
      const domainError = new Error("undo this savepoint");
      const rollbackError = Object.assign(new Error(`${severity} ${code}`), {
        code,
        severity,
        length: 100,
      });
      const driver = makeMockDriver(async () =>
        makeScopeMockConn({
          onQuery: async (sql) => {
            const entry = scopeEntryReply(sql);
            if (entry !== undefined) return entry;
            if (sql.startsWith("ROLLBACK TO SAVEPOINT")) throw rollbackError;
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
        }),
      );
      const outcome = await withScope(
        driver,
        asTenant(TENANT_A, USER_OWNER),
        { operation: "ws.savepoint_rollback_fatal", maxRetries: 0 },
        async (tx) => {
          await tx
            .savepoint(async () => {
              throw domainError;
            })
            .catch((error: unknown) => {
              if (error !== domainError) throw error;
            });
          return "unreachable";
        },
      ).then(
        (res) => ({ res }),
        (error: unknown) => ({ error }),
      );
      // Whatever shape the failure takes, it carries the rollback's error and never the
      // domain error the body already handled.
      const carried = "error" in outcome ? outcome.error : outcome.res;
      expect(carried).not.toBe(domainError);
      expect(JSON.stringify(carried, Object.getOwnPropertyNames(carried))).not.toContain(
        "undo this savepoint",
      );
      expect("error" in outcome ? outcome.error : (outcome.res as { error?: unknown }).error).toBe(
        rollbackError,
      );
    },
  );

  it("handles non-PG COMMIT timeouts as CommitUnknown without ROLLBACK, skips ROLLBACK on PG COMMIT errors, and preserves CommitUnknown on retries", async () => {
    // 1. COMMIT throwing non-PG "Query read timeout" -> CommitUnknown, destroy=true, no ROLLBACK.
    let timeoutRollback = false;
    let timeoutDestroyed = false;
    const timeoutDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onRelease: (d) => {
          timeoutDestroyed = d;
        },
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "COMMIT") throw new Error("Query read timeout");
          if (sql === "ROLLBACK") {
            timeoutRollback = true;
            return { rows: [], rowCount: null, command: "ROLLBACK" };
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    const timeoutRes = await withScope(
      timeoutDriver,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.commit_timeout", maxRetries: 1 },
      async () => "ok",
    );
    expect(timeoutRes.status).toBe("commit_unknown");
    expect(timeoutRollback).toBe(false);
    expect(timeoutDestroyed).toBe(true);

    // 2. COMMIT throwing confirmed PG deferred 23505 -> no redundant ROLLBACK.
    let deferredRollback = false;
    const deferredDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql === "COMMIT") {
            throw makePgErr("23505", "deferred duplicate", { constraint: "uniq_x" });
          }
          if (sql === "ROLLBACK") {
            deferredRollback = true;
            return { rows: [], rowCount: null, command: "ROLLBACK" };
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    const deferredRes = await withScope(
      deferredDriver,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.commit_pg_err",
        maxRetries: 0,
        onConstraint: { uniq_x: "DUP_X" },
      },
      async () => "ok",
    );
    expect(deferredRollback).toBe(false);
    expect(deferredRes.status).toBe("rejected");
    if (deferredRes.status === "rejected" && deferredRes.reason.kind === "ConstraintViolation") {
      expect(deferredRes.reason).toMatchObject({
        kind: "ConstraintViolation",
        code: "DUP_X",
        constraint: "uniq_x",
      });
      expect(deferredRes.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected ConstraintViolation");
    }

    // 3. commitUncertain preserved when retry hits GuardFailed or ConstraintViolation.
    const makeRetryUnknownDriver = () =>
      makeMockDriver(async (attempt) =>
        makeScopeMockConn({
          onQuery: async (sql) => {
            const entry = scopeEntryReply(sql);
            if (entry !== undefined) return entry;
            if (sql.includes("receipt.lookup")) {
              return { rows: [], rowCount: 0, command: "SELECT" };
            }
            if (sql.includes("receipt.insert")) {
              return { rows: [{ id: PROP_A }], rowCount: 1, command: "INSERT" };
            }
            if (attempt === 0 && sql === "COMMIT") {
              throw new Error("Query read timeout");
            }
            if (attempt === 1 && sql.includes("dup_probe")) {
              throw makePgErr("23505", "dup", { constraint: "dup_c" });
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
        }),
      );

    let guardAttempt = 0;
    const guardAfterUnknown = await withScope(
      makeRetryUnknownDriver(),
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.unknown_then_guard",
        maxRetries: 1,
        idempotency: () => ({ key: "k-g", canonicalInput: { x: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async (tx) => {
        guardAttempt += 1;
        if (guardAttempt === 2) return tx.reject("ALREADY_DONE");
        return { ok: true };
      },
    );
    expect(guardAfterUnknown.status).toBe("commit_unknown");

    let constraintAttempt = 0;
    const constraintAfterUnknown = await withScope(
      makeRetryUnknownDriver(),
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.unknown_then_constraint",
        maxRetries: 1,
        onConstraint: { dup_c: "DUP_C" },
        idempotency: () => ({ key: "k-c", canonicalInput: { x: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async (tx) => {
        constraintAttempt += 1;
        if (constraintAttempt === 2) {
          await tx.query("INSERT INTO dup_probe VALUES (1)");
        }
        return { ok: true };
      },
    );
    expect(constraintAfterUnknown.status).toBe("commit_unknown");
  });

  it("rejects SERIALIZABLE+idempotency, enforces allowedScopes and non-tenant requiredRoles, validates preview output, and maps exhausted receipt 23505", async () => {
    let connectCalls = 0;
    const noopDriver = makeMockDriver(async () => {
      connectCalls += 1;
      return makeScopeMockConn();
    });

    await expectAsyncInvariantCode(
      () =>
        withScope(
          noopDriver,
          asTenant(TENANT_A, USER_OWNER),
          // @ts-expect-error SERIALIZABLE + idempotency is rejected at compile time and runtime
          {
            operation: "ws.ser_idem",
            isolation: "SERIALIZABLE",
            idempotency: () => ({ key: "k-ser", canonicalInput: {} }),
            output: outputShape({ ok: codecs.boolean }),
          },
          async () => ({ ok: true }),
        ),
      "PGCANON_SERIALIZABLE_IDEMPOTENCY_UNSUPPORTED",
    );

    await expectAsyncInvariantCode(
      () =>
        withScope(
          noopDriver,
          asUser(USER_OWNER),
          { operation: "ws.tenant_only", allowedScopes: ["tenant"] },
          async () => "nope",
        ),
      "PGCANON_SCOPE_NOT_ALLOWED",
    );

    for (const nonTenantScope of [asGuest(), asUser(USER_OWNER)]) {
      const denied = await withScope(
        noopDriver,
        nonTenantScope,
        { operation: "ws.roles_nontenant", requiredRoles: ["owner"] },
        async () => "nope",
      );
      expect(denied).toEqual({
        status: "rejected",
        reason: { kind: "Forbidden" },
        metrics: { envelopeRoundTrips: 0, bodyRoundTrips: 0 },
      });
    }
    expect(connectCalls).toBe(0);

    // Preview validates options.output.toWire before returning previewed.
    await expectAsyncInvariantCode(
      () =>
        withScope(
          noopDriver,
          asTenant(TENANT_A, USER_OWNER),
          {
            operation: "ws.preview_bad_output",
            preview: true,
            output: outputShape({ at: codecs.timestamptz }),
          },
          async () => ({ at: "not-a-canonical-instant" }),
        ),
      "PGCANON_INVALID_INSTANT",
    );

    // Exhausted receipt 23505 without onConstraint returns Contended("23505").
    const receiptDupDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          const entry = scopeEntryReply(sql);
          if (entry !== undefined) return entry;
          if (sql.includes("receipt.lookup")) return { rows: [], rowCount: 0, command: "SELECT" };
          if (sql.includes("receipt.insert")) {
            throw makePgErr("23505", "duplicate receipt", {
              constraint: "command_receipts_idempotency_unique",
            });
          }
          return { rows: [], rowCount: 0, command: "SELECT" };
        },
      }),
    );
    const receiptExhausted = await withScope(
      receiptDupDriver,
      asTenant(TENANT_A, USER_OWNER),
      {
        operation: "ws.receipt_23505",
        maxRetries: 1,
        idempotency: () => ({ key: "k-dup", canonicalInput: { x: 1 } }),
        output: outputShape({ ok: codecs.boolean }),
      },
      async () => ({ ok: true }),
    );
    expect(receiptExhausted.status).toBe("rejected");
    if (receiptExhausted.status === "rejected" && receiptExhausted.reason.kind === "Contended") {
      expect(receiptExhausted.reason.code).toBe("23505");
      expect(receiptExhausted.reason.cause).toBeDefined();
    } else {
      expect.unreachable("expected Contended");
    }
  });

  it("latches tx.reject even when caught inside body(tx) and rolls back live PG 18 writes", async () => {
    const h = await openHarness("latched_reject");
    harness = h;

    const res = await withScope(
      h.web,
      asTenant(TENANT_A, USER_OWNER),
      { operation: "ws.caught_reject" },
      async (tx) => {
        await tx.query("UPDATE public.proposals SET title = 'Must Roll Back' WHERE id = $1::uuid", [
          PROP_A,
        ]);
        try {
          tx.reject("CAUGHT_GUARD", "still rolls back");
        } catch {
          // Intentionally swallow tx.reject to prove latching still forces ROLLBACK.
        }
        return "pretend-success";
      },
    );
    expect(res.status).toBe("rejected");
    if (res.status === "rejected") {
      expect(res.reason).toEqual({
        kind: "GuardFailed",
        guard: "CAUGHT_GUARD",
        detail: "still rolls back",
      });
    }
    const after = await h.migrator.query<{ readonly title: string }>(
      "SELECT title FROM public.proposals WHERE id = $1::uuid",
      [PROP_A],
    );
    expect(after.rows[0]?.title).toBe("Alpha Proposal");
  });

  it("assertPgTypeName enforces valid precision placement and 63-byte identifier limits", () => {
    expect(assertPgTypeName("timestamp(6) with time zone", "t")).toBe(
      "timestamp(6) with time zone",
    );
    expect(assertPgTypeName("time(3) without time zone", "t")).toBe("time(3) without time zone");
    expect(assertPgTypeName("character varying(255)", "t")).toBe("character varying(255)");
    expect(assertPgTypeName("bit varying(16)[]", "t")).toBe("bit varying(16)[]");

    expect(() => assertPgTypeName("timestamp with time zone(6)", "t")).toThrowError(
      /Invalid PostgreSQL type name/,
    );
    expect(() => assertPgTypeName("time without time zone(3)", "t")).toThrowError(
      /Invalid PostgreSQL type name/,
    );
    expect(() => assertPgTypeName("double precision(10)", "t")).toThrowError(
      /Invalid PostgreSQL type name/,
    );
    const overlong = `a${"b".repeat(63)}`;
    expect(() => assertPgTypeName(overlong, "t")).toThrowError(/63 bytes/);
  });
});
