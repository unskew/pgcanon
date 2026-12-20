/**
 * Core invariant: Verifies `queryRaw`, `asPgClient`, and `withScope` end-to-end
 * on cloned PostgreSQL 18 databases plus deterministic fault-injection drivers —
 * covering RLS scope entry, `requiredRoles` intersection, pre-committed system
 * audit survival, keyed idempotency replay/conflict, `preview` rollback,
 * `CommitUnknown` preservation, unawaited/escaped query guards, transaction/role
 * control blocking (with savepoint recovery), `rowMode: "array"` + `fields`,
 * and zero runtime imports from compiler/AST modules.
 */

import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { afterEach, describe, expect, inject, it } from "vitest";
import { asPgClient } from "../src/driver.js";
import { type ScopedTxContext, withScope } from "../src/exec-with-scope.js";
import {
  asSystem,
  asTenant,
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

declare module "vitest" {
  export interface ProvidedContext {
    pgTestConfig: {
      readonly adminUrl: string;
      readonly templateName: string;
      readonly serverVersion: string;
      readonly serverVersionNum: number;
    };
  }
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));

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

async function expectAsyncInvariantCode(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected PgCanonInvariantError(${code})`);
  } catch (err) {
    expect(isPgCanonInvariantError(err) && err.code === code, `Got: ${String(err)}`).toBe(true);
  }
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

  it("enforces pure execution import boundary (zero AST/expr/projection/graph runtime imports)", () => {
    const src = readFileSync(resolve(THIS_DIR, "../src/exec-with-scope.ts"), "utf8");
    const runtimeImports = [...src.matchAll(/^import\s+(?!type\b)[\s\S]*?from\s+"([^"]+)"/gm)].map(
      (m) => m[1] ?? "",
    );
    const forbidden = [
      "ast.js",
      "expr.js",
      "projection",
      "compile-projection",
      "exec-read.js",
      "exec-effects.js",
      "exec-locks.js",
      "exec-transition-core.js",
      "compile-cte.js",
      "compile-write.js",
      "graph.js",
    ];
    for (const spec of runtimeImports) {
      for (const bad of forbidden) {
        expect(spec, `Forbidden runtime import ${spec}`).not.toContain(bad);
      }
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
    if (viewerDenied.status === "rejected") {
      expect(viewerDenied.reason).toEqual({ kind: "Forbidden" });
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
    if (constraintRes.status === "rejected") {
      expect(constraintRes.reason).toEqual({
        kind: "ConstraintViolation",
        code: "fq",
        constraint: "proposals_title_nonempty",
      });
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
      asSystem("billing-bot").forTenant(TENANT_A, "nightly inspection"),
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
      asSystem("billing-bot").forTenant(TENANT_B, "rejected inspection"),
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
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
              rowCount: 1,
              command: "SELECT",
            };
          }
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
    expect(unknownRes.status).toBe("rejected");
    if (unknownRes.status === "rejected") {
      expect(unknownRes.reason).toEqual({ kind: "CommitUnknown" });
    }
    expect(destroyed).toBe(1);

    // 2. Dropped after COMMIT with keyed idempotency -> retry fails on reconnect -> still CommitUnknown.
    const unknownIdemDriver = makeMockDriver(async (attempt) => {
      if (attempt >= 1) {
        throw new Error("connect failed during failover");
      }
      return makeScopeMockConn({
        onQuery: async (sql) => {
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
              rowCount: 1,
              command: "SELECT",
            };
          }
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
    expect(unknownIdemRes.status).toBe("rejected");
    if (unknownIdemRes.status === "rejected") {
      expect(unknownIdemRes.reason).toEqual({ kind: "CommitUnknown" });
    }

    // 3. Dropped BEFORE COMMIT -> ConnectionLost.
    const preCommitDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
              rowCount: 1,
              command: "SELECT",
            };
          }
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
    if (lostRes.status === "rejected") {
      expect(lostRes.reason).toEqual({ kind: "ConnectionLost" });
    }

    // 4. COMMIT returning command tag ROLLBACK fails closed.
    const badTagDriver = makeMockDriver(async () =>
      makeScopeMockConn({
        onQuery: async (sql) => {
          if (sql === "COMMIT") return { rows: [], rowCount: null, command: "ROLLBACK" };
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
              rowCount: 1,
              command: "SELECT",
            };
          }
          return { rows: [], rowCount: null, command: "BEGIN" };
        },
      }),
    );
    await expectAsyncInvariantCode(
      () =>
        withScope(
          badTagDriver,
          asTenant(TENANT_A, USER_OWNER),
          { operation: "ws.bad_commit_tag", maxRetries: 0 },
          async () => "nope",
        ),
      "PGCANON_UNEXPECTED_COMMIT_TAG",
    );

    // 5. 55P03 contention retries up to maxRetries and preserves exact SQLSTATE on exhaustion.
    let attempts = 0;
    const contendedDriver = makeMockDriver(async () => {
      attempts += 1;
      return makeScopeMockConn({
        onQuery: async (sql) => {
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql.includes("app.enter_tenant_user")) {
            return {
              rows: [{ now_utc: "2026-12-20T03:00:00.000000Z", actor_role: "owner" }],
              rowCount: 1,
              command: "SELECT",
            };
          }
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
    if (contendedRes.status === "rejected") {
      expect(contendedRes.reason).toEqual({ kind: "Contended", code: "55P03" });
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
      "PREPARE TRANSACTION 'tx1'",
      "SET ROLE postgres",
      "SET LOCAL ROLE app_worker",
      "SET SESSION ROLE app_worker",
      "RESET ROLE",
      "SET SESSION AUTHORIZATION DEFAULT",
      "SET LOCAL SESSION AUTHORIZATION DEFAULT",
      "RESET SESSION AUTHORIZATION",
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
      harness.web,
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
        const res = await tx.pgClient.query<readonly unknown[]>(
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

    // Fail closed when queryRaw is absent and rowMode: "array" is requested.
    const minimalConn: PgConnection = {
      async query() {
        return { rows: [], rowCount: 0, command: "SELECT" };
      },
    };
    const adapted = asPgClient(minimalConn);
    expect(() => adapted.query({ text: "SELECT 1", rowMode: "array" })).toThrowError(/queryRaw/);
  });
});
