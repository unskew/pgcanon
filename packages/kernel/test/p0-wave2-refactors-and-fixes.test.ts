/**
 * Core invariant: End-to-end live PostgreSQL 18.7 + contract test suite proving
 * every Wave 2 architectural fix and DX upgrade:
 * - Opus H1 / Astra A5: `verifyOverlay` fails closed on unverified `command_receipts` /
 *   `system_access_log` (blocks `shadow.command_receipts` spoofing and `--no-runtime-contract`
 *   auto-exemption).
 * - Astra A1: `tx.reject(undeclaredGuard)` latches fatal error before throwing so `try/catch`
 *   cannot commit or mask `PGCANON_UNKNOWN_GUARD`.
 * - Opus M3 / Astra A2: `createTxRunner(driver, { overlay: overlayA })` allows per-call
 *   `overlay: overlayB` to supply `overlayB.spec.receipts` without being clobbered.
 * - Astra A3 & A4: `defineQueue` validates fencing & distinct encoded statuses upfront;
 *   `completeQueueItem` rejects cross-queue `claim` handles (`PGCANON_QUEUE_CLAIM_MISMATCH`).
 * - Opus C1: Atomic in-transaction `completeQueueItem(tx, queue, { claim, outcome })` commits
 *   and rolls back atomically with domain writes and rejects envelope options.
 * - Opus M1 / Astra A6: Concurrent `verifyAgainstReference` cleans up sibling borrowed
 *   `PgConnection` transactions on branch failure (zero leaked open transactions).
 * - Opus M2 / Astra A17 & B5: `status: "commit_unknown"` always carries `res.error`
 *   (`PgCanonCommitUnknownError`) with `.cause`.
 * - Opus L1 / Astra A9: `asActor` sets `{ actor }` without `userId`; empty `enter_*` columns
 *   throw `PGCANON_INVALID_SCOPE_ENTRY`.
 * - Astra A11: `verifyOverlay` reports `MISSING_QUEUE_WORKER_UPDATE` when `app_worker` lacks
 *   required scheduling `UPDATE` grants.
 * - Astra A12: Keyed `preview: true` validates `idempotency.key`, `scope`, and
 *   `outcomeSchemaVersion` upfront.
 * - Astra A13: `tx.pipeline` snapshots params upfront and counts sequential round trips
 *   accurately; `driver.pipeline` snapshots nested arrays synchronously before awaiting.
 * - Astra C1 / Opus L6: Decoder errors carrying SQLSTATE `40001` never trigger queue retry;
 *   `claimQueueBatch` & `completeQueueItem` emit `BEGIN`/`COMMIT` envelope `onTrace` events.
 * - Opus L2: Standalone `acquireLocks` rejects `undefined` overlay (`PGCANON_MISSING_LOCK_OVERLAY`).
 * - Astra A16 / B10: `withTwoConnections` throws `PGCANON_CONCURRENCY_TEARDOWN_TIMEOUT` on
 *   hung teardown; invalid `PGCANON_PG_BIN` throws `PGCANON_PG_BIN_INVALID`.
 * - Opus L3 / L4 / Astra A18 / B8: CLI prints remediation in text mode, rejects contradictory
 *   flags, supports `--runtime-contract auto|always|never`, and prints `[runtime contract: ...]`.
 */

import {
  asActor,
  asSystem,
  asTenant,
  asWorker,
  codecs,
  createPgDriver,
  defineCodec,
  defineOverlay,
  isPgCanonCommitUnknownError,
  isPgCanonInvariantError,
  nullableField,
  outputShape,
  PgCanonCommitUnknownError,
  type PgDriver,
  type PgLeasedConnection,
  type PgQueryResult,
} from "@pgcanon/core";
import {
  buildConnectionUrl,
  ensurePgCluster,
  withClonedDatabase,
  withPgCluster,
  withTemplateDatabase,
  withTwoConnections,
} from "@pgcanon/pgtest";
import {
  acquireLocks,
  claimQueueBatch,
  completeQueueItem,
  createTxRunner,
  defineQueue,
  queueFromOverlay,
  type TraceEvent,
  withScope,
} from "@pgcanon/tx";
import {
  emitBootstrapSql,
  emitTenantEntrySql,
  introspectCatalogRaw,
  verifyAgainstReference,
  verifyOverlay,
} from "@pgcanon/verify";
import { runCli as runVerifyCli } from "@pgcanon/verify/cli";
import { describe, expect, it } from "vitest";

const TENANT_A = "01960000-0000-7000-8000-000000000201";
const USER_A = "01960000-0000-7000-8000-000000000202";
const JOB_1 = "01960000-0000-7000-8000-000000000203";
const JOB_2 = "01960000-0000-7000-8000-000000000204";
const ITEM_1 = "01960000-0000-7000-8000-000000000205";

describe("Wave 2 DX refactors & security fixes — pure & mock-driver proofs", () => {
  it("Opus M2 / L1 / Astra A9 / A12 / L2: CommitUnknown error object, asActor without userId, empty enter_* guard, keyed preview validation, and missing acquireLocks overlay", async () => {
    // 1. Opus M2 / Astra A17: lost COMMIT socket error yields status: "commit_unknown" with PgCanonCommitUnknownError
    const droppedErr = new Error("Connection terminated unexpectedly");
    const commitDropDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("enter_actor")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor: USER_A }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql === "COMMIT") throw droppedErr;
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async close() {},
    };

    let observedRuntime: Record<string, unknown> | undefined;
    const unknownRes = await withScope(
      commitDropDriver,
      asActor(USER_A),
      { operation: "w2.commit_unknown" },
      async (tx) => {
        observedRuntime = tx.runtime as unknown as Record<string, unknown>;
        return "ok";
      },
    );
    expect(observedRuntime).toEqual({ actor: USER_A });
    expect(observedRuntime !== undefined && "userId" in observedRuntime).toBe(false);
    expect(unknownRes.status).toBe("commit_unknown");
    if (unknownRes.status === "commit_unknown") {
      expect(unknownRes.error).toBeInstanceOf(PgCanonCommitUnknownError);
      expect(isPgCanonCommitUnknownError(unknownRes.error)).toBe(true);
      expect(unknownRes.error.operation).toBe("w2.commit_unknown");
      expect(unknownRes.error.cause).toBe(droppedErr);
    }

    // 2. Astra A9: missing/empty enter_user / enter_tenant_user column fails closed with PGCANON_INVALID_SCOPE_ENTRY
    const emptyEntryDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("ROLLBACK")) return { rows: [], rowCount: null, command: "ROLLBACK" };
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "   " }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async close() {},
    };
    await expect(
      withScope(
        emptyEntryDriver,
        asTenant(TENANT_A, USER_A),
        { operation: "w2.empty_entry" },
        async () => 1,
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_SCOPE_ENTRY",
    );

    // 3. Astra A12: keyed preview: true validates idempotency key, scope, and outcomeSchemaVersion upfront
    const tenantMockDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("ROLLBACK")) return { rows: [], rowCount: null, command: "ROLLBACK" };
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "owner" }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async close() {},
    };
    const okOut = outputShape({ ok: codecs.boolean });

    await expect(
      withScope(
        tenantMockDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "w2.preview_blank_key",
          preview: true,
          output: okOut,
          idempotency: () => ({ key: "   ", canonicalInput: {} }),
        },
        async () => ({ ok: true }),
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_RECEIPT_KEY",
    );

    await expect(
      withScope(
        tenantMockDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "w2.preview_blank_scope",
          preview: true,
          output: okOut,
          idempotency: () => ({ key: "k1", scope: "  " as never, canonicalInput: {} }),
        },
        async () => ({ ok: true }),
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_RECEIPT_SCOPE",
    );

    await expect(
      withScope(
        tenantMockDriver,
        asTenant(TENANT_A, USER_A),
        {
          operation: "w2.preview_bad_version",
          preview: true,
          output: okOut,
          idempotency: () => ({ key: "k1", canonicalInput: {}, outcomeSchemaVersion: 2147483648 }),
        },
        async () => ({ ok: true }),
      ),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_RECEIPT_VERSION",
    );

    // 4. Opus L2: standalone acquireLocks rejects undefined overlay at runtime
    await expect(
      acquireLocks(
        {
          scope: asTenant(TENANT_A, USER_A),
          runtime: { tenantId: TENANT_A, userId: USER_A },
          conn: {
            async query() {
              throw new Error("should not query");
            },
          },
        } as never,
        [{ kind: "advisory", key: "demo" }],
        undefined as unknown as null,
      ),
    ).rejects.toSatisfy(
      (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_MISSING_LOCK_OVERLAY",
    );
  });

  it("Opus M3 / Astra A2 / A13 / C1 / Opus L6: runner overlay receipt override, tx.pipeline snapshots & sequential accounting, non-retry on decoder 40001, and queue envelope traces", async () => {
    // 1. Opus M3 / Astra A2: per-call overlay.spec.receipts overrides runner overlay.spec.receipts
    const overlayA = defineOverlay({
      tables: { items: { scope: { kind: "tenant" } } },
      receipts: { table: "public.receipts_a" },
    });
    const overlayB = defineOverlay({
      tables: { items: { scope: { kind: "tenant" } } },
      receipts: { table: "public.receipts_b" },
    });
    const executedSql: string[] = [];
    const receiptSpyDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            executedSql.push(sql);
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("COMMIT")) return { rows: [], rowCount: null, command: "COMMIT" };
            if (sql.includes("enter_tenant_user")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z", actor_role: "owner" }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            if (sql.includes("INSERT INTO") && sql.includes("receipts_b")) {
              return { rows: [{ id: ITEM_1 }] as TRow[], rowCount: 1, command: "INSERT" };
            }
            return { rows: [], rowCount: 0, command: "SELECT" };
          },
          release() {},
        };
      },
      async close() {},
    };
    const runnerA = createTxRunner(receiptSpyDriver, { overlay: overlayA });
    const receiptRes = await runnerA.withScope(
      asTenant(TENANT_A, USER_A),
      {
        operation: "w2.override_receipts",
        overlay: overlayB,
        output: outputShape({ ok: codecs.boolean }),
        idempotency: () => ({ key: "k-b", canonicalInput: { x: 1 } }),
      },
      async () => ({ ok: true }),
    );
    expect(receiptRes.status).toBe("applied");
    expect(executedSql.some((s) => s.includes("receipts_b"))).toBe(true);
    expect(executedSql.some((s) => s.includes("receipts_a"))).toBe(false);

    // 2. Astra A13: sequential tx.pipeline snapshots params upfront & reports accurate bodyRoundTrips
    const capturedParams: unknown[][] = [];
    const seqPipeTraces: TraceEvent[] = [];
    const seqPipeDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        const execQuery = async <TRow = Record<string, unknown>>(
          sql: string,
          params?: readonly unknown[],
        ): Promise<PgQueryResult<TRow>> => {
          if (params !== undefined) capturedParams.push([...params]);
          if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
          if (sql.includes("COMMIT")) return { rows: [], rowCount: null, command: "COMMIT" };
          if (sql.includes("ROLLBACK")) return { rows: [], rowCount: null, command: "ROLLBACK" };
          if (sql.includes("enter_worker")) {
            return {
              rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" }] as TRow[],
              rowCount: 1,
              command: "SELECT",
            };
          }
          if (sql.includes("SELECT $1::int")) {
            // Yield a microtask so caller mutation happens if params were not snapshotted
            await Promise.resolve();
            return { rows: [{ n: "1" }] as TRow[], rowCount: 1, command: "SELECT" };
          }
          return { rows: [{ n: "2" }] as TRow[], rowCount: 1, command: "SELECT" };
        };
        return {
          query: execQuery,
          async pipeline(stmts) {
            const out: PgQueryResult[] = [];
            for (const s of stmts) {
              out.push(await execQuery(s.sql, s.params));
            }
            return out;
          },
          release() {},
        };
      },
      async close() {},
    };
    const pipeRes = await withScope(
      seqPipeDriver,
      asWorker("pipe-worker"),
      { operation: "w2.seq_pipeline", onTrace: (e) => seqPipeTraces.push(e) },
      async (tx) => {
        const mutableArr = ["a", "b"];
        const stmts = [
          { sql: "SELECT $1::int, $2::text[]", params: [1, mutableArr] },
          { sql: "SELECT $1::int", params: [2] },
        ];
        const promise = tx.conn.pipeline?.(stmts);
        // Mutate inputs synchronously after invoking pipeline
        mutableArr.push("MUTATED");
        const firstStmt = stmts[0];
        if (firstStmt !== undefined) {
          firstStmt.params = [999, ["MUTATED"]];
        }
        const results = await promise;
        return results?.length ?? 0;
      },
    );
    expect(pipeRes.status).toBe("applied");
    if (pipeRes.status === "applied") {
      expect(pipeRes.value).toBe(2);
      // Sequential fallback (supportsProtocolPipelining !== true) counts 2 body round trips!
      expect(pipeRes.metrics.bodyRoundTrips).toBe(2);
    }
    const stmt1Params = capturedParams.find((p) => p[0] === 1);
    expect(stmt1Params?.[1]).toEqual(["a", "b"]);
    expect(seqPipeTraces.filter((e) => e.phase === "body")).toHaveLength(2);

    // 3. Astra C1 & Opus L6: decoder error carrying SQLSTATE 40001 MUST NOT trigger queue retry;
    //    claimQueueBatch emits BEGIN & COMMIT envelope traces.
    let claimAttempts = 0;
    const queueTraces: TraceEvent[] = [];
    const poisonCodec = defineCodec<string, string>({
      name: "poison_40001",
      pgType: "text",
      sqlExpr: (e) => e,
      sqlJsonExpr: (e) => e,
      decode: () => {
        throw Object.assign(new Error("decoder bug masquerading as 40001"), { code: "40001" });
      },
      decodeJson: (v) => String(v),
      encode: (v) => v,
      toWire: (v) => v,
      fromWire: (v) => String(v),
    });
    const poisonQueue = defineQueue({
      table: "public.poison_q",
      primaryKey: ["id"],
      columns: {
        id: codecs.uuid,
        status: codecs.text,
        available_at: codecs.timestamptz,
        attempts: codecs.integer,
        payload: poisonCodec,
      },
    });
    const poisonDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        claimAttempts += 1;
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("COMMIT")) return { rows: [], rowCount: null, command: "COMMIT" };
            if (sql.includes("ROLLBACK")) return { rows: [], rowCount: null, command: "ROLLBACK" };
            if (sql.includes("enter_worker")) {
              return {
                rows: [{ now_utc: "2026-12-21T00:00:00.000000Z" }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            return {
              rows: [
                {
                  __pgcanon_avail_pg_type: "timestamptz",
                  __pgcanon_has_inh_children: "f",
                  __pgcanon_has_phys_lease_epoch: "f",
                  id: JOB_1,
                  status: "processing",
                  available_at: "2026-12-21T00:00:30.000000Z",
                  attempts: "1",
                  payload: "boom",
                },
              ] as TRow[],
              rowCount: 1,
              command: "UPDATE",
            };
          },
          release() {},
        };
      },
      async close() {},
    };
    await expect(
      claimQueueBatch(poisonDriver, poisonQueue, {
        scope: asWorker("w2-poison"),
        limit: 1,
        leaseSeconds: 30,
        maxRetries: 3,
        onTrace: (e) => queueTraces.push(e),
      }),
    ).rejects.toThrow("decoder bug masquerading as 40001");
    expect(claimAttempts).toBe(1);
    expect(queueTraces.some((e) => e.phase === "envelope" && e.sql.includes("BEGIN"))).toBe(true);
    expect(queueTraces.some((e) => e.phase === "envelope" && e.sql === "ROLLBACK")).toBe(true);
  });

  it("Opus M1 / Astra A6 / A16 / B10 / CLI flags & text remediation", async () => {
    // 1. Opus M1 / Astra A6: failing branch in concurrent verifyAgainstReference cleans up sibling borrowed conn
    let siblingRolledBack = false;
    let siblingReleased = false;
    const failingLiveDriver: PgDriver = {
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return {
          rows: [{ system_identifier: "111", db: "live_db" }] as TRow[],
          rowCount: 1,
          command: "SELECT",
        };
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("set_config")) return { rows: [], rowCount: 1, command: "SELECT" };
            if (sql.includes("ROLLBACK")) return { rows: [], rowCount: null, command: "ROLLBACK" };
            throw new Error("live introspection failure");
          },
          release() {},
        };
      },
      async close() {},
    };
    const slowRefDriver: PgDriver = {
      async query<TRow = Record<string, unknown>>(): Promise<PgQueryResult<TRow>> {
        return {
          rows: [{ system_identifier: "222", db: "ref_db" }] as TRow[],
          rowCount: 1,
          command: "SELECT",
        };
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("BEGIN")) return { rows: [], rowCount: null, command: "BEGIN" };
            if (sql.includes("ROLLBACK")) {
              siblingRolledBack = true;
              return { rows: [], rowCount: null, command: "ROLLBACK" };
            }
            if (sql.includes("server_version_num")) {
              await new Promise((r) => setTimeout(r, 30));
              return {
                rows: [{ server_version_num: "180007", server_version: "18.7" }] as TRow[],
                rowCount: 1,
                command: "SELECT",
              };
            }
            return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
          },
          release() {
            siblingReleased = true;
          },
        };
      },
      async close() {},
    };
    await expect(
      verifyAgainstReference(
        failingLiveDriver,
        { kind: "driver", driver: slowRefDriver },
        { allowSameCluster: true },
      ),
    ).rejects.toThrow("live introspection failure");
    expect(siblingRolledBack).toBe(true);
    expect(siblingReleased).toBe(true);

    // 2. Astra A16: withTwoConnections surfaces PGCANON_CONCURRENCY_TEARDOWN_TIMEOUT on hung teardown
    let destroyedCount = 0;
    const hungTeardownDriver: PgDriver = {
      async query() {
        throw new Error("unused");
      },
      async connect(): Promise<PgLeasedConnection> {
        return {
          async query<TRow = Record<string, unknown>>(sql: string): Promise<PgQueryResult<TRow>> {
            if (sql.includes("pg_backend_pid")) {
              return { rows: [{ pid: "1001" }] as TRow[], rowCount: 1, command: "SELECT" };
            }
            if (sql === "ROLLBACK") {
              return new Promise(() => {
                // intentionally hangs
              });
            }
            return { rows: [] as TRow[], rowCount: 0, command: "SELECT" };
          },
          txStatus: () => "T",
          release(destroy?: boolean) {
            if (destroy) destroyedCount += 1;
          },
        };
      },
      async close() {},
    };
    await expect(
      withTwoConnections(hungTeardownDriver, async () => "succeeded", {
        acquireTimeoutMs: 500,
        teardownTimeoutMs: 60,
      }),
    ).rejects.toSatisfy(
      (err: unknown) =>
        isPgCanonInvariantError(err) && err.code === "PGCANON_CONCURRENCY_TEARDOWN_TIMEOUT",
    );
    expect(destroyedCount).toBe(2);

    // 3. Astra B10: invalid PGCANON_PG_BIN fails closed with PGCANON_PG_BIN_INVALID
    const prevPgBin = process.env["PGCANON_PG_BIN"];
    const prevAdminUrl = process.env["PGCANON_TEST_ADMIN_URL"];
    try {
      delete process.env["PGCANON_TEST_ADMIN_URL"];
      process.env["PGCANON_PG_BIN"] = "/nonexistent/pgcanon-wave2-pgbin";
      await expect(ensurePgCluster()).rejects.toSatisfy(
        (err: unknown) => isPgCanonInvariantError(err) && err.code === "PGCANON_PG_BIN_INVALID",
      );
    } finally {
      if (prevPgBin === undefined) delete process.env["PGCANON_PG_BIN"];
      else process.env["PGCANON_PG_BIN"] = prevPgBin;
      if (prevAdminUrl === undefined) delete process.env["PGCANON_TEST_ADMIN_URL"];
      else process.env["PGCANON_TEST_ADMIN_URL"] = prevAdminUrl;
    }

    // 4. Opus L3 / Astra A18 / B8: CLI rejects contradictory flags & prints remediation in text mode
    const contradictoryCases: readonly (readonly string[])[] = [
      [
        "diff",
        "--url",
        "postgres://u:p@127.0.0.1:5432/a",
        "--ref-url",
        "postgres://u:p@127.0.0.1:5432/b",
        "--admin-url",
        "postgres://u:p@127.0.0.1:5432/c",
      ],
      ["stubs", "--overlay", "./ov.js", "--set-role", "migrator", "--no-set-role"],
      [
        "diff",
        "--url",
        "postgres://u:p@127.0.0.1:5432/a",
        "--ref-url",
        "postgres://u:p@127.0.0.1:5432/b",
        "--no-runtime-contract",
        "--table-schema",
        "app",
      ],
      [
        "diff",
        "--url",
        "postgres://u:p@127.0.0.1:5432/a",
        "--ref-url",
        "postgres://u:p@127.0.0.1:5432/b",
        "--runtime-contract",
        "always",
        "--no-runtime-contract",
      ],
      [
        "diff",
        "--url",
        "postgres://u:p@127.0.0.1:5432/a",
        "--ref-url",
        "postgres://u:p@127.0.0.1:5432/b",
        "--runtime-contract",
        "bogus",
      ],
    ];
    for (const argv of contradictoryCases) {
      let stderr = "";
      const code = await runVerifyCli(argv, {
        stdout: () => {},
        stderr: (s) => {
          stderr += s;
        },
      });
      expect(code, `CLI must reject contradictory args: ${argv.join(" ")}`).toBe(2);
      expect(stderr).toContain("pgcanon ");
    }
  });
});

describe("Wave 2 DX refactors & security fixes — live PostgreSQL 18.7 proof", () => {
  it("proves shadow.command_receipts anti-spoofing (H1/A5), latched unknown guard (A1), atomic in-tx completeQueueItem + rollback (C1), cross-queue claim rejection (A4), MISSING_QUEUE_WORKER_UPDATE (A11), and CLI runtime-contract status + remediation", async () => {
    const bootstrapSql = emitBootstrapSql({
      passwords: {
        migrator: "pgcanon_migrator",
        appWeb: "pgcanon_app_web",
        appWorker: "pgcanon_app_worker",
      },
    });
    const tenantEntrySql = emitTenantEntrySql({
      tenantsTable: "public.tenants",
      membersTable: "public.tenant_members",
    });
    const appMigrationSql = [
      "SET ROLE migrator;",
      "CREATE TABLE public.tenants (id uuid PRIMARY KEY);",
      "CREATE TABLE public.tenant_members (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  user_id uuid NOT NULL,",
      "  role text NOT NULL,",
      "  PRIMARY KEY (tenant_id, user_id)",
      ");",
      "CREATE TABLE public.ledger_items (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  note text NOT NULL,",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.jobs_a (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  payload text NOT NULL,",
      "  status text NOT NULL DEFAULT 'pending',",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch uuid,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  delivered_at timestamptz,",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "CREATE TABLE public.jobs_b (",
      "  tenant_id uuid NOT NULL REFERENCES public.tenants(id),",
      "  id uuid NOT NULL,",
      "  payload text NOT NULL,",
      "  status text NOT NULL DEFAULT 'pending',",
      "  attempts integer NOT NULL DEFAULT 0,",
      "  lease_epoch uuid,",
      "  available_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  delivered_at timestamptz,",
      "  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now(),",
      "  PRIMARY KEY (tenant_id, id)",
      ");",
      "REVOKE ALL ON TABLE public.tenants, public.tenant_members, public.ledger_items, public.jobs_a, public.jobs_b FROM PUBLIC;",
      "GRANT SELECT ON TABLE public.tenants, public.tenant_members TO app_web, app_worker, invariant_owner;",
      "GRANT SELECT, INSERT ON TABLE public.ledger_items TO app_web, app_worker;",
      "GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at) ON TABLE public.jobs_a TO app_worker;",
      "GRANT SELECT, UPDATE (status, attempts, lease_epoch, available_at, delivered_at, updated_at) ON TABLE public.jobs_b TO app_worker;",
      "ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY; ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.tenant_members ENABLE ROW LEVEL SECURITY; ALTER TABLE public.tenant_members FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.ledger_items ENABLE ROW LEVEL SECURITY; ALTER TABLE public.ledger_items FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.jobs_a ENABLE ROW LEVEL SECURITY; ALTER TABLE public.jobs_a FORCE ROW LEVEL SECURITY;",
      "ALTER TABLE public.jobs_b ENABLE ROW LEVEL SECURITY; ALTER TABLE public.jobs_b FORCE ROW LEVEL SECURITY;",
      "CREATE POLICY tenants_web_ceil ON public.tenants AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY tenants_web_sel ON public.tenants FOR SELECT TO app_web USING (id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY tenants_wrk_ceil ON public.tenants AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY tenants_wrk_sel ON public.tenants FOR SELECT TO app_worker USING (id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY members_web_ceil ON public.tenant_members AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY members_web_sel ON public.tenant_members FOR SELECT TO app_web USING (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY members_wrk_ceil ON public.tenant_members AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (false);",
      "CREATE POLICY members_wrk_sel ON public.tenant_members FOR SELECT TO app_worker USING (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY ledger_web_ceil ON public.ledger_items AS RESTRICTIVE FOR ALL TO app_web USING ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK ((SELECT app.web_scope_proven()) AND tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY ledger_web_all ON public.ledger_items FOR ALL TO app_web USING (tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY ledger_wrk_ceil ON public.ledger_items AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id())) WITH CHECK ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY ledger_wrk_all ON public.ledger_items FOR ALL TO app_worker USING (tenant_id = (SELECT app.current_tenant_id())) WITH CHECK (tenant_id = (SELECT app.current_tenant_id()));",
      "CREATE POLICY jobs_a_wrk_ceil ON public.jobs_a AS RESTRICTIVE FOR ALL TO app_worker USING (((SELECT app.scope_kind()) = 'worker') OR ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id()))) WITH CHECK (((SELECT app.scope_kind()) = 'worker') OR ((SELECT app.scope_kind()) = 'system' AND (SELECT app.system_entry_proven()) AND tenant_id = (SELECT app.current_tenant_id())));",
      "CREATE POLICY jobs_a_wrk_all ON public.jobs_a FOR ALL TO app_worker USING (true) WITH CHECK (true);",
      "CREATE POLICY jobs_b_wrk_ceil ON public.jobs_b AS RESTRICTIVE FOR ALL TO app_worker USING ((SELECT app.scope_kind()) = 'worker') WITH CHECK ((SELECT app.scope_kind()) = 'worker');",
      "CREATE POLICY jobs_b_wrk_all ON public.jobs_b FOR ALL TO app_worker USING (true) WITH CHECK (true);",
      "RESET ROLE;",
    ].join("\n");

    const migrations = [
      { name: "0001_bootstrap.sql", sql: bootstrapSql, runAs: "admin" as const },
      { name: "0002_schema.sql", sql: appMigrationSql, runAs: "admin" as const },
      { name: "0003_tenant_entry.sql", sql: tenantEntrySql, runAs: "admin" as const },
    ];

    const appOverlay = defineOverlay({
      tables: {
        tenants: { scope: { kind: "tenant", tenantKey: "id" }, primaryKey: ["id"] },
        tenant_members: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "user_id"] },
        ledger_items: { scope: { kind: "tenant" }, primaryKey: ["tenant_id", "id"] },
        jobs_a: {
          scope: { kind: "system" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: {
            kind: "queue",
            mode: "standard",
            leaseEpochColumn: "lease_epoch",
            mutableDeliveryColumns: [
              "status",
              "attempts",
              "lease_epoch",
              "available_at",
              "delivered_at",
              "updated_at",
            ],
          },
        },
        jobs_b: {
          scope: { kind: "system" },
          primaryKey: ["tenant_id", "id"],
          lifecycle: {
            kind: "queue",
            mode: "standard",
            leaseEpochColumn: "lease_epoch",
            mutableDeliveryColumns: [
              "status",
              "attempts",
              "lease_epoch",
              "available_at",
              "delivered_at",
              "updated_at",
            ],
          },
        },
      },
      receipts: { table: "public.command_receipts" },
    });

    await withPgCluster(async (cluster) => {
      await withTemplateDatabase(
        {
          adminUrl: cluster.adminUrl,
          templateName: `pgc_tpl_wave2_${process.pid}`,
          migrations,
          connectRoles: ["app_web", "app_worker", "migrator"],
        },
        async (template) => {
          await withClonedDatabase(template, async ({ clone, driver: admin }) => {
            await admin.query("INSERT INTO public.tenants (id) VALUES ($1::uuid)", [TENANT_A]);
            await admin.query(
              "INSERT INTO public.tenant_members (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')",
              [TENANT_A, USER_A],
            );
            await admin.query(
              "INSERT INTO public.jobs_a (tenant_id, id, payload) VALUES ($1::uuid, $2::uuid, 'job-1'), ($1::uuid, $3::uuid, 'job-2')",
              [TENANT_A, JOB_1, JOB_2],
            );

            const web = createPgDriver({
              connectionString: clone.urlFor("app_web", "pgcanon_app_web"),
              max: 2,
            });
            const worker = createPgDriver({
              connectionString: clone.urlFor("app_worker", "pgcanon_app_worker"),
              max: 2,
            });
            try {
              // 1. Astra A1: catching tx.reject(undeclared) MUST still roll back DB writes & throw PGCANON_UNKNOWN_GUARD!
              await expect(
                withScope(
                  web,
                  asTenant(TENANT_A, USER_A),
                  { operation: "w2.swallowed_unknown_guard", guards: ["ALLOWED"] as const },
                  async (tx) => {
                    await tx.query(
                      "INSERT INTO public.ledger_items (tenant_id, id, note) VALUES ($1::uuid, $2::uuid, 'must-rollback')",
                      [TENANT_A, ITEM_1],
                    );
                    try {
                      tx.reject("UNDECLARED" as never);
                    } catch {
                      // Intentionally swallow to prove latch defeats try/catch!
                    }
                    return "should-never-commit";
                  },
                ),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_UNKNOWN_GUARD",
              );
              const afterSwallow = await admin.query(
                "SELECT id FROM public.ledger_items WHERE id = $1::uuid",
                [ITEM_1],
              );
              expect(afterSwallow.rows).toHaveLength(0);

              // 2. Opus C1 + Astra A4: atomic in-tx completeQueueItem (commit + rollback) & cross-queue claim rejection!
              const jobCols = {
                tenant_id: codecs.uuid,
                id: codecs.uuid,
                payload: codecs.text,
                status: codecs.text,
                attempts: codecs.integer,
                lease_epoch: nullableField(codecs.uuid),
                available_at: codecs.timestamptz,
                delivered_at: nullableField(codecs.timestamptz),
                updated_at: codecs.timestamptz,
              };
              const queueA = queueFromOverlay(appOverlay, "jobs_a", { columns: jobCols });
              const queueB = queueFromOverlay(appOverlay, "jobs_b", { columns: jobCols });

              const claimed = await claimQueueBatch(worker, queueA, {
                scope: asWorker("w2-worker"),
                limit: 2,
                leaseSeconds: 60,
                selectColumns: ["payload"],
              });
              expect(claimed.items).toHaveLength(2);
              const item1 = claimed.items.find((i) => i.claim.key.id === JOB_1);
              const item2 = claimed.items.find((i) => i.claim.key.id === JOB_2);
              expect(item1).toBeDefined();
              expect(item2).toBeDefined();
              if (item1 === undefined || item2 === undefined) return;

              // Astra A4: passing queueA claim to queueB fails closed with PGCANON_QUEUE_CLAIM_MISMATCH!
              await expect(
                completeQueueItem(worker, queueB, {
                  scope: asWorker("w2-worker"),
                  claim: item1.claim,
                  outcome: "delivered",
                }),
              ).rejects.toSatisfy(
                (err: unknown) =>
                  isPgCanonInvariantError(err) && err.code === "PGCANON_QUEUE_CLAIM_MISMATCH",
              );

              // Opus C1 rollback path: tx.reject rolls back BOTH domain write and in-tx completeQueueItem!
              const abortedRes = await withScope(
                worker,
                asSystem("w2-worker", TENANT_A, "atomic_rollback"),
                { operation: "w2.atomic_queue_abort", guards: ["DOWNSTREAM_REJECT"] as const },
                async (tx) => {
                  // Also verify passing forbidden envelope option in-tx throws PGCANON_INVALID_QUEUE_OPTIONS
                  await expect(
                    completeQueueItem(tx, queueA, {
                      claim: item1.claim,
                      outcome: "delivered",
                      scope: asWorker("bad"),
                    } as never),
                  ).rejects.toSatisfy(
                    (err: unknown) =>
                      isPgCanonInvariantError(err) && err.code === "PGCANON_INVALID_QUEUE_OPTIONS",
                  );

                  await tx.query(
                    "INSERT INTO public.ledger_items (tenant_id, id, note) VALUES ($1::uuid, $2::uuid, 'aborted')",
                    [TENANT_A, ITEM_1],
                  );
                  const doneInTx = await completeQueueItem(tx, queueA, {
                    claim: item1.claim,
                    outcome: "delivered",
                  });
                  expect(doneInTx.updated).toBe(true);
                  expect(doneInTx.metrics).toEqual({ envelopeRoundTrips: 0, bodyRoundTrips: 1 });
                  return tx.reject("DOWNSTREAM_REJECT");
                },
              );
              expect(abortedRes.status).toBe("rejected");
              const rolledBackLedger = await admin.query(
                "SELECT id FROM public.ledger_items WHERE id = $1::uuid",
                [ITEM_1],
              );
              expect(rolledBackLedger.rows).toHaveLength(0);
              const rolledBackJob = await admin.query<{ readonly status: string }>(
                "SELECT status FROM public.jobs_a WHERE id = $1::uuid",
                [JOB_1],
              );
              expect(rolledBackJob.rows[0]?.status).toBe("processing");

              // Opus C1 commit path: domain write AND in-tx completeQueueItem commit atomically!
              const committedRes = await withScope(
                worker,
                asSystem("w2-worker", TENANT_A, "atomic_commit"),
                { operation: "w2.atomic_queue_commit" },
                async (tx) => {
                  await tx.query(
                    "INSERT INTO public.ledger_items (tenant_id, id, note) VALUES ($1::uuid, $2::uuid, 'committed')",
                    [TENANT_A, ITEM_1],
                  );
                  const doneInTx = await completeQueueItem(tx, queueA, {
                    claim: item1.claim,
                    outcome: "delivered",
                  });
                  expect(doneInTx.updated).toBe(true);
                  if (doneInTx.updated) {
                    expect(doneInTx.statusAfter).toBe("delivered");
                  }
                  return doneInTx;
                },
              );
              expect(committedRes.status).toBe("applied");
              const committedLedger = await admin.query<{ readonly note: string }>(
                "SELECT note FROM public.ledger_items WHERE id = $1::uuid",
                [ITEM_1],
              );
              expect(committedLedger.rows[0]?.note).toBe("committed");
              const committedJob = await admin.query<{ readonly status: string }>(
                "SELECT status FROM public.jobs_a WHERE id = $1::uuid",
                [JOB_1],
              );
              expect(committedJob.rows[0]?.status).toBe("delivered");

              // 3. Opus H1 / Astra A5: shadow.command_receipts spoofing & --no-runtime-contract non-exemption!
              await withClonedDatabase(template, async ({ clone: refClone, driver: refAdmin }) => {
                const liveAdminUrl = buildConnectionUrl(cluster.adminUrl, {
                  database: clone.dbName,
                });
                const refAdminUrl = buildConnectionUrl(cluster.adminUrl, {
                  database: refClone.dbName,
                });
                // CLI human-readable stdout reports [runtime contract: checked] vs [runtime contract: skipped]
                let checkedOut = "";
                const checkedCode = await runVerifyCli(
                  ["diff", "--url", liveAdminUrl, "--ref-url", refAdminUrl, "--allow-same-cluster"],
                  {
                    stdout: (s) => {
                      checkedOut += s;
                    },
                    stderr: () => {},
                  },
                );
                expect(checkedCode).toBe(0);
                expect(checkedOut).toContain("[runtime contract: checked]");

                let skippedOut = "";
                const skippedCode = await runVerifyCli(
                  [
                    "diff",
                    "--url",
                    liveAdminUrl,
                    "--ref-url",
                    refAdminUrl,
                    "--allow-same-cluster",
                    "--runtime-contract",
                    "never",
                  ],
                  {
                    stdout: (s) => {
                      skippedOut += s;
                    },
                    stderr: () => {},
                  },
                );
                expect(skippedCode).toBe(0);
                expect(skippedOut).toContain("[runtime contract: skipped]");

                // With checkRuntimeContract: "never", public.system_access_log (and unconfigured command_receipts) are NOT auto-exempted!
                const noContractReport = await verifyAgainstReference(
                  admin,
                  { kind: "driver", driver: refAdmin },
                  {
                    mode: "exact",
                    overlay: appOverlay,
                    checkRuntimeContract: "never",
                    allowSameCluster: true,
                  },
                );
                expect(noContractReport.runtimeContractChecked).toBe(false);
                expect(noContractReport.ok).toBe(false);
                expect(
                  noContractReport.errors.some(
                    (d) =>
                      d.code === "UNCLASSIFIED_TABLE" &&
                      d.object === "table:public.system_access_log",
                  ),
                ).toBe(true);

                // Overlay without `receipts` ALSO fails closed on public.command_receipts when runtime contract is skipped!
                const noReceiptsOverlay = defineOverlay({
                  tables: appOverlay.spec.tables,
                });
                const noContractNoReceipts = await verifyAgainstReference(
                  admin,
                  { kind: "driver", driver: refAdmin },
                  {
                    mode: "exact",
                    overlay: noReceiptsOverlay,
                    checkRuntimeContract: "never",
                    allowSameCluster: true,
                  },
                );
                expect(noContractNoReceipts.ok).toBe(false);
                expect(
                  noContractNoReceipts.errors.some(
                    (d) =>
                      d.code === "UNCLASSIFIED_TABLE" &&
                      d.object === "table:public.command_receipts",
                  ),
                ).toBe(true);

                // Plant spoofed shadow.command_receipts (exact bootstrap columns, NO RLS, GRANT ALL TO app_web)
                // identically on BOTH live and reference so catalog diff = 0!
                const spoofSql = [
                  "CREATE SCHEMA shadow;",
                  "CREATE TABLE shadow.command_receipts (LIKE public.command_receipts INCLUDING ALL);",
                  "GRANT USAGE ON SCHEMA shadow TO app_web;",
                  "GRANT ALL ON TABLE shadow.command_receipts TO app_web;",
                ].join("\n");
                await admin.query(spoofSql);
                await refAdmin.query(spoofSql);

                const spoofReport = await verifyAgainstReference(
                  admin,
                  { kind: "driver", driver: refAdmin },
                  {
                    mode: "exact",
                    overlay: appOverlay,
                    allowSameCluster: true,
                  },
                );
                expect(spoofReport.runtimeContractChecked).toBe(true);
                expect(spoofReport.ok).toBe(false);
                expect(
                  spoofReport.errors.some(
                    (d) =>
                      d.code === "UNCLASSIFIED_TABLE" &&
                      d.object === "table:shadow.command_receipts",
                  ),
                ).toBe(true);

                // 4. Astra A11: revoking app_worker UPDATE on jobs_b.attempts triggers MISSING_QUEUE_WORKER_UPDATE!
                await admin.query(
                  "REVOKE UPDATE (attempts, available_at) ON TABLE public.jobs_b FROM app_worker;",
                );
                const snapMissingGrant = await introspectCatalogRaw(admin);
                const missingGrantReport = verifyOverlay(snapMissingGrant, appOverlay, {
                  mode: "compatible",
                  verifiedSystemTableSchema: "public",
                });
                expect(missingGrantReport.ok).toBe(false);
                expect(
                  missingGrantReport.errors.some(
                    (d) =>
                      d.code === "MISSING_QUEUE_WORKER_UPDATE" &&
                      d.object.includes("public.jobs_b"),
                  ),
                ).toBe(true);
              });

              // 5. Opus L3: text-mode CLI error prints remediation line on stderr!
              const cloneAdminUrl = buildConnectionUrl(cluster.adminUrl, {
                database: clone.dbName,
              });
              let textErr = "";
              const sameClusterCode = await runVerifyCli(
                ["diff", "--url", cloneAdminUrl, "--ref-url", cloneAdminUrl],
                {
                  stdout: () => {},
                  stderr: (s) => {
                    textErr += s;
                  },
                },
              );
              expect(sameClusterCode).toBe(2);
              expect(textErr).toContain("remediation:");
            } finally {
              await Promise.allSettled([web.close(), worker.close()]);
            }
          });
        },
      );
    });
  }, 60_000);
});
